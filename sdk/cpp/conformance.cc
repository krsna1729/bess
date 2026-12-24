// SPDX-License-Identifier: BSD-3-Clause

// The C++ SDK's driver of the control SDK conformance suite (D-104): runs
// sdk/conformance/cases.json against a live bessd, the steps as defined in
// docs/control-sdk.md ("Conformance suite"). sdk/go/bess/conformance_test.go is
// the Go one; tests/live/conformance_test.cc runs both.
//
//   sdk_cpp_conformance <address> <resource> <cases.json>
//
// Prints "PASS <case>" or "FAIL <case>: <why>" per case. Exit 0: all passed.

#include <google/protobuf/any.pb.h>
#include <google/protobuf/descriptor.h>
#include <google/protobuf/descriptor.pb.h>
#include <google/protobuf/dynamic_message.h>
#include <google/protobuf/struct.pb.h>
#include <google/protobuf/util/json_util.h>
#include <google/protobuf/util/message_differencer.h>
#include <grpcpp/grpcpp.h>

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <expected>
#include <format>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "bess/sdk/client.h"
#include "control_v2.grpc.pb.h"

namespace {

namespace v2 = ::bess::pb::v2;
namespace gp = google::protobuf;
using bess::sdk::Client;
using bess::sdk::Error;
using bess::sdk::ErrorKind;

// A step's failure, or nullopt.
using Outcome = std::optional<std::string>;

std::string KindName(ErrorKind kind) {
  switch (kind) {
    case ErrorKind::kInvalidRequest:
      return "invalid_request";
    case ErrorKind::kConflict:
      return "conflict";
    case ErrorKind::kRejected:
      return "rejected";
    case ErrorKind::kBusy:
      return "busy";
    case ErrorKind::kTransport:
      return "transport";
    case ErrorKind::kPipelineConflict:
      return "pipeline_conflict";
    case ErrorKind::kDaemonRestarted:
      return "daemon_restarted";
    case ErrorKind::kStaleResource:
      return "stale_resource";
    case ErrorKind::kCancelled:
      return "cancelled";
    case ErrorKind::kGap:
      return "gap";
  }
  return "unknown";
}

// Whether a call that returned `error` (nullptr: success) is what the step
// wants: `want` an error kind, or "" for success.
Outcome Expect(const Error *error, const std::string &want, std::string_view what) {
  if (error == nullptr) {
    return want.empty() ? Outcome() : std::format("{}: succeeded, want {}", what, want);
  }
  if (want.empty() || KindName(error->kind) != want) {
    return std::format("{}: {} ({}){}", what, KindName(error->kind), error->message,
                       want.empty() ? "" : ", want " + want);
  }
  return std::nullopt;
}

// -- the cases file, read as google.protobuf.Struct --

const gp::Value *Field(const gp::Struct &s, const std::string &name) {
  auto it = s.fields().find(name);
  return it == s.fields().end() ? nullptr : &it->second;
}

std::string Str(const gp::Struct &s, const std::string &name) {
  const gp::Value *v = Field(s, name);
  return v == nullptr ? "" : v->string_value();
}

bool Bool(const gp::Struct &s, const std::string &name) {
  const gp::Value *v = Field(s, name);
  return v != nullptr && v->bool_value();
}

std::vector<const gp::Value *> List(const gp::Struct &s, const std::string &name) {
  std::vector<const gp::Value *> out;
  if (const gp::Value *v = Field(s, name)) {
    for (const gp::Value &e : v->list_value().values()) {
      out.push_back(&e);
    }
  }
  return out;
}

struct Watch {
  std::mutex mu;
  std::condition_variable cv;
  std::vector<v2::Event> events;
  std::jthread thread;  // last: stopped and joined before the rest goes
};

struct Commit {
  std::string request_id;
  uint64_t generation = 0;
};

struct Pipe {
  v2::Pipeline pipeline;
  bess::sdk::PipelineVersion version;
};

class Runner {
 public:
  Runner(Client &client, Client &streams, const std::string &address, std::string resource)
      : client_(client), streams_(streams), address_(address), resource_(std::move(resource)) {}

  Outcome LoadSchema() {
    auto schema = client_.Schema();
    if (!schema) {
      return "schema: " + schema.error().message;
    }
    schema_ = *schema;
    for (const gp::FileDescriptorProto &file : schema_.descriptors().file()) {
      if (pool_.BuildFile(file) == nullptr) {
        return "schema: cannot build " + file.name();
      }
    }
    return std::nullopt;
  }

  Outcome RunCase(const gp::Struct &c) {
    commits_.clear();
    pipes_.clear();
    watches_.clear();
    int index = 0;
    for (const gp::Value *step : List(c, "steps")) {
      if (Outcome failed = Step(step->struct_value())) {
        return std::format("step {} ({}): {}", index, Str(step->struct_value(), "do"), *failed);
      }
      index++;
    }
    watches_.clear();
    return std::nullopt;
  }

 private:
  // The case variables: $resource, and $module (the resource's module) alone
  // or before "/<table>".
  std::string Var(const std::string &s) const {
    if (s == "$resource") {
      return resource_;
    }
    if (s.starts_with("$module") && (s.size() == 7 || s[7] == '/')) {
      return resource_.substr(0, resource_.find('/')) + s.substr(7);
    }
    return s;
  }

  std::unique_ptr<gp::Message> Make(const std::string &type, const gp::Value &json,
                                    std::string *error) {
    const gp::Descriptor *d = pool_.FindMessageTypeByName(type);
    if (d == nullptr) {
      *error = "no type " + type + " in the schema";
      return nullptr;
    }
    std::string text;
    (void)gp::util::MessageToJsonString(json.struct_value(), &text);
    std::unique_ptr<gp::Message> m(factory_.GetPrototype(d)->New());
    if (auto status = gp::util::JsonStringToMessage(text, m.get()); !status.ok()) {
      // A string_view or a StringPiece, by protobuf version: copy it.
      *error = std::format("{} from {}: {}", type, text, std::string(status.message()));
      return nullptr;
    }
    return m;
  }

  Outcome Step(const gp::Struct &s) {
    const std::string what = Str(s, "do");
    const std::string want_error = Str(s, "want_error");
    if (what == "capabilities") {
      auto caps = client_.Capabilities();
      if (!caps) {
        return Expect(&caps.error(), want_error, what);
      }
      if (caps->daemon_version().empty() || caps->module_classes_size() == 0) {
        return "no daemon version or module classes";
      }
      if (caps->plugin_api_version() == 0 || caps->daemon_epoch() == 0) {
        return "no plugin API version or daemon epoch";
      }
      const auto missing = [this, &s](const char *field, const auto &have) -> Outcome {
        for (const gp::Value *want : List(s, field)) {
          const std::string name = Var(want->string_value());
          if (std::find(have.begin(), have.end(), name) == have.end()) {
            return std::format("{}: no {}", field, name);
          }
        }
        return std::nullopt;
      };
      std::vector<std::string> resources;
      for (const v2::TransactionResource &r : caps->resources()) {
        resources.push_back(r.name());
      }
      if (Outcome failed = missing("want_rpcs", caps->rpcs())) {
        return failed;
      }
      if (Outcome failed = missing("want_classes", caps->module_classes())) {
        return failed;
      }
      return missing("want_resources", resources);
    }
    if (what == "system") {
      auto system = client_.System(true, true);
      if (!system) {
        return Expect(&system.error(), want_error, what);
      }
      if (system->daemon_version().empty() || system->daemon_epoch() == 0) {
        return "no daemon version or epoch in system snapshot";
      }
      if (!system->has_pipeline() || system->capabilities().daemon_epoch() != system->daemon_epoch() ||
          system->status().daemon_epoch() != system->daemon_epoch()) {
        return "system snapshot misses the pipeline or mixes daemon epochs";
      }
      if (!system->has_metadata()) {
        return "system snapshot has no metadata";
      }
      if (std::find(system->capabilities().rpcs().begin(), system->capabilities().rpcs().end(),
                    "bess.pb.v2.Control/GetSystem") == system->capabilities().rpcs().end()) {
        return "system capabilities do not list GetSystem";
      }
      return std::nullopt;
    }
    if (what == "supports") {
      auto supported = client_.Supports(Str(s, "rpc"));
      if (!supported) {
        return Expect(&supported.error(), want_error, what);
      }
      if (*supported != Bool(s, "want")) {
        return std::format("Supports({}) = {}", Str(s, "rpc"), *supported);
      }
      return std::nullopt;
    }
    if (what == "metrics") {
      auto samples = client_.Metrics();
      if (!samples) {
        return Expect(&samples.error(), want_error, what);
      }
      return samples->empty() ? Outcome("no samples") : std::nullopt;
    }
    if (what == "schema") {
      for (const v2::ModuleClassSchema &c : schema_.module_classes()) {
        if (c.name() == Str(s, "class")) {
          return pool_.FindMessageTypeByName(c.init_arg_type()) != nullptr
                     ? std::nullopt
                     : Outcome("init type '" + c.init_arg_type() + "' not in the descriptors");
        }
      }
      return "no class " + Str(s, "class");
    }
    if (what == "resource") {
      auto r = client_.Resource(Var(Str(s, "name")));
      return Expect(r ? nullptr : &r.error(), want_error, what);
    }
    if (what == "watch") {
      return OpenWatch(s);
    }
    if (what == "event") {
      return AwaitEvent(s);
    }
    if (what == "commit") {
      return DoCommit(s, want_error);
    }
    if (what == "transaction_channel") {
      return DoTransactionChannel(s);
    }
    if (what == "transaction_status") {
      const std::string id =
          Field(s, "of") != nullptr ? commits_[Str(s, "of")].request_id : Str(s, "request_id");
      auto status = client_.GetTransaction(id);
      if (!status) {
        return Expect(&status.error(), want_error, what);
      }
      if (status->known != Bool(s, "want_known")) {
        return std::format("known = {}", status->known);
      }
      const std::string outcome = v2::TransactionRecord_Outcome_Name(status->record.outcome());
      if (Field(s, "want_outcome") != nullptr && outcome != Str(s, "want_outcome")) {
        return "outcome " + outcome;
      }
      return std::nullopt;
    }
    if (what == "pipeline") {
      return DoPipeline(s, want_error);
    }
    if (what == "action") {
      return DoAction(s, want_error);
    }
    const auto name = Var(Str(s, "name"));
    if (what == "resource_pages") {
      v2::ReadResourceRequest request;
      request.set_resource(name);
      request.set_max_entries(1);
      int entries = 0;
      std::optional<std::pair<uint64_t, uint64_t>> snapshot;
      bool valid = true;
      auto read = client_.ReadResource(request, [&](const v2::ResourcePage &p) {
        const auto version = std::pair{p.daemon_epoch(), p.resource_generation()};
        valid = p.resource() == name && p.entries_size() <= 1 && (!snapshot || *snapshot == version);
        snapshot = version;
        entries += p.entries_size();
        return valid;
      });
      if (!read) return Expect(&read.error(), want_error, what);
      if (!valid || entries != Field(s, "want_entries")->number_value()) {
        return "incorrect page count or inconsistent resource snapshot";
      }
      return std::nullopt;
    }
    if (what == "resource_reset") {
      v2::ResetResourcesRequest request;
      request.add_resources(name);
      if (Field(s, "at_version_of")) {
        const auto &version = pipes_.at(Str(s, "at_version_of")).version;
        if (!version.resource_generation) return "reset guard has no resource generation";
        request.set_daemon_epoch(version.daemon_epoch);
        request.set_expected_resource_generation(*version.resource_generation);
      }
      auto reset = client_.ResetResources(std::move(request));
      if (Outcome failed = Expect(reset ? nullptr : &reset.error(), want_error, what)) return failed;
      if (reset && reset->removed() != static_cast<uint64_t>(Field(s, "want_removed")->number_value())) {
        return "wrong resource reset count";
      }
      return std::nullopt;
    }
    if (what == "resource_status") {
      auto status = client_.ResourceStatus();
      if (!status) return Expect(&status.error(), want_error, what);
      for (const auto &row : status->resources()) {
        if (row.name() == name &&
            row.live() == static_cast<uint64_t>(Field(s, "want_entries")->number_value())) {
          return std::nullopt;
        }
      }
      return "wrong resource occupancy for " + name;
    }
    return "unknown step '" + what + "'";
  }

  Outcome OpenWatch(const gp::Struct &s) {
    std::vector<std::string> types;
    for (const gp::Value *t : List(s, "types")) {
      types.push_back(t->string_value());
    }
    auto w = std::make_unique<Watch>();
    Watch *raw = w.get();
    raw->thread = std::jthread([this, raw, types](std::stop_token stop) {
      // From sequence 1: what the daemon holds, then live; events are matched
      // by request id, so no race with what the case does next.
      (void)client_.WatchEvents(
          1, 0, types,
          [raw](const v2::Event &e) {
            std::lock_guard lock(raw->mu);
            raw->events.push_back(e);
            raw->cv.notify_all();
            return true;
          },
          stop);
    });
    watches_[Str(s, "as")] = std::move(w);
    return std::nullopt;
  }

  Outcome AwaitEvent(const gp::Struct &s) {
    auto w = watches_.find(Str(s, "watch"));
    if (w == watches_.end()) {
      return "no watch " + Str(s, "watch");
    }
    const Commit &of = commits_[Str(s, "of")];
    Watch &watch = *w->second;
    std::unique_lock lock(watch.mu);
    const v2::Event *found = nullptr;
    watch.cv.wait_for(lock, std::chrono::seconds(5), [&] {
      for (const v2::Event &e : watch.events) {
        auto id = e.fields().find("request_id");
        if (id != e.fields().end() && id->second == of.request_id) {
          found = &e;
          return true;
        }
      }
      return false;
    });
    if (found == nullptr) {
      return "no event for " + of.request_id;
    }
    if (found->generation() != of.generation) {
      return std::format("event generation {}, commit's {}", found->generation(), of.generation);
    }
    if (const gp::Value *fields = Field(s, "want_fields")) {
      for (const auto &[k, v] : fields->struct_value().fields()) {
        auto f = found->fields().find(k);
        if (f == found->fields().end() || f->second != v.string_value()) {
          return "event " + found->ShortDebugString() + ": want " + k + "=" + v.string_value();
        }
      }
    }
    return std::nullopt;
  }

  // The argument's type is `arg_type`, else the action's in `class`'s schema.
  Outcome DoAction(const gp::Struct &s, const std::string &want_error) {
    const std::string action = Str(s, "action");
    std::string type = Str(s, "arg_type");
    for (const v2::ModuleClassSchema &c : schema_.module_classes()) {
      for (const v2::ActionSchema &a : c.actions()) {
        if (type.empty() && c.name() == Str(s, "class") && a.name() == action) {
          type = a.arg_type();
        }
      }
    }
    if (type.empty()) {
      return std::format("{} has no action {} in the schema", Str(s, "class"), action);
    }
    std::string error;
    std::unique_ptr<gp::Message> arg = Make(type, *Field(s, "arg"), &error);
    if (arg == nullptr) {
      return error;
    }
    auto answer = client_.InvokeAction(Var(Str(s, "module")), action, *arg);
    if (!answer) {
      return Expect(&answer.error(), want_error, action);
    }
    if (Outcome failed = Expect(nullptr, want_error, action)) {
      return failed;
    }
    const gp::Value *want = Field(s, "want_answer");
    if (want == nullptr) {
      return std::nullopt;
    }
    const std::string answer_type = answer->type_url().substr(answer->type_url().rfind('/') + 1);
    const gp::Descriptor *d = pool_.FindMessageTypeByName(answer_type);
    if (d == nullptr) {
      return std::format("answer type '{}' not in the schema", answer->type_url());
    }
    std::unique_ptr<gp::Message> got(factory_.GetPrototype(d)->New());
    if (!got->ParseFromString(answer->value())) {
      return "cannot parse the answer as " + answer_type;
    }
    std::string text;
    gp::util::JsonPrintOptions options;
    options.preserve_proto_field_names = true;
    gp::Struct fields;
    if (!gp::util::MessageToJsonString(*got, &text, options).ok() ||
        !gp::util::JsonStringToMessage(text, &fields).ok()) {
      return "cannot read the answer as JSON";
    }
    for (const auto &[k, v] : want->struct_value().fields()) {
      const gp::Value *f = Field(fields, k);
      if (f == nullptr || f->SerializeAsString() != v.SerializeAsString()) {
        std::string want_text;
        (void)gp::util::MessageToJsonString(v, &want_text);
        return std::format("answer {}: want {} = {}", text, k, want_text);
      }
    }
    return std::nullopt;
  }

  // The schema of resource `name` ("<module>/<table>"): the table of the
  // class of its module in `p`.
  const v2::ResourceSchema *ResourceTypes(const v2::Pipeline &p, const std::string &name) const {
    const size_t slash = name.find('/');
    const std::string module = name.substr(0, slash);
    const std::string table = slash == std::string::npos ? "" : name.substr(slash + 1);
    for (const v2::Module &m : p.modules()) {
      if (m.name() != module) {
        continue;
      }
      for (const v2::ModuleClassSchema &c : schema_.module_classes()) {
        if (c.name() != m.mclass()) {
          continue;
        }
        for (const v2::ResourceSchema &t : c.resources()) {
          if (t.table() == table) {
            return &t;
          }
        }
      }
    }
    return nullptr;
  }

  // One resource entry of the cases ({"key": ..., "value": ...}; a
  // singleton's has no key, and `key` stays null) in `t`'s types.
  Outcome MakeEntry(const v2::ResourceSchema &t, const gp::Value &entry,
                    std::unique_ptr<gp::Message> *key, std::unique_ptr<gp::Message> *value) {
    const gp::Struct &e = entry.struct_value();
    std::string error;
    if (t.kind() != v2::TransactionResource::KIND_SINGLETON) {
      if (Field(e, "key") == nullptr) {
        return "no key";
      }
      if (*key = Make(t.key_type(), *Field(e, "key"), &error); *key == nullptr) {
        return error;
      }
    }
    if (Field(e, "value") == nullptr) {
      return "no value";
    }
    if (*value = Make(t.value_type(), *Field(e, "value"), &error); *value == nullptr) {
      return error;
    }
    return std::nullopt;
  }

  static std::vector<std::string> SortedKeys(const gp::Struct &s) {
    std::vector<std::string> keys;
    for (const auto &field : s.fields()) {
      keys.push_back(field.first);
    }
    std::sort(keys.begin(), keys.end());
    return keys;
  }

  // Lists each resource of `listed` in `*p` with exactly its entries (in
  // place of any listing `*p` had): a map's entries, a singleton's value.
  Outcome ListResources(v2::Pipeline *p, const gp::Struct &listed) {
    for (const std::string &n : SortedKeys(listed)) {
      const std::string name = Var(n);
      const v2::ResourceSchema *t = ResourceTypes(*p, name);
      if (t == nullptr) {
        return "no resource " + name + " in the schemas of the pipeline's modules";
      }
      auto *listings = p->mutable_resources();
      for (int i = listings->size() - 1; i >= 0; i--) {
        if (listings->Get(i).name() == name) {
          listings->DeleteSubrange(i, 1);
        }
      }
      bess::sdk::PipelineBuilder b(std::move(*p));
      b.Resource(name);
      int index = 0;
      for (const gp::Value &e : listed.fields().at(n).list_value().values()) {
        std::unique_ptr<gp::Message> key;
        std::unique_ptr<gp::Message> value;
        if (Outcome failed = MakeEntry(*t, e, &key, &value)) {
          return std::format("{} entry {}: {}", name, index, *failed);
        }
        if (key != nullptr) {
          b.Entry(name, *key, *value);
        } else {
          b.Setting(name, *value);  // a singleton has one value
        }
        index++;
      }
      auto built = b.Build();
      if (!built) {
        return "build: " + built.error().message;
      }
      *p = std::move(*built);
    }
    return std::nullopt;
  }

  // Whether `a` holds `m`.
  static bool Same(const gp::Message &m, const gp::Any &a) {
    std::unique_ptr<gp::Message> got(m.New());
    return got->ParseFromString(a.value()) && gp::util::MessageDifferencer::Equals(*got, m);
  }

  // `p` lists each resource of `want` with exactly its entries, in any order,
  // compared as messages.
  Outcome CheckResources(const v2::Pipeline &p, const gp::Struct &want) {
    for (const std::string &n : SortedKeys(want)) {
      const std::string name = Var(n);
      const v2::ResourceSchema *t = ResourceTypes(p, name);
      if (t == nullptr) {
        return "no resource " + name + " in the schemas of the pipeline's modules";
      }
      const v2::ResourceContents *have = nullptr;
      for (const v2::ResourceContents &r : p.resources()) {
        if (r.name() == name) {
          have = &r;
        }
      }
      if (have == nullptr) {
        return name + " was not read";
      }
      const auto &entries = want.fields().at(n).list_value().values();
      if (have->entries_size() != entries.size()) {
        return std::format("{} has {} entries, want {}", name, have->entries_size(),
                           entries.size());
      }
      std::vector<bool> used(have->entries_size());
      int index = 0;
      for (const gp::Value &e : entries) {
        std::unique_ptr<gp::Message> key;
        std::unique_ptr<gp::Message> value;
        if (Outcome failed = MakeEntry(*t, e, &key, &value)) {
          return std::format("{} entry {}: {}", name, index, *failed);
        }
        bool found = false;
        for (int k = 0; k < have->entries_size() && !found; k++) {
          const v2::ResourceEntry &h = have->entries(k);
          if (!used[k] && Same(*value, h.value()) && (key == nullptr || Same(*key, h.key()))) {
            used[k] = true;
            found = true;
          }
        }
        if (!found) {
          return std::format("{} has no entry {} as wanted", name, index);
        }
        index++;
      }
    }
    return std::nullopt;
  }

  struct Operation {
    bess::sdk::Resource resource;
    std::unique_ptr<gp::Message> key;
    std::unique_ptr<gp::Message> value;
  };

  std::expected<Operation, std::string> DecodeOp(Client &client, const gp::Struct &op,
                                                 const std::string &name) {
    auto resource = client.Resource(Field(op, "resource") ? Var(Str(op, "resource")) : name);
    if (!resource) {
      return std::unexpected(resource.error().message);
    }
    std::string error;
    auto key = Make(Bool(op, "key_as_value") ? resource->value_type : resource->key_type,
                    *Field(op, "key"), &error);
    if (!key) {
      return std::unexpected(error);
    }
    std::unique_ptr<gp::Message> value;
    if (const gp::Value *encoded = Field(op, "value")) {
      value = Make(resource->value_type, *encoded, &error);
      if (!value) {
        return std::unexpected(error);
      }
    }
    return Operation{std::move(*resource), std::move(key), std::move(value)};
  }

  Outcome DoTransactionChannel(const gp::Struct &s) {
    const std::string name = Var(Str(s, "name"));
    auto caps = client_.Capabilities();
    if (!caps) {
      return caps.error().message;
    }
    v2::TransactionChannelRequest frame;
    frame.set_attempt_id(37);
    const auto specs = List(s, "transactions");
    std::map<std::string, int> index;
    for (const gp::Value *value : specs) {
      const gp::Struct &tx = value->struct_value();
      if (Field(tx, "replay_of")) {
        // Copy before appending to the frame's repeated field.
        auto replay = frame.transactions(index.at(Str(tx, "replay_of")));
        *frame.add_transactions() = std::move(replay);
        continue;
      }
      const std::string id = Str(tx, "id");
      index.emplace(id, frame.transactions_size());
      auto *request = frame.add_transactions();
      request->set_request_id(id);
      request->set_daemon_epoch(caps->daemon_epoch());
      for (const gp::Value *input : List(tx, "ops")) {
        auto decoded = DecodeOp(client_, input->struct_value(), name);
        if (!decoded) {
          return decoded.error();
        }
        auto *op = request->add_ops();
        op->set_resource(decoded->resource.name);
        if (!op->mutable_key()->PackFrom(*decoded->key) ||
            !op->mutable_value()->PackFrom(*decoded->value)) {
          return "could not encode transaction channel operation";
        }
      }
    }
    auto stub = v2::Control::NewStub(grpc::CreateChannel(address_, grpc::InsecureChannelCredentials()));
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
    auto stream = stub->TransactionChannel(&ctx);
    v2::TransactionChannelResponse reply;
    if (!stream->Write(frame) || !stream->WritesDone() || !stream->Read(&reply)) {
      return "could not exchange the coalesced frame";
    }
    v2::TransactionChannelResponse extra;
    if (stream->Read(&extra) || !stream->Finish().ok() || reply.attempt_id() != frame.attempt_id() ||
        reply.status_code() != 0 || reply.results_size() != frame.transactions_size()) {
      return "expected exactly one successful acknowledgement for the whole frame";
    }
    for (int i = 0; i < frame.transactions_size(); ++i) {
      const auto &want = specs[i]->struct_value();
      const auto &result = reply.results(i);
      const auto &ack = result.transaction();
      const std::string &id = frame.transactions(i).request_id();
      if (result.status_code() != 0 || !result.has_transaction() || ack.record().request_id() != id ||
          ack.daemon_epoch() != caps->daemon_epoch() ||
          v2::TransactionRecord_Outcome_Name(ack.record().outcome()) != Str(want, "want_outcome") ||
          ack.replayed() != (Field(want, "replay_of") != nullptr)) {
        return std::format("unexpected channel result {} for {}: {}", i, id, result.ShortDebugString());
      }
      if (const gp::Value *delta = Field(want, "want_generation_delta")) {
        const auto first = reply.results(0).transaction().record().generation();
        if (ack.record().generation() != first + static_cast<uint64_t>(delta->number_value())) {
          return "unexpected transaction generation for " + id;
        }
      }
      auto retained = client_.GetTransaction(id);
      if (!retained || !retained->known ||
          !gp::util::MessageDifferencer::Equals(ack.record(), retained->record)) {
        return "no matching retained record for " + id;
      }
    }
    return std::nullopt;
  }

  Outcome DoCommit(const gp::Struct &s, const std::string &want_error) {
    Client &client = Bool(s, "stream") ? streams_ : client_;
    bess::sdk::TransactionOptions options;
    if (Field(s, "request_id_of") != nullptr) {
      options.request_id = commits_[Str(s, "request_id_of")].request_id;
    }
    if (Field(s, "expected_generation_of") != nullptr) {
      const gp::Value *delta = Field(s, "generation_delta");
      options.expected_generation = commits_[Str(s, "expected_generation_of")].generation +
                                    static_cast<int64_t>(delta ? delta->number_value() : 0);
    }
    options.snapshot = Bool(s, "snapshot");
    auto tx = client.NewTransaction(options);
    int index = 0;
    for (const gp::Value *op_value : List(s, "ops")) {
      const gp::Struct &op = op_value->struct_value();
      auto d = DecodeOp(client, op, resource_);
      if (!d) {
        return std::format("op {}: {}", index, d.error());
      }
      std::vector<Operation> owned;
      for (const gp::Value *entry : List(op, "objects")) {
        auto object = DecodeOp(client, entry->struct_value(), resource_);
        if (!object) {
          return object.error();
        }
        owned.push_back(std::move(*object));
      }
      std::vector<bess::sdk::Transaction::Object> objects;
      for (const auto &object : owned) {
        objects.push_back({&object.resource, object.key.get(), object.value.get(), !object.value});
      }
      const std::string kind = Str(op, "op");
      auto added = [&]() -> bess::sdk::Result<void> {
        if (kind == "replace_scope") {
          return tx.ReplaceScope(d->resource, *d->key, *d->value, objects);
        }
        if (kind == "erase_scope") {
          return tx.EraseScope(d->resource, *d->key, objects);
        }
        if (kind == "upsert") {
          return tx.Upsert(d->resource, *d->key, *d->value);
        }
        if (kind == "erase") {
          return tx.Erase(d->resource, *d->key);
        }
        return std::unexpected(
            Error{.kind = ErrorKind::kInvalidRequest, .message = "unknown op " + kind});
      }();
      if (Outcome failed = Expect(added ? nullptr : &added.error(), Str(op, "want_error"),
                                  std::format("op {}", index))) {
        return failed;
      }
      index++;
    }
    auto applied = tx.Commit();
    if (Outcome failed = Expect(applied ? nullptr : &applied.error(), want_error, "commit")) {
      return failed;
    }
    if (!applied) {
      if (Field(s, "want_failed_ops") != nullptr) {
        if (applied.error().kind != ErrorKind::kRejected) {
          return "want_failed_ops needs a rejected error, got " + KindName(applied.error().kind);
        }
        std::vector<int> failed;
        for (const auto &f : applied.error().failures) {
          failed.push_back(f.index);
        }
        std::vector<int> want;
        for (const gp::Value *i : List(s, "want_failed_ops")) {
          want.push_back(static_cast<int>(i->number_value()));
        }
        if (failed != want) {
          return "failed operations differ: " + applied.error().message;
        }
      }
      return std::nullopt;
    }
    if (Field(s, "want_replayed") != nullptr && applied->replayed != Bool(s, "want_replayed")) {
      return std::format("replayed = {}", applied->replayed);
    }
    if (Field(s, "want_generation_of") != nullptr &&
        applied->generation != commits_[Str(s, "want_generation_of")].generation) {
      return std::format("generation {}", applied->generation);
    }
    if (Field(s, "want_visibility") != nullptr &&
        v2::TransactionRecord_Visibility_Name(applied->visibility) !=
            Str(s, "want_visibility")) {
      return "visibility " + v2::TransactionRecord_Visibility_Name(applied->visibility);
    }
    if (Field(s, "as") != nullptr) {
      commits_[Str(s, "as")] = {applied->request_id, applied->generation};
    }
    return std::nullopt;
  }

  Outcome DoPipeline(const gp::Struct &s, const std::string &want_error) {
    // `base` alone builds too: that pipeline applied again.
    const bool builds = Field(s, "add") || Field(s, "chain") || Field(s, "remove") ||
                        Field(s, "base") || Field(s, "resources");
    v2::Pipeline base;
    if (Field(s, "base") != nullptr) {
      base = pipes_[Str(s, "base")].pipeline;
    } else {
      bess::sdk::PipelineQuery query;
      if (Field(s, "with_resources") != nullptr) {
        query.include_resources = true;
        for (const gp::Value *n : List(s, "with_resources")) {
          query.resources.push_back(Var(n->string_value()));
        }
      }
      auto snap = client_.Pipeline(query);
      if (!snap) {
        return Expect(&snap.error(), want_error, "pipeline");
      }
      if (const gp::Value *want = Field(s, "want_resources")) {
        if (Outcome failed = CheckResources(snap->pipeline, want->struct_value())) {
          return failed;
        }
      }
      if (!builds) {
        pipes_[Str(s, "as")] = {snap->pipeline, snap->version};
        return std::nullopt;
      }
      base = snap->pipeline;
    }
    bess::sdk::PipelineBuilder b(std::move(base));
    for (const gp::Value *m : List(s, "add")) {
      const auto &add = m->list_value().values();
      const std::string &name = add[0].string_value();
      const std::string &mclass = add[1].string_value();
      std::unique_ptr<gp::Message> arg;
      if (add.size() > 2) {  // in the class's init type
        std::string type;
        for (const v2::ModuleClassSchema &c : schema_.module_classes()) {
          if (c.name() == mclass) {
            type = c.init_arg_type();
          }
        }
        std::string error;
        if (arg = Make(type, add[2], &error); arg == nullptr) {
          return std::format("add {}: {}", name, error);
        }
      }
      b.Module(name, mclass, arg.get());
    }
    const auto chain = List(s, "chain");
    for (size_t i = 1; i < chain.size(); i++) {  // Chain: gate 0 to gate 0
      b.Connect(chain[i - 1]->string_value(), 0, chain[i]->string_value(), 0);
    }
    for (const gp::Value *m : List(s, "remove")) {
      b.Remove(m->string_value());  // and the module's resources
    }
    auto p = b.Build();
    if (!p) {
      return Expect(&p.error(), want_error, "build");
    }
    if (const gp::Value *listed = Field(s, "resources")) {
      if (Outcome failed = ListResources(&*p, listed->struct_value())) {
        return failed;
      }
    }
    if (Bool(s, "plan")) {
      auto plan = client_.PlanPipeline(*p);
      if (!plan || plan->steps.empty()) {
        return "plan: " + (plan ? std::string("no steps") : plan.error().message);
      }
      if (Field(s, "want_plan_version_of") != nullptr &&
          plan->version != pipes_[Str(s, "want_plan_version_of")].version) {
        return std::format("plan against generation {} of epoch {}", plan->version.generation,
                           plan->version.daemon_epoch);
      }
    }
    if (const gp::Value *changes = Field(s, "want_changes")) {
      auto diff = client_.DiffPipeline(*p);
      if (!diff) {
        return "diff: " + diff.error().message;
      }
      if (diff->diff.changes_size() != static_cast<int>(changes->number_value())) {
        return std::format("{} change(s)", diff->diff.changes_size());
      }
    }
    std::optional<bess::sdk::PipelineVersion> at;
    if (Field(s, "at_version_of") != nullptr) {
      at = pipes_[Str(s, "at_version_of")].version;
    }
    auto done = client_.ApplyPipeline(*p, at);
    if (Outcome failed = Expect(done ? nullptr : &done.error(), want_error, "apply")) {
      return failed;
    }
    if (!done) {
      return std::nullopt;
    }
    if (Field(s, "want_generation_of") != nullptr &&
        done->generation() != pipes_[Str(s, "want_generation_of")].version.generation) {
      return std::format("applied at generation {}, want {}'s", done->generation(),
                         Str(s, "want_generation_of"));
    }
    if (const gp::Value *ops = Field(s, "want_resource_ops");
        ops != nullptr && done->resource_ops() != static_cast<uint64_t>(ops->number_value())) {
      return std::format("{} resource op(s)", done->resource_ops());
    }
    if (Field(s, "want_resource_generation_of") != nullptr) {
      const auto &want = pipes_[Str(s, "want_resource_generation_of")].version.resource_generation;
      if (!want || done->resource_generation() != *want) {
        return std::format("applied at resource generation {}, want {}'s",
                           done->resource_generation(), Str(s, "want_resource_generation_of"));
      }
    }
    if (Field(s, "as") != nullptr) {
      bess::sdk::PipelineVersion v{.generation = done->generation(),
                                   .daemon_epoch = done->daemon_epoch()};
      if (p->resources_size() > 0) {
        v.resource_generation = done->resource_generation();
      }
      pipes_[Str(s, "as")] = {*p, v};
    }
    return std::nullopt;
  }

  Client &client_;
  Client &streams_;
  const std::string &address_;
  std::string resource_;
  v2::GetSchemaResponse schema_;
  gp::DescriptorPool pool_;
  gp::DynamicMessageFactory factory_{&pool_};
  std::map<std::string, Commit> commits_;
  std::map<std::string, Pipe> pipes_;
  std::map<std::string, std::unique_ptr<Watch>> watches_;
};

}  // namespace

int main(int argc, char **argv) {
  if (argc != 4) {
    std::fprintf(stderr, "usage: %s address resource cases.json\n", argv[0]);
    return 2;
  }
  std::ifstream in(argv[3]);
  const std::string text(std::istreambuf_iterator<char>(in), {});
  gp::Struct cases;
  if (auto status = gp::util::JsonStringToMessage(text, &cases); !in || !status.ok()) {
    std::fprintf(stderr, "%s: %s\n", argv[3], std::string(status.message()).c_str());
    return 2;
  }
  const std::string address = argv[1];
  auto client = Client::Dial(address);
  auto streams = Client::DialTransactionStreams(address, 1);
  if (!streams) {
    std::fprintf(stderr, "%s\n", streams.error().message.c_str());
    return 1;
  }
  Runner runner(*client, **streams, address, argv[2]);
  if (Outcome failed = runner.LoadSchema()) {
    std::fprintf(stderr, "%s\n", failed->c_str());
    return 1;
  }
  int failures = 0;
  for (const gp::Value *c : List(cases, "cases")) {
    const std::string name = Str(c->struct_value(), "name");
    if (Outcome failed = runner.RunCase(c->struct_value())) {
      std::printf("FAIL %s: %s\n", name.c_str(), failed->c_str());
      failures++;
    } else {
      std::printf("PASS %s\n", name.c_str());
    }
    std::fflush(stdout);
  }
  return failures == 0 ? 0 : 1;
}
