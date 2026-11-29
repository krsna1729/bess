// SPDX-License-Identifier: BSD-3-Clause
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "bess/sdk/client.h"
#include "schema_types.h"

namespace {
namespace sdk = bess::sdk;
namespace pb = bess::pb::v2;
using Clock = std::chrono::steady_clock;

long long Ns(Clock::duration elapsed) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
}

template <typename T>
T Check(sdk::Result<T> result) {
  if (!result) {
    throw std::runtime_error(result.error().message);
  }
  if constexpr (!std::is_void_v<T>) {
    return std::move(*result);
  }
}

void Run(const char *address, std::string_view mode, int count) {
  if ((mode != "build" && mode != "unary" && mode != "stream") ||
      count < 2 || count > 1000000 || count % 2 != 0) {
    throw std::runtime_error("expected build|unary|stream and an even count in 2..1000000");
  }
  const bool local = mode == "build";
  auto client = mode == "stream" ? Check(sdk::Client::DialTransactionStreams(address, 1))
                                 : sdk::Client::Dial(address);
  auto resource = Check(client->Resource("sdk_compare/rules"));
  bess::perf::Types types(*client);
  auto key = types.Make(resource.key_type, R"({"fields":[{"value_bin":"CwAAAQ=="}]})");
  auto gate1 = types.Make(resource.value_type, R"({"gate":1})");
  auto gate2 = types.Make(resource.value_type, R"({"gate":2})");
  const auto build = [&](int i) {
    auto tx = client->NewTransaction();
    Check(tx.Upsert(resource, *key, i % 2 == 0 ? *gate1 : *gate2));
    return tx;
  };
  const auto verify = [&](sdk::Transaction &tx, const sdk::Applied &receipt) {
    const auto &record = receipt.record;
    if (receipt.replayed || receipt.daemon_epoch != resource.daemon_epoch ||
        record.request_id() != tx.request_id() || record.outcome() != pb::TransactionRecord::OUTCOME_APPLIED ||
        record.ops_size() != 1 || record.ops(0).status() != pb::TransactionOpResult::STATUS_APPLIED) {
      throw std::runtime_error("unexpected receipt for " + tx.request_id());
    }
  };
  for (int i = 0; i < 32; ++i) {
    auto tx = build(i);
    if (!local) {
      verify(tx, Check(tx.Commit()));
    }
  }
  std::vector<long long> latency(local ? 0 : count);
  auto start = Clock::now();
  if (local) {
    for (int i = 0; i < count; ++i) {
      auto tx = build(i);
    }
  } else {
    for (int i = 0; i < count; ++i) {
      auto before = Clock::now();
      auto tx = build(i);
      auto receipt = Check(tx.Commit());
      latency[i] = Ns(Clock::now() - before);
      verify(tx, receipt);
    }
  }
  auto wall = Ns(Clock::now() - start);
  std::sort(latency.begin(), latency.end());
  const auto percentile = [&](int p) { return local ? 0 : latency[(count * p + 99) / 100 - 1]; };
  if (std::printf("{\"count\":%d,\"wall_ns\":%lld,\"p50_ns\":%lld,\"p99_ns\":%lld,\"frames\":%d}\n",
                  count, wall, percentile(50), percentile(99), mode == "stream" ? count : 0) < 0) {
    throw std::runtime_error("cannot write benchmark result");
  }
}
}  // namespace

int main(int argc, char **argv) {
  try {
    if (argc != 4) {
      throw std::runtime_error("usage: sdk_comparison ADDRESS MODE COUNT");
    }
    Run(argv[1], argv[2], std::stoi(argv[3]));
    return 0;
  } catch (const std::exception &e) {
    (void)std::fprintf(stderr, "sdk_comparison: %s\n", e.what());
    return 1;
  }
}
