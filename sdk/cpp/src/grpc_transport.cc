// SPDX-License-Identifier: BSD-3-Clause

#include <grpcpp/grpcpp.h>

#include <memory>
#include <mutex>
#include <string>

#include "bess/sdk/client.h"
#include "bess/sdk/transport.h"
#include "control_v2.grpc.pb.h"
#include "transaction_stream.h"

namespace bess::sdk {
namespace {

void CopyTrailers(const grpc::ClientContext &ctx, Trailers *out) {
  for (const auto &[k, v] : ctx.GetServerTrailingMetadata()) {
    out->emplace(std::string(k.data(), k.size()), std::string(v.data(), v.size()));
  }
}

class GrpcEventStream final : public EventStream {
 public:
  GrpcEventStream(pb::Control::Stub *stub, const pb::WatchEventsRequest &req)
      : reader_(stub->WatchEvents(&ctx_, req)) {}

  bool Read(pb::Event *event) override { return reader_->Read(event); }
  grpc::Status Finish() override { return reader_->Finish(); }
  void Cancel() override { ctx_.TryCancel(); }

 private:
  grpc::ClientContext ctx_;  // before reader_: the reader uses it
  std::unique_ptr<grpc::ClientReader<pb::Event>> reader_;
};

class GrpcResourceStream final : public ResourceStream {
 public:
  GrpcResourceStream(pb::Control::Stub *stub, Deadline deadline, const pb::ReadResourceRequest &req) {
    ctx_.set_deadline(deadline);
    reader_ = stub->ReadResource(&ctx_, req);
  }
  bool Read(pb::ResourcePage *page) override { return reader_->Read(page); }
  grpc::Status Finish(Trailers *trailers) override {
    auto status = reader_->Finish();
    if (!status.ok()) CopyTrailers(ctx_, trailers);
    return status;
  }
  void Cancel() override { ctx_.TryCancel(); }

 private:
  grpc::ClientContext ctx_;
  std::unique_ptr<grpc::ClientReader<pb::ResourcePage>> reader_;
};

class GrpcTransportImpl final : public Transport {
 public:
  explicit GrpcTransportImpl(const std::shared_ptr<grpc::Channel> &channel, size_t stream_limit = 0)
      : stub_(pb::Control::NewStub(channel)), admin_(pb::Admin::NewStub(channel)) {
    if (stream_limit != 0) {
      streams_ = std::make_unique<TransactionStreamPool>(stub_.get(), stream_limit);
    }
  }

#define BESS_SDK_GRPC_UNARY(Stub, Rpc)                                    \
  grpc::Status Rpc(Deadline deadline, const pb::Rpc##Request &req,        \
                   pb::Rpc##Response *resp, Trailers *trailers) override { \
    grpc::ClientContext ctx;                                              \
    ctx.set_deadline(deadline);                                           \
    grpc::Status status = Stub->Rpc(&ctx, req, resp);                     \
    if (!status.ok()) {                                                   \
      CopyTrailers(ctx, trailers);                                        \
    }                                                                     \
    return status;                                                        \
  }
  grpc::Status ApplyTransaction(Deadline deadline, const pb::ApplyTransactionRequest &req,
                                 pb::ApplyTransactionResponse *resp, Trailers *trailers) override {
    if (streams_) {
      return streams_->Apply(deadline, req, resp, trailers);
    }
    grpc::ClientContext ctx;
    ctx.set_deadline(deadline);
    auto status = stub_->ApplyTransaction(&ctx, req, resp);
    if (!status.ok()) CopyTrailers(ctx, trailers);
    return status;
  }
  BESS_SDK_GRPC_UNARY(stub_, GetTransaction)
  BESS_SDK_GRPC_UNARY(stub_, ListTransactionResources)
  BESS_SDK_GRPC_UNARY(stub_, GetCapabilities)
  BESS_SDK_GRPC_UNARY(stub_, GetSystem)
  BESS_SDK_GRPC_UNARY(stub_, GetSchema)
  BESS_SDK_GRPC_UNARY(stub_, ListMetrics)
  BESS_SDK_GRPC_UNARY(stub_, GetPipeline)
  BESS_SDK_GRPC_UNARY(stub_, ResetResources)
  BESS_SDK_GRPC_UNARY(stub_, GetResourceStatus)
  BESS_SDK_GRPC_UNARY(stub_, ValidatePipeline)
  BESS_SDK_GRPC_UNARY(stub_, DiffPipeline)
  BESS_SDK_GRPC_UNARY(stub_, PlanPipeline)
  BESS_SDK_GRPC_UNARY(stub_, ApplyPipeline)
  BESS_SDK_GRPC_UNARY(stub_, InvokeAction)
  BESS_SDK_GRPC_UNARY(admin_, ImportPlugin)
  BESS_SDK_GRPC_UNARY(admin_, UnloadPlugin)
  BESS_SDK_GRPC_UNARY(admin_, GetPortStatus)
  BESS_SDK_GRPC_UNARY(admin_, GetPacketPools)
  BESS_SDK_GRPC_UNARY(admin_, SetCapture)
  BESS_SDK_GRPC_UNARY(admin_, PauseWorkers)
  BESS_SDK_GRPC_UNARY(admin_, ResumeWorkers)
  BESS_SDK_GRPC_UNARY(admin_, Shutdown)
#undef BESS_SDK_GRPC_UNARY

  std::unique_ptr<EventStream> WatchEvents(const pb::WatchEventsRequest &req,
                                           grpc::Status *status) override {
    *status = grpc::Status::OK;
    return std::make_unique<GrpcEventStream>(stub_.get(), req);
  }

  std::unique_ptr<ResourceStream> ReadResource(
      Deadline deadline, const pb::ReadResourceRequest &req) override {
    return std::make_unique<GrpcResourceStream>(stub_.get(), deadline, req);
  }

 private:
  std::unique_ptr<pb::Control::Stub> stub_;
  std::unique_ptr<pb::Admin::Stub> admin_;
  std::unique_ptr<TransactionStreamPool> streams_;
};

std::shared_ptr<grpc::Channel> MakeChannel(const std::string &target,
                                           std::shared_ptr<grpc::ChannelCredentials> credentials) {
  grpc::ChannelArguments args;
  args.SetMaxReceiveMessageSize(kMaxMessageBytes);
  args.SetMaxSendMessageSize(kMaxMessageBytes);
  if (!credentials) {
    credentials = grpc::InsecureChannelCredentials();
  }
  return grpc::CreateCustomChannel(target, credentials, args);
}

}  // namespace

std::shared_ptr<Transport> GrpcTransport(const std::string &target,
                                         std::shared_ptr<grpc::ChannelCredentials> credentials) {
  return std::make_shared<GrpcTransportImpl>(MakeChannel(target, std::move(credentials)));
}

std::unique_ptr<Client> Client::Dial(const std::string &target, RetryPolicy retry,
                                     std::shared_ptr<grpc::ChannelCredentials> credentials) {
  return std::make_unique<Client>(GrpcTransport(target, std::move(credentials)), retry);
}

Result<std::unique_ptr<Client>> Client::DialTransactionStreams(
    const std::string &target, int concurrency, RetryPolicy retry,
    std::shared_ptr<grpc::ChannelCredentials> credentials) {
  if (concurrency < 1 || concurrency > 64) {
    Error error;
    error.message = "transaction streams require 1..64 callers";
    return std::unexpected(std::move(error));
  }
  return std::make_unique<Client>(
      std::make_shared<GrpcTransportImpl>(MakeChannel(target, std::move(credentials)),
                                          concurrency),
      retry);
}

}  // namespace bess::sdk
