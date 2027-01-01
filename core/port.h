// Copyright (c) 2014-2016, The Regents of the University of California.
// Copyright (c) 2016-2017, Nefeli Networks, Inc.
// SPDX-License-Identifier: BSD-3-Clause

#ifndef BESS_PORT_H_
#define BESS_PORT_H_

#include "utils/logging.h"
#include <google/protobuf/any.pb.h>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "message.h"
#include "module.h"
#include "packet.h"
#include "packet_checksum.h"
#include "pb/port_msg.pb.h"
#include "pktbatch.h"
#include "utils/common.h"
#include "utils/ether.h"

typedef uint8_t queue_t;

#define MAX_QUEUES_PER_DIR 128 /* [0, 31] (for each RX/TX) */

#define DRIVER_FLAG_SELF_INC_STATS 0x0001
#define DRIVER_FLAG_SELF_OUT_STATS 0x0002

#define MAX_QUEUE_SIZE 4096

#define ETH_ALEN 6

/* The term RX/TX could be very confusing for a virtual switch.
 * Instead, we use the "incoming/outgoing" convention:
 * - incoming: outside -> BESS
 * - outgoing: BESS -> outside */
typedef enum {
  PACKET_DIR_INC = 0,
  PACKET_DIR_OUT = 1,
  PACKET_DIRS
} packet_dir_t;

class Port;
class PortTest;

using port_init_func_t =
    pb_func_t<CommandResponse, Port, google::protobuf::Any>;

template <typename T, typename P>
static inline port_init_func_t PORT_INIT_FUNC(
    CommandResponse (P::*fn)(const T &)) {
  return [fn](Port *p, const google::protobuf::Any &arg) {
    T arg_;
    if (!UnpackTypedArgument(arg, &arg_)) {
      return CommandFailure(EINVAL, "invalid protobuf argument");
    }
    auto base_fn = std::mem_fn(fn);
    return base_fn(static_cast<P *>(p), arg_);
  };
}

// A class to generate new Port objects of specific types.  Each instance can
// generate Port objects of a specific class and specification.  Represents a
// "driver" of that port.
class PortBuilder {
 public:
  friend class PortTest;
  friend class PortBuilderTest;

  PortBuilder(std::function<Port *()> port_generator,
              const std::string &class_name, const std::string &name_template,
              const std::string &help_text, port_init_func_t init_func,
              const std::string &init_arg_type = {})
      : port_generator_(port_generator),
        class_name_(class_name),
        name_template_(name_template),
        help_text_(help_text),
        init_arg_type_(init_arg_type),
        init_func_(init_func),
        initialized_(false) {}

  // Returns a new Port object of the type represented by this PortBuilder
  // instance (of type class_name) with the Port instance's name set to the
  // given name.
  Port *CreatePort(const std::string &name) const;

  // Invokes one-time initialization of the corresponding port class.  Returns
  // true upon success.
  bool InitPortClass();

  // Initializes all drivers.
  static void InitDrivers();

  // Should be called via ADD_DRIVER (once per driver file) to register the
  // existence of this driver.  Always returns true. `init_arg_type` is Init's
  // argument type by full name (InitArgTypeName; ADD_DRIVER passes it).
  static bool RegisterPortClass(std::function<Port *()> port_generator,
                                const std::string &class_name,
                                const std::string &name_template,
                                const std::string &help_text,
                                port_init_func_t init_func,
                                const std::string &init_arg_type = {});

  static const std::map<std::string, PortBuilder> &all_port_builders();

  // Removes a driver class (a plugin's, when it is unloaded). No port of the
  // class may exist.
  static bool DeregisterPortClass(const std::string &class_name);

  const std::string &class_name() const { return class_name_; }
  const std::string &name_template() const { return name_template_; }
  const std::string &help_text() const { return help_text_; }
  const std::string &init_arg_type() const { return init_arg_type_; }
  bool initialized() const { return initialized_; }

  CommandResponse RunInit(Port *p, const google::protobuf::Any &arg) const {
    return init_func_(p, arg);
  }

 private:
  // To avoid the static initialization ordering problem, this pseudo-getter
  // function contains the real static all_port_builders class variable and
  // returns it, ensuring its construction before use.
  //
  // If reset is true, clears the store of all port builders; to be used for
  // testing and for dynamic loading of "drivers".
  static std::map<std::string, PortBuilder> &all_port_builders_holder(
      bool reset = false);

  // A function that emits a new Port object of the type class_name.
  std::function<Port *()> port_generator_;

  std::string class_name_;     // The name of this Port class.
  std::string name_template_;  // The port default name prefix.
  std::string help_text_;      // Help text about this port type.
  std::string init_arg_type_;  // Init's argument type, by full name.

  port_init_func_t init_func_;  // Initialization function of this Port class

  bool initialized_;  // Has this port class been initialized via
                      // InitPortClass()?
};

struct BatchHistogram
    : public std::array<uint64_t, bess::PacketBatch::kMaxBurst + 1> {
  BatchHistogram &operator+=(const BatchHistogram &rhs) {
    for (size_t i = 0; i < size(); i++) {
      (*this)[i] += rhs[i];
    }
    return *this;
  }
};

struct QueueStats {
  uint64_t packets;
  uint64_t dropped;  // Not all drivers support this for INC direction
  uint64_t tx_prepare_errors = 0;
  uint64_t bytes;    // It doesn't include Ethernet overhead
  BatchHistogram requested_hist;
  BatchHistogram actual_hist;
  BatchHistogram diff_hist;
};

class Port {
 public:
  struct LinkStatus {
    uint32_t speed;    // speed in mbps: 1000, 40000, etc. 0 for vports
    bool full_duplex;  // full-duplex enabled?
    bool autoneg;      // auto-negotiated speed and duplex?
    bool link_up;      // link up?
  };

  struct Conf {
    bess::utils::Ethernet::Address mac_addr;
    uint32_t mtu;
    bool admin_up;
  };

  struct PortStats {
    QueueStats inc;
    QueueStats out;
  };

  // overide this section to create a new driver -----------------------------
  Port()
      : port_stats_(),
        conf_(),
        name_(),
        driver_arg_(),
        port_builder_(),
        num_queues(),
        queue_size(),
        users(),
        queue_stats() {
    conf_.mac_addr.Randomize();
    conf_.mtu = kDefaultMtu;
    conf_.admin_up = true;
  }

  virtual ~Port() {}

  virtual void DeInit() = 0;

  // For one-time initialization of the port's "driver" (optional).
  virtual void InitDriver() {}

  virtual void CollectStats(bool reset);

  virtual int RecvPackets(queue_t qid, bess::PacketHandle *pkts, int cnt) = 0;
  virtual int SendPackets(queue_t qid, bess::PacketHandle *pkts, int cnt) = 0;

  // No-argument queries return capabilities common to all TX queues. A
  // queue-specific query returns that queue's effective capabilities.
  virtual bess::packet::TxOffloadCapabilities GetTxOffloadCapabilities()
      const {
    return {};
  }
  virtual bess::packet::TxOffloadCapabilities GetTxOffloadCapabilities(
      queue_t) const {
    return GetTxOffloadCapabilities();
  }

  // For custom incoming / outgoing queue sizes (optional).
  virtual size_t DefaultIncQueueSize() const { return kDefaultIncQueueSize; }
  virtual size_t DefaultOutQueueSize() const { return kDefaultOutQueueSize; }

  virtual uint64_t GetFlags() const { return 0; }

  // Whether both directions of a connection (the same 5-tuple, swapped) are
  // received on the same queue: trivially with one receive queue; a driver
  // with RSS says so when it configured a symmetric hash (TP8).
  virtual bool symmetric_rss() const { return num_queues[PACKET_DIR_INC] <= 1; }
  // Applied receive-steering configuration, as far as the driver knows it.
  // An empty key or RETA, or zero hash fields, means that item is left to
  // the driver's default (or the port has no RSS).
  struct RssConfig {
    std::vector<uint8_t> key;
    uint64_t hf = 0;
    std::vector<uint16_t> reta;
    uint32_t algorithm = 0;  // DPDK rte_eth_hash_function; 0: default
  };
  virtual RssConfig rss_config() const { return {}; }
  // What decides a packet's receive queue when there are several: equal on two
  // ports means the same tuple lands on the same queue index on both (driver,
  // hash function, key, hashed fields, redirection table). 0: unknown.
  virtual uint64_t rss_signature() const { return 0; }
  // The NUMA node of the port's device as DPDK reports it; -1: unknown or not
  // a device. Cross-NUMA: on a node other than bessd's memory node, which is
  // diagnosed (a warning at Init) and never refused (D-123).
  virtual int numa_node() const { return -1; }
  virtual bool cross_numa() const { return false; }

  /*!
   * Get any placement constraints that need to be met when receiving from this
   * port.
   */
  virtual placement_constraint GetNodePlacementConstraint() const {
    return UNCONSTRAINED_SOCKET;
  }

  virtual LinkStatus GetLinkStatus() {
    return LinkStatus{
        .speed = 0,
        .full_duplex = true,
        .autoneg = true,
        .link_up = true,
    };
  }

  // The port whose link this one shows as its own, by name; empty: none. The
  // maintenance loop calls SetCarrier with that link's state
  // (control/link_follow.h).
  virtual std::string_view link_from() const { return {}; }
  virtual void SetCarrier(bool) {}

  virtual CommandResponse UpdateConf(const Conf &) {
    return CommandFailure(ENOTSUP);
  }

  CommandResponse InitWithGenericArg(const google::protobuf::Any &arg);

  PortStats GetPortStats();

  /* queues == nullptr if _all_ queues are being acquired/released */
  int AcquireQueues(const struct module *m, packet_dir_t dir,
                    const queue_t *queues, int num);

  void ReleaseQueues(const struct module *m, packet_dir_t dir,
                     const queue_t *queues, int num);

  const std::string &name() const { return name_; }
  const Conf &conf() const { return conf_; }
  const google::protobuf::Any &driver_arg() const { return driver_arg_; }

  uint64_t num_rx_queues() const { return num_queues[PACKET_DIR_INC]; }
  uint64_t num_tx_queues() const { return num_queues[PACKET_DIR_OUT]; }

  uint64_t rx_queue_size() const { return queue_size[PACKET_DIR_INC]; }
  uint64_t tx_queue_size() const { return queue_size[PACKET_DIR_OUT]; }

  const PortBuilder *port_builder() const { return port_builder_; }

 protected:
  friend class PortBuilder;

  /* for stats that do NOT belong to any queues */
  PortStats port_stats_;

  // Current configuration
  Conf conf_;

 private:
  static const size_t kDefaultIncQueueSize = 1024;
  static const size_t kDefaultOutQueueSize = 1024;

  static const uint32_t kDefaultMtu = 1500;

  // Private methods, for use by PortBuilder.
  void set_name(const std::string &name) { name_ = name; }
  void set_port_builder(const PortBuilder *port_builder) {
    port_builder_ = port_builder;
  }

  std::string name_;                  // The name of this port instance.
  google::protobuf::Any driver_arg_;  // Driver specific configuration.

  // Class-wide spec of this type of port.  Non-owning.
  const PortBuilder *port_builder_;

  DISALLOW_COPY_AND_ASSIGN(Port);

  // FIXME: porting in progress ----------------------------
 public:
  queue_t num_queues[PACKET_DIRS];
  size_t queue_size[PACKET_DIRS];

  /* which modules are using this port?
   * TODO: more robust gate keeping */
  const struct module *users[PACKET_DIRS][MAX_QUEUES_PER_DIR];

  struct QueueStats queue_stats[PACKET_DIRS][MAX_QUEUES_PER_DIR];
};

#define ADD_DRIVER(_DRIVER, _NAME_TEMPLATE, _HELP)                       \
  bool __driver__##_DRIVER = PortBuilder::RegisterPortClass(             \
      std::function<Port *()>([]() { return new _DRIVER(); }), #_DRIVER, \
      _NAME_TEMPLATE, _HELP, PORT_INIT_FUNC(&_DRIVER::Init),             \
      InitArgTypeName(&_DRIVER::Init));

#endif  // BESS_PORT_H_
