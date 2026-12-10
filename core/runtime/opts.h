// Copyright (c) 2016-2017, Nefeli Networks, Inc.
// SPDX-License-Identifier: BSD-3-Clause

#ifndef BESS_RUNTIME_OPTS_H_
#define BESS_RUNTIME_OPTS_H_

#include <gflags/gflags.h>

// TODO(barath): Rename these flags to something more intuitive.
DECLARE_bool(t);
DECLARE_string(i);
DECLARE_bool(f);
DECLARE_bool(k);
DECLARE_bool(d);
DECLARE_bool(a);
DECLARE_int32(c);
DECLARE_int32(numa_node);
DECLARE_string(control_cpus);
DECLARE_string(b);
DECLARE_int32(p);
DECLARE_string(grpc_url);
DECLARE_string(grpc_tls_cert);
DECLARE_string(grpc_tls_key);
DECLARE_string(grpc_tls_client_ca);
DECLARE_bool(allow_insecure_remote_control);
DECLARE_string(http_addr);
DECLARE_string(http_allowed_hosts);
DECLARE_string(mem_backing);
DECLARE_int64(mem_hugepage_mb);
DECLARE_bool(mem_fallback);
DECLARE_int64(mem_limit_mb);
DECLARE_int64(mem_reserve_mb);
DECLARE_int32(maintenance_interval_us);
DECLARE_string(pci_allow);
DECLARE_string(dpdk_trace);
DECLARE_string(dpdk_trace_dir);
DECLARE_bool(skip_root_check);
DECLARE_string(modules);
DECLARE_string(simd_width);
DECLARE_bool(core_dump);
DECLARE_bool(no_crashlog);
DECLARE_int32(buffers);
DECLARE_uint32(packet_data_room);
DECLARE_string(iova);
DECLARE_int32(rcu_retire_high_water);

#endif  // BESS_RUNTIME_OPTS_H_
