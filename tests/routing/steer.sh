#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# A port's steering rules (PMDPortArg.steer, docs/routing.md "The host's stack")
# with a device that takes them, and with one that takes none. steer.py sends
# many flows of each kind, so that no hash puts a kind on one queue by chance:
#
#   - net_tap, whose rules the kernel's tc runs: every frame a rule names is on
#     the last receive queue, and every other frame arrives;
#   - net_af_packet, which has no flow rules: the port starts, says so, and
#     every frame arrives.
. "$BESS_SOURCE_ROOT/tests/routing/common.sh"

ip link add v0 type veth peer name v1
ip link set v0 up
ip link set v1 up
bessd_start
python3 steer.py graph >"$WORK/graph.json"
bessd_apply "$WORK/graph.json"
grep -q 'PMDPort tap: the device steers 8 of 8 rules' "$WORK/bessd.log" || fail "net_tap did not take the rules (the kernel needs sch_multiq, cls_flower and act_skbedit)"
grep -q 'PMDPort veth: the device steers 0 of 8 rules' "$WORK/bessd.log" || fail "net_af_packet took rules"
python3 steer.py check
ended BESSD_PID bessd
