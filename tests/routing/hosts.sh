# SPDX-License-Identifier: BSD-3-Clause
# shellcheck shell=bash
#
# The router and its three hosts for veth.sh and frr.sh, sourced after
# common.sh:
#
#     host a --- ra [ router ] rb --- host b    198.51.100.0/24, 2001:db8:2::/64
#   192.0.2.0/24          rc \------- host c    203.0.113.0/24, 2001:db8:3::/64, MTU 1400
#   2001:db8:1::/64
#
# The kernel forwards after `kernel_forwards 1`; after bess_start BESS does,
# with the kernel's main table mirrored by `routebridge`.
build_bridge

# host <h> <router IPv4> <host IPv4> <router IPv6> <host IPv6> <mtu>
host() {
  local h=$1 pid
  unshare -n sleep infinity &
  pid=$!
  HOST_PIDS+=("$pid")
  for _ in $(seq 1 100); do
    [ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/self/ns/net)" ] && break
    sleep 0.02
  done
  ip link add "r$h" address "02:00:00:00:0$h:01" mtu "$6" type veth \
    peer name "h$h" address "02:00:00:00:0$h:02" mtu "$6" netns "$pid"
  # Reverse-path checks are the kernel's policy, not forwarding.
  echo 0 >"/proc/sys/net/ipv4/conf/r$h/rp_filter"
  ip addr add "$2/24" dev "r$h"
  ip addr add "$4/64" dev "r$h" nodad
  # A link-local address is ready at once, on both ends.
  echo 0 >"/proc/sys/net/ipv6/conf/r$h/accept_dad"
  ip link set "r$h" up
  nsenter -t "$pid" -n sh -c "echo 0 >/proc/sys/net/ipv6/conf/h$h/accept_dad && ip addr add $3/24 dev h$h && ip addr add $5/64 dev h$h nodad && ip link set h$h up"
}
host a 192.0.2.1 192.0.2.2 2001:db8:1::1 2001:db8:1::2 1500
host b 198.51.100.1 198.51.100.2 2001:db8:2::1 2001:db8:2::2 1500
host c 203.0.113.1 203.0.113.2 2001:db8:3::1 2001:db8:3::2 1400
HOSTS=$(IFS=,; echo "${HOST_PIDS[*]}")
echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter
# Every ICMP error the oracle owes is sent.
echo 0 >/proc/sys/net/ipv4/icmp_ratelimit
echo 0 >/proc/sys/net/ipv6/icmp/ratelimit

kernel_forwards() { # kernel_forwards <0|1>
  echo "$1" >/proc/sys/net/ipv4/ip_forward
  echo "$1" >/proc/sys/net/ipv6/conf/all/forwarding
}
ping_router() { # ping_router <arm>: the router's own addresses answer ping, once
  local addr out
  for addr in 192.0.2.1 2001:db8:1::1; do
    out=$(nsenter -t "${HOST_PIDS[0]}" -n ping -c 3 -i 0.2 -W 2 "$addr") || fail "$1: $addr does not answer ping: $out"
    if ! grep -q ' 3 received' <<<"$out" || grep -q 'DUP\|duplicates' <<<"$out"; then fail "$1: ping $addr: $out"; fi
  done
  echo "ok: $1: the router's own addresses answer ping, once"
}
bess_start() { # BESS takes over from the kernel
  kernel_forwards 0
  # With no route for a packet, IPv6 answers even while it does not forward. The
  # answer would be the kernel's, not BESS's: drop it behind the main table.
  ip -6 route add blackhole default table 100
  ip -6 rule add pref 40000 table 100
  python3 veth.py silent "$HOSTS"
  echo "ok: with the kernel's forwarding off nothing crosses the router"
  bessd_start
  python3 veth.py graph "$WORK/graph.json"
  bessd_apply "$WORK/graph.json"
  "$WORK/routebridge" -bess "$SERVER" -router rt -first-id 1 -last-id 32 -first-group 1 -last-group 8 \
    -iface ra=1 -iface rb=2 -iface rc=3 -resync 1s >"$WORK/bridge.log" 2>&1 &
  BRIDGE_PID=$!
}
bess_stop() {
  ended BRIDGE_PID "the bridge"
  ended BESSD_PID bessd
}
