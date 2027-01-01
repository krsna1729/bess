#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# A BESS router that owns its links alone, as it owns a NIC bound to DPDK, and
# its host's stack behind it (docs/routing.md, "The host's stack"). Linux has no
# address on a link: it has a TAP per interface, which BESS made, with the
# interface's MAC and addresses. HostPunt gives it what is the router's own.
# host.py checks, in both families unless it says otherwise:
#
#   - ping, also in fragments, TCP port 179 and a BFD packet (UDP 3784, its TTL still 255) each
#     way between each host and Linux; ping to Linux's own link-local address;
#   - an ARP request for the router's address has one answer, Linux's;
#   - a multicast packet and an ARP announcement reach their link's TAP alone;
#   - another host's packet, and one BESS routes, reach no TAP;
#   - a flood at the router's address reaches Linux at its rule's rate, while
#     every BFD packet and every packet BESS forwards beside it arrives.
#
# Linux's routes, mirrored by `routebridge` from the TAPs, are what BESS forwards
# by; veth.py moves them under traffic.
. "$BESS_SOURCE_ROOT/tests/routing/common.sh"
build_bridge

link() { # link <h> <host IPv4> <host IPv6>
  local h=$1 pid
  unshare -n sleep infinity &
  pid=$!
  HOST_PIDS+=("$pid")
  for _ in $(seq 1 100); do
    [ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/self/ns/net)" ] && break
    sleep 0.02
  done
  # The wire's end here has another MAC and no address: Linux ignores what
  # arrives on it, as if the NIC were not there.
  ip link add "w$h" address "02:00:00:00:0$h:f0" type veth peer name "h$h" address "02:00:00:00:0$h:02" netns "$pid"
  echo 1 >"/proc/sys/net/ipv6/conf/w$h/disable_ipv6"
  echo 8 >"/proc/sys/net/ipv4/conf/w$h/arp_ignore"
  ip link set "w$h" up
  nsenter -t "$pid" -n sh -c "echo 0 >/proc/sys/net/ipv6/conf/h$h/accept_dad && ip addr add $2/24 dev h$h && ip addr add $3/64 dev h$h nodad && ip link set h$h up"
}
link a 192.0.2.2 2001:db8:1::2
link b 198.51.100.2 2001:db8:2::2
link c 203.0.113.2 2001:db8:3::2
HOSTS=$(IFS=,; echo "${HOST_PIDS[*]}")
python3 host.py wire "$HOSTS"
echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter
echo 0 >/proc/sys/net/ipv4/conf/default/rp_filter
echo 0 >/proc/sys/net/ipv6/conf/default/accept_dad

bessd_start
python3 host.py graph "$WORK/graph.json"
bessd_apply "$WORK/graph.json"
twin() { # twin <h> <IPv4> <IPv6>: the host's side of an interface
  ip addr add "$2/24" dev "r$1"
  ip addr add "$3/64" dev "r$1" nodad
  ip link set "r$1" up
}
twin a 192.0.2.1 2001:db8:1::1
twin b 198.51.100.1 2001:db8:2::1
twin c 203.0.113.1 2001:db8:3::1
python3 host.py local "$HOSTS"

ip route add 10.9.0.0/16 via 198.51.100.2
ip route add 10.9.1.0/24 via 203.0.113.2
ip route add 10.9.1.128/25 via 198.51.100.2
ip route add 10.9.1.129/32 via 203.0.113.2
ip -6 route add 2001:db8:9::/48 via 2001:db8:2::2
ip -6 route add 2001:db8:9:1::/64 via 2001:db8:3::2
ip -6 route add 2001:db8:9:1:8000::/65 via 2001:db8:2::2
ip -6 route add 2001:db8:9:1:8000::1/128 via 2001:db8:3::2
# What is the router's own stays its own under a default route.
ip route add default via 198.51.100.2
ip -6 route add default via 2001:db8:2::2
# Gateway b stays in use while the routes above move, so BESS keeps it resolved.
ip route add 10.9.2.0/24 via 198.51.100.2
ip -6 route add 2001:db8:9:2::/64 via 2001:db8:2::2
"$WORK/routebridge" -bess "$SERVER" -router rt -first-id 1 -last-id 32 \
  -iface ra=1 -iface rb=2 -iface rc=3 -resync 1s >"$WORK/bridge.log" 2>&1 &
BRIDGE_PID=$!
python3 veth.py wait "$HOSTS" 15
python3 veth.py changes "$HOSTS"
for a in 192.0.2.1 2001:db8:1::1; do
  nsenter -t "${HOST_PIDS[0]}" -n ping -n -c3 -i0.2 -W2 "$a" >/dev/null || fail "$a is not reached under a default route"
done
echo "ok: the router's own addresses are reached under a default route"
python3 host.py flood "$HOSTS"

metrics=$("$BESSCTL" -s "$SERVER" metrics)
grep -q handed_bfd <<<"$metrics" || fail "HostPunt's counters are not in the metrics"
ended BRIDGE_PID "the bridge"
ended BESSD_PID bessd
for h in a b c; do [ ! -e "/sys/class/net/r$h" ] || fail "r$h outlived bessd"; done
echo "ok: the TAPs went with bessd"
