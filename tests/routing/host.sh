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
# A TAP's carrier follows its wire's link (D-233).
#
# Linux's routes, mirrored by `routebridge` from the TAPs, are what BESS forwards
# by; veth.py moves them under traffic.
. "$BESS_SOURCE_ROOT/tests/routing/common.sh"
build_bridge

. "$HERE/twins.sh"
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

# The TAP's carrier follows the wire's link, and Linux keeps what it knew. Link
# b's host takes its end down.
in_b() { nsenter -t "${HOST_PIDS[1]}" -n "$@"; }
flags() { ip link show dev "$1" | sed -n '1s/.*<\(.*\)>.*/,\1,/p'; }
becomes() { # becomes <flag> <what>: within a second
  for _ in $(seq 1 20); do [[ $(flags rb) = *",$1,"* ]] && return; sleep 0.05; done
  fail "$2: rb is $(flags rb)"
}
known() { ip -br addr show dev rb | tr -s ' ' | cut -d' ' -f3-; ip route show dev rb | sed 's/ linkdown//'; ip -6 route show dev rb | sed 's/ linkdown//'; }
before=$(known)
becomes LOWER_UP "link b is up"
in_b ip link set hb down
becomes NO-CARRIER "link b went down"
[[ $(flags rc) = *,LOWER_UP,* ]] || fail "link b went down, and rc with it"
[ "$(known)" = "$before" ] || fail "rb lost addresses or routes with its link: $(diff <(echo "$before") <(known))"
in_b ip link set hb up
becomes LOWER_UP "link b came back"
in_b ping -n -c3 -i0.2 -W2 198.51.100.1 >/dev/null || fail "198.51.100.1 is not reached after link b came back"
echo "ok: a TAP's carrier follows its wire's link, and its addresses and routes stay"

metrics=$("$BESSCTL" -s "$SERVER" metrics)
grep -q handed_bfd <<<"$metrics" || fail "HostPunt's counters are not in the metrics"
ended BRIDGE_PID "the bridge"
ended BESSD_PID bessd
for h in a b c; do [ ! -e "/sys/class/net/r$h" ] || fail "r$h outlived bessd"; done
echo "ok: the TAPs went with bessd"
