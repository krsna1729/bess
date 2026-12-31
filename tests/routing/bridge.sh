#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# The routebridge command on a Router module, table by table: it mirrors the main
# Linux table into domain 1 of a graph that has a static default of its own.
# Checks, IPv4 and IPv6:
#
#   - routes via gateways on two interfaces are installed with their bindings,
#     and every owned binding is named by a route;
#   - a replaced gateway moves, a deleted route falls back to the graph's
#     default, and a Linux default never overwrites that default;
#   - a graph reapply, which resets the router's tables, is repaired by the next
#     resync;
#   - a restarted bridge adopts its ids and withdraws what Linux deleted while it
#     was down;
#   - ids that overlap the graph's own hop, or a router interface that does not
#     resolve, are refused at start;
#   - no other resource changes.
. "$BESS_SOURCE_ROOT/tests/routing/common.sh"
build_bridge
ip link add d1 type dummy
ip link add d2 type dummy
for d in d1 d2; do ip link set "$d" up; done
ip addr add 192.0.2.1/24 dev d1
ip addr add 2001:db8:1::1/64 dev d1 nodad
ip addr add 192.0.2.3/24 dev d2
ip addr add 2001:db8:9::1/64 dev d2 nodad

OWN_FIRST=1024 OWN_LAST=1100
snapshot() { "$BESSCTL" -s "$SERVER" get -o json 2>/dev/null; }
routes() { snapshot | python3 bridge.py routes "$OWN_FIRST" "$OWN_LAST"; }
rest() { snapshot | python3 bridge.py rest "$OWN_FIRST" "$OWN_LAST"; }
expect() { # expect <what> <routes>: the router's domain 1, within 5 s
  local got want
  want=$(tr ' ' '\n' <<<"$2" | LC_ALL=C sort | paste -sd' ')
  for _ in $(seq 1 50); do
    got=$(routes)
    [ "$got" = "$want" ] && { echo "ok: $1"; return 0; }
    sleep 0.1
  done
  fail "$1: router holds '$got', want '$want'"
}
start_bridge() { # start_bridge <first-last> [<d2's router interface>]
  "$WORK/routebridge" -bess "$SERVER" -router rt -domain 1 -first-id "${1%-*}" -last-id "${1#*-}" \
    -iface d1=1 -iface "d2=${2:-2}" -resync 1s >"$WORK/bridge.log" 2>&1 &
  BRIDGE_PID=$!
}
refused() { # refused <what> <log text> <start_bridge args...>: exits nonzero at start
  local what=$1 text=$2 rc=0
  shift 2
  start_bridge "$@"
  for _ in $(seq 1 100); do kill -0 "$BRIDGE_PID" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$BRIDGE_PID" 2>/dev/null; then
    kill -9 "$BRIDGE_PID"
    wait "$BRIDGE_PID" || true
    BRIDGE_PID=""
    fail "$what: still running after 10 s"
  fi
  wait "$BRIDGE_PID" || rc=$?
  BRIDGE_PID=""
  if [ "$rc" = 0 ] || ! grep -q "$text" "$WORK/bridge.log"; then fail "$what: not refused (exit $rc)"; fi
  echo "ok: $what is refused"
}

DEFAULTS="0.0.0.0/0=static1 ::/0=static1"
bessd_start
python3 bridge.py render "$WORK/graph.json"
bessd_apply "$WORK/graph.json"
expect "the graph's dual-stack default" "$DEFAULTS"
BEFORE=$(rest)
# The applied graph with its worker placement, for the reapply below.
"$BESSCTL" -s "$SERVER" get -o yaml >"$WORK/applied.yaml" 2>/dev/null

# The graph's static hop is id 1; the router resolves on interfaces 1 and 2.
refused "a range over the graph's own hop" 'static next hop 1 is inside the owned range' 1-8
refused "an interface the router does not resolve on" 'router interface 9' "$OWN_FIRST-$OWN_LAST" 9

ip route add 198.51.100.0/24 via 192.0.2.5 dev d1
ip -6 route add 2001:db8:5::/48 via 2001:db8:1::5 dev d1
ip route add 203.0.113.0/24 via 192.0.2.4 dev d2
start_bridge "$OWN_FIRST-$OWN_LAST"
expect "IPv4 and IPv6 routes on two interfaces" \
  "$DEFAULTS 198.51.100.0/24=192.0.2.5@1 2001:db8:5::/48=2001:db8:1::5@1 203.0.113.0/24=192.0.2.4@2"
ip route replace 198.51.100.0/24 via 192.0.2.6 dev d1
ip -6 route replace 2001:db8:5::/48 via 2001:db8:1::6 dev d1
expect "replaced gateways" \
  "$DEFAULTS 198.51.100.0/24=192.0.2.6@1 2001:db8:5::/48=2001:db8:1::6@1 203.0.113.0/24=192.0.2.4@2"
ip route add default via 192.0.2.2 dev d1
ip -6 route add default via 2001:db8:1::2 dev d1
ip route del 203.0.113.0/24
expect "a deleted route falls back; Linux defaults collide, never replace" \
  "$DEFAULTS 198.51.100.0/24=192.0.2.6@1 2001:db8:5::/48=2001:db8:1::6@1"
# Reapplying the graph resets its router's tables to the graph's own
# routes. The bridge is stopped meanwhile, so the reset is observed; the
# topology is unchanged, so its next resync puts the mirror back.
# Linux withdraws one of the reset routes meanwhile: the bridge's erase
# of it is refused, and it rereads the router instead of retrying it.
kill -STOP "$BRIDGE_PID"
"$BESSCTL" -s "$SERVER" apply "$WORK/applied.yaml" >/dev/null
expect "a graph reapply resets the router" "$DEFAULTS"
ip route del 198.51.100.0/24
kill -CONT "$BRIDGE_PID"
expect "a graph reapply is repaired, without what Linux withdrew meanwhile" \
  "$DEFAULTS 2001:db8:5::/48=2001:db8:1::6@1"
ip route add 198.51.100.0/24 via 192.0.2.6 dev d1
expect "the route returns" "$DEFAULTS 198.51.100.0/24=192.0.2.6@1 2001:db8:5::/48=2001:db8:1::6@1"
ended BRIDGE_PID "the bridge"
ip route del 198.51.100.0/24
ip -6 route add 2001:db8:7::/48 via 2001:db8:9::7 dev d2
start_bridge "$OWN_FIRST-$OWN_LAST"
expect "a restarted bridge withdraws what Linux deleted while it was down" \
  "$DEFAULTS 2001:db8:5::/48=2001:db8:1::6@1 2001:db8:7::/48=2001:db8:9::7@2"
ended BRIDGE_PID "the bridge"
AFTER=$(rest)
[ "$BEFORE" = "$AFTER" ] || fail "the bridge changed resources besides its own routes and bindings"
echo "ok: nothing else in the graph changed"
ended BESSD_PID bessd
