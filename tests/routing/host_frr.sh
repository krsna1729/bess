#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# A routing daemon on a BESS router's own addresses (docs/routing.md, "The
# host's stack"): FRR runs on the TAPs of host.sh's router, and on hosts b and c.
# BESS alone has the links, so every BGP and BFD packet crosses it. host_frr.py
# checks, in both families:
#
#   - BGP and single-hop BFD (RFC 5881) come up with both neighbors;
#   - BESS forwards by what they announce, and they route by what the router
#     announces, as a UPF announces its UEs' prefix: a ping between an address
#     of each, by BGP's routes both ways;
#   - a neighbor whose BFD stops is left within a second and taken back when it
#     returns (BGP alone would take 180 s). It forwards all the while, so a
#     packet lost is one the move lost; a real failure also loses what is sent
#     until BFD detects it;
#   - a flood at the router's address takes no BFD session down.
. "$BESS_SOURCE_ROOT/tests/routing/need-frr.sh"
. "$BESS_SOURCE_ROOT/tests/routing/common.sh"
test_cleanup() {
  local i
  for i in r b c; do [ ! -d "$WORK/$i" ] || ./frr-tree.sh end "$WORK/$i"; done
}
build_bridge
. "$HERE/twins.sh"
# Host a stands for what is behind the router: the prefix it announces.
ip route add 10.45.0.0/16 via 192.0.2.2
ip -6 route add 2001:db8:45::/48 via 2001:db8:1::2
in_a() { nsenter -t "${HOST_PIDS[0]}" -n "$@"; }
in_a ip addr add 10.45.0.1/32 dev lo
in_a ip addr add 2001:db8:45::1/128 dev lo
in_a ip route add default via 192.0.2.1
in_a ip -6 route add default via 2001:db8:1::1

# speaker <instance> <AS> <prepends> <IPv4 network> <IPv6 network> <neighbor>=<AS>=<own address>...
# Without its own address, bgpd replaces a neighbor's BFD session when BGP comes up.
speaker() {
  local i=$1 as=$2 times=$3 v4=$4 v6=$5 n v peer peer_as own
  shift 5
  mkdir -p "$WORK/$i/etc"
  {
    echo "bfd
 profile fast
  transmit-interval 100
  receive-interval 100
 exit
exit
route-map OUT permit 10"
    [ "$times" = 0 ] || echo " set as-path prepend$(for _ in $(seq "$times"); do printf ' %s' "$as"; done)"
    echo "exit
router bgp $as
 bgp router-id 10.0.0.$((as - 65000))
 no bgp ebgp-requires-policy
 no bgp network import-check
 no bgp default ipv4-unicast"
    for n in "$@"; do
      IFS='=' read -r peer peer_as own <<<"$n"
      echo " neighbor $peer remote-as $peer_as
 neighbor $peer update-source $own
 neighbor $peer bfd profile fast
 neighbor $peer advertisement-interval 0
 neighbor $peer timers connect 1"
    done
    for v in 4 6; do
      echo " address-family ipv$v unicast
  network $([ $v = 4 ] && echo "$v4" || echo "$v6") route-map OUT"
      for n in "$@"; do
        [[ $n = *:* ]] && [ $v = 4 ] && continue
        [[ $n = *:* ]] || [ $v = 4 ] || continue
        echo "  neighbor ${n%%=*} activate"
      done
      echo " exit-address-family"
    done
  } >"$WORK/$i/etc/frr.conf"
}
speaker r 65001 0 10.45.0.0/16 2001:db8:45::/48 \
  198.51.100.2=65002=198.51.100.1 2001:db8:2::2=65002=2001:db8:2::1 \
  203.0.113.2=65003=203.0.113.1 2001:db8:3::2=65003=2001:db8:3::1
speaker b 65002 1 10.9.0.0/16 2001:db8:9::/48 \
  198.51.100.1=65001=198.51.100.2 2001:db8:2::1=65001=2001:db8:2::2
speaker c 65003 2 10.9.0.0/16 2001:db8:9::/48 \
  203.0.113.1=65001=203.0.113.2 2001:db8:3::1=65001=2001:db8:3::2
./frr-tree.sh new "$WORK/r" $$
./frr-tree.sh new "$WORK/b" "${HOST_PIDS[1]}"
./frr-tree.sh new "$WORK/c" "${HOST_PIDS[2]}"
for i in r b c; do ./frr-tree.sh start "$WORK/$i" mgmtd zebra bfdd bgpd; done
"$WORK/routebridge" -bess "$SERVER" -router rt -first-id 1 -last-id 32 \
  -iface ra=1 -iface rb=2 -iface rc=3 -resync 1s >"$WORK/bridge.log" 2>&1 &
BRIDGE_PID=$!
python3 host_frr.py "$HOSTS" "$WORK"
ended BRIDGE_PID "the bridge"
ended BESSD_PID bessd
