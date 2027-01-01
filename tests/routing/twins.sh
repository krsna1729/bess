# SPDX-License-Identifier: BSD-3-Clause
# shellcheck shell=bash
#
# Sourced after common.sh: a BESS router (host.py's graph) that alone has the
# links wa, wb and wc to the hosts a, b and c, each in its own network
# namespace, and Linux behind it on the TAPs ra, rb and rc.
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
