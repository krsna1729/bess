#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# The live tests of the Go route packages against bessd: `go test -tags live` on
# sdk/go/router (the controller) and sdk/go/routebridge (the Linux mirror),
# each on a fresh daemon.
. "$BESS_SOURCE_ROOT/tests/routing/common.sh"
for pkg in router routebridge; do
  bessd_start
  BESS_ROUTER_LIVE=$SERVER ROUTEBRIDGE_NETNS=1 go -C "$BESS_SOURCE_ROOT/sdk/go" test -tags live -count=1 -v \
    -run '^TestLive' "./$pkg" >"$WORK/$pkg.log" 2>&1 || { cat "$WORK/$pkg.log"; fail "$pkg"; }
  grep -E '^(---|ok)' "$WORK/$pkg.log"
  # Each skips without its environment; a skip here is a broken test.
  if ! grep -q '^--- PASS' "$WORK/$pkg.log" || grep -q '^--- SKIP' "$WORK/$pkg.log"; then fail "$pkg: a test did not run"; fi
  ended BESSD_PID bessd
done
