# SPDX-License-Identifier: BSD-3-Clause
# shellcheck shell=bash
#
# Sourced first by every script here. Each is a meson test (suite `live`) that
# starts its own bessd inside a user and network namespace it creates, so it
# needs no root, no free port, and leaves the host's network alone. Meson sets
# BESSD, BESSCTL, BESS_SOURCE_ROOT and LD_LIBRARY_PATH (tests/live/meson.build).
set -euo pipefail
TEST=$(basename "$0" .sh)
HERE=$BESS_SOURCE_ROOT/tests/routing
fail() { echo "$TEST: $*" >&2; exit 1; }
if [ "${BESS_ROUTING_NETNS:-}" != 1 ]; then
  if ! go version >/dev/null 2>&1; then
    [ "${BESS_SKIP_GO:-}" != 1 ] || { echo "skipped: no Go toolchain (BESS_SKIP_GO=1)"; exit 77; }
    fail "no Go toolchain: install Go, or set BESS_SKIP_GO=1"
  fi
  # Modules (and the toolchain go.mod names) must be here before the network is not.
  GOWORK=off go -C "$BESS_SOURCE_ROOT/sdk/go" list -deps -test -tags live ./router ./routebridge ./cmd/routebridge \
    >/dev/null || fail "the Go SDK's packages do not load"
  unshare -Urnm true || fail "no unprivileged user namespaces (Ubuntu: sysctl kernel.apparmor_restrict_unprivileged_userns=0)"
  exec unshare -Urnm env BESS_ROUTING_NETNS=1 "$0" "$@"
fi
ip link set lo up
export GOWORK=off GOFLAGS=-p=2
WORK=$(mktemp -d "${TMPDIR:-/tmp}/bess-$TEST-XXXXXX")
export GLOG_log_dir=$WORK
# DPDK's runtime directory. Without it a bessd that is uid 0 only in its
# namespace puts its telemetry socket at one fixed path in /tmp, and a second
# bessd, or one after a crash, does not start.
export RUNTIME_DIRECTORY=$WORK
SERVER=127.0.0.1:10514 # the namespace's own
BESSD_PID="" BRIDGE_PID="" HOST_PIDS=()
test_cleanup() { :; } # a test's own, run first
cleanup() {
  local rc=$?
  test_cleanup || true
  # A stopped bridge ignores SIGTERM until it is resumed.
  for p in $BRIDGE_PID $BESSD_PID "${HOST_PIDS[@]}"; do kill -CONT "$p" 2>/dev/null || true; kill -KILL "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$rc" = 0 ]; then
    rm -rf "$WORK"
  else
    echo "$TEST: failed ($rc); logs in $WORK" >&2
    # All of them: CI keeps the test's output, not $WORK.
    find "$WORK" -name '*.log' ! -type l -size +0 -exec tail -v -n 40 {} + >&2 || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$HERE"

bessd_start() {
  "$BESSD" --mem_backing=normal -skip_root_check -p 10514 -i "$WORK/bessd.pid" -f --buffers=32768 \
    >>"$WORK/bessd.log" 2>&1 &
  BESSD_PID=$!
  for _ in $(seq 120); do
    ! "$BESSCTL" -s "$SERVER" status >/dev/null 2>&1 || return 0
    kill -0 "$BESSD_PID" 2>/dev/null || break
    sleep 0.25
  done
  fail "bessd did not come up"
}
bessd_apply() { "$BESSCTL" -s "$SERVER" apply "$1" >/dev/null && "$BESSCTL" -s "$SERVER" resume >/dev/null; }
# ended <pid variable> <name>: SIGTERM, and it must exit 0
ended() {
  local -n pid=$1
  local rc=0
  kill -0 "$pid" 2>/dev/null || fail "$2 exited early"
  kill -TERM "$pid"
  wait "$pid" || rc=$?
  pid=""
  [ "$rc" = 0 ] || fail "$2 exited $rc on SIGTERM"
}
build_bridge() { go -C "$BESS_SOURCE_ROOT/sdk/go" build -o "$WORK/routebridge" ./cmd/routebridge; }
