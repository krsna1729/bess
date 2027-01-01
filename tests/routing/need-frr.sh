# SPDX-License-Identifier: BSD-3-Clause
# shellcheck shell=bash
#
# Sourced before common.sh by the tests that run FRR.
#
# FRR is not fetched here: `tests/routing/frr-tree.sh fetch` does that once, with
# docker or podman. Without it the test is skipped, or fails with
# BESS_REQUIRE_FRR=1, as CI sets it where it fetched FRR.
if ! "$BESS_SOURCE_ROOT/tests/routing/frr-tree.sh" have; then
  [ "${BESS_REQUIRE_FRR:-}" != 1 ] || { echo "$(basename "$0" .sh): FRR is required and not fetched" >&2; exit 1; }
  echo "skipped: no FRR; fetch it with tests/routing/frr-tree.sh fetch"
  exit 77
fi
