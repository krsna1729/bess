#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail

sha=$1
shift
repo=$GITHUB_WORKSPACE
# Older commits in the selection can pin a different DPDK. Isolate Meson
# dependency caches as well as DPDK installs, even for patches to one version.
pin=$(git -C "$repo" ls-tree "$sha" deps/dpdk.json deps/dpdk-patches tools/bootstrap_dpdk.py | git hash-object --stdin)
name=bench-$pin
args=(--repo "$repo" run-one --run "$RUN_DIR/run.json" --commit "$sha" --build-dir "$repo/build/$name")
read -r -a lane <<< "$BENCH_LANE"
lane+=(--name "$name" --root "$repo")
read -r -a targets <<< "$BENCH_TARGETS"
if [ "${BENCH_DRY_RUN}" = true ]; then
  echo "+ git -C \"$repo\" checkout -q --detach $sha"
  echo "+ python3 \"$BENCH_PROFILE\" bootstrap $BENCH_LANE --name $name --root \"$repo\""
  echo "+ PKG_CONFIG_PATH=<bootstrap --print-pkg-config-path> pkg-config --variable=libdir libdpdk"
  echo "+ python3 \"$BENCH_PROFILE\" bench-build $BENCH_LANE --name $name --root \"$repo\" --bench-targets $BENCH_TARGETS"
  python3 "$BENCH_TOOL" "${args[@]}" --dry-run "$@"
  exit
fi

git -C "$repo" checkout -q --detach "$sha"
# A pin installed earlier in this run keeps its DPDK build and install trees.
if [ ! -e "$RUN_DIR/dpdk-$pin" ]; then
  python3 "$BENCH_PROFILE" bootstrap "${lane[@]}"
  : > "$RUN_DIR/dpdk-$pin"
fi
pc=$(python3 "$repo/tools/bootstrap_dpdk.py" --variant "$name" --print-pkg-config-path)
libdir=$(PKG_CONFIG_PATH="$pc" pkg-config --variable=libdir libdpdk)
python3 "$BENCH_PROFILE" bench-build "${lane[@]}" --bench-targets "${targets[@]}"
LD_LIBRARY_PATH="$libdir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" python3 "$BENCH_TOOL" "${args[@]}" "$@"
