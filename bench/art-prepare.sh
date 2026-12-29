#!/bin/bash
# Lays out what scripts/art/vm-setup.sh expects, from a checkout of atomic-red-team at the evaluated commit.
# art-prepare.sh ATOMIC_RED_TEAM_DIR OUT_DIR KAVACH BPF_DIR
set -eu
ART=$1 OUT=$2 KAVACH=$3 BPF=$4
HERE=$(cd "$(dirname "$0")/../scripts/art" && pwd)
mkdir -p "$OUT/atomics-untrusted/src" "$OUT/scripts" "$OUT/bpfobj"
for t in $(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import tests; print(*sorted({i.rsplit("-", 1)[0] for i in tests.SELECTED}))' "$HERE"); do
  cp "$ART/atomics/$t/$t.yaml" "$OUT/atomics-untrusted/"
  for f in "$ART/atomics/$t/src/"*; do
    [ -f "$f" ] && cp "$f" "$OUT/atomics-untrusted/src/${t}_src_$(basename "$f")"
  done
done
cp "$HERE"/*.py "$OUT/scripts/"
cp "$BPF"/*.o "$OUT/bpfobj/"
cp "$KAVACH" "$OUT/kavach"
