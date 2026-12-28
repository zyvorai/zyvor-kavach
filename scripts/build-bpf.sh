#!/usr/bin/env bash
# Build all Kavach CO-RE eBPF objects (Linux + clang required). They observe only, except kavach_agent_lsm (opt-in).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="${KAVACH_BPF_OBJ:-$ROOT/bpf}"
mkdir -p "$OUT_DIR"
if ! command -v clang >/dev/null; then
  echo "clang required to build bpf/*.bpf.c" >&2
  exit 1
fi
# KAVACH_BPF_ARCH (x86 or arm64) builds objects for another architecture; the default is this machine's.
ARCH="${KAVACH_BPF_ARCH:-$(uname -m)}"
case "$ARCH" in
  x86|x86_64|amd64) ARCH_DEFINE="-D__TARGET_ARCH_x86" ;;
  aarch64|arm64) ARCH_DEFINE="-D__TARGET_ARCH_arm64" ;;
  *) echo "unsupported architecture for the eBPF objects: $ARCH (x86 or arm64)" >&2; exit 1 ;;
esac

# Debian/Ubuntu keep the asm/ headers in a per-architecture directory; extra flags go in KAVACH_BPF_CFLAGS.
MULTIARCH="/usr/include/$(uname -m)-linux-gnu"
EXTRA=()
[ -d "$MULTIARCH" ] && EXTRA+=("-I$MULTIARCH")

FAILED=()
build_one() {
  local src="$1"
  local base
  base="$(basename "$src" .bpf.c)"
  local out="$OUT_DIR/${base}.o"
  # One program that does not build must not hide the others (kavach_process.o is what -ebpf-exits needs).
  # shellcheck disable=SC2086
  if clang -O2 -g -target bpf $ARCH_DEFINE -I"$ROOT/bpf" "${EXTRA[@]}" ${KAVACH_BPF_CFLAGS:-} -c "$src" -o "$out" 2>"$out.err"; then
    rm -f "$out.err"
    echo "wrote $out"
  else
    echo "FAILED $base: $(grep -m1 error "$out.err")" >&2
    rm -f "$out" "$out.err"
    FAILED+=("$base")
  fi
}

for src in "$ROOT"/bpf/kavach_*.bpf.c; do
  build_one "$src"
done
if [ "${#FAILED[@]}" -gt 0 ]; then
  echo "did not build: ${FAILED[*]}" >&2
fi

cat <<EOF
Pin examples (the sensors, observe-only; kavach_agent_lsm.o is loaded only by kavach -agent-enforce):
  sudo mkdir -p /sys/fs/bpf/kavach
  sudo bpftool prog loadall $OUT_DIR/kavach_exec.o /sys/fs/bpf/kavach/exec
  sudo bpftool map pin name events /sys/fs/bpf/kavach/events
EOF
[ "${#FAILED[@]}" -eq 0 ]
