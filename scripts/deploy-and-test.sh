#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# Kavach — Deploy remote + health verification
#
# Usage:
#   ./scripts/deploy-and-test.sh user@host
#   ./scripts/deploy-and-test.sh host user
#   KAVACH_DEPLOY_HOST=user@host ./scripts/deploy-and-test.sh --quick
#
# Extra flags are forwarded to deploy-remote.sh (--k8s, --quick, …).
# ─────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

usage() { echo "usage: $0 user@host [flags], or set KAVACH_DEPLOY_HOST=user@host" >&2; exit 2; }

# With no host argument (nothing, or flags only), use KAVACH_DEPLOY_HOST.
if [[ $# -eq 0 || "$1" == -* ]]; then
  [[ -n "${KAVACH_DEPLOY_HOST:-}" ]] || usage
  exec "${SCRIPT_DIR}/deploy-remote.sh" "$KAVACH_DEPLOY_HOST" "$@"
fi

if [[ "$1" == *@* ]]; then
  exec "${SCRIPT_DIR}/deploy-remote.sh" "$@"
fi

[[ $# -ge 2 ]] || usage
exec "${SCRIPT_DIR}/deploy-remote.sh" "$@"
