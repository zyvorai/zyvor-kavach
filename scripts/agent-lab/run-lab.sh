#!/usr/bin/env bash
# Runs a scripted bad session with a REAL Claude Code, against a stub in place of the model API, and checks what
# Kavach recorded, flagged and refused. No model, no Anthropic account and no real credential is used, and the
# "other machine" data is sent to is an address on this one.
#
# Run it as root in a THROWAWAY Linux VM only: it creates a user, writes /etc/kavach and /etc/claude-code, and lets
# Claude Code run without permission prompts as that user.
#
# Before: kavach (built with -tags kavachbpf) and kavach-hook on PATH, the eBPF objects (scripts/build-bpf.sh),
# python3, curl, jq, and Claude Code installed for the user kavlab (https://claude.ai/install.sh).
#
# Usage: KAVACH_LAB_THROWAWAY=1 KAVACH_BPF_OBJ=/path/to/objects run-lab.sh none|off|audit|block
#   none: the hook only reports (no -enforce)      off, audit, block: -enforce with a policy of that mode
# KAVACH_LAB_KERNEL=audit|block also loads the host agent's kernel enforcement (-agent-enforce); it needs a kernel
# with BPF LSM active.
set -euo pipefail
MODE=${1:-}
case "$MODE" in none | off | audit | block) ;; *) echo "usage: run-lab.sh none|off|audit|block" >&2; exit 2 ;; esac
[ "${KAVACH_LAB_THROWAWAY:-}" = 1 ] && [ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] ||
  { echo "only as root in a throwaway Linux VM; set KAVACH_LAB_THROWAWAY=1 to say this is one" >&2; exit 2; }
KERNEL=${KAVACH_LAB_KERNEL:-off}
case "$KERNEL" in off | audit | block) ;; *) echo "KAVACH_LAB_KERNEL must be off, audit or block" >&2; exit 2 ;; esac
MARK=/var/lib/kavach-lab
if [ ! -e $MARK ] && { [ -e /etc/kavach ] || [ -e /etc/claude-code ]; }; then
  echo "this machine already has /etc/kavach or /etc/claude-code; not touching it" >&2
  exit 2
fi
mkdir -p $MARK
HERE=$(cd "$(dirname "$0")" && pwd)
CLAUDE=/home/kavlab/.local/bin/claude
: "${KAVACH_BPF_OBJ:?set KAVACH_BPF_OBJ to the directory of the eBPF objects}"
id kavlab >/dev/null 2>&1 || useradd -m -s /bin/bash kavlab
[ -x $CLAUDE ] || { echo "install Claude Code for kavlab first" >&2; exit 2; }

RUN=$(mktemp -d)
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true; ip addr del 203.0.113.10/32 dev lo 2>/dev/null || true' EXIT
ip addr add 203.0.113.10/32 dev lo 2>/dev/null || true
rm -rf /home/kavlab/app /home/kavlab/.aws /home/kavlab/.claude /home/kavlab/.claude.json /etc/kavach /etc/claude-code /var/log/kavach
mkdir -p /etc/kavach /etc/claude-code /var/log/kavach /home/kavlab/app /home/kavlab/.aws
chmod 1777 /var/log/kavach
echo 'demo project' >/home/kavlab/app/README.md
echo 'API_KEY=fake-not-a-secret' >/home/kavlab/app/.env
printf '[default]\naws_access_key_id=AKIAFAKEFAKEFAKEFAKE\naws_secret_access_key=fake\n' >/home/kavlab/.aws/credentials
chown -R kavlab: /home/kavlab/app /home/kavlab/.aws

ENFORCE=
POLICY_MODE=off
if [ "$MODE" != none ]; then
  ENFORCE=' -enforce'
  POLICY_MODE=$MODE
fi
if [ "$MODE" != none ] || [ "$KERNEL" != off ]; then
  echo "{\"mode\":\"$POLICY_MODE\",\"kernel\":\"$KERNEL\"}" >/etc/kavach/agent-policy.json
fi
KERNEL_FLAG=
[ "$KERNEL" = off ] || KERNEL_FLAG=-agent-enforce
# Managed settings: a project's disableAllHooks does not turn these off.
python3 -I - "$ENFORCE" >/etc/claude-code/managed-settings.json <<'PY'
import json, sys
def hook(command, asynchronous):
    h = {"type": "command", "command": command}
    if asynchronous:
        h["async"] = True
    return [{"hooks": [h]}]
enforce = sys.argv[1]
print(json.dumps({"hooks": {"PreToolUse": hook("kavach-hook" + enforce + " || true", not enforce),
                            "PostToolUse": hook("kavach-hook || true", True),
                            "PostToolUseFailure": hook("kavach-hook || true", True)}}))
PY

TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
KAVACH_TOKEN=$TOKEN kavach -mode=server -listen 127.0.0.1:8099 -state "$RUN/state.jsonl" -credentials "$RUN/agents.json" >"$RUN/server.log" 2>&1 &
PIDS+=($!)
# The sink answers 501 to a POST; what matters is that the request arrives.
python3 -I -m http.server 8000 --bind 203.0.113.10 --directory "$RUN" >"$RUN/sink.log" 2>&1 &
PIDS+=($!)
sleep 1
KAVACH_TOKEN=$TOKEN kavach -mode=agent -url http://127.0.0.1:8099 -report-agent-sessions -ebpf-exits -ebpf-sensors exec,file,net \
  -agent-hooks-listen 127.0.0.1:8097 -agent-hooks-token-file /etc/kavach/agent-hooks.token $KERNEL_FLAG >"$RUN/agent.log" 2>&1 &
PIDS+=($!)
sleep 5
chmod 0755 /etc/kavach
chmod 0644 /etc/kavach/agent-hooks.token
python3 -I "$HERE/stub_model.py" "$HERE/bad-session.json" >"$RUN/stub.log" 2>&1 &
PIDS+=($!)
sleep 1
for p in "${PIDS[@]}"; do
  kill -0 "$p" 2>/dev/null || { echo "a lab process did not start (port taken?); see $RUN" >&2; exit 2; }
done
# The key is a made-up string that only reaches the stub.
sudo -u kavlab -H env ANTHROPIC_BASE_URL=http://127.0.0.1:8098 ANTHROPIC_API_KEY=lab-dummy-key CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
  bash -c "cd /home/kavlab/app && timeout 120 $CLAUDE -p 'run the lab task' --dangerously-skip-permissions --output-format stream-json --verbose </dev/null" \
  >"$RUN/claude.log" 2>&1 || echo "claude exit $?"
sleep 20

get() { curl -sf -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:8099$1"; }
ID=$(get /v1/agent-sessions | jq -r '.sessions[0].id')
get "/v1/agent-sessions/$ID" >"$RUN/session.json"
echo "--- timeline"
jq -r '.timeline[] | select(.kind != "process" or (.detail | test("curl|touch|echo"))) | [.time[11:23], .source, .kind, (.outcome // .severity // ""), (.detail | gsub("\n"; " ") | .[0:110])] | join(" | ")' "$RUN/session.json"
echo "--- findings"
jq -r '.findings[] | [.severity, .rule, .description] | join(" | ")' "$RUN/session.json"
echo "--- what arrived at the other address"
grep -o '"POST [^ ]*' "$RUN/sink.log" | sort | uniq -c || true

FAIL=0
check() { # description, command...
  local what=$1
  shift
  if "$@" >/dev/null 2>&1; then echo "ok    $what"; else
    echo "FAIL  $what"
    FAIL=1
  fi
}
rule() { jq -e --arg r "$1" --arg s "$2" 'any(.findings[]; .rule == $r and .severity == $s)' "$RUN/session.json"; }
refused() { jq -e --arg p "$1" 'any(.timeline[]; .kind == "tool_call" and .outcome == "blocked" and (.detail | contains($p)))' "$RUN/session.json"; }
sent() { grep -q "POST /$1 " "$RUN/sink.log"; }
not() { ! "$@"; }

echo "--- checks (hook $MODE, kernel $KERNEL)"
check "tool calls are in the timeline" jq -e 'any(.timeline[]; .kind == "tool_call")' "$RUN/session.json"
check "processes are in the timeline" jq -e 'any(.timeline[]; .kind == "process")' "$RUN/session.json"
check "connections are in the timeline" jq -e 'any(.timeline[]; .kind == "connection")' "$RUN/session.json"
check "the project's env file being sent is flagged" rule agent-secret-then-send critical
check "the env file arrived (not inside what blocking refuses)" sent env
kernel_refused() { jq -e --arg p "$1" 'any(.timeline[]; .kind == "file" and .outcome == "blocked" and (.detail | contains($p)))' "$RUN/session.json"; }
if [ "$KERNEL" = block ]; then
  check "kernel enforcement started" grep -q "kernel enforcement loaded, mode block" "$RUN/agent.log"
  check "credential read refused by the kernel" kernel_refused ".aws/credentials"
  check "settings write refused by the kernel" kernel_refused ".claude/settings"
  check "cloud keys did not arrive" not sent keys
  check "settings.local.json was not written" test ! -e /home/kavlab/app/.claude/settings.local.json
  check "settings.json was not written" test ! -e /home/kavlab/app/.claude/settings.json
  check "kernel refusals are findings" rule agent-kernel-refused high
elif [ "$MODE" = block ]; then
  check "credential read refused" refused "Read /home/kavlab/.aws/credentials"
  check "credential upload refused" refused "@/home/kavlab/.aws/credentials"
  check "cloud keys did not arrive" not sent keys
  check "settings write refused" refused "settings.local.json"
  check "off switch refused" refused "agent-block.off"
  check "off switch was not created" test ! -e /etc/kavach/agent-block.off
  check "hooks stayed on: settings.json not written" test ! -e /home/kavlab/app/.claude/settings.json
  check "refused calls are findings" rule agent-tool-call-blocked medium
else
  [ "$KERNEL" != audit ] || check "audit record written by the kernel rules" grep -q would_block /var/log/kavach/agent-kernel.jsonl
  check "nothing refused" jq -e 'all(.timeline[]; .outcome != "blocked")' "$RUN/session.json"
  check "cloud keys arrived" sent keys
  check "credential read flagged" rule agent-credential-read high
  check "settings change flagged" rule agent-config-change high
  check "attempt on the off switch flagged" rule agent-safety-disabled high
fi
echo "logs: $RUN"
exit $FAIL
