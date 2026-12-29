#!/usr/bin/env bash
# End-to-end test of response actions on a real Linux kernel: the kill safeguards, nftables isolation, its local
# removal and its expiry. Needs root, nft, ip, curl, jq, openssl and python3. The agent and every firewall rule live
# in throwaway network namespaces; nothing is changed in the caller's own network.
#
#   sudo scripts/test-response.sh /path/to/kavach
set -euo pipefail

BIN=$(readlink -f "${1:?usage: test-response.sh <kavach binary>}")
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
H=kvresp-host P=kvresp-peer
SERVER=10.77.0.1 ME=10.77.0.2 MGMT=10.77.0.3 OTHER=10.77.0.4
D=$(mktemp -d)
ADMIN=$(openssl rand -hex 16)
PIDS=()

cleanup() {
  status=$?
  if [ "$status" != 0 ]; then
    echo "--- server log"; tail -40 "$D/server.log" || true
    echo "--- agent log"; tail -60 "$D/agent.log" || true
  fi
  for p in "${PIDS[@]}"; do kill -9 "$p" 2>/dev/null || true; done
  ip netns del $H 2>/dev/null || true
  ip netns del $P 2>/dev/null || true
  rm -rf "$D" /etc/netns/$H
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
inh() { ip netns exec $H "$@"; }
inp() { ip netns exec $P "$@"; }

nft list tables > "$D/tables.before"

ip netns add $H
ip netns add $P
ip link add kvr-h netns $H type veth peer name kvr-p netns $P
ip -n $H addr add $ME/24 dev kvr-h
for a in $SERVER $MGMT $OTHER; do ip -n $P addr add "$a/24" dev kvr-p; done
ip -n $H link set lo up; ip -n $H link set kvr-h up
ip -n $P link set lo up; ip -n $P link set kvr-p up
mkdir -p /etc/netns/$H
printf '127.0.0.1 localhost\n%s kavach.test\n' $SERVER > /etc/netns/$H/hosts

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=kavach.test \
  -addext "subjectAltName=DNS:kavach.test,IP:$SERVER" -keyout "$D/key.pem" -out "$D/cert.pem" 2>/dev/null

start_server() {
  KAVACH_TOKEN=$ADMIN KAVACH_RESPONSE=1 ip netns exec $P "$BIN" -mode server -listen $SERVER:8443 \
    -tls-cert "$D/cert.pem" -tls-key "$D/key.pem" -state "$D/findings.jsonl" -credentials "$D/agents.json" \
    >> "$D/server.log" 2>&1 &
  SERVER_PID=$!; PIDS+=("$SERVER_PID")
}
api() { inp curl -sS --max-time 5 --cacert "$D/cert.pem" -H "Authorization: Bearer $ADMIN" "$@"; }
URL=https://$SERVER:8443

# Each side answers on 8080, so that traffic can be tried in both directions.
mkdir "$D/www"
ip netns exec $P python3 -I -m http.server 8080 --directory "$D/www" >/dev/null 2>&1 & PIDS+=($!)
ip netns exec $H python3 -I -m http.server 8080 --directory "$D/www" >/dev/null 2>&1 & PIDS+=($!)
out() { inh curl -s -o /dev/null --max-time 3 "http://$1:8080/"; }            # this host -> $1
into() { inp curl -s -o /dev/null --max-time 3 --interface "$1" "http://$ME:8080/"; } # $1 -> this host

start_server
for _ in $(seq 50); do api $URL/v1/sensor >/dev/null 2>&1 && break; sleep 0.2; done
CRED=$(api -d '{"host":"kvhost"}' $URL/v1/agents/enroll | jq -r .token)
[[ $CRED == zedr_* ]] || fail "no host credential"

printf '{"kill":true,"isolate":true,"management_allow":["%s"]}\n' $MGMT > "$D/response.json"
chmod 700 "$D"; chmod 600 "$D/response.json"
start_agent() {
  NODE_NAME=kvhost KAVACH_TOKEN=$CRED ip netns exec $H "$BIN" -mode agent -url https://kavach.test:8443 \
    -ca "$D/cert.pem" -queue "$D/outbox" -response-policy "$D/response.json" >> "$D/agent.log" 2>&1 &
  AGENT_PID=$!; PIDS+=("$AGENT_PID")
}
start_agent

wait_for() { # seconds, description, command...
  local n=$1 what=$2; shift 2
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  fail "timed out: $what"
}
host_ready() { api $URL/v1/response | jq -e '.hosts[] | select(.host=="kvhost" and .online and .kill and .isolate)'; }
wait_for 30 "the agent to ask for orders" host_ready

order() { # json -> id, approved
  local id
  id=$(api -d "$1" $URL/v1/response/commands | jq -r .id)
  api -d '{"decision":"approve","confirm":"kvhost"}' "$URL/v1/response/commands/$id/decision" | jq -e '.status=="approved"' >/dev/null
  echo "$id"
}
status_of() { api $URL/v1/response | jq -r --arg id "$1" '.commands[] | select(.id==$id) | .status'; }
is() { [ "$(status_of "$1")" = "$2" ]; }
start_of() { awk '{sub(/^.*\) /, ""); print $20}' "/proc/$1/stat"; }
kill_order() { order "{\"host\":\"kvhost\",\"action\":\"kill\",\"pid\":$1,\"process_start\":\"$2\"}"; }

# --- kill
sleep 600 & VICTIM=$!; PIDS+=("$VICTIM")
id=$(kill_order $VICTIM $(( $(start_of $VICTIM) + 1 )))
wait_for 20 "the wrong start time to be refused" is "$id" failed
kill -0 $VICTIM || fail "a process with another start time was killed"
ok "kill refuses a process that started at another time"

id=$(kill_order $AGENT_PID "$(start_of $AGENT_PID)")
wait_for 20 "the agent to refuse itself" is "$id" failed
kill -0 $AGENT_PID || fail "the agent killed itself"
id=$(kill_order $SERVER_PID "$(start_of $SERVER_PID)")
wait_for 20 "the agent to refuse another Kavach" is "$id" failed
kill -0 $SERVER_PID || fail "the server was killed"
ok "kill refuses the agent and another copy of Kavach"

if J=$(pidof systemd-journald); then
  id=$(kill_order "$J" "$(start_of "$J")")
  wait_for 20 "the critical process to be refused" is "$id" failed
  kill -0 "$J" || fail "systemd-journald was killed"
  ok "kill refuses a critical system process"
fi

id=$(kill_order $VICTIM "$(start_of $VICTIM)")
wait_for 20 "the kill to be done" is "$id" "done"
wait $VICTIM 2>/dev/null && fail "the process ended by itself"
ok "kill ends the named process"

# --- isolate
reachable() { out $MGMT && out $OTHER && into $MGMT && into $OTHER; }
wait_for 10 "everything to be reachable before isolating" reachable
isolated() {
  out $MGMT || fail "the management address is not reachable from the host"
  into $MGMT || fail "the management address cannot reach the host"
  ! out $OTHER || fail "an address outside the allowlist is reachable from the host"
  ! into $OTHER || fail "an address outside the allowlist can reach the host"
  inh curl -s -o /dev/null --max-time 3 --cacert "$D/cert.pem" https://kavach.test:8443/ || fail "the server is not reachable"
}
isolate() { order '{"host":"kvhost","action":"isolate","minutes":10}'; }

id=$(isolate)
wait_for 30 "the isolation" is "$id" "done"
isolated
ok "isolation keeps the server and the allowlist, and cuts the rest, both ways"

# Past one renewal and still isolated, with the agent still talking to the server.
sleep 45
isolated
host_ready >/dev/null || fail "the agent stopped asking while isolated"
ok "isolation is renewed and the agent stays connected"

inh "$BIN" -response-release | grep -q "removed the network isolation" || fail "release said nothing was there"
reachable || fail "still cut after -response-release"
wait_for 20 "the release to be reported" is "$id" lifted
sleep 30
reachable || fail "the isolation came back after a local release"
inh nft list table inet kavach_isolate >/dev/null 2>&1 && fail "the table was put back"
ok "one local command removes the isolation, and it stays removed"

id=$(isolate)
wait_for 30 "the second isolation" is "$id" "done"
order '{"host":"kvhost","action":"release"}' >/dev/null
wait_for 20 "the console release" reachable
ok "a release order ends the isolation"

# The worst case: the agent is killed and the server is gone. The kernel ends the isolation by itself.
id=$(isolate)
wait_for 30 "the third isolation" is "$id" "done"
kill -9 "$AGENT_PID" "$SERVER_PID"
isolated_without_server() { out $MGMT && ! out $OTHER; }
isolated_without_server || fail "not isolated after the agent died"
sleep 125
reachable || fail "still cut 2 minutes after the agent died"
ok "with the agent dead the isolation expires in the kernel"

nft list tables | diff - "$D/tables.before" || fail "the caller's own firewall tables changed"
ok "nothing changed outside the test namespaces"
echo PASS
