#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# Kavach — Remote deployment (SSH + rsync + optional K3s/Helm)
#
# Kavach runs as a Kubernetes workload (Helm). Default lab access is
# HTTPS NodePort :30899; with --setura-gateway it is :30943 on the gateway.
#
# Profiles (pick one):
#   default / --k3s   Sync + build + import image + Helm (expects K3s/kubeconfig)
#   --k8s             Helm on an existing kubeconfig (cluster already ready)
#   --quick           Sync + Helm only (image must already exist on the host)
#   --verify-only     curl healthz on the remote NodePort; no sync/build
#
# Opt-in:
#   --setura-gateway   Preferred Gateway API front door via Setura Gateway
#                     (GatewayClass setura). Sets KAVACH_SETURA_GATEWAY=1 and runs
#                     k8s/bootstrap/ensure-setura-gateway.sh when present, and exposes
#                     the listener on NodePort 30943 (KAVACH_SETURA_HTTPS_NODE_PORT)
#                     through its own Service kavach-setura-edge in setura-system.
#   --cilium-gateway  Sets KAVACH_GATEWAY_API=1 (Cilium GatewayClass; optional).
#                     Calls k8s/bootstrap/ensure-kavach-cilium-gateway-tls.sh when present.
#
# Usage:
#   ./scripts/deploy-remote.sh user@HOST
#   ./scripts/deploy-remote.sh user@HOST --k8s
#   ./scripts/deploy-remote.sh user@HOST --quick --verify-only
#   ./scripts/deploy-remote.sh HOST USER
#
# KAVACH_REMOTE_SUBDIR overrides where the remote checkout lives, relative to
# the target user's $HOME (default: .deployments/kavach). Use a path outside
# .deployments/ on hosts where sibling projects rsync --delete the shared parent.
#
# Auth: SSH keys / ssh-agent. Non-root users need passwordless sudo for k3s
# kubeconfig mirror and ctr image import.
# ─────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROFILE="k3s"
VERIFY_ONLY=false
CILIUM_GATEWAY=false
SETURA_GATEWAY=false
DRY_RUN=false
TARGET=""
# shellcheck disable=SC2034
TARGET_USER=""
POSITIONAL=()
SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30)

IMAGE_REF="ghcr.io/zyvorai/kavach:0.4.0"
IMAGE_REPO="ghcr.io/zyvorai/kavach"
IMAGE_TAG="0.4.0"
NODE_PORT="${KAVACH_NODE_PORT:-30899}"
SETURA_NODE_PORT="${KAVACH_SETURA_HTTPS_NODE_PORT:-30943}"

usage() {
  sed -n '2,34p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage ;;
    --k3s) PROFILE="k3s"; shift ;;
    --k8s) PROFILE="k8s"; shift ;;
    --quick) PROFILE="quick"; shift ;;
    --verify-only) VERIFY_ONLY=true; shift ;;
    --setura-gateway) SETURA_GATEWAY=true; shift ;;
    --cilium-gateway) CILIUM_GATEWAY=true; shift ;;
    --dry-run) DRY_RUN=true; shift ;;
    -*)
      echo "unknown flag: $1" >&2
      exit 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

if [[ ${#POSITIONAL[@]} -eq 1 ]]; then
  TARGET="${POSITIONAL[0]}"
elif [[ ${#POSITIONAL[@]} -eq 2 ]]; then
  # ./scripts/deploy-remote.sh HOST USER
  if [[ "${POSITIONAL[0]}" == *@* ]]; then
    TARGET="${POSITIONAL[0]}"
  elif [[ "${POSITIONAL[1]}" == *@* ]]; then
    TARGET="${POSITIONAL[1]}"
  else
    TARGET="${POSITIONAL[1]}@${POSITIONAL[0]}"
  fi
elif [[ ${#POSITIONAL[@]} -gt 2 ]]; then
  echo "usage: $0 user@host [--k3s|--k8s|--quick]   or   $0 HOST USER [...]" >&2
  exit 2
fi

if [[ -z "${TARGET}" ]]; then
  echo "usage: $0 user@host [--k3s|--k8s|--quick|--verify-only|--cilium-gateway]" >&2
  echo "   or: $0 HOST USER [...]" >&2
  exit 2
fi

if $CILIUM_GATEWAY; then
  export KAVACH_GATEWAY_API=1
fi
if $SETURA_GATEWAY; then
  export KAVACH_SETURA_GATEWAY=1
fi

# Empty: the remote script keeps the token already on the host, else generates a random one.
ADMIN_TOKEN_LOCAL="${KAVACH_ADMIN_TOKEN:-}"

ssh_host() { ssh "${SSH_OPTS[@]}" "$TARGET" "$@"; }
REMOTE_HOME="$(ssh_host 'printf %s "$HOME"')"
REMOTE_DIR="${REMOTE_HOME}/${KAVACH_REMOTE_SUBDIR:-.deployments/kavach}"

log() { printf '[kavach-deploy] %s\n' "$*"; }

if $VERIFY_ONLY; then
  log "verify-only → ${TARGET}"
  ssh_host 'bash -s' <<EOF
set -euo pipefail
export KUBECONFIG="\${KUBECONFIG:-\$HOME/.kube/kavach-k3s.yaml}"
if [[ ! -r "\${KUBECONFIG}" ]]; then
  mkdir -p "\$HOME/.kube"
  if [[ -r /etc/rancher/k3s/k3s.yaml ]]; then
    sudo cat /etc/rancher/k3s/k3s.yaml | sed "s/127.0.0.1/\$(hostname -I | awk '{print \$1}')/" > "\$HOME/.kube/kavach-k3s.yaml"
    chmod 600 "\$HOME/.kube/kavach-k3s.yaml"
    export KUBECONFIG="\$HOME/.kube/kavach-k3s.yaml"
  fi
fi
kubectl -n kavach-system get deploy,svc,pods 2>/dev/null || true
# Behind Setura the kavach Service is ClusterIP: the way in is the gateway's NodePort.
if [[ "${KAVACH_SETURA_GATEWAY:-0}" == "1" ]] || kubectl -n kavach-system get gateway kavach >/dev/null 2>&1; then
  ip="\$(hostname -I | awk '{print \$1}')"
  host="kavach.\${ip}.sslip.io"
  echo "GET https://\${host}:${SETURA_NODE_PORT}/healthz (Setura Gateway)"
  curl -skf --resolve "\${host}:${SETURA_NODE_PORT}:\${ip}" "https://\${host}:${SETURA_NODE_PORT}/healthz"
else
  curl -skf https://127.0.0.1:${NODE_PORT}/healthz
fi
echo
EOF
  exit 0
fi

log "sync → ${TARGET}:${REMOTE_DIR}"
if ! $DRY_RUN; then
  ssh_host "mkdir -p ${REMOTE_DIR}"
  rsync -az --delete \
    --exclude '.git' \
    --exclude 'bin' \
    --exclude 'data' \
    --exclude 'web/node_modules' --exclude 'web/dist' \
    --exclude 'website/node_modules' --exclude 'website/build' --exclude 'website/.docusaurus' \
    --exclude '.DS_Store' --exclude '.cursor' \
    "${ROOT}/" "${TARGET}:${REMOTE_DIR}/"
fi

GATEWAY_API_FLAG="${KAVACH_GATEWAY_API:-0}"
if $CILIUM_GATEWAY; then
  GATEWAY_API_FLAG=1
fi
SETURA_GATEWAY_FLAG="${KAVACH_SETURA_GATEWAY:-0}"
if $SETURA_GATEWAY; then
  SETURA_GATEWAY_FLAG=1
fi

remote_script=$(cat <<EOF
set -euo pipefail
cd ${REMOTE_DIR}
export PATH="/usr/local/go/bin:/usr/local/bin:\$HOME/go/bin:/usr/bin:\$PATH"
export GOTOOLCHAIN=auto
PROFILE="${PROFILE}"
GATEWAY_API="${GATEWAY_API_FLAG}"
SETURA_GATEWAY="${SETURA_GATEWAY_FLAG}"
ADMIN_TOKEN="${ADMIN_TOKEN_LOCAL}"
IMAGE_REF="${IMAGE_REF}"
IMAGE_REPO="${IMAGE_REPO}"
IMAGE_TAG="${IMAGE_TAG}"
NODE_PORT="${NODE_PORT}"
SETURA_NODE_PORT="${SETURA_NODE_PORT}"
HOST_IP_HINT="\$(hostname -I | awk '{print \$1}')"

log() { printf '[kavach-deploy] %s\n' "\$*"; }

# Builds share the host with other workloads: run them at low CPU and IO priority
# (never ionice class 3, which can starve behind busy neighbours).
LOW=""
if command -v nice >/dev/null 2>&1; then LOW="nice -n 15"; fi
if command -v ionice >/dev/null 2>&1; then LOW="\$LOW ionice -c2 -n7"; fi

mkdir -p "\$HOME/.kube"
# Prefer the user's working kubeconfig (lab installs often already have Setura Gateway here).
if [[ -r "\$HOME/.kube/config" ]]; then
  export KUBECONFIG="\$HOME/.kube/config"
elif [[ -r /etc/rancher/k3s/k3s.yaml ]]; then
  if [[ ! -r "\$HOME/.kube/kavach-k3s.yaml" ]] || [[ /etc/rancher/k3s/k3s.yaml -nt "\$HOME/.kube/kavach-k3s.yaml" ]]; then
    sudo cat /etc/rancher/k3s/k3s.yaml > "\$HOME/.kube/kavach-k3s.yaml"
    chmod 600 "\$HOME/.kube/kavach-k3s.yaml"
  fi
  export KUBECONFIG="\$HOME/.kube/kavach-k3s.yaml"
fi

if [[ "\$PROFILE" == "k3s" ]]; then
  if [[ -x scripts/lib/ensure-cilium-k3s.sh ]]; then
    bash scripts/lib/ensure-cilium-k3s.sh
  elif ! command -v k3s >/dev/null 2>&1 && [[ ! -r /etc/rancher/k3s/k3s.yaml ]]; then
    log "K3s not found — install K3s (or use --k8s with an existing kubeconfig)" >&2
    exit 1
  fi
fi

if ! command -v kubectl >/dev/null 2>&1; then
  log "kubectl required on remote host" >&2
  exit 1
fi
if ! command -v helm >/dev/null 2>&1; then
  log "helm required on remote host" >&2
  exit 1
fi

ensure_go() {
  if command -v go >/dev/null 2>&1; then
    log "using \$(go version)"
    return 0
  fi
  log "installing Go toolchain..."
  local ver="1.27.4"
  local arch
  arch="\$(uname -m)"
  case "\$arch" in
    (x86_64|amd64) arch=amd64 ;;
    (aarch64|arm64) arch=arm64 ;;
    (*) log "unsupported arch: \$arch" >&2; return 1 ;;
  esac
  local tgz="go\${ver}.linux-\${arch}.tar.gz"
  curl -fsSL "https://go.dev/dl/\${tgz}" -o "/tmp/\${tgz}"
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf "/tmp/\${tgz}"
  rm -f "/tmp/\${tgz}"
  export PATH="/usr/local/go/bin:\$PATH"
  log "installed \$(go version)"
}

resolve_cmd() {
  # Prefer cmd/kavach; fall back to cmd/zyvor-edr until rename lands.
  # Logs go to stderr so stdout stays a clean package path.
  local want="\$1"
  if [[ -d "cmd/\${want}" ]]; then
    echo "./cmd/\${want}"
    return 0
  fi
  if [[ "\$want" == "kavach" || "\$want" == "kavach-agent" ]] && [[ -d cmd/zyvor-edr ]]; then
    log "cmd/\${want} missing — falling back to ./cmd/zyvor-edr" >&2
    echo "./cmd/zyvor-edr"
    return 0
  fi
  return 1
}

build_binaries() {
  ensure_go
  mkdir -p bin
  local main_pkg agent_pkg bridge_pkg=""
  main_pkg="\$(resolve_cmd kavach)"
  if [[ -d cmd/netra-bridge ]]; then
    bridge_pkg="./cmd/netra-bridge"
  fi
  if [[ -d cmd/kavach-agent ]]; then
    agent_pkg="./cmd/kavach-agent"
  else
    agent_pkg="\$main_pkg"
    log "cmd/kavach-agent missing — agent binary will reuse controller package"
  fi

  log "GOOS=linux go build → bin/kavach (\${main_pkg})"
  CGO_ENABLED=0 GOOS=linux \$LOW go build -trimpath -ldflags='-s -w' -o bin/kavach "\${main_pkg}"
  if [[ -n "\${bridge_pkg}" ]]; then
    log "GOOS=linux go build → bin/netra-bridge"
    CGO_ENABLED=0 GOOS=linux \$LOW go build -trimpath -ldflags='-s -w' -o bin/netra-bridge "\${bridge_pkg}"
  fi
  log "GOOS=linux go build → bin/kavach-agent (\${agent_pkg})"
  CGO_ENABLED=0 GOOS=linux \$LOW go build -trimpath -ldflags='-s -w' -o bin/kavach-agent "\${agent_pkg}"
}

pick_runtime() {
  if command -v podman >/dev/null 2>&1; then
    echo podman
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    echo docker
  else
    echo ""
  fi
}

build_image() {
  local runtime
  runtime="\$(pick_runtime)"
  if [[ -z "\$runtime" ]]; then
    log "podman or working docker required to build/import image" >&2
    exit 1
  fi

  if [[ -f Dockerfile.runtime ]]; then
    log "building \${IMAGE_REF} from Dockerfile.runtime (prebuilt binaries)"
    \$LOW \$runtime build -f Dockerfile.runtime -t "\$IMAGE_REF" .
    return 0
  fi

  if [[ -f Dockerfile ]]; then
    log "building \${IMAGE_REF} from Dockerfile"
    \$LOW \$runtime build -t "\$IMAGE_REF" .
    # Retag if Dockerfile used a different name (zyvor-edr:dev etc.)
    \$runtime tag "\$IMAGE_REF" "\$IMAGE_REF" 2>/dev/null || true
    return 0
  fi

  log "no Dockerfile — building thin runtime image from bin/kavach"
  local tmp
  tmp="\$(mktemp -d)"
  cat > "\$tmp/Dockerfile" <<'DF'
FROM docker.io/library/alpine:3.24
RUN addgroup -S kavach && adduser -S -G kavach kavach
USER kavach
WORKDIR /app
COPY bin/kavach /usr/local/bin/kavach
EXPOSE 8099
ENTRYPOINT ["/usr/local/bin/kavach"]
CMD ["-mode", "server", "-listen", "0.0.0.0:8099", "-state", "/app/data/findings.jsonl", "-credentials", "/app/data/agents.json", "-tls-cert", "/run/tls/tls.crt", "-tls-key", "/run/tls/tls.key"]
DF
  mkdir -p "\$tmp/bin"
  cp bin/kavach "\$tmp/bin/kavach"
  \$LOW \$runtime build -f "\$tmp/Dockerfile" -t "\$IMAGE_REF" "\$tmp"
  rm -rf "\$tmp"
}

import_image() {
  local runtime
  runtime="\$(pick_runtime)"
  if command -v k3s >/dev/null 2>&1 || [[ -S /run/k3s/containerd/containerd.sock ]]; then
    log "importing \${IMAGE_REF} into k3s containerd"
    if [[ "\$runtime" == "podman" ]]; then
      podman save "\$IMAGE_REF" | sudo k3s ctr images import -
    else
      docker save "\$IMAGE_REF" | sudo k3s ctr images import -
    fi
  else
    log "k3s ctr not available — skipping containerd import (image left in \${runtime})"
  fi
}

if [[ "\$PROFILE" != "quick" ]]; then
  # Only Dockerfile.runtime and the no-Dockerfile fallback consume host-built binaries.
  # The plain Dockerfile compiles inside its own builder stage, so do not download or
  # install a Go toolchain on a shared host for nothing.
  if [[ -f Dockerfile.runtime || ! -f Dockerfile ]]; then
    build_binaries
  else
    log "Dockerfile builds Kavach in its own builder stage — skipping the host Go toolchain"
  fi
  build_image
  import_image
fi

mkdir -p "\$HOME/.kavach"
# No KAVACH_ADMIN_TOKEN: keep the stored token (host file, then cluster Secret), else make a random one.
if [[ -z "\$ADMIN_TOKEN" && -s "\$HOME/.kavach/admin-token" ]]; then
  ADMIN_TOKEN="\$(head -n1 "\$HOME/.kavach/admin-token")"
fi
if [[ -z "\$ADMIN_TOKEN" ]]; then
  ADMIN_TOKEN="\$(kubectl -n kavach-system get secret kavach-auth -o jsonpath='{.data.token}' 2>/dev/null | base64 -d 2>/dev/null || true)"
fi
if [[ -z "\$ADMIN_TOKEN" ]]; then
  ADMIN_TOKEN="\$(openssl rand -hex 24)"
  log "generated a random admin token"
fi
(umask 077; printf '%s\n' "\$ADMIN_TOKEN" > "\$HOME/.kavach/admin-token")
HOST_IP="\$(hostname -I | awk '{print \$1}')"
SHOST="kavach.\${HOST_IP}.sslip.io"
if [[ "\$SETURA_GATEWAY" == "1" ]]; then
  BASE_URL="https://\${SHOST}:\${SETURA_NODE_PORT}"
else
  BASE_URL="https://\${HOST_IP}:\${NODE_PORT}"
fi
cat > "\$HOME/.kavach/env" <<ENVEOF
# Written by deploy-remote.sh
KAVACH_URL=\${BASE_URL}
KAVACH_TLS_INSECURE=true
KAVACH_ADMIN_TOKEN=\${ADMIN_TOKEN}
ENVEOF
chmod 600 "\$HOME/.kavach/"* || true

if [[ ! -d helm/kavach ]]; then
  log "helm/kavach chart missing — sync incomplete or chart not yet added" >&2
  exit 1
fi

# Stable TLS cert: mint a self-signed cert once and keep it in a Secret, so a
# redeploy does not change the cert (browsers keep their exception). Delete the
# Secret to rotate. Skipped for Setura Gateway mode (it manages its own Secret).
TLS_STATIC_SECRET="kavach-tls-static"
if [[ "\$SETURA_GATEWAY" != "1" ]]; then
  kubectl create namespace kavach-system >/dev/null 2>&1 || true
  if ! kubectl -n kavach-system get secret "\$TLS_STATIC_SECRET" >/dev/null 2>&1; then
    log "creating persistent TLS secret \$TLS_STATIC_SECRET (self-signed, 10y, SAN includes \${HOST_IP})"
    tls_tmp="\$(mktemp -d)"
    openssl req -x509 -nodes -days 3650 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \\
      -keyout "\$tls_tmp/tls.key" -out "\$tls_tmp/tls.crt" \\
      -subj "/CN=kavach/O=Zyvor AI Labs" \\
      -addext "subjectAltName=DNS:kavach,DNS:kavach.kavach-system.svc,DNS:localhost,IP:127.0.0.1,IP:\${HOST_IP}"
    kubectl -n kavach-system create secret tls "\$TLS_STATIC_SECRET" \\
      --cert="\$tls_tmp/tls.crt" --key="\$tls_tmp/tls.key"
    rm -rf "\$tls_tmp"
  fi
fi

HELM_SET=(
  --set "auth.token=\${ADMIN_TOKEN}"
  --set tls.enabled=true
  --set agent.enabled=false
  --set image.repository="\${IMAGE_REPO}"
  --set image.tag="\${IMAGE_TAG}"
  --set image.pullPolicy=IfNotPresent
  # The agent stays off, but it must name the same image so that turning it on later works.
  --set agentImage.repository="\${IMAGE_REPO}"
  --set agentImage.tag="\${IMAGE_TAG}"
  --set service.port="\${NODE_PORT}"
  --set service.nodePort="\${NODE_PORT}"
)

if [[ "\$SETURA_GATEWAY" != "1" ]]; then
  HELM_SET+=(--set "tls.existingSecret=\$TLS_STATIC_SECRET" --set service.type=NodePort)
else
  # Behind Setura the pod is reached only through the Gateway: keep the Service private
  # (ClusterIP, no public NodePort) and serve the chart-minted cert the BackendTLSPolicy trusts.
  HELM_SET+=(--set service.type=ClusterIP --set service.nodePort=null --set tls.existingSecret=kavach-tls)
fi

if [[ "\$SETURA_GATEWAY" == "1" ]]; then
  log "Setura Gateway opt-in (preferred Gateway API front door; class setura)"
  if [[ -x k8s/bootstrap/ensure-setura-gateway.sh ]]; then
    bash k8s/bootstrap/ensure-setura-gateway.sh || log "ensure-setura-gateway.sh reported prerequisites missing (continuing; Helm may fail)"
  fi
  HELM_SET+=(
    --set seturaGateway.enabled=true
    --set seturaGateway.gatewayClassName=setura
    --set-string "seturaGateway.addressHint=\${HOST_IP_HINT}"
    --set-string "seturaGateway.hostname=kavach.\${HOST_IP_HINT}.sslip.io"
  )
else
  HELM_SET+=(--set seturaGateway.enabled=false)
fi

if [[ "\$GATEWAY_API" == "1" ]]; then
  log "Cilium Gateway API opt-in (KAVACH_GATEWAY_API=1) — prefer --setura-gateway"
  HELM_SET+=(--set gatewayApi.enabled=true)
  if [[ -x k8s/bootstrap/ensure-kavach-cilium-gateway-tls.sh ]]; then
    bash k8s/bootstrap/ensure-kavach-cilium-gateway-tls.sh || log "ensure-kavach-cilium-gateway-tls.sh reported prerequisites missing (continuing with NodePort)"
  else
    log "k8s/bootstrap/ensure-kavach-cilium-gateway-tls.sh not executable — skipping Gateway bootstrap"
  fi
else
  HELM_SET+=(--set gatewayApi.enabled=false)
fi

log "helm upgrade --install kavach ./helm/kavach -n kavach-system"
helm upgrade --install kavach ./helm/kavach \
  --namespace kavach-system --create-namespace \
  "\${HELM_SET[@]}" \
  --wait --timeout 300s

if [[ "\$SETURA_GATEWAY" == "1" ]]; then
  # Setura serves every Gateway through one shared Service in setura-system. Add only
  # the Kavach listener port, additively: never change the Service type or touch its
  # existing ports (other workloads rely on 80/443).
  for _ in \$(seq 1 15); do
    kubectl -n setura-system get svc setura-gateway -o jsonpath="{.spec.ports[*].port}" 2>/dev/null | grep -qw 8443 && break
    sleep 2
  done
  if ! kubectl -n setura-system get svc setura-gateway -o jsonpath="{.spec.ports[*].port}" 2>/dev/null | grep -qw 8443; then
    log "adding port 8443 to the shared setura-gateway Service (additive; existing ports untouched)"
    kubectl -n setura-system patch svc setura-gateway --type=json \\
      -p '[{"op":"add","path":"/spec/ports/-","value":{"name":"gw-8443","port":8443,"targetPort":8443,"protocol":"TCP"}}]' \\
      || log "could not add port 8443 to the setura-gateway Service (continuing)"
  fi
  # A fresh "setura gateway install" makes the shared Service ClusterIP, so nothing outside the cluster reaches it.
  # Rather than change that Service (other workloads use it), add one NodePort Service for the Kavach listener only.
  if ! kubectl -n setura-system get svc setura-gateway >/dev/null 2>&1; then
    log "Service setura-system/setura-gateway not found: Kavach is installed but has no way in" >&2
    exit 1
  fi
  have_port="\$(kubectl -n setura-system get svc setura-gateway -o jsonpath='{.spec.ports[?(@.port==8443)].nodePort}')"
  if [[ "\$have_port" == "\$SETURA_NODE_PORT" ]]; then
    log "setura-gateway already serves port 8443 on NodePort \$SETURA_NODE_PORT"
  else
    selector="\$(kubectl -n setura-system get svc setura-gateway -o jsonpath='{.spec.selector}')"
    if [[ -z "\$selector" ]]; then
      log "setura-gateway Service has no selector; expose its port 8443 yourself" >&2
      exit 1
    fi
    log "exposing the Kavach listener on NodePort \$SETURA_NODE_PORT (Service setura-system/kavach-setura-edge)"
    kubectl apply -f - <<SVCEOF
apiVersion: v1
kind: Service
metadata:
  name: kavach-setura-edge
  namespace: setura-system
  labels: {app.kubernetes.io/part-of: kavach}
spec:
  type: NodePort
  selector: \$selector
  ports:
    - {name: https, protocol: TCP, port: 8443, targetPort: 8443, nodePort: \$SETURA_NODE_PORT}
SVCEOF
  fi
fi

# Fixed tag: force restart so freshly imported content is what runs.
if kubectl -n kavach-system get deploy kavach >/dev/null 2>&1; then
  kubectl -n kavach-system rollout restart deployment/kavach
  kubectl -n kavach-system rollout status deployment/kavach --timeout=180s || true
elif kubectl -n kavach-system get deploy -l app.kubernetes.io/name=kavach -o name 2>/dev/null | head -1 | grep -q .; then
  dep="\$(kubectl -n kavach-system get deploy -l app.kubernetes.io/name=kavach -o name | head -1)"
  kubectl -n kavach-system rollout restart "\$dep"
  kubectl -n kavach-system rollout status "\$dep" --timeout=180s || true
fi

# Never print the token value (deploy logs get pasted into tickets).
log "console sign-in: user admin, password = the admin token. Value not logged; read it on this host: cat \$HOME/.kavach/admin-token"
if [[ "\$SETURA_GATEWAY" == "1" ]]; then
  log "KAVACH_URL=\${BASE_URL} (Setura Gateway, self-signed by Kavach's own CA)"
  ready=0
  for _ in \$(seq 1 15); do
    if curl -skf --resolve "\${SHOST}:\${SETURA_NODE_PORT}:\${HOST_IP}" "\${BASE_URL}/healthz"; then ready=1; break; fi
    sleep 2
  done
  if [[ "\$ready" != "1" ]]; then log "Setura healthz not ready yet — check HTTPRoute/Gateway status"; fi
  echo
else
  log "KAVACH_URL=https://\${HOST_IP}:\${NODE_PORT}"
  curl -skf "https://127.0.0.1:\${NODE_PORT}/healthz" \\
    || curl -skf "https://\${HOST_IP}:\${NODE_PORT}/healthz" \\
    || log "healthz not ready yet — retry with --verify-only"
  echo
fi
if [[ "\$SETURA_GATEWAY" == "1" ]]; then log "Kavach deployed (behind Setura Gateway)"; else log "Kavach ready (HTTPS NodePort :\${NODE_PORT})"; fi
EOF
)

if $DRY_RUN; then
  log "dry-run remote script:"
  echo "$remote_script"
  exit 0
fi

ssh_host 'bash -s' <<<"$remote_script"
if [[ "${SETURA_GATEWAY_FLAG}" == "1" ]]; then
  log "done — open the Setura KAVACH_URL printed above (NodePort ${SETURA_NODE_PORT})"
else
  log "done — open https://<host>:${NODE_PORT}"
fi
