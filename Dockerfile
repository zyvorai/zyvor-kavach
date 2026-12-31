# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
# The eBPF objects are bytecode: clang on the build machine compiles them for the target architecture.
FROM --platform=$BUILDPLATFORM docker.io/library/alpine:3.24 AS bpf
ARG TARGETARCH
RUN apk add --no-cache bash clang libbpf-dev linux-headers
WORKDIR /src
COPY bpf ./bpf
COPY scripts/build-bpf.sh ./scripts/
RUN KAVACH_BPF_ARCH=${TARGETARCH:-$(uname -m)} KAVACH_BPF_OBJ=/out ./scripts/build-bpf.sh

FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -tags kavachbpf -trimpath -ldflags='-s -w' -o /kavach ./cmd/kavach
# Copy it out onto hosts whose AI coding agent reports tool calls (docs/agent-tool-events.md).
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags='-s -w' -o /kavach-hook ./cmd/kavach-hook

FROM docker.io/library/alpine:3.24
# bash is what the agent's opt-in self-test probe runs (-selftest); busybox sh does not count as a shell to the rule.
RUN apk add --no-cache bash
RUN addgroup -S kavach && adduser -S -G kavach kavach \
 && mkdir -p /app/data && chown -R kavach:kavach /app
USER kavach
WORKDIR /app
COPY --from=builder /kavach /usr/local/bin/kavach
COPY --from=builder /kavach-hook /usr/local/bin/kavach-hook
# Not in a default search directory: nothing loads them unless KAVACH_BPF_OBJ names this one and the agent is started
# with -ebpf-exits or -ebpf-sensors.
COPY --from=bpf /out/*.o /usr/local/share/kavach/bpf/
EXPOSE 8099
ENTRYPOINT ["/usr/local/bin/kavach"]
CMD ["-mode", "server", "-listen", "0.0.0.0:8099", "-state", "/app/data/findings.jsonl", "-credentials", "/app/data/agents.json", "-tls-cert", "/run/tls/tls.crt", "-tls-key", "/run/tls/tls.key"]
