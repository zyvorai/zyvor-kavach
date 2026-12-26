# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags='-s -w' -o /kavach ./cmd/kavach

FROM alpine:3.24
RUN addgroup -S kavach && adduser -S -G kavach kavach \
 && mkdir -p /app/data && chown -R kavach:kavach /app
USER kavach
WORKDIR /app
COPY --from=builder /kavach /usr/local/bin/kavach
EXPOSE 8099
ENTRYPOINT ["/usr/local/bin/kavach"]
CMD ["-mode", "server", "-listen", "0.0.0.0:8099", "-state", "/app/data/findings.jsonl", "-credentials", "/app/data/agents.json", "-tls-cert", "/run/tls/tls.crt", "-tls-key", "/run/tls/tls.key"]
