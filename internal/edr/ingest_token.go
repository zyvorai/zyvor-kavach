// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"net/http"
	"os"
	"slices"
	"strings"
)

// The ingest token is the credential to give agents (the chart's DaemonSet does). It can enroll a host for itself and
// send what agents send, and nothing else: it cannot read the server's data, sign in to the console or administer
// anything. ingestGuard refuses it everywhere outside ingestRoute; the handlers on those routes accept it through
// isIngestRequest.

// IngestTokenEnv names the server's ingest-only token. Unset means there is none.
const IngestTokenEnv = "KAVACH_INGEST_TOKEN"

type ingestKey struct{}

// ingestRoute is what the agent calls. Heartbeats and response orders are not listed: they take the host's own
// credential.
func ingestRoute(method, path string) bool {
	if method == http.MethodGet {
		return path == "/v1/selftest/agent"
	}
	if method != http.MethodPost {
		return false
	}
	switch path {
	case "/v1/agents/enroll", "/v1/events", "/v1/file-events", "/v1/network-events", "/v1/inventory", "/v1/ai-posture", "/v1/selftest/agent/claim", "/v1/selftest/agent/report":
		return true
	}
	// The batch and telemetry types: one segment below /v1/events/.
	rest, ok := strings.CutPrefix(path, "/v1/events/")
	return ok && (rest == "batch" || slices.Contains(TelemetryTypes, rest))
}

func isIngestRequest(r *http.Request) bool {
	v, _ := r.Context().Value(ingestKey{}).(bool)
	return v
}

// ingestGuard recognises the ingest token. An admin token that was also configured as the ingest token stays the
// admin token.
func ingestGuard(admin string, next http.Handler) http.Handler {
	ingest := os.Getenv(IngestTokenEnv)
	if len(ingest) < 8 || ingest == admin {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !secureEqual(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ingest) {
			next.ServeHTTP(w, r)
			return
		}
		markAuthenticated(r)
		if !ingestRoute(r.Method, r.URL.Path) {
			http.Error(w, "forbidden: the ingest token only sends agent data", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ingestKey{}, true)))
	})
}
