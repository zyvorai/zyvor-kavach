// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestContainerAgentReportsNoHostInventory(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	const tok = "test-token-contained1"
	mux := http.NewServeMux()
	RegisterInventoryIngest(mux, tok)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	Live.ReplaceHost("sbom", "node-contained", []map[string]any{
		{"component": "musl", "source": "agent"},
		{"component": "openssl", "source": "sbom-upload"},
	})
	t.Cleanup(func() { Live.ReplaceHost("sbom", "node-contained", nil) })

	RunHostCollectors(context.Background(), srv.URL, tok, "node-contained", srv.Client()) // returns once withdrawn

	var left []any
	for _, d := range hostInventoryDomains {
		for _, r := range Live.List(d) {
			if r["host"] == "node-contained" {
				left = append(left, r["component"])
			}
		}
	}
	if len(left) != 1 || left[0] != "openssl" {
		t.Fatalf("rows left for the node: %v, want only the uploaded one", left)
	}
}
