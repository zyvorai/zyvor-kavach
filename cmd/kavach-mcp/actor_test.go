// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientSendsTheActorLabel(t *testing.T) {
	var got string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Kavach-Actor")
		_, _ = w.Write([]byte("{}"))
	}))
	defer ts.Close()
	t.Setenv("KAVACH_URL", ts.URL)
	t.Setenv("KAVACH_TOKEN", "tok")
	t.Setenv("KAVACH_MCP_ACTOR", "claude-desktop")
	c := newClient()
	if _, _, err := c.do(context.Background(), "GET", "/v1/summary", nil, nil); err != nil {
		t.Fatal(err)
	}
	if got != "claude-desktop" {
		t.Fatalf("header %q", got)
	}
}
