// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// kavach-mcp sends KAVACH_MCP_ACTOR as X-Kavach-Actor. The journal shows it next to who authenticated, never in
// place of them, and a value that is not a plain label is ignored.
func TestActorLabelIsRecordedNextToTheAuthenticatedIdentity(t *testing.T) {
	store, err := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterCaseManagement(mux, "tok", store, RegisterAnalystWorkspace(mux, "tok", store))
	do := func(method, path, body, actor string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok")
		if actor != "" {
			r.Header.Set("X-Kavach-Actor", actor)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, c := range []struct{ actor, title string }{
		{"claude-desktop", "A"}, {"bad actor\"<x>", "B"}, {"", "C"}, {strings.Repeat("a", 65), "D"},
	} {
		if w := do("POST", "/v1/cases", `{"title":"`+c.title+`","severity":"low"}`, c.actor); w.Code != 200 && w.Code != 201 {
			t.Fatalf("%s: %d %s", c.title, w.Code, w.Body)
		}
	}
	j := do("GET", "/v1/journal", "", "").Body.String()
	if !strings.Contains(j, "admin via claude-desktop") {
		t.Fatalf("label not recorded next to the identity: %s", j)
	}
	if strings.Contains(j, "bad actor") || strings.Contains(j, strings.Repeat("a", 65)) || strings.Contains(j, "<x>") {
		t.Fatalf("a bad label was recorded: %s", j)
	}
	if n := strings.Count(j, "via "); n != 1 {
		t.Fatalf("%d labelled entries, want 1: %s", n, j)
	}
}

func TestWithViaAndActorOf(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if got := actorOf(r, true); got != "admin-token" {
		t.Fatalf("no label: %q", got)
	}
	r.Header.Set("X-Kavach-Actor", "kavach-mcp")
	if got := actorOf(r, true); got != "admin-token via kavach-mcp" {
		t.Fatalf("label: %q", got)
	}
	if got := actorOf(r, false); got != "session via kavach-mcp" {
		t.Fatalf("session: %q", got)
	}
}
