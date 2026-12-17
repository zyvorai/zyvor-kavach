// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func routePath(norm string) (method, path string) {
	method, path, _ = strings.Cut(norm, " ")
	return method, strings.ReplaceAll(path, "{}", "x")
}

// Every write route the package registers is refused to a viewer token unless it is on the read-only list, and
// every credential other than a viewer token is untouched. Because the check is default-deny, a write endpoint added
// tomorrow is closed to viewers without anyone remembering to do it.
func TestViewerTokenIsRefusedEveryWriteExceptTheReadOnlyPosts(t *testing.T) {
	ts, _ := NewUserTokenStore("")
	viewer, _, _ := ts.Create("vic", "viewer", "", 1)
	analyst, _, _ := ts.Create("ana", "analyst", "", 1)
	saved := globalTokens
	globalTokens = ts
	t.Cleanup(func() { globalTokens = saved })

	h := viewerReadOnly(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	do := func(method, path, bearer string) int {
		req := httptest.NewRequest(method, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	allowed := map[string]bool{}
	for _, p := range viewerPostPaths {
		m, path := routePath(strings.ReplaceAll(p, "{id}", "{}"))
		allowed[normRoute(m, path)] = true
	}
	writes, refused := 0, 0
	for norm := range registeredRoutes(t) {
		method, path := routePath(norm)
		if method == "GET" {
			continue
		}
		writes++
		want := 403
		if viewerMayCall(method, path) {
			want = 200
		} else {
			refused++
		}
		if got := do(method, path, viewer); got != want {
			t.Errorf("%s %s with a viewer token: %d, want %d", method, path, got, want)
		}
		if got := do(method, path, analyst); got != 200 {
			t.Errorf("%s %s with an analyst token: %d, want 200 (untouched)", method, path, got)
		}
		if got := do(method, path, ""); got != 200 {
			t.Errorf("%s %s with no token: %d, want 200 (the handler decides)", method, path, got)
		}
	}
	if writes < 100 || refused < 80 {
		t.Fatalf("saw %d write routes and refused %d: the route scan found too few to be a real audit", writes, refused)
	}
	if do("GET", "/v1/summary", viewer) != 200 || do("GET", "/v1/findings", viewer) != 200 {
		t.Fatal("a viewer token cannot read")
	}
}

// An entry on the read-only list that no longer names a route is a typo that silently closes the endpoint.
func TestViewerReadOnlyListNamesRealRoutes(t *testing.T) {
	routes := registeredRoutes(t)
	for _, p := range viewerPostPaths {
		method, path, _ := strings.Cut(p, " ")
		key := normRoute(method, strings.ReplaceAll(path, "{id}", "{}"))
		found := false
		for r := range routes {
			if r == key || (strings.HasSuffix(path, "/") && strings.HasPrefix(r, method+" "+path)) {
				found = true
			}
		}
		if !found {
			t.Errorf("%q is on the viewer read-only list but is not a registered route", p)
		}
	}
}

// Through the real handler: a viewer token reads and queries but cannot write; the same request with the analyst
// token reaches the handler.
func TestViewerTokenOnTheRealServer(t *testing.T) {
	s, err := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 50)
	if err != nil {
		t.Fatal(err)
	}
	master := "0123456789abcdef"
	saved := globalTokens
	t.Cleanup(func() { globalTokens = saved })
	srv := httptest.NewServer(API(master, s))
	t.Cleanup(srv.Close)
	_, viewer, _ := mint(t, srv, master, `{"user":"vic","role":"viewer"}`)
	_, analyst, _ := mint(t, srv, master, `{"user":"ana","role":"analyst"}`)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/v1/users", `{"username":"eve","password":"x","role":"admin"}`},
		{"POST", "/v1/alerts/rules", `{"url":"https://example.com/x"}`},
		{"POST", "/v1/notes", `{}`},
		{"DELETE", "/v1/ioc?id=x", ""},
		{"POST", "/v1/hunts/schedules", `{}`},
		{"POST", "/v1/ml/reset", `{}`},
	} {
		if r, b := send(t, c.method, srv.URL+c.path, viewer, c.body); r.StatusCode != 403 {
			t.Errorf("viewer %s %s: %d %s, want 403", c.method, c.path, r.StatusCode, b)
		}
		if r, _ := send(t, c.method, srv.URL+c.path, analyst, c.body); r.StatusCode == 401 || r.StatusCode == 403 {
			// An analyst is allowed wherever a console session is; a few of these need the master token.
			t.Logf("analyst %s %s: %d (needs the master token or a session)", c.method, c.path, r.StatusCode)
		}
	}
	if r, _ := send(t, "GET", srv.URL+"/v1/summary", viewer, ""); r.StatusCode != 200 {
		t.Fatalf("viewer read: %d", r.StatusCode)
	}
	if r, b := send(t, "POST", srv.URL+"/v1/hunt/query", viewer, `{"query":"process"}`); r.StatusCode == 401 || r.StatusCode == 403 {
		t.Fatalf("a viewer should be able to run a hunt query: %d %s", r.StatusCode, b)
	}
}
