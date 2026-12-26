// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func tokenServer(t *testing.T) (srv *httptest.Server, master string, store *UserTokenStore) {
	t.Helper()
	s, err := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 50)
	if err != nil {
		t.Fatal(err)
	}
	master = "0123456789abcdef"
	mux := http.NewServeMux()
	d := NewDispatcher(s)
	registerAlertRoutes(mux, master, d) // GET needs auth; POST needs admin or a session
	RegisterUserTokens(mux, master, s)
	saved := globalTokens
	t.Cleanup(func() { globalTokens = saved })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, master, globalTokens
}

func mint(t *testing.T, srv *httptest.Server, master string, body string) (code int, token string, id string) {
	t.Helper()
	r, b := send(t, "POST", srv.URL+"/v1/tokens", master, body)
	var out struct {
		Token  string    `json:"token"`
		Record UserToken `json:"record"`
	}
	_ = json.Unmarshal([]byte(b), &out)
	return r.StatusCode, out.Token, out.Record.ID
}

func TestUserTokenCreateListRevokeAndSecrecy(t *testing.T) {
	srv, master, store := tokenServer(t)
	code, tok, id := mint(t, srv, master, `{"user":"ana","role":"analyst","label":"laptop"}`)
	if code != 201 || !strings.HasPrefix(tok, "kvt_") || id == "" {
		t.Fatalf("create: %d %q %q", code, tok, id)
	}
	// The secret is what follows kvt_<id>_. It is base64url and may itself hold "_", so it is not "what follows
	// the last one": that could be a letter or two, which the list is bound to contain.
	secret := strings.TrimPrefix(tok, "kvt_"+id+"_")
	if len(secret) < 20 {
		t.Fatalf("secret %q", secret)
	}
	if _, list := send(t, "GET", srv.URL+"/v1/tokens", master, ""); strings.Contains(list, secret) || strings.Contains(list, `"hash"`) || !strings.Contains(list, `"ana"`) {
		t.Fatalf("list leaks or is empty: %s", list)
	}
	b, _ := os.ReadFile(store.path)
	if strings.Contains(string(b), secret) {
		t.Fatal("the token secret is on disk; only its hash may be")
	}
	if r, _ := send(t, "GET", srv.URL+"/v1/alerts/rules", tok, ""); r.StatusCode != 200 {
		t.Fatalf("a valid user token was refused: %d", r.StatusCode)
	}
	if r, _ := send(t, "DELETE", srv.URL+"/v1/tokens?id="+id, master, ""); r.StatusCode != 204 {
		t.Fatalf("revoke: %d", r.StatusCode)
	}
	if r, _ := send(t, "GET", srv.URL+"/v1/alerts/rules", tok, ""); r.StatusCode != 401 {
		t.Fatalf("a revoked token still works: %d", r.StatusCode)
	}
	if r, _ := send(t, "DELETE", srv.URL+"/v1/tokens?id="+id, master, ""); r.StatusCode != 404 {
		t.Fatalf("revoking twice: %d", r.StatusCode)
	}
}

func TestOnlyTheMasterTokenManagesTokens(t *testing.T) {
	srv, master, _ := tokenServer(t)
	_, analyst, _ := mint(t, srv, master, `{"user":"ana","role":"analyst"}`)
	for _, who := range []string{"", analyst, "wrong"} {
		if r, _ := send(t, "POST", srv.URL+"/v1/tokens", who, `{"user":"eve"}`); r.StatusCode != 401 {
			t.Errorf("POST /v1/tokens as %q: %d, want 401", who, r.StatusCode)
		}
		if r, _ := send(t, "GET", srv.URL+"/v1/tokens", who, ""); r.StatusCode != 401 {
			t.Errorf("GET /v1/tokens as %q: %d, want 401", who, r.StatusCode)
		}
		if r, _ := send(t, "DELETE", srv.URL+"/v1/tokens?id=x", who, ""); r.StatusCode != 401 {
			t.Errorf("DELETE /v1/tokens as %q: %d, want 401", who, r.StatusCode)
		}
	}
}

func TestAConsoleSessionCanManageTokensButAUserTokenCannot(t *testing.T) {
	srv, master, _ := tokenServer(t)
	ts := time.Now().Unix()
	cookie := "zyvor_session=" + strconvI(ts) + "." + sessionSignature(master, strconvI(ts))
	do := func(method, path, body string) int {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Cookie", cookie)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := do("POST", "/v1/tokens", `{"user":"ana"}`); c != 201 {
		t.Fatalf("a console session creating a token: %d", c)
	}
	if c := do("GET", "/v1/tokens", ""); c != 200 {
		t.Fatalf("a console session listing tokens: %d", c)
	}
	_, analyst, _ := mint(t, srv, master, `{"user":"bob"}`)
	if r, _ := send(t, "POST", srv.URL+"/v1/tokens", analyst, `{"user":"eve"}`); r.StatusCode != 401 {
		t.Fatalf("a user token creating a token: %d", r.StatusCode)
	}
	forged := "zyvor_session=" + strconvI(ts) + ".AAAA"
	req, _ := http.NewRequest("GET", srv.URL+"/v1/tokens", nil)
	req.Header.Set("Cookie", forged)
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("a forged session: %d", resp.StatusCode)
	}
}

func strconvI(n int64) string { return strconv.FormatInt(n, 10) }

func TestTokenRolesViewerCannotWriteAnalystCan(t *testing.T) {
	srv, master, _ := tokenServer(t)
	_, viewer, _ := mint(t, srv, master, `{"user":"vic","role":"viewer"}`)
	_, analyst, _ := mint(t, srv, master, `{"user":"ana","role":"analyst"}`)
	rule := `{"url":"https://example.com/x"}`
	if r, _ := send(t, "GET", srv.URL+"/v1/alerts/rules", viewer, ""); r.StatusCode != 200 {
		t.Fatalf("viewer read: %d", r.StatusCode)
	}
	if r, b := send(t, "POST", srv.URL+"/v1/alerts/rules", viewer, rule); r.StatusCode != 403 {
		t.Fatalf("viewer write: %d %s", r.StatusCode, b)
	}
	if r, b := send(t, "POST", srv.URL+"/v1/alerts/rules", analyst, rule); r.StatusCode != 201 {
		t.Fatalf("analyst write: %d %s", r.StatusCode, b)
	}
	if r, _ := send(t, "POST", srv.URL+"/v1/tokens", "", `{}`); r.StatusCode != 401 {
		t.Fatal("anonymous")
	}
}

func TestTokenValidationAndLimits(t *testing.T) {
	srv, master, _ := tokenServer(t)
	for _, bad := range []string{
		`{"user":""}`, `{"user":"a b"}`, `{"user":"../x"}`, `{"user":"` + strings.Repeat("a", 65) + `"}`,
		`{"user":"ana","role":"admin"}`, `{"user":"ana","role":"root"}`, `{"user":"ana","expires_in_days":-1}`,
		`{"user":"ana","expires_in_days":366}`, `{"user":"ana","label":"` + strings.Repeat("x", 129) + `"}`, `not json`,
	} {
		if code, _, _ := mint(t, srv, master, bad); code != 400 {
			t.Errorf("accepted %s: %d", bad, code)
		}
	}
	if code, _, _ := mint(t, srv, master, `{"user":"ana.b@example.com"}`); code != 201 {
		t.Errorf("a normal address-like user was refused: %d", code)
	}
}

func TestUserTokenExpiryTamperAndMalformed(t *testing.T) {
	ts, _ := NewUserTokenStore("")
	now := time.Now()
	ts.now = func() time.Time { return now }
	tok, rec, err := ts.Create("ana", "analyst", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := ts.Authenticate(tok); !ok || p.User != "ana" || p.Role != "analyst" || p.ID != rec.ID {
		t.Fatalf("valid token: %+v %v", p, ok)
	}
	for name, bad := range map[string]string{
		"empty": "", "no prefix": strings.TrimPrefix(tok, "kvt_"), "tampered secret": tok[:len(tok)-1] + flipped(tok[len(tok)-1]),
		"other id": "kvt_000000000000_" + strings.TrimPrefix(tok, "kvt_"+rec.ID+"_"), "short": "kvt_x", "huge": "kvt_" + strings.Repeat("a", 5000),
	} {
		if _, ok := ts.Authenticate(bad); ok {
			t.Errorf("%s accepted", name)
		}
	}
	ts.now = func() time.Time { return now.Add(25 * time.Hour) }
	if _, ok := ts.Authenticate(tok); ok {
		t.Fatal("an expired token was accepted")
	}
}

func TestTokenRoleCannotBeRaisedByAHeaderAndActorIsTheUser(t *testing.T) {
	srv, master, _ := tokenServer(t)
	_, viewer, _ := mint(t, srv, master, `{"user":"vic","role":"viewer"}`)
	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set("Authorization", "Bearer "+viewer)
	req.Header.Set("X-Kavach-Role", "admin")
	if got := requestRole(req, master); got != "viewer" {
		t.Fatalf("role %q, a header must not raise a token's role", got)
	}
	if got := actorOf(req, false); got != "user:vic" {
		t.Fatalf("actor %q", got)
	}
	m := httptest.NewRequest("GET", "/x", nil)
	m.Header.Set("Authorization", "Bearer "+master)
	if got := actorOf(m, true); got != "admin-token" {
		t.Fatalf("master actor %q", got)
	}
	r, b := send(t, "GET", srv.URL+"/v1/whoami", viewer, "")
	if r.StatusCode != 200 || !strings.Contains(b, `"user-token"`) || !strings.Contains(b, `"vic"`) {
		t.Fatalf("whoami: %d %s", r.StatusCode, b)
	}
	if _, b := send(t, "GET", srv.URL+"/v1/whoami", master, ""); !strings.Contains(b, "master-token") {
		t.Fatalf("whoami master: %s", b)
	}
}

func TestUserTokensSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	a, _ := NewUserTokenStore(path)
	tok, _, err := a.Create("ana", "analyst", "", 30)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewUserTokenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Authenticate(tok); !ok {
		t.Fatal("token does not work after a reload")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

// flipped returns a character different from c, so a tampered token always differs from the real one.
func flipped(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}
