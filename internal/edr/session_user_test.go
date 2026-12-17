// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// consoleHarness runs the real API with the shared token and two console users, and signs people in the way the
// console does: POST /v1/session, keeping the cookie it sets.
type consoleHarness struct {
	t      *testing.T
	srv    *httptest.Server
	master string
}

func newConsoleHarness(t *testing.T) *consoleHarness {
	t.Helper()
	s, err := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 50)
	if err != nil {
		t.Fatal(err)
	}
	savedU, savedT := globalUsers, globalTokens
	t.Cleanup(func() { globalUsers, globalTokens = savedU, savedT })
	h := &consoleHarness{t: t, master: "0123456789abcdef"}
	h.srv = httptest.NewServer(API(h.master, s))
	t.Cleanup(h.srv.Close)
	for _, u := range []string{
		`{"username":"ana","password":"analyst pass 1","role":"analyst"}`,
		`{"username":"vic","password":"viewer pass 1","role":"viewer"}`,
		`{"username":"ana.k@example.com","password":"dotted pass 1","role":"analyst"}`,
	} {
		if r, b := send(t, "POST", h.srv.URL+"/v1/users", h.master, u); r.StatusCode != 200 {
			t.Fatalf("creating a user: %d %s", r.StatusCode, b)
		}
	}
	return h
}

// login returns the status and the session cookie value (empty when refused).
func (h *consoleHarness) login(body string) (int, string) {
	h.t.Helper()
	resp, err := http.Post(h.srv.URL+"/v1/session", "application/json", strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	for _, c := range resp.Cookies() {
		if c.Name == "zyvor_session" && c.Value != "" {
			return resp.StatusCode, c.Value
		}
	}
	return resp.StatusCode, ""
}

func (h *consoleHarness) as(cookie, method, path, body string) int {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		req.Header.Set("Cookie", "zyvor_session="+cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestConsoleUserSignsInWithTheirOwnPassword(t *testing.T) {
	h := newConsoleHarness(t)
	defer func() {
		// Sign-in attempts are throttled per address whatever they are made with: past the burst, even the right
		// password is turned away until the bucket refills.
		// (Quick requests, so the bucket cannot refill between them even when password hashing is slow.)
		for i := 0; i < 15; i++ {
			h.login(`{"token":"wrong"}`)
		}
		if code, _ := h.login(`{"username":"ana","password":"analyst pass 1"}`); code != 429 {
			t.Errorf("after a burst of attempts the right password got %d, want 429", code)
		}
	}()
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"analyst", `{"username":"ana","password":"analyst pass 1"}`, 200},
		{"user name in other case", `{"username":"ANA","password":"analyst pass 1"}`, 200},
		{"user name with dots and an at sign", `{"username":"ana.k@example.com","password":"dotted pass 1"}`, 200},
		{"wrong password", `{"username":"ana","password":"nope"}`, 401},
		{"unknown user", `{"username":"nobody","password":"analyst pass 1"}`, 401},
		{"empty password", `{"username":"ana","password":""}`, 401},
		{"the shared token as a user's password", `{"username":"ana","password":"` + h.master + `"}`, 401},
		{"the shared token with a user name is not tried as a token", `{"username":"ana","token":"` + h.master + `"}`, 401},
		{"shared token alone (the way it has always worked)", `{"token":"` + h.master + `"}`, 200},
		{"a wrong shared token", `{"token":"wrong"}`, 401},
	} {
		code, cookie := h.login(c.body)
		if code != c.want {
			t.Errorf("%s: %d, want %d", c.name, code, c.want)
		}
		if (c.want == 200) != (cookie != "") {
			t.Errorf("%s: cookie %q for status %d", c.name, cookie, code)
		}
	}
}

// The cookie cannot be edited into something with more access, and nothing in it names a role to edit.
func TestConsoleUserSessionCannotBeForged(t *testing.T) {
	h := newConsoleHarness(t)
	_, vic := h.login(`{"username":"vic","password":"viewer pass 1"}`)
	_, ana := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	if strings.Contains(strings.ToLower(vic), "viewer") || strings.Contains(strings.ToLower(vic), "analyst") {
		t.Fatalf("the cookie carries a role: %q", vic)
	}
	vp, ap := strings.Split(vic, "."), strings.Split(ana, ".")
	if len(vp) != 4 || len(ap) != 4 {
		t.Fatalf("cookie shape: %q %q", vic, ana)
	}
	ts := strconvI(time.Now().Unix())
	for name, forged := range map[string]string{
		"viewer's cookie with the analyst's name":            vp[0] + "." + ap[1] + "." + vp[2] + "." + vp[3],
		"viewer's cookie with the analyst's sign-in id":      vp[0] + "." + vp[1] + "." + ap[2] + "." + vp[3],
		"viewer's cookie with a signature from the analyst":  vp[0] + "." + vp[1] + "." + vp[2] + "." + ap[3],
		"viewer's cookie with the signature cut":             vp[0] + "." + vp[1] + "." + vp[2] + ".",
		"the old three-part form":                            vp[0] + "." + vp[1] + "." + vp[3],
		"a role added by hand":                               vp[0] + "." + vp[1] + ".analyst." + vp[2] + "." + vp[3],
		"a name that is not hex":                             vp[0] + ".vic." + vp[2] + "." + vp[3],
		"an old timestamp":                                   "1000." + vp[1] + "." + vp[2] + "." + vp[3],
		"correctly signed, but no such sign-in was recorded": sessionCookieValue(h.master, ts, "vic", strings.Repeat("ab", 16)),
		"correctly signed, for a user that does not exist":   sessionCookieValue(h.master, ts, "ghost", vp[2]),
	} {
		if c := h.as(forged, "GET", "/v1/summary", ""); c != 401 {
			t.Errorf("%s: GET /v1/summary %d, want 401", name, c)
		}
	}
	if c := h.as(vic, "GET", "/v1/summary", ""); c != 200 {
		t.Fatalf("the real viewer cookie: %d", c)
	}
}

// A viewer user reads and queries but cannot change anything, and cannot create a token that could.
func TestViewerUserSessionIsReadOnlyEverywhere(t *testing.T) {
	h := newConsoleHarness(t)
	_, vic := h.login(`{"username":"vic","password":"viewer pass 1"}`)
	_, ana := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	_, dotted := h.login(`{"username":"ana.k@example.com","password":"dotted pass 1"}`)

	if h.as(vic, "GET", "/v1/summary", "") != 200 || h.as(vic, "GET", "/v1/findings", "") != 200 {
		t.Fatal("a viewer user cannot read")
	}
	if c := h.as(vic, "POST", "/v1/hunt/query", `{"query":"process"}`); c == 401 || c == 403 {
		t.Fatalf("a viewer user should be able to run a hunt query: %d", c)
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/v1/tokens", `{"user":"vic","role":"analyst"}`}, // would mint a token with more access
		{"POST", "/v1/alerts/rules", `{"url":"https://example.com/x"}`},
		{"POST", "/v1/notes", `{}`},
		{"DELETE", "/v1/ioc?id=x", ""},
		{"POST", "/v1/hunts/schedules", `{}`},
		{"POST", "/v1/ml/reset", `{}`},
		{"POST", "/v1/users", `{"username":"eve","password":"x","role":"viewer"}`},
	} {
		if code := h.as(vic, c.method, c.path, c.body); code != 403 {
			t.Errorf("viewer user %s %s: %d, want 403", c.method, c.path, code)
		}
	}
	// Anything not on the read-only list is refused, whatever route it is: the same scan as for tokens.
	refused := 0
	for norm := range registeredRoutes(t) {
		method, path := routePath(norm)
		if method == "GET" || viewerMayCall(method, path) {
			continue
		}
		if code := h.as(vic, method, path, ""); code != 403 {
			t.Errorf("viewer user %s %s: %d, want 403", method, path, code)
		}
		refused++
	}
	if refused < 80 {
		t.Fatalf("refused only %d routes: the route scan found too few to be a real audit", refused)
	}
	// The analysts reach the handler (which may then want the shared token), so the guard is not just closing everything.
	for name, ck := range map[string]string{"analyst": ana, "analyst with a dotted name": dotted} {
		if code := h.as(ck, "POST", "/v1/tokens", `{"user":"x","role":"viewer"}`); code != 200 && code != 201 {
			t.Errorf("%s creating a token: %d, want it allowed", name, code)
		}
	}
}

// The role is read from the user store on every request, so a change or a removal is not waiting for the hour.
func TestRoleChangeAndRemovalTakeEffectOnTheOpenSession(t *testing.T) {
	h := newConsoleHarness(t)
	_, ana := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	write := func() int { return h.as(ana, "POST", "/v1/tokens", `{"user":"x","role":"viewer"}`) }
	if c := write(); c != 200 && c != 201 {
		t.Fatalf("the analyst could not write before the change: %d", c)
	}
	if err := globalUsers.Add("ana", "analyst pass 1", "viewer"); err != nil {
		t.Fatal(err)
	}
	if c := write(); c != 403 {
		t.Fatalf("after ana was made a viewer, the open session wrote: %d", c)
	}
	// A role this version does not know is read-only, not trusted.
	if err := globalUsers.Add("ana", "analyst pass 1", "superuser"); err != nil {
		t.Fatal(err)
	}
	if c := write(); c != 403 {
		t.Fatalf("an unknown role wrote: %d", c)
	}
	globalUsers.mu.Lock()
	delete(globalUsers.users, "ana")
	globalUsers.mu.Unlock()
	if c := h.as(ana, "GET", "/v1/summary", ""); c != 401 {
		t.Fatalf("after ana was removed, the open session read: %d", c)
	}
}

// A shared-token session is what it always was: it may write, and it is not a console user.
func TestSharedTokenSessionIsUnchanged(t *testing.T) {
	h := newConsoleHarness(t)
	code, ck := h.login(`{"token":"` + h.master + `"}`)
	if code != 200 || len(strings.Split(ck, ".")) != 2 {
		t.Fatalf("shared-token session: %d %q", code, ck)
	}
	if c := h.as(ck, "POST", "/v1/tokens", `{"user":"x","role":"viewer"}`); c != 200 && c != 201 {
		t.Fatalf("a shared-token session could not write: %d", c)
	}
	if c := h.as(ck, "GET", "/v1/users", ""); c != 403 {
		t.Fatalf("a shared-token session listed console users: %d, want 403", c)
	}
	// An old cookie from before the user form existed is still honoured.
	ts := time.Now().Unix()
	old := strconvI(ts) + "." + sessionSignature(h.master, strconvI(ts))
	if c := h.as(old, "GET", "/v1/summary", ""); c != 200 {
		t.Fatalf("a cookie in the old form: %d", c)
	}
}

// Header-supplied roles never raise a console user, even with enforcement on.
func TestCallerSuppliedRoleHeaderDoesNotRaiseAConsoleUser(t *testing.T) {
	t.Setenv("KAVACH_RBAC", "1")
	h := newConsoleHarness(t)
	_, vic := h.login(`{"username":"vic","password":"viewer pass 1"}`)
	req, _ := http.NewRequest("GET", "/v1/summary", nil)
	req.Header.Set("Cookie", "zyvor_session="+vic)
	req.Header.Set("X-Kavach-Role", "admin")
	if got := requestRole(req, h.master); got != "viewer" {
		t.Fatalf("a viewer's session with X-Kavach-Role: admin is %q, want viewer", got)
	}
	_, ana := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	req.Header.Set("Cookie", "zyvor_session="+ana)
	req.Header.Set("X-Kavach-Role", "viewer")
	if got := requestRole(req, h.master); got != "analyst" {
		t.Fatalf("an analyst's session is %q, want analyst", got)
	}
}

func TestConsoleUserCreationRejectsBadNamesAndRoles(t *testing.T) {
	h := newConsoleHarness(t)
	for _, c := range []struct {
		body string
		want int
	}{
		{`{"username":"ok.name","password":"x","role":"analyst"}`, 200},
		{`{"username":"fine2","password":"x"}`, 200},
		{`{"username":"eve","password":"x","role":"admin"}`, 400},
		{`{"username":"eve","password":"x","role":"Analyst "}`, 400},
		{`{"username":"has space","password":"x"}`, 400},
		{`{"username":"new\nline","password":"x"}`, 400},
		{`{"username":"` + strings.Repeat("a", 65) + `","password":"x"}`, 400},
		{`{"username":"","password":"x"}`, 400},
	} {
		if r, b := send(t, "POST", h.srv.URL+"/v1/users", h.master, c.body); r.StatusCode != c.want {
			t.Errorf("%s: %d %s, want %d", c.body, r.StatusCode, b, c.want)
		}
	}
}

// The journal names the console user, not "session".
func TestActorIsTheConsoleUserForTheirSession(t *testing.T) {
	h := newConsoleHarness(t)
	_, ana := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	var got string
	handler := identifySession(h.master, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = actorOf(r, false)
	}))
	req := httptest.NewRequest("POST", "/x", nil)
	req.Header.Set("Cookie", "zyvor_session="+ana)
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if got != "user:ana" {
		t.Fatalf("actor %q, want user:ana", got)
	}
	got = ""
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/x", nil))
	if got != "session" {
		t.Fatalf("actor with no session %q, want the old label", got)
	}
}
