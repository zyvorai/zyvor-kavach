// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (h *consoleHarness) call(cookie, bearer, method, path, body string) (int, string, []*http.Cookie) {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		req.Header.Set("Cookie", "zyvor_session="+cookie)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Cookies()
}

type sessionRow struct {
	ID      string `json:"id"`
	Current bool   `json:"current"`
	Addr    string `json:"addr"`
	Agent   string `json:"agent"`
}

func (h *consoleHarness) sessions(cookie string) []sessionRow {
	h.t.Helper()
	code, body, _ := h.call(cookie, "", "GET", "/v1/account/sessions", "")
	if code != 200 {
		h.t.Fatalf("listing sessions: %d %s", code, body)
	}
	var out struct {
		Sessions []sessionRow `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		h.t.Fatal(err)
	}
	return out.Sessions
}

func resetPasswordFailures(t *testing.T) {
	pwFails.Lock()
	pwFails.m = map[string][]time.Time{}
	pwFails.Unlock()
	t.Cleanup(func() {
		pwFails.Lock()
		pwFails.m = map[string][]time.Time{}
		pwFails.Unlock()
	})
}

func TestAccountListsAndEndsOwnSessions(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, laptop := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	_, phone := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	_, other := h.login(`{"username":"vic","password":"viewer pass 1"}`)

	rows := h.sessions(laptop)
	if len(rows) != 2 {
		t.Fatalf("ana has %d sessions listed, want 2 (and none of vic's): %+v", len(rows), rows)
	}
	cur := 0
	for _, r := range rows {
		if r.Current {
			cur++
		}
		if r.Addr == "" {
			t.Errorf("a session has no address: %+v", r)
		}
	}
	if cur != 1 {
		t.Fatalf("%d sessions flagged current, want 1", cur)
	}
	phoneID := strings.Split(phone, ".")[2]
	laptopID := strings.Split(laptop, ".")[2]

	// Ending one that is not this one leaves this one working and the other dead.
	if code, body, _ := h.call(laptop, "", "DELETE", "/v1/account/sessions?id="+phoneID, ""); code != 200 {
		t.Fatalf("ending the phone session: %d %s", code, body)
	}
	if c := h.as(phone, "GET", "/v1/summary", ""); c != 401 {
		t.Fatalf("the ended session still works: %d", c)
	}
	if c := h.as(laptop, "GET", "/v1/summary", ""); c != 200 {
		t.Fatalf("this session stopped working: %d", c)
	}
	// Someone else's session id is "not found", not an error that confirms it exists.
	vicID := strings.Split(other, ".")[2]
	if code, _, _ := h.call(laptop, "", "DELETE", "/v1/account/sessions?id="+vicID, ""); code != 404 {
		t.Fatalf("ending another user's session: %d, want 404", code)
	}
	if c := h.as(other, "GET", "/v1/summary", ""); c != 200 {
		t.Fatalf("ana ended vic's session: %d", c)
	}
	// Ending this session signs you out, and clears the cookie.
	code, _, cookies := h.call(laptop, "", "DELETE", "/v1/account/sessions?id="+laptopID, "")
	cleared := false
	for _, c := range cookies {
		if c.Name == "zyvor_session" && c.Value == "" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if code != 200 || !cleared {
		t.Fatalf("ending the current session: %d, cookie cleared %v", code, cleared)
	}
	if c := h.as(laptop, "GET", "/v1/summary", ""); c != 401 {
		t.Fatalf("the current session still works after being ended: %d", c)
	}
}

func TestEndOtherSessionsKeepsThisOne(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, a := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	_, b := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	_, c := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	code, body, _ := h.call(b, "", "DELETE", "/v1/account/sessions?others=1", "")
	if code != 200 || !strings.Contains(body, `"revoked":2`) {
		t.Fatalf("ending the others: %d %s", code, body)
	}
	if h.as(a, "GET", "/v1/summary", "") != 401 || h.as(c, "GET", "/v1/summary", "") != 401 {
		t.Fatal("another session survived")
	}
	if h.as(b, "GET", "/v1/summary", "") != 200 {
		t.Fatal("this session did not survive")
	}
}

// Signing out kills the session on the server: a copy of the cookie is worthless afterwards.
func TestSignOutEndsTheServerSideSession(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, ck := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	if c := h.as(ck, "GET", "/v1/summary", ""); c != 200 {
		t.Fatal(c)
	}
	if code, _, _ := h.call(ck, "", "POST", "/v1/logout", ""); code != 204 {
		t.Fatalf("logout: %d", code)
	}
	if c := h.as(ck, "GET", "/v1/summary", ""); c != 401 {
		t.Fatalf("a copy of the cookie still works after sign-out: %d", c)
	}
}

func TestPasswordChange(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, here := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	_, elsewhere := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	change := func(cur, next string) (int, string) {
		b, _ := json.Marshal(map[string]string{"current_password": cur, "new_password": next})
		code, body, _ := h.call(here, "", "POST", "/v1/account/password", string(b))
		return code, body
	}
	if code, _ := change("wrong", "a brand new passphrase"); code != 403 {
		t.Fatalf("wrong current password: %d, want 403 (not 401, which would sign the console out)", code)
	}
	if code, _ := change("analyst pass 1", "short"); code != 400 {
		t.Fatalf("a short new password: %d, want 400", code)
	}
	if code, _ := change("analyst pass 1", "analyst pass 1"); code != 400 {
		t.Fatalf("the same password again: %d, want 400", code)
	}
	if h.as(here, "GET", "/v1/summary", "") != 200 {
		t.Fatal("a refused change ended the session")
	}
	code, body := change("analyst pass 1", "a brand new passphrase")
	if code != 200 || !strings.Contains(body, `"signed_out_elsewhere":1`) {
		t.Fatalf("the change: %d %s", code, body)
	}
	if h.as(here, "GET", "/v1/summary", "") != 200 {
		t.Fatal("the session that changed the password was ended")
	}
	if h.as(elsewhere, "GET", "/v1/summary", "") != 401 {
		t.Fatal("another session survived a password change")
	}
	if c, _ := h.login(`{"username":"ana","password":"analyst pass 1"}`); c != 401 {
		t.Fatalf("the old password still signs in: %d", c)
	}
	if c, ck := h.login(`{"username":"ana","password":"a brand new passphrase"}`); c != 200 || ck == "" {
		t.Fatalf("the new password does not sign in: %d", c)
	}
	// The role and the rest of the account are untouched.
	if u, _ := lookupConsoleUser("ana"); consoleRole(u.Role) != "analyst" {
		t.Fatalf("the change altered the role: %q", u.Role)
	}
}

func TestPasswordGuessingIsLimitedPerUser(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, ck := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	try := func(cur string) int {
		code, _, _ := h.call(ck, "", "POST", "/v1/account/password", `{"current_password":"`+cur+`","new_password":"another long passphrase"}`)
		return code
	}
	for i := 0; i < pwFailLimit; i++ {
		if c := try("guess"); c != 403 {
			t.Fatalf("guess %d: %d, want 403", i, c)
		}
	}
	if c := try("analyst pass 1"); c != 429 {
		t.Fatalf("the right password after %d wrong ones: %d, want 429", pwFailLimit, c)
	}
	// After the window the limit lifts.
	pwFails.Lock()
	for k := range pwFails.m {
		for i := range pwFails.m[k] {
			pwFails.m[k][i] = time.Now().Add(-pwFailWindow - time.Minute)
		}
	}
	pwFails.Unlock()
	if c := try("analyst pass 1"); c != 200 {
		t.Fatalf("after the wait: %d, want 200", c)
	}
}

// A viewer is read-only but may look after their own account.
func TestViewerMayManageOnlyTheirOwnAccount(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, vic := h.login(`{"username":"vic","password":"viewer pass 1"}`)
	if len(h.sessions(vic)) != 1 {
		t.Fatal("a viewer cannot list their sessions")
	}
	code, body, _ := h.call(vic, "", "POST", "/v1/account/password", `{"current_password":"viewer pass 1","new_password":"a viewer's new passphrase"}`)
	if code != 200 {
		t.Fatalf("a viewer changing their own password: %d %s", code, body)
	}
	if c := h.as(vic, "POST", "/v1/tokens", `{"user":"x","role":"viewer"}`); c != 403 {
		t.Fatalf("a viewer minting a token: %d, want 403", c)
	}
}

// Only a console-user session is a person with a password.
func TestAccountNeedsAConsoleUserSession(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, shared := h.login(`{"token":"` + h.master + `"}`)
	_, tok, _ := mint(t, h.srv, h.master, `{"user":"ana","role":"analyst"}`)
	body := `{"current_password":"x","new_password":"another long passphrase"}`
	for name, c := range map[string]struct{ cookie, bearer string }{
		"no credentials":        {"", ""},
		"the shared token":      {"", h.master},
		"a shared-token cookie": {shared, ""},
		"a personal token":      {"", tok},
	} {
		for _, m := range []struct{ method, path, body string }{
			{"POST", "/v1/account/password", body},
			{"GET", "/v1/account/sessions", ""},
			{"DELETE", "/v1/account/sessions?others=1", ""},
		} {
			code, _, _ := h.call(c.cookie, c.bearer, m.method, m.path, m.body)
			// A shared-token session may see and end the remembered shared-token sign-ins, and has no password.
			want := 401
			if name == "a shared-token cookie" {
				want = 200
				if m.method == "POST" {
					want = 403
				}
			}
			if code != want {
				t.Errorf("%s %s %s: %d, want %d", name, m.method, m.path, code, want)
			}
		}
	}
}

// The shared token ends someone else's sign-ins, which is what is done when a person leaves; nothing else may.
func TestSharedTokenEndsAUsersSessions(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, a1 := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	_, a2 := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	_, v := h.login(`{"username":"vic","password":"viewer pass 1"}`)
	if code, body, _ := h.call("", h.master, "GET", "/v1/users/sessions?user=ana", ""); code != 200 || strings.Count(body, `"id"`) != 2 {
		t.Fatalf("listing ana's sessions: %d %s", code, body)
	}
	for name, who := range map[string]struct{ cookie, bearer string }{"a console user": {a1, ""}, "no credentials": {"", ""}} {
		for _, m := range []string{"GET", "DELETE"} {
			if code, _, _ := h.call(who.cookie, who.bearer, m, "/v1/users/sessions?user=ana", ""); code != 401 && code != 403 {
				t.Errorf("%s %s /v1/users/sessions: %d, want a refusal", name, m, code)
			}
		}
	}
	if h.as(a1, "GET", "/v1/summary", "") != 200 {
		t.Fatal("a refused request ended a session")
	}
	if code, _, _ := h.call("", h.master, "DELETE", "/v1/users/sessions?user=nobody", ""); code != 404 {
		t.Fatalf("an unknown user: %d, want 404", code)
	}
	code, body, _ := h.call("", h.master, "DELETE", "/v1/users/sessions?user=ana", "")
	if code != 200 || !strings.Contains(body, `"revoked":2`) {
		t.Fatalf("ending ana's sessions: %d %s", code, body)
	}
	if h.as(a1, "GET", "/v1/summary", "") != 401 || h.as(a2, "GET", "/v1/summary", "") != 401 {
		t.Fatal("one of ana's sessions survived")
	}
	if h.as(v, "GET", "/v1/summary", "") != 200 {
		t.Fatal("vic was signed out too")
	}
}

// Replacing a user's password or role through POST /v1/users starts from a clean sign-in.
func TestResettingAUserEndsTheirSessions(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)
	_, a := h.login(`{"username":"ana","password":"analyst pass 1"}`)
	if r, b := send(t, "POST", h.srv.URL+"/v1/users", h.master, `{"username":"ana","password":"reset by the admin 1","role":"analyst"}`); r.StatusCode != 200 {
		t.Fatalf("reset: %d %s", r.StatusCode, b)
	}
	if h.as(a, "GET", "/v1/summary", "") != 401 {
		t.Fatal("the session survived a password reset")
	}
	if c, _ := h.login(`{"username":"ana","password":"reset by the admin 1"}`); c != 200 {
		t.Fatalf("the reset password: %d", c)
	}
}

func TestSessionStoreSurvivesARestartButNotARevocationOrExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	s, _ := NewSessionStore(path)
	keep, _ := s.Create("ana", "10.0.0.1", "agent")
	gone, _ := s.Create("ana", "10.0.0.2", "agent")
	s.Revoke("ana", gone)
	s2, err := NewSessionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if !s2.Valid(keep, "ana") || s2.Valid(gone, "ana") {
		t.Fatalf("after a restart: kept valid %v, revoked valid %v", s2.Valid(keep, "ana"), s2.Valid(gone, "ana"))
	}
	if s2.Valid(keep, "vic") {
		t.Fatal("a session is valid for a different user")
	}
	s2.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if s2.Valid(keep, "ana") || len(s2.List("ana")) != 0 {
		t.Fatal("an expired session is still valid")
	}
	b, _ := io.ReadAll(mustOpen(t, path))
	if strings.Contains(string(b), "pass") {
		t.Fatal("the session file holds something that looks like a password")
	}
}

func TestSessionStoreIsBounded(t *testing.T) {
	s, _ := NewSessionStore("")
	for i := 0; i < maxSessionsPerUser+10; i++ {
		s.Create("ana", "", strings.Repeat("x", 1000))
	}
	list := s.List("ana")
	if len(list) != maxSessionsPerUser {
		t.Fatalf("%d sessions kept, want %d", len(list), maxSessionsPerUser)
	}
	if len(list[0].Agent) > maxSessionAgentLen {
		t.Fatalf("a %d byte user agent was stored", len(list[0].Agent))
	}
}

func mustOpen(t *testing.T, path string) io.Reader {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}
