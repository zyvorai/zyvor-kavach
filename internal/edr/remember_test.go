// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// signIn signs in and returns the session cookie as the server sent it.
func (h *consoleHarness) signIn(body string) *http.Cookie {
	h.t.Helper()
	code, out, cookies := h.call("", "", "POST", "/v1/session", body)
	for _, c := range cookies {
		if c.Name == "zyvor_session" && code == 200 {
			return c
		}
	}
	h.t.Fatalf("sign-in: %d %s", code, out)
	return nil
}

const (
	anaRemember = `{"username":"ana","password":"analyst pass 1","remember":true}`
	anaPlain    = `{"username":"ana","password":"analyst pass 1"}`
)

func (h *consoleHarness) tokenRemember() *http.Cookie {
	return h.signIn(`{"token":"` + h.master + `","remember":true}`)
}

func (h *consoleHarness) works(c *http.Cookie) bool {
	return h.as(c.Value, "GET", "/v1/summary", "") == 200
}

func TestRememberedSignInLifetime(t *testing.T) {
	h := newConsoleHarness(t)
	day := 24 * 60 * 60
	for _, c := range []struct {
		name, env, body string
		maxAge          int
	}{
		{"not ticked", "", anaPlain, 3600},
		{"ticked", "", anaRemember, 30 * day},
		{"ticked, configured", "7", anaRemember, 7 * day},
		{"ticked, switched off", "0", anaRemember, 3600},
		{"ticked, unreadable setting", "a week", anaRemember, 3600},
		{"shared token, not ticked", "", `{"token":"` + h.master + `"}`, 3600},
		{"shared token, ticked", "", `{"token":"` + h.master + `","remember":true}`, 30 * day},
	} {
		t.Setenv("KAVACH_REMEMBER_DAYS", c.env)
		ck := h.signIn(c.body)
		if ck.MaxAge != c.maxAge || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
			t.Errorf("%s: MaxAge %d (want %d) HttpOnly %v SameSite %v", c.name, ck.MaxAge, c.maxAge, ck.HttpOnly, ck.SameSite)
		}
		if strings.Contains(ck.Value, h.master) || strings.Contains(ck.Value, "pass") {
			t.Errorf("%s: the cookie carries a secret", c.name)
		}
		if !h.works(ck) {
			t.Errorf("%s: the cookie does not work", c.name)
		}
	}
}

func TestRememberedSignInExpiresAndCannotBeExtended(t *testing.T) {
	h := newConsoleHarness(t)
	ck := h.signIn(anaRemember)
	p := strings.Split(ck.Value, ".")
	if len(p) != 5 || p[0] != "r" {
		t.Fatalf("cookie shape %q", ck.Value)
	}
	exp, _ := strconv.ParseInt(p[1], 10, 64)
	later := strconv.FormatInt(exp+86400, 10)
	for name, forged := range map[string]string{
		"a later expiry":               strings.Join([]string{"r", later, p[2], p[3], p[4]}, "."),
		"a later expiry, signed again": rememberedCookieValue(h.master, exp+86400, "ana", p[3]),
		"another user":                 rememberedCookieValue(h.master, exp, "vic", p[3]),
		"the shared token's name":      rememberedCookieValue(h.master, exp, sharedSessionUser, p[3]),
		"no such record":               rememberedCookieValue(h.master, exp, "ana", strings.Repeat("ab", 16)),
		"signed with another token":    rememberedCookieValue("another-token-123", exp, "ana", p[3]),
		"turned into the short form":   sessionCookieValue("another-token-123", p[1], "ana", p[3]),
	} {
		if c := h.as(forged, "GET", "/v1/summary", ""); c != 401 {
			t.Errorf("%s: %d, want 401", name, c)
		}
	}
	real := globalSessions.now
	t.Cleanup(func() { globalSessions.now = real })
	globalSessions.now = func() time.Time { return time.Now().Add(29 * 24 * time.Hour) }
	if !h.works(ck) {
		t.Fatal("ended before 30 days")
	}
	t.Setenv("KAVACH_REMEMBER_DAYS", "7")
	if h.works(ck) {
		t.Fatal("still works after the limit was lowered below its age")
	}
	t.Setenv("KAVACH_REMEMBER_DAYS", "")
	globalSessions.now = func() time.Time { return time.Now().Add(31 * 24 * time.Hour) }
	if h.works(ck) {
		t.Fatal("still works after 30 days")
	}
}

func TestRememberedSignInsAreRevocable(t *testing.T) {
	resetPasswordFailures(t)
	h := newConsoleHarness(t)

	// Sign out ends the server's record, so a copy of the cookie is worthless. Both kinds of credential.
	for _, ck := range []*http.Cookie{h.signIn(anaRemember), h.tokenRemember()} {
		if h.as(ck.Value, "POST", "/v1/logout", "") != 204 || h.works(ck) {
			t.Fatal("a signed-out cookie still works")
		}
	}

	// The Account page: a shared-token session lists and ends the remembered shared-token sign-ins.
	remembered, plain := h.tokenRemember(), h.signIn(`{"token":"`+h.master+`"}`)
	rows := h.sessions(plain.Value)
	if len(rows) != 1 || rows[0].Current {
		t.Fatalf("shared sessions: %+v", rows)
	}
	if code, body, _ := h.call(plain.Value, "", "DELETE", "/v1/account/sessions?id="+rows[0].ID, ""); code != 200 || h.works(remembered) {
		t.Fatalf("ending it: %d %s", code, body)
	}
	// And the shared token can do the same over the API.
	remembered = h.tokenRemember()
	if code, body, _ := h.call("", h.master, "DELETE", "/v1/users/sessions?user=~token", ""); code != 200 || h.works(remembered) {
		t.Fatalf("ending all: %d %s", code, body)
	}

	// Changing the password on one browser keeps that one and ends the others.
	here, there := h.signIn(anaRemember), h.signIn(anaRemember)
	if code, body, _ := h.call(here.Value, "", "POST", "/v1/account/password", `{"current_password":"analyst pass 1","new_password":"a different long one"}`); code != 200 {
		t.Fatalf("password change: %d %s", code, body)
	}
	if !h.works(here) || h.works(there) {
		t.Fatalf("after a password change: this browser %v, the other %v", h.works(here), h.works(there))
	}

	// A change made to the user store by any other path ends it too: role, password, removal.
	edit := func(f func(*User)) {
		globalUsers.mu.Lock()
		defer globalUsers.mu.Unlock()
		u := globalUsers.users["vic"]
		f(&u)
		globalUsers.users["vic"] = u
	}
	const vic = `{"username":"vic","password":"viewer pass 1","remember":true}`
	ck := h.signIn(vic)
	edit(func(u *User) { u.Role = "analyst" })
	if h.works(ck) {
		t.Fatal("survived a role change")
	}
	edit(func(u *User) { u.Role = "viewer" })
	ck = h.signIn(vic)
	globalUsers.mu.Lock()
	saved := globalUsers.users["vic"]
	delete(globalUsers.users, "vic")
	globalUsers.mu.Unlock()
	if h.works(ck) {
		t.Fatal("survived removing the user")
	}
	saved.Hash, _ = hashPassword("viewer pass 1") // added again under the same name
	globalUsers.mu.Lock()
	globalUsers.users["vic"] = saved
	globalUsers.mu.Unlock()
	if h.works(ck) {
		t.Fatal("came back when the name was added again")
	}
}

func TestRotatingTheTokenEndsRememberedSignIns(t *testing.T) {
	h := newConsoleHarness(t)
	ana, admin := h.signIn(anaRemember), h.tokenRemember()
	for _, c := range []*http.Cookie{ana, admin} {
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(c)
		if _, ok := sessionIdentity(r, "fedcba9876543210"); ok {
			t.Fatal("still valid under a rotated token")
		}
	}
	if n := len(liveSessions("fedcba9876543210", sharedSessionUser)); n != 0 {
		t.Fatalf("%d dead sign-ins still listed after rotation", n)
	}
}

func TestSessionOptions(t *testing.T) {
	h := newConsoleHarness(t)
	for env, want := range map[string]int{"": 30, "0": 0, "14": 14, "9999": 365, "-1": 0} {
		t.Setenv("KAVACH_REMEMBER_DAYS", env)
		code, body, _ := h.call("", "", "GET", "/v1/session/options", "")
		var out struct {
			Days int `json:"remember_days"`
		}
		if code != 200 || json.Unmarshal([]byte(body), &out) != nil || out.Days != want {
			t.Errorf("%q: %d %s, want %d", env, code, body, want)
		}
	}
}
