// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMultiUserSessionLogin(t *testing.T) {
	// Ensure a clean user store for the test.
	old := globalUsers
	defer func() { globalUsers = old }()

	us, err := NewUserStore("")
	if err != nil {
		t.Fatal(err)
	}
	if err := us.Add("alice", "s3cret", "analyst"); err != nil {
		t.Fatal(err)
	}
	globalUsers = us

	mux := http.NewServeMux()
	const token = "shared-admin-token"
	registerDashboard(mux, token, nil)

	// Real user login
	body, _ := json.Marshal(map[string]string{"username": "alice", "password": "s3cret"})
	req := httptest.NewRequest(http.MethodPost, "/v1/session", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("user login status %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	var sess *http.Cookie
	for _, c := range cookies {
		if c.Name == "zyvor_session" {
			sess = c
		}
	}
	if sess == nil || sess.Value == "" {
		t.Fatal("no session cookie set")
	}
	// Verify the cookie encodes the user
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.AddCookie(sess)
	u, role, ok := sessionUser(r2, token)
	if !ok || u != "alice" || role != "analyst" {
		t.Fatalf("sessionUser = %q %q %v, want alice analyst true", u, role, ok)
	}

	// Legacy token still works when username is admin
	body, _ = json.Marshal(map[string]string{"username": "admin", "password": token, "token": token})
	req = httptest.NewRequest(http.MethodPost, "/v1/session", bytes.NewReader(body))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("legacy login status %d", rec.Code)
	}
}
