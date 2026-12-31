// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthThrottleSparesProbesAndAcceptedCredentials(t *testing.T) {
	h := Harden(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz":
		case r.Header.Get("Authorization") == "Bearer good":
			markAuthenticated(r)
		default:
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
	}))
	do := func(path, token string) int {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := do("/v1/x", "good"); c != 200 {
		t.Fatalf("good credential: %d", c)
	}
	for range 30 {
		do("/v1/x", "wrong")
	}
	if c := do("/v1/x", "wrong"); c != http.StatusTooManyRequests {
		t.Fatalf("guessing must be throttled: %d", c)
	}
	if c := do("/v1/x", "another-guess"); c != http.StatusTooManyRequests {
		t.Fatalf("an unseen credential must be throttled: %d", c)
	}
	if c := do("/v1/x", "good"); c != 200 {
		t.Fatalf("an accepted credential must still work: %d", c)
	}
	both := httptest.NewRequest(http.MethodGet, "/v1/x", nil)
	both.Header.Set("Authorization", "Bearer good")
	both.AddCookie(&http.Cookie{Name: "zyvor_session", Value: "guess"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, both)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("two credentials at once must not be remembered: %d", w.Code)
	}
	if c := do("/healthz", ""); c != 200 {
		t.Fatalf("health probe: %d", c)
	}
}
