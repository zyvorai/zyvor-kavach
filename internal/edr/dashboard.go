package edr

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed dashboard.html static/*.svg
var dashboardAssets embed.FS

func sessionSignature(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("kavach-session-v1:" + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// sessionCookieValue builds a cookie value. For token-only (legacy) it is "ts.sig".
// For multi-user it is "ts.username.role.sig" (username and role are URL-safe; they contain no dots).
func sessionCookieValue(secret, ts, username, role string) string {
	if username == "" {
		return ts + "." + sessionSignature(secret, ts)
	}
	payload := ts + "." + username + "." + role
	return payload + "." + sessionSignature(secret, payload)
}

func validSession(r *http.Request, secret string) bool {
	_, ok := sessionUser(r, secret)
	return ok
}

// sessionUser returns the authenticated user and role from the session cookie, or empty for a legacy token session.
// ok is false if the cookie is missing, expired, or the signature does not match.
func sessionUser(r *http.Request, secret string) (username, role string, ok bool) {
	if secret == "" {
		return "", "", false
	}
	c, err := r.Cookie("zyvor_session")
	if err != nil {
		return "", "", false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) < 2 {
		return "", "", false
	}
	tsStr := parts[0]
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return "", "", false
	}
	now := time.Now().Unix()
	if ts > now+60 || ts < now-3600 {
		return "", "", false
	}
	var payload, sig string
	if len(parts) == 2 {
		// legacy: ts.sig
		payload = tsStr
		sig = parts[1]
	} else if len(parts) == 4 {
		// multi-user: ts.username.role.sig
		payload = parts[0] + "." + parts[1] + "." + parts[2]
		sig = parts[3]
		username = parts[1]
		role = parts[2]
	} else {
		return "", "", false
	}
	expected := sessionSignature(secret, payload)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return "", "", false
	}
	return username, role, true
}
func registerDashboard(mux *http.ServeMux, token string, store *Store) {
	mux.HandleFunc("GET /kavach-mark.svg", func(w http.ResponseWriter, r *http.Request) {
		serveEmbeddedSVG(w, "static/kavach-mark.svg")
	})
	mux.HandleFunc("GET /kavach-logomark.svg", func(w http.ResponseWriter, r *http.Request) {
		serveEmbeddedSVG(w, "static/kavach-logomark.svg")
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// img-src 'self' for Zyvor sister-brand marks shared with Netra.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		b, _ := dashboardAssets.ReadFile("dashboard.html")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /v1/session", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		defer r.Body.Close()
		var credentials struct {
			Token    string `json:"token"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if json.NewDecoder(r.Body).Decode(&credentials) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		var username, role string
		authed := false
		// Prefer real user store when a username is supplied and users exist.
		if credentials.Username != "" && credentials.Password != "" && globalUsers != nil {
			if u, ok := globalUsers.Authenticate(credentials.Username, credentials.Password); ok {
				username = u.Username
				role = u.Role
				if role == "" {
					role = "analyst"
				}
				authed = true
			}
		}
		// Fall back to the shared admin token (legacy / empty user store).
		if !authed && credentials.Token != "" && secureEqual(credentials.Token, token) {
			authed = true
			// username/role stay empty → legacy cookie
		}
		if !authed {
			http.Error(w, "unauthorized", 401)
			return
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		http.SetCookie(w, &http.Cookie{
			Name:     "zyvor_session",
			Value:    sessionCookieValue(token, ts, username, role),
			Path:     "/",
			HttpOnly: true,
			Secure:   r.TLS != nil,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   3600,
		})
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	mux.HandleFunc("POST /v1/logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "zyvor_session", Value: "", Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		w.WriteHeader(204)
	})
	isAuthorized := func(w http.ResponseWriter, r *http.Request) bool {
		if validSession(r, token) {
			return true
		}
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if secureEqual(auth, token) {
			return true
		}
		if _, ok := requestUserToken(r); ok {
			return true
		}
		http.Error(w, "unauthorized", 401)
		return false
	}
	mux.HandleFunc("GET /v1/summary", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthorized(w, r) {
			return
		}
		findings := store.List()
		severities := map[string]int{}
		hosts := map[string]struct{}{}
		for _, f := range findings {
			severities[f.Severity]++
			hosts[f.Host] = struct{}{}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"findings": len(findings), "hosts": len(hosts), "severities": severities})
	})
	writeTimeline := func(w http.ResponseWriter) {
		store.mu.Lock()
		events := append([]Event{}, store.recentEvents...)
		net := append([]NetworkEvent{}, store.networkEvents...)
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"process":  events,
			"network":  net,
			"findings": store.List(),
			"product":  "kavach",
			"note":     "Insight timeline — observation only",
		})
	}
	mux.HandleFunc("GET /v1/recent-events", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthorized(w, r) {
			return
		}
		writeTimeline(w)
	})
	// Insight advertises /v1/timeline — alias of recent-events + findings.
	mux.HandleFunc("GET /v1/timeline", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthorized(w, r) {
			return
		}
		writeTimeline(w)
	})
}

func serveEmbeddedSVG(w http.ResponseWriter, name string) {
	b, err := dashboardAssets.ReadFile(name)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b)
}
