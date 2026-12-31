package edr

import (
	"crypto/hmac"
	"crypto/sha256"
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
func validSession(r *http.Request, secret string) bool {
	_, ok := sessionIdentity(r, secret)
	return ok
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
	// What the sign-in form may offer. Public: it is read before anyone has signed in.
	mux.HandleFunc("GET /v1/session/options", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"remember_days":%d}`, rememberDays())
	})
	mux.HandleFunc("POST /v1/session", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		defer r.Body.Close()
		var credentials struct {
			Token    string `json:"token"`
			Username string `json:"username"`
			Password string `json:"password"`
			Remember bool   `json:"remember"` // "keep me signed in on this device"
		}
		if json.NewDecoder(r.Body).Decode(&credentials) != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		user := ""
		if credentials.Username != "" {
			// A console user signs in with their own password. When a user name is given the shared token is not
			// tried as well, so one request is one kind of attempt.
			if globalUsers == nil {
				http.Error(w, "unauthorized", 401)
				return
			}
			u, ok := globalUsers.Authenticate(credentials.Username, credentials.Password)
			if !ok || len(u.Username) > maxConsoleUserLen || globalSessions == nil {
				http.Error(w, "unauthorized", 401)
				return
			}
			user = u.Username
		} else if !secureEqual(credentials.Token, token) {
			http.Error(w, "unauthorized", 401)
			return
		}
		sid, value, lifetime := "", "", sessionLifetime
		days := rememberDays()
		remember := credentials.Remember && days > 0 && globalSessions != nil
		var err error
		if remember {
			record := user
			if record == "" {
				record = sharedSessionUser
			}
			lifetime = time.Duration(days) * 24 * time.Hour
			exp := time.Now().Add(lifetime).Truncate(time.Second)
			stamp, _ := credentialStamp(token, record)
			if sid, err = globalSessions.CreateRemembered(record, stamp, clientAddr(r), r.UserAgent(), exp); err == nil {
				value = rememberedCookieValue(token, exp.Unix(), record, sid)
			}
		} else {
			if user != "" {
				sid, err = globalSessions.Create(user, clientAddr(r), r.UserAgent())
			}
			value = sessionCookieValue(token, strconv.FormatInt(time.Now().Unix(), 10), user, sid)
		}
		if err != nil {
			http.Error(w, "server error", 500)
			return
		}
		if user != "" {
			recordAction("user:"+user, sessionRoleOf(user, sid), r.Method, r.URL.Path, http.StatusOK)
		} else {
			recordAction("session", "admin", r.Method, r.URL.Path, http.StatusOK)
		}
		// A proxy that terminates TLS says so in X-Forwarded-Proto. Trusting it can only add Secure.
		secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		http.SetCookie(w, &http.Cookie{Name: "zyvor_session", Value: value, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: int(lifetime / time.Second)})
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"remembered":%t}`, remember)
	})
	mux.HandleFunc("POST /v1/logout", func(w http.ResponseWriter, r *http.Request) {
		if user, sid, ok := parseSession(r, token); ok && sid != "" && globalSessions != nil {
			if user == "" {
				user = sharedSessionUser
			}
			globalSessions.Revoke(user, sid) // signing out ends the server-side sign-in too, not only the browser's copy
		}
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
	writeTimeline := func(w http.ResponseWriter, r *http.Request) {
		limit, offset, ok := newestParams(w, r)
		if !ok {
			return
		}
		store.mu.Lock()
		events := append([]Event{}, store.recentEvents...)
		net := append([]NetworkEvent{}, store.networkEvents...)
		store.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"process":  newestPage(events, limit, offset),
			"network":  newestPage(net, limit, offset),
			"findings": newestPage(store.List(), limit, offset),
			"product":  "kavach",
			"note":     "Insight timeline — observation only",
		})
	}
	mux.HandleFunc("GET /v1/recent-events", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthorized(w, r) {
			return
		}
		writeTimeline(w, r)
	})
	// Insight advertises /v1/timeline — alias of recent-events + findings.
	mux.HandleFunc("GET /v1/timeline", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthorized(w, r) {
			return
		}
		writeTimeline(w, r)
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
