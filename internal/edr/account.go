// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// A console user's own account: change the password, see where they are signed in, end a sign-in. These act on the
// person making the request and nobody else, so they need a console-user session, not the shared token or a personal
// token (neither is a person with a password). A shared-token console session may list and end the remembered
// shared-token sign-ins, and nothing else here. The shared token alone may list
// or end another user's sessions, which is what a manager does when someone leaves.

const (
	minNewPasswordLen = 12
	maxNewPasswordLen = 128
)

// clientAddr is the address the request came from, without the port.
func clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// A wrong current password is guessable by anyone who finds a session left open, so it is limited per user: five
// wrong guesses, then a fifteen-minute wait, whatever address they come from.
var pwFails = struct {
	sync.Mutex
	m map[string][]time.Time
}{m: map[string][]time.Time{}}

const (
	pwFailLimit  = 5
	pwFailWindow = 15 * time.Minute
)

func pwFailBlocked(user string, now time.Time) bool {
	pwFails.Lock()
	defer pwFails.Unlock()
	key := strings.ToLower(user)
	keep := pwFails.m[key][:0]
	for _, t := range pwFails.m[key] {
		if now.Sub(t) < pwFailWindow {
			keep = append(keep, t)
		}
	}
	pwFails.m[key] = keep
	return len(keep) >= pwFailLimit
}

func pwFailRecord(user string, now time.Time) {
	pwFails.Lock()
	defer pwFails.Unlock()
	key := strings.ToLower(user)
	pwFails.m[key] = append(pwFails.m[key], now)
}

func pwFailClear(user string) {
	pwFails.Lock()
	defer pwFails.Unlock()
	delete(pwFails.m, strings.ToLower(user))
}

// liveSessions is a user's sign-ins without the remembered ones that no longer work: those made with a shared token
// that has since been rotated, or with a password or role that has since changed.
func liveSessions(token, user string) []consoleSession {
	list := globalSessions.List(user)
	out := list[:0]
	for _, c := range list {
		if c.Remembered {
			stamp, ok := credentialStamp(token, c.User)
			if !ok || stamp != c.Stamp || rememberDays() == 0 {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func registerAccount(mux *http.ServeMux, token string, us *UserStore) {
	// consoleUser returns who is signed in as a console user, and their sign-in's id.
	consoleUser := func(w http.ResponseWriter, r *http.Request) (user, sid string, ok bool) {
		user, sid, valid := parseSession(r, token)
		if !valid {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return "", "", false
		}
		if user == "" {
			http.Error(w, "forbidden: sign in as a console user to manage an account", http.StatusForbidden)
			return "", "", false
		}
		return user, sid, true
	}
	// sessionOwner is consoleUser for the sign-in list, where a shared-token session stands for the shared token.
	sessionOwner := func(w http.ResponseWriter, r *http.Request) (user, sid string, ok bool) {
		user, sid, valid := parseSession(r, token)
		if !valid {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return "", "", false
		}
		if user == "" {
			user = sharedSessionUser
		}
		return user, sid, true
	}
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	sessionView := func(list []consoleSession, current string) []map[string]any {
		out := make([]map[string]any, 0, len(list))
		for _, c := range list {
			out = append(out, map[string]any{"id": c.ID, "created": c.Created, "expires": c.Expires, "addr": c.Addr, "agent": c.Agent, "current": c.ID == current, "remembered": c.Remembered})
		}
		return out
	}

	mux.HandleFunc("GET /v1/account/sessions", func(w http.ResponseWriter, r *http.Request) {
		user, sid, ok := sessionOwner(w, r)
		if !ok {
			return
		}
		name := user
		if u, found := lookupConsoleUser(user); found {
			name = u.Username
		}
		writeJSON(w, 200, map[string]any{"user": name, "role": sessionRole(r, token), "sessions": sessionView(liveSessions(token, user), sid), "shared": user == sharedSessionUser})
	})

	// DELETE /v1/account/sessions?id=<id> ends one sign-in (the current one signs you out); ?others=1 ends all but this one.
	mux.HandleFunc("DELETE /v1/account/sessions", func(w http.ResponseWriter, r *http.Request) {
		user, sid, ok := sessionOwner(w, r)
		if !ok {
			return
		}
		if r.URL.Query().Get("others") == "1" {
			writeJSON(w, 200, map[string]any{"revoked": globalSessions.RevokeAll(user, sid)})
			return
		}
		id := r.URL.Query().Get("id")
		if id == "" || !globalSessions.Revoke(user, id) {
			http.Error(w, "no such session", http.StatusNotFound)
			return
		}
		if id == sid {
			http.SetCookie(w, &http.Cookie{Name: "zyvor_session", Value: "", Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		}
		writeJSON(w, 200, map[string]any{"revoked": 1, "signed_out": id == sid})
	})

	mux.HandleFunc("POST /v1/account/password", func(w http.ResponseWriter, r *http.Request) {
		user, sid, ok := consoleUser(w, r)
		if !ok {
			return
		}
		var in struct {
			Current string `json:"current_password"`
			New     string `json:"new_password"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad request", 400)
			return
		}
		now := time.Now()
		if isOIDCUser(user) {
			http.Error(w, "forbidden: this account's password is managed by the identity provider", http.StatusForbidden)
			return
		}
		if pwFailBlocked(user, now) {
			w.Header().Set("Retry-After", "900")
			http.Error(w, "too many wrong passwords; try again in a while", http.StatusTooManyRequests)
			return
		}
		// 403, not 401: a 401 tells the console its session has ended, and this one has not.
		if _, good := us.Authenticate(user, in.Current); !good {
			pwFailRecord(user, now)
			http.Error(w, "the current password is wrong", http.StatusForbidden)
			return
		}
		pwFailClear(user)
		if n := utf8.RuneCountInString(in.New); n < minNewPasswordLen || len(in.New) > maxNewPasswordLen {
			http.Error(w, "the new password must be at least 12 characters and at most 128 bytes", 400)
			return
		}
		if in.New == in.Current {
			http.Error(w, "the new password must be different from the current one", 400)
			return
		}
		if err := us.SetPassword(user, in.New); err != nil {
			http.Error(w, "store error", 500)
			return
		}
		if stamp, ok := credentialStamp(token, user); ok {
			globalSessions.Restamp(sid, stamp)
		}
		writeJSON(w, 200, map[string]any{"ok": true, "signed_out_elsewhere": globalSessions.RevokeAll(user, sid)})
	})

	// The shared token lists or ends another user's sign-ins.
	masterOnly := func(w http.ResponseWriter, r *http.Request) bool {
		if !secureEqual(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), token) && !isNamedAdmin(r) {
			if bearerOrSession(r, token) {
				http.Error(w, "forbidden: the shared token is required", http.StatusForbidden)
			} else {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
			}
			return false
		}
		return true
	}
	mux.HandleFunc("GET /v1/users/sessions", func(w http.ResponseWriter, r *http.Request) {
		if !masterOnly(w, r) {
			return
		}
		name := r.URL.Query().Get("user")
		if _, found := lookupConsoleUser(name); !found && !isOIDCUser(name) && name != sharedSessionUser {
			http.Error(w, "no such user", http.StatusNotFound)
			return
		}
		writeJSON(w, 200, map[string]any{"user": name, "sessions": sessionView(liveSessions(token, name), "")})
	})
	mux.HandleFunc("DELETE /v1/users/sessions", func(w http.ResponseWriter, r *http.Request) {
		if !masterOnly(w, r) {
			return
		}
		name := r.URL.Query().Get("user")
		if _, found := lookupConsoleUser(name); !found && !isOIDCUser(name) && name != sharedSessionUser {
			http.Error(w, "no such user", http.StatusNotFound)
			return
		}
		writeJSON(w, 200, map[string]any{"user": name, "revoked": globalSessions.RevokeAll(name, "")})
	})
}
