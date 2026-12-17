// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// A console session is a signed cookie. Two forms are accepted:
//
//	ts.sig            signed in with the shared token (the only form before console users existed)
//	ts.hexuser.sig    signed in as a console user; hexuser is the user name in hex, so it can hold any character,
//	                  including the dots that a name such as ana.k@example.com has
//
// The role is deliberately not in the cookie. It is looked up in the user store on every request, so changing a
// user's role, or removing the user, takes effect at once and not when the hour is up. Nothing in the cookie can
// be edited to raise it: the signature covers the whole payload, and the role is not part of it.

const sessionLifetime = time.Hour

// maxConsoleUserLen keeps the cookie well inside what a browser will store.
const maxConsoleUserLen = 64

// sessionCookieValue builds the cookie for the shared token (user "") or for a console user.
func sessionCookieValue(secret, ts, user string) string {
	payload := ts
	if user != "" {
		payload = ts + "." + hex.EncodeToString([]byte(user))
	}
	return payload + "." + sessionSignature(secret, payload)
}

// sessionIdentity checks the session cookie. ok is false when there is none, it is expired or forged, or it names
// a user who no longer exists. user is empty for a shared-token session.
func sessionIdentity(r *http.Request, secret string) (user string, ok bool) {
	if secret == "" {
		return "", false // an empty secret would make the cookie forgeable by anyone
	}
	c, err := r.Cookie("zyvor_session")
	if err != nil {
		return "", false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return "", false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return "", false
	}
	now := time.Now().Unix()
	if ts > now+60 || ts < now-int64(sessionLifetime/time.Second) {
		return "", false
	}
	payload, sig := parts[0], parts[len(parts)-1]
	if len(parts) == 3 {
		raw, err := hex.DecodeString(parts[1])
		if err != nil || len(raw) == 0 || len(raw) > maxConsoleUserLen {
			return "", false
		}
		user = string(raw)
		payload = parts[0] + "." + parts[1]
	}
	if subtle.ConstantTimeCompare([]byte(sig), []byte(sessionSignature(secret, payload))) != 1 {
		return "", false
	}
	if user != "" {
		if _, found := lookupConsoleUser(user); !found {
			return "", false // the user was removed after signing in
		}
	}
	return user, true
}

func lookupConsoleUser(name string) (User, bool) {
	if globalUsers == nil {
		return User{}, false
	}
	globalUsers.mu.Lock()
	defer globalUsers.mu.Unlock()
	u, ok := globalUsers.users[strings.ToLower(name)]
	return u, ok
}

// consoleRole is what a console user's stored role lets them do. Only "analyst" may write; any other value,
// including one this version does not know, is read-only. Failing toward less access is the safe direction for a
// value nobody validated.
func consoleRole(stored string) string {
	if strings.EqualFold(strings.TrimSpace(stored), "analyst") {
		return "analyst"
	}
	return "viewer"
}

// sessionRole is the role of whoever the session cookie names: a console user's own, analyst for a shared-token
// session (it has always been able to write), "" when there is no valid session.
func sessionRole(r *http.Request, secret string) string {
	user, ok := sessionIdentity(r, secret)
	if !ok {
		return ""
	}
	if user == "" {
		return "analyst"
	}
	u, _ := lookupConsoleUser(user)
	return consoleRole(u.Role)
}

type sessionWhoKey struct{}

// sessionWho is who a console-user session belongs to, checked once per request by identifySession.
type sessionWho struct{ User, Role string }

// identifySession records, for the code that has no access to the shared secret (the viewer guard, the journal
// actor), which console user the request's session belongs to. A shared-token session adds nothing.
func identifySession(secret string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, ok := sessionIdentity(r, secret); ok && user != "" {
			who := sessionWho{User: user, Role: sessionRoleOf(user)}
			r = r.WithContext(context.WithValue(r.Context(), sessionWhoKey{}, who))
		}
		next.ServeHTTP(w, r)
	})
}

func sessionRoleOf(user string) string {
	u, _ := lookupConsoleUser(user)
	return consoleRole(u.Role)
}

func requestSessionWho(r *http.Request) (sessionWho, bool) {
	w, ok := r.Context().Value(sessionWhoKey{}).(sessionWho)
	return w, ok
}
