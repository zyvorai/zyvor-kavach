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
//	ts.hexuser.sid.sig  signed in as a console user; hexuser is the user name in hex, so it can hold any character,
//	                    including the dots that a name such as ana.k@example.com has, and sid is the id of the
//	                    server-side record of that sign-in (session_store.go), which is what lets a person end it
//
// The role is deliberately not in the cookie. It is looked up in the user store on every request, so changing a
// user's role, or removing the user, takes effect at once and not when the hour is up. Nothing in the cookie can
// be edited to raise it: the signature covers the whole payload, and the role is not part of it.

const sessionLifetime = time.Hour

// maxConsoleUserLen keeps the cookie well inside what a browser will store.
const maxConsoleUserLen = 64

// sessionCookieValue builds the cookie for the shared token (user "") or for a console user's sign-in sid.
func sessionCookieValue(secret, ts, user, sid string) string {
	payload := ts
	if user != "" {
		payload = ts + "." + hex.EncodeToString([]byte(user)) + "." + sid
	}
	return payload + "." + sessionSignature(secret, payload)
}

// sessionIdentity checks the session cookie. ok is false when there is none, it is expired or forged, or it names
// a user who no longer exists. user is empty for a shared-token session.
func sessionIdentity(r *http.Request, secret string) (user string, ok bool) {
	user, _, ok = parseSession(r, secret)
	return user, ok
}

// parseSession is sessionIdentity that also returns the sign-in's id (empty for a shared-token session).
func parseSession(r *http.Request, secret string) (user, sid string, ok bool) {
	if secret == "" {
		return "", "", false // an empty secret would make the cookie forgeable by anyone
	}
	c, err := r.Cookie("zyvor_session")
	if err != nil {
		return "", "", false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 && len(parts) != 4 {
		return "", "", false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return "", "", false
	}
	now := time.Now().Unix()
	if ts > now+60 || ts < now-int64(sessionLifetime/time.Second) {
		return "", "", false
	}
	payload, sig := parts[0], parts[len(parts)-1]
	if len(parts) == 4 {
		raw, err := hex.DecodeString(parts[1])
		if err != nil || len(raw) == 0 || len(raw) > maxSessionUserLen || len(parts[2]) != 32 {
			return "", "", false
		}
		user, sid = string(raw), parts[2]
		payload = parts[0] + "." + parts[1] + "." + parts[2]
	}
	if subtle.ConstantTimeCompare([]byte(sig), []byte(sessionSignature(secret, payload))) != 1 {
		return "", "", false
	}
	if user != "" {
		if _, found := lookupConsoleUser(user); !found && !isOIDCUser(user) {
			return "", "", false // the user was removed after signing in
		}
		if globalSessions == nil || !globalSessions.Valid(sid, user) {
			return "", "", false // the sign-in was ended, or the record is gone
		}
	}
	return user, sid, true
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

// consoleRole is what a stored role lets a person do. "analyst" may write; "admin" and "mssp" exist only with
// KAVACH_RBAC, where they are enforced. Any other value, including one this version does not know, is read-only:
// failing toward less access is the safe direction for a value nobody validated.
func consoleRole(stored string) string {
	switch role := strings.ToLower(strings.TrimSpace(stored)); role {
	case "analyst":
		return role
	case "admin", "mssp":
		if rbacEnabled() {
			return role
		}
	}
	return "viewer"
}

// assignableRole says whether a role may be given to a user or a personal token.
func assignableRole(role string) bool {
	switch role {
	case "analyst", "viewer":
		return true
	case "admin", "mssp":
		return rbacEnabled()
	}
	return false
}

// privilegedRole is a role that only an administrator may hand out.
func privilegedRole(role string) bool { return role == "admin" || role == "mssp" }

// sessionRole is the role of whoever the session cookie names, "" when there is no valid session.
func sessionRole(r *http.Request, secret string) string {
	user, sid, ok := parseSession(r, secret)
	if !ok {
		return ""
	}
	if user == "" {
		if rbacEnabled() {
			return "admin"
		}
		return "analyst"
	}
	return sessionRoleOf(user, sid)
}

type sessionWhoKey struct{}

// sessionWho is who a named session belongs to, checked once per request by identifySession.
type sessionWho struct{ User, Role, SID string }

// identifySession records who is calling, for the code that has no access to the shared secret (the guards, the
// journal actor).
func identifySession(secret string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := identify(secret, r)
		if p.Kind == "console" || p.Kind == "oidc" {
			r = r.WithContext(context.WithValue(r.Context(), sessionWhoKey{}, sessionWho{User: p.User, Role: p.Role, SID: p.SID}))
		}
		next.ServeHTTP(w, withPrincipal(r, p))
	})
}

// sessionRoleOf is a console user's role in the store, or for single sign-on the role recorded at sign-in.
func sessionRoleOf(user, sid string) string {
	if isOIDCUser(user) {
		if globalSessions == nil {
			return "viewer"
		}
		return consoleRole(globalSessions.Role(sid))
	}
	u, _ := lookupConsoleUser(user)
	return consoleRole(u.Role)
}

func requestSessionWho(r *http.Request) (sessionWho, bool) {
	w, ok := r.Context().Value(sessionWhoKey{}).(sessionWho)
	return w, ok
}
