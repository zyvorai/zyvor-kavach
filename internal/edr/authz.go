package edr

import (
	"net/http"
	"os"
	"strings"
	"sync"
)

func bearerOrSession(r *http.Request, token string) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if secureEqual(got, token) || validSession(r, token) {
		return true
	}
	_, ok := requestUserToken(r)
	return ok
}

func requireAuth(w http.ResponseWriter, r *http.Request, token string) bool {
	if bearerOrSession(r, token) {
		return true
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

func requireAdminOrSession(w http.ResponseWriter, r *http.Request, token string) (admin bool, ok bool) {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	admin = secureEqual(got, token)
	session := validSession(r, token)
	if !admin && !session {
		// A user token is treated as a console session of its role: an analyst token may do what a session may, a
		// viewer token may not write. It is never admin.
		if p, ok := requestUserToken(r); ok {
			if p.Role != "analyst" {
				http.Error(w, "forbidden: this token is read-only", http.StatusForbidden)
				return false, false
			}
			return false, true
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false, false
	}
	return admin, true
}

// Role catalog + optional enforcement via KAVACH_RBAC=1 and X-Kavach-Role / KAVACH_ROLE.
var (
	roleMu    sync.Mutex
	rbacRoles = []map[string]any{
		{"id": "role-admin", "name": "Administrator", "permissions": []string{"*"}},
		{"id": "role-analyst", "name": "Analyst", "permissions": []string{"read", "triage", "hunt", "cases", "write", "ingest"}},
		{"id": "role-viewer", "name": "Viewer", "permissions": []string{"read"}},
		{"id": "role-mssp", "name": "MSSP Operator", "permissions": []string{"read", "triage", "tenants", "ingest"}},
	}
)

func RBACRoles() []map[string]any {
	roleMu.Lock()
	defer roleMu.Unlock()
	out := make([]map[string]any, len(rbacRoles))
	copy(out, rbacRoles)
	return out
}

func AppendRBACRole(role map[string]any) {
	roleMu.Lock()
	defer roleMu.Unlock()
	if len(rbacRoles) >= worldListMax {
		return // bounded: never evict the built-in roles
	}
	rbacRoles = append(rbacRoles, role)
}

func rbacEnabled() bool {
	v := strings.ToLower(os.Getenv("KAVACH_RBAC"))
	return v == "1" || v == "true" || v == "yes"
}

// requestActor returns a stable actor label for the audit journal.
// Preference: real username from a multi-user session, then "admin" for the shared token,
// then "session" for a legacy token session, otherwise "anonymous".
func requestActor(r *http.Request, token string) string {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if secureEqual(got, token) {
		return "admin"
	}
	if username, _, ok := sessionUser(r, token); ok && username != "" {
		return username
	}
	if validSession(r, token) {
		return "session"
	}
	return "anonymous"
}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if secureEqual(got, token) {
		return "admin"
	}
	if p, ok := requestUserToken(r); ok {
		return p.Role // the role comes from the token, never from a header the caller sets
	}
	if h := strings.TrimSpace(r.Header.Get("X-Kavach-Role")); h != "" {
		return strings.ToLower(h)
	}
	if v := strings.TrimSpace(os.Getenv("KAVACH_ROLE")); v != "" {
		return strings.ToLower(v)
	}
	if _, role, ok := sessionUser(r, token); ok && role != "" {
		return strings.ToLower(role)
	}
	if validSession(r, token) {
		return "analyst" // legacy token session
	}
	return "viewer"
}

func rolePermissions(role string) []string {
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "admin" || role == "administrator" || role == "role-admin" {
		return []string{"*"}
	}
	for _, r := range RBACRoles() {
		name, _ := r["name"].(string)
		id, _ := r["id"].(string)
		if role == strings.ToLower(name) || role == strings.ToLower(id) || strings.TrimPrefix(strings.ToLower(id), "role-") == role {
			switch perms := r["permissions"].(type) {
			case []string:
				return perms
			case []any:
				out := make([]string, 0, len(perms))
				for _, p := range perms {
					if s, ok := p.(string); ok {
						out = append(out, s)
					}
				}
				return out
			}
		}
	}
	return []string{"read"}
}

func hasPerm(perms []string, need string) bool {
	need = strings.ToLower(need)
	for _, p := range perms {
		p = strings.ToLower(p)
		if p == "*" || p == need {
			return true
		}
	}
	return false
}

// requireRole enforces RBAC only when KAVACH_RBAC is enabled; otherwise always allows.
func requireRole(w http.ResponseWriter, r *http.Request, token string, allowed ...string) bool {
	if !rbacEnabled() {
		return true
	}
	if !bearerOrSession(r, token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	perms := rolePermissions(requestRole(r, token))
	for _, a := range allowed {
		if hasPerm(perms, a) {
			return true
		}
	}
	http.Error(w, "forbidden", http.StatusForbidden)
	return false
}
