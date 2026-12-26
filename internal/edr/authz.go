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

// sessionOrRole admits the shared token and a console session, and with RBAC any recognised credential (rbacGuard has
// already checked its role against the route).
func sessionOrRole(r *http.Request, token string) bool {
	if secureEqual(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), token) || validSession(r, token) {
		return true
	}
	p, ok := requestPrincipal(r)
	return ok && rbacEnabled() && p.Kind != ""
}

func requireAuth(w http.ResponseWriter, r *http.Request, token string) bool {
	if bearerOrSession(r, token) {
		return true
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

// requireAdminOrSession admits the shared token, a console session or an analyst's personal token. admin says whether
// the caller has administrator rights. With RBAC the route's permission has already been checked by rbacGuard, so
// every recognised role that got this far is admitted.
func requireAdminOrSession(w http.ResponseWriter, r *http.Request, token string) (admin bool, ok bool) {
	p, found := requestPrincipal(r)
	if !found {
		p = identify(token, r)
		r = withPrincipal(r, p)
	}
	if p.Kind == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false, false
	}
	admin = isAdminRequest(r, token)
	if !admin && !rbacEnabled() && p.Role != "analyst" {
		if p.Kind == "user-token" {
			http.Error(w, "forbidden: this token is read-only", http.StatusForbidden)
		} else {
			http.Error(w, "forbidden: this user is read-only", http.StatusForbidden)
		}
		return false, false
	}
	return admin, true
}

// Role catalog. KAVACH_RBAC=1 makes these roles a boundary (see rbac.go).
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

// requestRole is the role of the request's credential. No header or environment variable can change it.
func requestRole(r *http.Request, token string) string {
	if p := identify(token, r); p.Kind != "" {
		return p.Role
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
