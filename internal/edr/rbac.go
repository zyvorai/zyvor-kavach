// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"net/http"
	"strings"
)

// With KAVACH_RBAC=1 the four built-in roles are an authorisation boundary: rbacGuard sits in front of every route,
// works out who is calling from the credential alone (never from a header the caller sets), and refuses anything the
// role does not grant. A write route nobody has classified needs admin, so a route added later is closed until
// someone decides who else may call it. Handlers keep their own checks; the guard only ever takes access away.

// Permissions a route can need.
const (
	permPublic = "public" // no credential needed by the guard (sign-in, canary trip)
	permRead   = "read"
	permSelf   = "self" // a person's own account: any signed-in role
	permTriage = "triage"
	permHunt   = "hunt"
	permCases  = "cases"
	permWrite  = "write"
	permIngest = "ingest"
	permAdmin  = "admin"
)

// routeRules are matched against whole path segments ("{}" matches one segment, a trailing "/" matches anything
// below). The longest matching rule wins. A non-read request that matches nothing needs admin.
var routeRules = []struct{ pattern, perm string }{
	{"/v1/session", permPublic},
	{"/v1/logout", permPublic},
	{"/v1/deception/trip", permPublic},
	{"/c/{}", permPublic},
	{"/v1/account/", permSelf},

	{"/v1/incidents/transition", permTriage},
	{"/v1/detections/triage", permTriage},
	{"/v1/feedback", permTriage},

	{"/v1/hunts/packs/", permHunt},
	{"/v1/hunts/run-all", permHunt},
	{"/v1/hunts/schedules", permHunt},
	{"/v1/queries/", permHunt},
	{"/v1/saved-searches", permHunt},
	{"/v1/ai/", permHunt},

	{"/v1/cases", permCases},
	{"/v1/cases/", permCases},
	{"/v1/notes", permCases},
	{"/v1/chains/", permCases},
	{"/v1/journal", permCases},
	{"/v1/evidence/cases/", permCases},

	{"/v1/ai-posture", permIngest},
	{"/v1/events", permIngest},
	{"/v1/events/", permIngest},
	{"/v1/file-events", permIngest},
	{"/v1/network-events", permIngest},
	{"/v1/inventory", permIngest},
	{"/v1/k8s/", permIngest},
	{"/v1/agents/heartbeat", permIngest},
	{"/v1/ebpf/events", permIngest},
	{"/v1/auth/logs", permIngest},
	{"/v1/web/", permIngest},
	{"/v1/net/", permIngest},
	{"/v1/netcfg/", permIngest},
	{"/v1/idp/logs", permIngest},
	{"/v1/zscaler/logs", permIngest},
	{"/v1/zscaler/zdx", permIngest},
	{"/v1/cloudflare/logs", permIngest},
	{"/v1/umbrella/logs", permIngest},
	{"/v1/ransom/logs", permIngest},
	{"/v1/cloud/audit/events", permIngest},
	{"/v1/finance/events", permIngest},
	{"/v1/sectors/events", permIngest},
	{"/v1/identity/events", permIngest},
	{"/v1/evidence/import", permIngest},
	{"/v1/syslog/parse", permIngest},

	{"/v1/actions", permWrite},
	{"/v1/advisories/feeds/refresh", permWrite},
	{"/v1/alerts/", permWrite},
	{"/v1/bas", permWrite},
	{"/v1/cloudflare/policy", permWrite},
	{"/v1/zscaler/policy", permWrite},
	{"/v1/connectors", permWrite},
	{"/v1/containment", permWrite}, // a request ledger: nothing in it is enforced
	{"/v1/containment/", permWrite},
	{"/v1/content/", permWrite},
	{"/v1/deception/", permWrite},
	{"/v1/detections/scheduled", permWrite},
	{"/v1/detections/scheduled/", permWrite},
	{"/v1/device-control", permWrite},
	{"/v1/digests", permWrite},
	{"/v1/digests/send-now", permWrite},
	{"/v1/ebpf/features/", permWrite},
	{"/v1/exceptions", permWrite},
	{"/v1/exceptions/", permWrite},
	{"/v1/exclusions", permWrite},
	{"/v1/forensics", permWrite},
	{"/v1/fusion/", permWrite},
	{"/v1/host-groups", permWrite},
	{"/v1/hunts/limits", permWrite},
	{"/v1/intel/", permWrite},
	{"/v1/ioa", permWrite},
	{"/v1/ioc", permWrite},
	{"/v1/ioc/import", permWrite},
	{"/v1/itsm/", permWrite},
	{"/v1/lab/", permWrite},
	{"/v1/ml/", permWrite},
	{"/v1/overwatch/", permWrite},
	{"/v1/posture/assets", permWrite},
	{"/v1/posture/baseline", permWrite},
	{"/v1/prevention/", permWrite},
	{"/v1/regression/", permWrite},
	{"/v1/regulatory/", permWrite},
	{"/v1/reports/", permWrite},
	{"/v1/response/commands", permWrite}, // asking; approving is below
	{"/v1/response/commands/", permAdmin},
	{"/v1/rtr/", permWrite}, // read-only command ledger
	{"/v1/rules", permWrite},
	{"/v1/rules/", permWrite},
	{"/v1/spotlight/", permWrite},
	{"/v1/tuning/", permWrite},
	{"/v1/validate/", permWrite},
	{"/v1/vulns/", permWrite},
	{"/v1/watchlists", permWrite},

	// Admin only. Listed for the reader: anything unlisted is admin too.
	{"/v1/content/snapshots", permAdmin},
	{"/v1/users", permAdmin},
	{"/v1/users/", permAdmin},
	{"/v1/tokens", permAdmin},
	{"/v1/agents/enroll", permAdmin},
	{"/v1/agents/revoke", permAdmin},
	{"/v1/governance/", permAdmin},
	{"/v1/rbac/", permAdmin},
	{"/v1/exposure/", permAdmin},
	{"/v1/guestkit/", permAdmin},
}

// adminReads are the GET routes that show who has access.
var adminReads = []string{"/v1/users", "/v1/users/sessions", "/v1/tokens"}

func routeMatch(pattern, path string) (int, bool) {
	p := strings.Split(pattern, "/")
	s := strings.Split(path, "/")
	prefix := strings.HasSuffix(pattern, "/")
	if prefix {
		p = p[:len(p)-1]
		if len(s) <= len(p) {
			return 0, false
		}
	} else if len(s) != len(p) {
		return 0, false
	}
	for i := range p {
		if p[i] != "{}" && p[i] != s[i] {
			return 0, false
		}
	}
	score := len(p) * 2
	if !prefix {
		score++
	}
	return score, true
}

// routePermission says what a request needs.
func routePermission(method, path string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		for _, p := range adminReads {
			if path == p {
				return permAdmin
			}
		}
		return permRead
	}
	best, perm := -1, ""
	for _, rule := range routeRules {
		if n, ok := routeMatch(rule.pattern, path); ok && n > best {
			best, perm = n, rule.perm
		}
	}
	if perm == permPublic || perm == permSelf {
		return perm
	}
	if viewerMayCall(method, path) {
		return permRead // a POST that only queries, analyses, previews or exports
	}
	if perm == "" {
		return permAdmin
	}
	return perm
}

func roleAllows(role, perm string) bool {
	if perm == permPublic || perm == permSelf {
		return true
	}
	return hasPerm(rolePermissions(role), perm)
}

// agentRoute is a route an enrolled host credential may call. The handler verifies that credential.
func agentRoute(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	switch path {
	case "/v1/selftest/agent/claim", "/v1/selftest/agent/report", "/v1/events", "/v1/file-events", "/v1/network-events", "/v1/inventory", "/v1/agents/heartbeat", "/v1/ebpf/events", "/v1/ai-posture", "/v1/response/agent/poll", "/v1/response/agent/result":
		return true
	}
	return strings.HasPrefix(path, "/v1/events/")
}

// principal is who a request's credential belongs to. Kind is "" when it names nobody.
type principal struct {
	Kind string // admin-token | user-token | session (shared token) | console | oidc
	User string // empty for the shared token
	Role string
	SID  string
}

type principalKey struct{}

// identify works out the caller from the credential. The shared bearer token wins, then a personal token, then the
// session cookie.
func identify(secret string, r *http.Request) principal {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if secret != "" && secureEqual(got, secret) {
		return principal{Kind: "admin-token", Role: "admin"}
	}
	if p, ok := requestUserToken(r); ok {
		return principal{Kind: "user-token", User: p.User, Role: p.Role}
	}
	user, sid, ok := parseSession(r, secret)
	switch {
	case !ok:
		return principal{}
	case user == "":
		// The person signed in with the shared token, which is the administrator's credential. Without RBAC a
		// console session has always been less than the token itself, and stays so.
		if rbacEnabled() {
			return principal{Kind: "session", Role: "admin"}
		}
		return principal{Kind: "session", Role: "analyst"}
	case isOIDCUser(user):
		return principal{Kind: "oidc", User: user, Role: sessionRoleOf(user, sid), SID: sid}
	}
	return principal{Kind: "console", User: user, Role: sessionRoleOf(user, sid), SID: sid}
}

func withPrincipal(r *http.Request, p principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
}

func requestPrincipal(r *http.Request) (principal, bool) {
	p, ok := r.Context().Value(principalKey{}).(principal)
	return p, ok
}

// isAdminRequest is true for the shared bearer token and, with RBAC, for anyone whose role is admin.
func isAdminRequest(r *http.Request, token string) bool {
	if token != "" && secureEqual(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), token) {
		return true
	}
	if !rbacEnabled() {
		return false
	}
	p, ok := requestPrincipal(r)
	return ok && p.Role == "admin"
}

// isNamedAdmin is an administrator signed in as a person (console or single sign-on). A personal token never counts
// for managing access: a token must not be able to mint more of it.
func isNamedAdmin(r *http.Request) bool {
	p, ok := requestPrincipal(r)
	return ok && rbacEnabled() && (p.Kind == "console" || p.Kind == "oidc") && p.Role == "admin"
}

// rbacGuard refuses what the caller's role does not grant. It does nothing unless KAVACH_RBAC is on.
func rbacGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rbacEnabled() {
			next.ServeHTTP(w, r)
			return
		}
		perm := routePermission(r.Method, r.URL.Path)
		p, _ := requestPrincipal(r)
		switch {
		case perm == permPublic:
		case p.Kind == "":
			// Nobody we know. Reads are authenticated by their handlers; writes are only passed on where the
			// handler verifies an agent's own credential.
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && !agentRoute(r.Method, r.URL.Path) && !isIngestRequest(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		case !roleAllows(p.Role, perm):
			http.Error(w, "forbidden: the "+p.Role+" role does not have the "+perm+" permission", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
