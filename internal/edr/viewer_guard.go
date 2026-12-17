// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"net/http"
	"regexp"
	"strings"
)

// A viewer is read-only. Most write endpoints only check that the caller is authenticated, so a viewer user token
// would pass them. Rather than trust every handler to remember, requests made with a viewer token are refused here
// unless they are a read: a GET, or one of the POST endpoints that only query, analyse, preview or export.
// Anything not on that list is refused, so a new write endpoint is closed to viewers by default.

// viewerPostPaths are the POST endpoints a viewer may call because they change nothing.
var viewerPostPaths = []string{
	"POST /v1/hunt/query", "POST /v1/hunt/kql", "POST /v1/hunt/seq", "POST /v1/hunt/seq/explain",
	"POST /v1/ai/chat", "POST /v1/ai/nl-hunt", "POST /v1/ai/what-if", "POST /v1/ai/assist",
	"POST /v1/actions/suggest", "POST /v1/exposure/attack-paths/evaluate",
	"POST /v1/governance/redact/preview", "POST /v1/governance/retention/preview",
	"POST /v1/content/export", "POST /v1/content/export/sigma", "POST /v1/feedback/export",
	"POST /v1/content/custom/{id}/dryrun", "POST /v1/inspect/", "POST /v1/logout",
	// A person's own account: these change only the caller's password or the caller's own sign-ins.
	"POST /v1/account/password", "DELETE /v1/account/sessions",
}

var (
	viewerExact  = map[string]bool{}
	viewerRegexp []*regexp.Regexp
)

func init() {
	for _, p := range viewerPostPaths {
		method, path, _ := strings.Cut(p, " ")
		switch {
		case strings.Contains(path, "{id}"):
			viewerRegexp = append(viewerRegexp, regexp.MustCompile("^"+method+" "+strings.ReplaceAll(regexp.QuoteMeta(path), `\{id\}`, `[^/]+`)+"$"))
		case strings.HasSuffix(path, "/"):
			viewerRegexp = append(viewerRegexp, regexp.MustCompile("^"+method+" "+regexp.QuoteMeta(path)+".*$"))
		default:
			viewerExact[p] = true
		}
	}
}

func viewerMayCall(method, path string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	key := method + " " + path
	if viewerExact[key] {
		return true
	}
	for _, re := range viewerRegexp {
		if re.MatchString(key) {
			return true
		}
	}
	return false
}

// viewerReadOnly refuses a write made with a viewer user token, or from the session of a console user whose role
// is viewer (identifySession records that). Other credentials pass through untouched.
func viewerReadOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !viewerMayCall(r.Method, r.URL.Path) {
			if p, ok := requestUserToken(r); ok && p.Role == "viewer" {
				http.Error(w, "forbidden: this token is read-only", http.StatusForbidden)
				return
			}
			if who, ok := requestSessionWho(r); ok && who.Role == "viewer" {
				http.Error(w, "forbidden: this user is read-only", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
