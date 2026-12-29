// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The expectations here are written out by hand, not derived from routeRules, so a change that widens a role shows
// up as a failure. Anything not listed for a role must be refused, including routes added later.

var rbacReadPosts = []string{
	"/v1/hunt/query", "/v1/hunt/kql", "/v1/hunt/seq", "/v1/hunt/seq/explain", "/v1/ai/chat", "/v1/ai/nl-hunt",
	"/v1/ai/what-if", "/v1/ai/assist", "/v1/actions/suggest", "/v1/exposure/attack-paths/evaluate",
	"/v1/governance/redact/preview", "/v1/governance/retention/preview", "/v1/content/export",
	"/v1/content/export/sigma", "/v1/feedback/export", "/v1/content/custom/x/dryrun", "/v1/inspect/",
	"/v1/logout", "/v1/account/password", "/v1/account/sessions",
}

var rbacAnyone = []string{"/v1/session", "/v1/deception/trip", "/c/x"}

var rbacMSSP = []string{
	"/v1/incidents/transition", "/v1/detections/triage", "/v1/feedback",
	"/v1/events", "/v1/events/", "/v1/file-events", "/v1/network-events", "/v1/inventory", "/v1/agents/heartbeat",
	"/v1/ebpf/events", "/v1/ai-posture", "/v1/auth/logs", "/v1/web/", "/v1/net/", "/v1/netcfg/", "/v1/idp/logs", "/v1/zscaler/logs",
	"/v1/zscaler/zdx", "/v1/cloudflare/logs", "/v1/umbrella/logs", "/v1/ransom/logs", "/v1/cloud/audit/events",
	"/v1/finance/events", "/v1/sectors/events", "/v1/identity/events", "/v1/evidence/import", "/v1/syslog/parse",
	"/v1/k8s/",
}

var rbacAnalystDenied = []string{
	"/v1/users", "/v1/users/", "/v1/tokens", "/v1/agents/enroll", "/v1/agents/revoke", "/v1/governance/",
	"/v1/rbac/", "/v1/exposure/", "/v1/guestkit/", "/v1/content/snapshots",
	"/v1/case-templates", "/v1/case-templates/", "/v1/fleet/slo", "/v1/posture/trend/config",
	// Ordering a probe on a host is for administrators; the agent routes are for agents.
	"/v1/selftest/",
	// Approving a response order is for administrators; its agent routes are for agents.
	"/v1/response/commands/", "/v1/response/agent/",
}

func listed(path string, list []string) bool {
	for _, p := range list {
		if path == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(path, p)) {
			return true
		}
	}
	return false
}

func writeRoutes(t *testing.T) [][2]string {
	var out [][2]string
	for norm := range registeredRoutes(t) {
		method, path := routePath(norm)
		if method != "GET" {
			out = append(out, [2]string{method, path})
		}
	}
	if len(out) < 100 {
		t.Fatalf("found only %d write routes: the scan is not a real audit", len(out))
	}
	return out
}

const rbacToken = "0123456789abcdef"

type rbacHarness struct {
	t    *testing.T
	h    http.Handler
	cred map[string]func(*http.Request) // "<role>/<kind>"
	n    int
}

func newRBACHarness(t *testing.T) *rbacHarness {
	t.Helper()
	t.Setenv("KAVACH_RBAC", "1")
	t.Setenv("KAVACH_RATE_LIMIT", "0")
	// The real work factor costs seconds per harness under the race detector, and it is not what these tests are about.
	work := passwordIterations
	passwordIterations = 1000
	t.Cleanup(func() { passwordIterations = work })
	dir := t.TempDir()
	store, err := testStore(t, dir+"/f.jsonl", 100)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := OpenCredentialRegistry(dir + "/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	savedU, savedT, savedS, savedA := globalUsers, globalTokens, globalSessions, globalActionLog
	t.Cleanup(func() { globalUsers, globalTokens, globalSessions, globalActionLog = savedU, savedT, savedS, savedA })
	h := &rbacHarness{t: t, h: APIWithCredentials(rbacToken, store, reg), cred: map[string]func(*http.Request){}}
	for _, role := range []string{"admin", "analyst", "mssp", "viewer"} {
		body := fmt.Sprintf(`{"username":"u-%s","password":"a long passphrase","role":"%s"}`, role, role)
		if w := h.do(h.master, "POST", "/v1/users", body); w.Code != 200 {
			t.Fatalf("create %s user: %d %s", role, w.Code, w.Body)
		}
		w := h.do(nil, "POST", "/v1/session", fmt.Sprintf(`{"username":"u-%s","password":"a long passphrase"}`, role))
		if w.Code != 200 || len(w.Result().Cookies()) == 0 {
			t.Fatalf("sign in %s: %d", role, w.Code)
		}
		ck := w.Result().Cookies()[0]
		h.cred[role+"/console"] = func(r *http.Request) { r.AddCookie(ck) }
		w = h.do(h.master, "POST", "/v1/tokens", fmt.Sprintf(`{"user":"t-%s","role":"%s"}`, role, role))
		var out struct{ Token string }
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Token == "" {
			t.Fatalf("create %s token: %d %s", role, w.Code, w.Body)
		}
		h.cred[role+"/token"] = func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+out.Token) }
	}
	return h
}

func (h *rbacHarness) master(r *http.Request) {
	r.Header.Set("Authorization", "Bearer "+rbacToken)
}

func (h *rbacHarness) do(auth func(*http.Request), method, path, body string) *httptest.ResponseRecorder {
	h.n++
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:1234", h.n>>16&255, h.n>>8&255, h.n&255)
	if auth != nil {
		auth(req)
	}
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, req)
	return w
}

func rbacDenied(role, path string) bool {
	if listed(path, rbacAnyone) || role == "admin" || listed(path, rbacReadPosts) {
		return false
	}
	switch role {
	case "viewer":
		return true
	case "mssp":
		return !listed(path, rbacMSSP)
	}
	return listed(path, rbacAnalystDenied)
}

// Every role, both ways of holding it, against every write route, through the real handler: what the role does not
// grant is 403. Claiming another role in a header changes nothing.
func TestRBACDeniesEveryRoleOnEveryWriteRoute(t *testing.T) {
	h := newRBACHarness(t)
	routes := writeRoutes(t)
	for _, role := range []string{"viewer", "mssp", "analyst"} {
		for _, kind := range []string{"console", "token"} {
			cred := h.cred[role+"/"+kind]
			claim := func(r *http.Request) { cred(r); r.Header.Set("X-Kavach-Role", "admin") }
			denied := 0
			for _, rt := range routes {
				if !rbacDenied(role, rt[1]) {
					continue
				}
				denied++
				if w := h.do(claim, rt[0], rt[1], "{}"); w.Code != http.StatusForbidden {
					t.Errorf("%s (%s) %s %s: %d, want 403", role, kind, rt[0], rt[1], w.Code)
				}
			}
			if denied == 0 {
				t.Fatalf("%s: nothing was denied", role)
			}
		}
	}
}

// And the other direction: the guard lets through what the role does grant, and admin everything.
func TestRBACAllowsWhatTheRoleGrants(t *testing.T) {
	t.Setenv("KAVACH_RBAC", "1")
	guard := rbacGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	for _, role := range []string{"admin", "analyst", "mssp", "viewer"} {
		for _, rt := range writeRoutes(t) {
			req := withPrincipal(httptest.NewRequest(rt[0], rt[1], nil), principal{Kind: "console", User: "u", Role: role})
			w := httptest.NewRecorder()
			guard.ServeHTTP(w, req)
			want := 200
			if rbacDenied(role, rt[1]) {
				want = 403
			}
			if w.Code != want {
				t.Errorf("%s %s %s: %d, want %d", role, rt[0], rt[1], w.Code, want)
			}
		}
	}
}

// Without a recognised credential no write route does anything.
func TestRBACRefusesUnknownCredentialsOnEveryWriteRoute(t *testing.T) {
	h := newRBACHarness(t)
	bad := func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer kvt_nope_nope")
		r.Header.Set("X-Kavach-Role", "admin")
	}
	for _, rt := range writeRoutes(t) {
		if listed(rt[1], rbacAnyone) || rt[1] == "/v1/logout" {
			continue
		}
		for _, auth := range []func(*http.Request){nil, bad} {
			if w := h.do(auth, rt[0], rt[1], "{}"); w.Code < 400 {
				t.Errorf("%s %s without a credential: %d", rt[0], rt[1], w.Code)
			}
		}
	}
}

func TestRBACAdminUserAndAccessManagement(t *testing.T) {
	h := newRBACHarness(t)
	admin := h.cred["admin/console"]
	if w := h.do(admin, "POST", "/v1/users", `{"username":"new","password":"a long passphrase","role":"mssp"}`); w.Code != 200 {
		t.Fatalf("an administrator creating a user: %d %s", w.Code, w.Body)
	}
	if w := h.do(admin, "POST", "/v1/agents/enroll", `{"host":"h1"}`); w.Code != 200 {
		t.Fatalf("an administrator enrolling an agent: %d %s", w.Code, w.Body)
	}
	if w := h.do(admin, "POST", "/v1/governance/retention/apply", `{"confirm":"purge"}`); w.Code != 200 {
		t.Fatalf("an administrator applying retention: %d %s", w.Code, w.Body)
	}
	// A personal admin token cannot mint more access.
	tok := h.cred["admin/token"]
	for _, path := range []string{"/v1/users", "/v1/tokens"} {
		if w := h.do(tok, "POST", path, `{"username":"z","user":"z","password":"a long passphrase","role":"analyst"}`); w.Code < 400 {
			t.Errorf("admin token POST %s: %d, want refused", path, w.Code)
		}
	}
	// A shared-token session is the administrator, but handing out admin needs the token or a named administrator.
	w := h.do(nil, "POST", "/v1/session", `{"token":"`+rbacToken+`"}`)
	ck := w.Result().Cookies()[0]
	shared := func(r *http.Request) { r.AddCookie(ck) }
	if w := h.do(shared, "POST", "/v1/tokens", `{"user":"z","role":"analyst"}`); w.Code != 201 {
		t.Errorf("shared session minting an analyst token: %d %s", w.Code, w.Body)
	}
	if w := h.do(shared, "POST", "/v1/tokens", `{"user":"z","role":"admin"}`); w.Code != 403 {
		t.Errorf("shared session minting an admin token: %d, want 403", w.Code)
	}
	for _, role := range []string{"viewer", "analyst", "mssp"} {
		for _, path := range []string{"/v1/users", "/v1/tokens", "/v1/users/sessions?user=u-admin"} {
			if w := h.do(h.cred[role+"/console"], "GET", path, ""); w.Code != 403 {
				t.Errorf("%s GET %s: %d, want 403", role, path, w.Code)
			}
		}
	}
}

func TestPrivilegedRolesNeedRBAC(t *testing.T) {
	t.Setenv("KAVACH_RBAC", "")
	for _, role := range []string{"admin", "mssp"} {
		if assignableRole(role) || consoleRole(role) != "viewer" {
			t.Errorf("%s without KAVACH_RBAC: assignable or more than viewer", role)
		}
	}
}

// Every change is on the record under the person who made it, refusals included, and the chain notices edits.
func TestActionAudit(t *testing.T) {
	h := newRBACHarness(t)
	h.do(h.cred["analyst/console"], "POST", "/v1/exceptions", `{}`)
	h.do(h.cred["viewer/token"], "DELETE", "/v1/ioc?id=secret-query", "")
	h.do(h.cred["analyst/token"], "POST", "/v1/hunt/query", `{"query":"process"}`) // a read: not recorded
	h.do(h.master, "POST", "/v1/events", `{}`)                                     // telemetry: not recorded
	w := h.do(h.cred["viewer/console"], "GET", "/v1/audit/actions", "")
	var out struct{ Entries []actionEntry }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	seen := map[string]int{}
	for _, e := range out.Entries {
		seen[e.Actor+" "+e.Method+" "+e.Path] = e.Status
	}
	if _, ok := seen["user:u-analyst POST /v1/exceptions"]; !ok {
		t.Errorf("analyst's change is not recorded under their name: %v", seen)
	}
	if seen["user:t-viewer DELETE /v1/ioc"] != 403 {
		t.Errorf("a refused write is not recorded: %v", seen)
	}
	for k := range seen {
		if strings.Contains(k, "hunt/query") || strings.Contains(k, "/v1/events") || strings.Contains(k, "secret-query") {
			t.Errorf("should not be recorded: %s", k)
		}
	}
	verify := func() bool {
		var v struct{ Valid bool }
		_ = json.Unmarshal(h.do(h.master, "GET", "/v1/audit/actions/verify", "").Body.Bytes(), &v)
		return v.Valid
	}
	if !verify() {
		t.Fatal("untouched record does not verify")
	}
	b, err := os.ReadFile(globalActionLog.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(globalActionLog.path, []byte(strings.Replace(string(b), "user:u-analyst", "user:somebody", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if verify() {
		t.Fatal("an edited record verifies")
	}
}

// The containment ledger's two-person rule holds with roles enforced, and the routes added with it are covered.
func TestRBACContainmentDecision(t *testing.T) {
	found := map[string]bool{}
	for _, rt := range writeRoutes(t) {
		found[rt[0]+" "+rt[1]] = true
	}
	for _, want := range []string{"POST /v1/containment/x/decision", "POST /v1/k8s/hubble", "POST /v1/k8s/inventory"} {
		if !found[want] {
			t.Fatalf("the route scan does not see %s, so the role tests do not cover it: %v", want, found)
		}
	}
	h := newRBACHarness(t)
	w := h.do(h.cred["analyst/console"], "POST", "/v1/containment", `{"host":"h1","action":"contain_request","actor":"somebody else"}`)
	var req struct{ ID, Actor string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &req) != nil || req.Actor != "user:u-analyst" {
		t.Fatalf("request: %d %s", w.Code, w.Body)
	}
	path := "/v1/containment/" + req.ID + "/decision"
	approve := `{"decision":"approve"}`
	for _, who := range []string{"analyst/console", "viewer/console", "viewer/token", "mssp/console", "mssp/token"} {
		if w := h.do(h.cred[who], "POST", path, approve); w.Code != 403 {
			t.Errorf("%s approving: %d, want 403", who, w.Code)
		}
	}
	if w := h.do(h.cred["admin/console"], "POST", path, approve); w.Code != 200 {
		t.Fatalf("another person approving: %d %s", w.Code, w.Body)
	}
}
