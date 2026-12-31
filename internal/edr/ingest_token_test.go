// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	ingestAdmin = "0123456789abcdef0123456789abcdef"
	ingestOnly  = "fedcba9876543210fedcba9876543210"
)

func ingestServer(t *testing.T) (*httptest.Server, *CredentialRegistry) {
	t.Helper()
	t.Setenv(IngestTokenEnv, ingestOnly)
	t.Setenv("KAVACH_RATE_LIMIT", "0")
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "findings.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := OpenCredentialRegistry(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(APIWithCredentials(ingestAdmin, store, registry))
	t.Cleanup(s.Close)
	return s, registry
}

func call(t *testing.T, s *httptest.Server, token, method, path, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, s.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := s.Client().Do(req.WithContext(ctx))
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(b)
}

// Every registered route that the agent does not call refuses the ingest token, with and without RBAC.
func TestIngestTokenIsRefusedEverywhereElse(t *testing.T) {
	for _, rbac := range []string{"", "1"} {
		t.Setenv("KAVACH_RBAC", rbac)
		s, _ := ingestServer(t)
		refused := 0
		for route := range registeredRoutes(t) {
			method, path, _ := strings.Cut(route, " ")
			path = strings.ReplaceAll(path, "{}", "x")
			if ingestRoute(method, path) {
				continue
			}
			refused++
			if code, _ := call(t, s, ingestOnly, method, path, "{}"); code != http.StatusForbidden {
				t.Errorf("rbac=%q %s %s = %d, want 403", rbac, method, path, code)
			}
		}
		if refused < 100 {
			t.Fatalf("only %d routes were tried", refused)
		}
		// Named, so that a change to ingestRoute cannot drop them from the loop above unnoticed.
		for _, route := range []string{
			"GET /v1/findings", "GET /v1/events", "GET /v1/events/dns", "GET /v1/events/summary", "GET /v1/inventory", "GET /v1/ai-posture",
			"GET /v1/network-events", "GET /v1/agents", "GET /v1/users", "GET /v1/tokens", "GET /metrics", "POST /v1/tokens", "POST /v1/users",
			"POST /v1/agents/revoke", "POST /v1/response/commands", "POST /v1/response/agent/poll", "POST /v1/session",
		} {
			method, path, _ := strings.Cut(route, " ")
			if code, _ := call(t, s, ingestOnly, method, path, "{}"); code != http.StatusForbidden {
				t.Errorf("rbac=%q %s = %d, want 403", rbac, route, code)
			}
		}
		// Refusals are not counted as guesses, and the other credentials are unaffected.
		if code, _ := call(t, s, ingestAdmin, "GET", "/v1/findings", ""); code != http.StatusOK {
			t.Errorf("admin token = %d, want 200", code)
		}
		if code, _ := call(t, s, "not-a-token-not-a-token-not-a-token", "POST", "/v1/network-events", "{}"); code != http.StatusUnauthorized {
			t.Errorf("unknown token = %d, want 401", code)
		}
	}
}

// What the agent sends is accepted with the ingest token, through the agent's own code.
func TestAgentRunsOnTheIngestToken(t *testing.T) {
	for _, rbac := range []string{"", "1"} {
		t.Setenv("KAVACH_RBAC", rbac)
		t.Setenv(selfTestEnv, "1")
		t.Setenv(selfEnrollEnv, "1")
		s, registry := ingestServer(t)
		ctx, now, client := context.Background(), time.Now().UTC(), s.Client()

		if err := newHeartbeater(s.URL, ingestOnly, "node-1", t.TempDir(), client).send(ctx, "proc-poll", 0); err != nil {
			t.Fatalf("enroll and heartbeat: %v", err)
		}
		if st := registry.Status(time.Now(), time.Minute); len(st) != 1 || st[0].State != "online" {
			t.Fatalf("status = %+v", st)
		}
		q := Queue{Dir: t.TempDir(), Limit: 10}
		if _, err := q.EnqueueBatch([]Event{{ID: "e1", Host: "node-1", PID: 2, Time: now, Command: "true"}}); err != nil {
			t.Fatal(err)
		}
		if n, err := newQueueSender(q, s.URL, ingestOnly, client).flush(ctx); err != nil || n != 1 {
			t.Fatalf("event batch: %d, %v", n, err)
		}
		if err := SendFileEvent(ctx, s.URL, ingestOnly, FileEvent{Host: "node-1", Time: now, Path: "/etc/hosts", Operation: "modify"}, client); err != nil {
			t.Fatalf("file event: %v", err)
		}
		for _, domain := range hostInventoryDomains {
			if err := postInventory(ctx, s.URL, ingestOnly, domain, "node-1", nil, true, client); err != nil {
				t.Fatalf("inventory %s: %v", domain, err)
			}
		}
		stamp := now.Format(time.RFC3339Nano)
		for path, body := range map[string]string{
			"/v1/events":         `{"host":"node-1","pid":3,"time":"` + stamp + `"}`,
			"/v1/network-events": `{"host":"node-1","time":"` + stamp + `","pid":3,"source":"10.0.0.1:40000","destination":"10.0.0.2:443","protocol":"tcp"}`,
			"/v1/events/dns":     `{"host":"node-1","time":"` + stamp + `","query":"example.com"}`,
			"/v1/ai-posture":     `{"host":"node-1","time":"` + stamp + `"}`,
		} {
			if code, reply := call(t, s, ingestOnly, "POST", path, body); code != http.StatusOK {
				t.Errorf("rbac=%q POST %s = %d %s", rbac, path, code, reply)
			}
		}
		tests := &selfTestRunner{endpoint: s.URL, token: ingestOnly, host: "node-1", client: client, run: runSelfTestProbe}
		if err := tests.once(ctx); err != nil {
			t.Fatalf("self-test poll: %v", err)
		}
		for _, path := range []string{"/v1/selftest/agent/claim", "/v1/selftest/agent/report"} {
			if code, _ := call(t, s, ingestOnly, "POST", path, `{"host":"node-1","id":"none","pid":1,"exe":"/x"}`); code != http.StatusConflict {
				t.Errorf("POST %s = %d, want 409 (authenticated, no such order)", path, code)
			}
		}
	}
}

func TestIngestTokenLimits(t *testing.T) {
	t.Setenv("KAVACH_RESPONSE", "1")
	s, registry := ingestServer(t)
	enroll := func(body string) (int, string) { return call(t, s, ingestOnly, "POST", "/v1/agents/enroll", body) }

	if code, _ := enroll(`{"host":"node-1"}`); code != http.StatusForbidden {
		t.Errorf("enroll without self = %d, want 403", code)
	}
	// A credential an administrator issued is left alone, used or not.
	admin, err := registry.Issue("by-hand")
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := enroll(`{"host":"by-hand","self":true}`); code != http.StatusConflict {
		t.Errorf("enroll over an administrator's credential = %d, want 409", code)
	}
	if !registry.Verify("by-hand", admin) {
		t.Error("the administrator's credential was replaced")
	}
	// Response orders are collected with an administrator-issued credential, never a self-enrolled one.
	self, err := registry.IssueSelf("node-1")
	if err != nil {
		t.Fatal(err)
	}
	poll := func(host, token string) int {
		code, _ := call(t, s, token, "POST", "/v1/response/agent/poll", `{"host":"`+host+`","nonce":"`+strings.Repeat("a", 32)+`"}`)
		return code
	}
	if code := poll("node-1", self); code != http.StatusUnauthorized {
		t.Errorf("poll with a self-enrolled credential = %d, want 401", code)
	}
	if code := poll("by-hand", admin); code != http.StatusOK {
		t.Errorf("poll with an administrator-issued credential = %d, want 200", code)
	}
	for _, body := range []string{`{"domain":"mobile","host":"node-1","items":[{}]}`, `{"domain":"sbom","items":[{}]}`} {
		if code, _ := call(t, s, ingestOnly, "POST", "/v1/inventory", body); code != http.StatusForbidden {
			t.Errorf("inventory %s = %d, want 403", body, code)
		}
	}
}

func TestIngestTokenOffWhenItIsTheAdminToken(t *testing.T) {
	t.Setenv(IngestTokenEnv, ingestAdmin)
	s := httptest.NewServer(ingestGuard(ingestAdmin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	defer s.Close()
	if code, _ := call(t, s, ingestAdmin, "GET", "/v1/findings", ""); code != http.StatusOK {
		t.Errorf("admin token = %d, want 200", code)
	}
}
