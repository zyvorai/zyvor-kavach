// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writePolicy(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "response.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestResponsePolicy(t *testing.T) {
	p, err := LoadResponsePolicy(writePolicy(t, `{"kill":true,"isolate":true,"management_allow":["10.0.0.5","2001:db8::/32","192.0.2.9/24"]}`))
	if err != nil || !p.Kill || !p.Isolate || len(p.allow) != 3 || p.allow[2].String() != "192.0.2.0/24" || p.MaxIsolationMinutes != responseDefaultMinutes {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := LoadResponsePolicy(writePolicy(t, `{}`)); err != nil || p.Kill || p.Isolate {
		t.Fatalf("an empty policy must allow nothing: %+v %v", p, err)
	}
	for name, body := range map[string]string{
		"isolate without allowlist": `{"isolate":true}`,
		"allow everything":          `{"isolate":true,"management_allow":["0.0.0.0/0"]}`,
		"allow everything v6":       `{"isolate":true,"management_allow":["::/0"]}`,
		"not an address":            `{"management_allow":["admin.example"]}`,
		"injection":                 `{"management_allow":["10.0.0.1 accept; flush ruleset"]}`,
		"unknown key":               `{"kill":true,"protected":["x"]}`,
		"too long":                  `{"max_isolation_minutes":100000}`,
	} {
		if _, err := LoadResponsePolicy(writePolicy(t, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	path := writePolicy(t, `{"kill":true}`)
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadResponsePolicy(path); err == nil {
		t.Error("a world-writable policy was accepted")
	}
}

func TestResponseSignature(t *testing.T) {
	cred := "zedr_" + strings.Repeat("a", 64)
	key := agentResponseKey(cred)
	env, err := signResponse(key, responseReply{Host: "h1", Nonce: "n1", Commands: []responseCommand{{ID: "c", Action: responseKill, PID: 5, Start: "9"}}})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := openResponse(key, env, "h1", "n1"); err != nil || len(r.Commands) != 1 {
		t.Fatalf("%v %+v", err, r)
	}
	tampered := env
	tampered.Payload = []byte(strings.Replace(string(env.Payload), `"pid":5`, `"pid":6`, 1))
	for name, f := range map[string]func() error{
		"tampered":   func() error { _, e := openResponse(key, tampered, "h1", "n1"); return e },
		"other key":  func() error { _, e := openResponse(agentResponseKey(cred+"b"), env, "h1", "n1"); return e },
		"other host": func() error { _, e := openResponse(key, env, "h2", "n1"); return e },
		"replayed":   func() error { _, e := openResponse(key, env, "h1", "n2"); return e },
		"unsigned":   func() error { _, e := openResponse(key, responseEnvelope{Payload: env.Payload}, "h1", "n1"); return e },
	} {
		if f() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// fakeProc builds a /proc with the given processes: pid -> parent, executable, flags.
func fakeProcTable(t *testing.T, procs map[int]struct {
	ppid  int
	exe   string
	flags int
}) string {
	t.Helper()
	root := t.TempDir()
	for pid, p := range procs {
		dir := filepath.Join(root, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		stat := strconv.Itoa(pid) + " (x) S " + strconv.Itoa(p.ppid) + " 1 1 0 -1 " + strconv.Itoa(p.flags) + strings.Repeat(" 0", 12) + " 777\n"
		for name, body := range map[string]string{"stat": stat, "cmdline": "x", "status": "Uid:\t0\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if p.exe != "" {
			if err := os.Symlink(p.exe, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func TestProtectedProcess(t *testing.T) {
	old := rootOwned
	rootOwned = func(string) bool { return true }
	defer func() { rootOwned = old }()
	type p = struct {
		ppid  int
		exe   string
		flags int
	}
	root := fakeProcTable(t, map[int]p{
		1: {0, "/usr/lib/systemd/systemd", 0}, 2: {0, "", pfKthread},
		50: {1, "/usr/bin/bash", 0}, 100: {50, "/usr/local/bin/kavach", 0},
		200: {1, "/usr/sbin/sshd", 0}, 201: {1, "/usr/sbin/sshd (deleted)", 0},
		300: {1, "/tmp/sshd", 0}, 301: {1, "/usr/bin/python3", 0}, 302: {1, "/opt/db/bin/dbd", 0},
		303: {1, "", 0}, 304: {1, "/usr/local/bin/kavach", 0},
	})
	for pid, want := range map[int]bool{
		1: false, 2: false, 50: false, 100: false, 200: false, 201: false, 303: false, 304: false, 302: false, 999: false,
		300: true, // the name of a critical program in a directory anyone can write protects nothing
		301: true,
	} {
		err := protectedProcess(root, pid, 100, []string{"dbd"})
		if (err == nil) != want {
			t.Errorf("pid %d: killable=%v, want %v (%v)", pid, err == nil, want, err)
		}
	}
}

type fakeFirewall struct {
	table   bool
	applied []string
	fail    error
}

func (f *fakeFirewall) Apply(_ context.Context, rules string) error {
	if f.fail != nil {
		return f.fail
	}
	renew := strings.HasPrefix(rules, "delete table")
	if renew && !f.table {
		return errors.New("no such table")
	}
	f.table = true
	f.applied = append(f.applied, rules)
	return nil
}
func (f *fakeFirewall) Present(context.Context) bool { return f.table }
func (f *fakeFirewall) Remove(context.Context) error { f.table = false; return nil }

type responseHarness struct {
	t      *testing.T
	api    http.Handler
	srv    *httptest.Server
	cred   string
	agent  *responseAgent
	fw     *fakeFirewall
	killed []int
	clock  time.Time
	down   bool
}

func newResponseHarness(t *testing.T, policy string) *responseHarness {
	t.Helper()
	t.Setenv(responseEnv, "1")
	t.Setenv("KAVACH_RATE_LIMIT", "0")
	dir := t.TempDir()
	store, err := testStore(t, dir+"/f.jsonl", 100)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := OpenCredentialRegistry(dir + "/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	savedA := globalActionLog
	t.Cleanup(func() { globalActionLog = savedA })
	h := &responseHarness{t: t, api: APIWithCredentials(rbacToken, store, reg), fw: &fakeFirewall{}, clock: time.Now()}
	if h.cred, err = reg.Issue("h1"); err != nil {
		t.Fatal(err)
	}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.down {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		h.api.ServeHTTP(w, r)
	}))
	t.Cleanup(h.srv.Close)
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{}}
	pin, err := PinServerDialer(client, h.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	h.agent, err = newResponseAgent(ResponseAgentOptions{Endpoint: h.srv.URL, Credential: h.cred, Host: "h1", Client: client,
		PolicyFile: writePolicy(t, policy), StateDir: t.TempDir(), Pin: pin})
	if err != nil {
		t.Fatal(err)
	}
	h.agent.fw = h.fw
	h.agent.now = func() time.Time { return h.clock }
	h.agent.kill = func(pid int, _ string, _ []string) error { h.killed = append(h.killed, pid); return nil }
	h.poll()
	return h
}

func (h *responseHarness) poll() {
	h.t.Helper()
	if err := h.agent.once(context.Background()); err != nil && !h.down {
		h.t.Fatal(err)
	}
}

func (h *responseHarness) call(bearer, method, path, body string) (int, []byte) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	h.api.ServeHTTP(w, r)
	return w.Code, w.Body.Bytes()
}

func (h *responseHarness) order(body string) string {
	h.t.Helper()
	code, b := h.call(rbacToken, "POST", "/v1/response/commands", body)
	var o responseOrder
	if code != 200 || json.Unmarshal(b, &o) != nil {
		h.t.Fatalf("order: %d %s", code, b)
	}
	if code, b = h.call(rbacToken, "POST", "/v1/response/commands/"+o.ID+"/decision", `{"decision":"approve","confirm":"h1"}`); code != 200 {
		h.t.Fatalf("approve: %d %s", code, b)
	}
	return o.ID
}

func (h *responseHarness) status(id string) string {
	h.t.Helper()
	_, b := h.call(rbacToken, "GET", "/v1/response", "")
	var out struct{ Commands []responseOrder }
	if err := json.Unmarshal(b, &out); err != nil {
		h.t.Fatal(err)
	}
	for _, o := range out.Commands {
		if o.ID == id {
			return o.Status
		}
	}
	return ""
}

const bothAllowed = `{"kill":true,"isolate":true,"management_allow":["192.0.2.10"],"max_isolation_minutes":30}`

func TestResponseKillFlow(t *testing.T) {
	h := newResponseHarness(t, bothAllowed)
	code, b := h.call(rbacToken, "POST", "/v1/response/commands", `{"host":"h1","action":"kill","pid":4242,"process_start":"99"}`)
	var o responseOrder
	if code != 200 || json.Unmarshal(b, &o) != nil {
		t.Fatalf("%d %s", code, b)
	}
	h.poll()
	if len(h.killed) != 0 {
		t.Fatal("killed before approval")
	}
	for _, confirm := range []string{"", "h2"} {
		if code, _ := h.call(rbacToken, "POST", "/v1/response/commands/"+o.ID+"/decision", `{"decision":"approve","confirm":"`+confirm+`"}`); code != 400 {
			t.Fatalf("approved with confirm %q: %d", confirm, code)
		}
	}
	if code, _ := h.call(h.cred, "POST", "/v1/response/commands/"+o.ID+"/decision", `{"decision":"approve","confirm":"h1"}`); code != 401 {
		t.Fatalf("a host credential approved: %d", code)
	}
	if code, b := h.call(rbacToken, "POST", "/v1/response/commands/"+o.ID+"/decision", `{"decision":"approve","confirm":"h1"}`); code != 200 {
		t.Fatalf("approve: %d %s", code, b)
	}
	h.poll()
	h.poll()
	if len(h.killed) != 1 || h.killed[0] != 4242 || h.status(o.ID) != "done" {
		t.Fatalf("killed %v, status %s", h.killed, h.status(o.ID))
	}
	_, audit := h.call(rbacToken, "GET", "/v1/audit/actions", "")
	for _, want := range []string{"requested kill h1 pid=4242", "approved kill", "collected kill", "done kill"} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit log lacks %q", want)
		}
	}
}

func TestResponseServerRefusals(t *testing.T) {
	h := newResponseHarness(t, `{"kill":true}`)
	for body, want := range map[string]int{
		`{"host":"h1","action":"isolate","minutes":10}`:                     409, // not allowed by the host
		`{"host":"h9","action":"kill","pid":5,"process_start":"1"}`:         409, // no such agent
		`{"host":"h1","action":"kill","pid":1,"process_start":"1"}`:         400,
		`{"host":"h1","action":"kill","pid":5}`:                             400,
		`{"host":"h1","action":"run","command":"id"}`:                       400,
		`{"host":"h1","action":"kill","pid":5,"process_start":"1; reboot"}`: 400,
	} {
		if code, b := h.call(rbacToken, "POST", "/v1/response/commands", body); code != want {
			t.Errorf("%s: %d %s, want %d", body, code, b, want)
		}
	}
	// The admin token cannot collect orders.
	if code, _ := h.call(rbacToken, "POST", "/v1/response/agent/poll", `{"host":"h1","nonce":"`+strings.Repeat("a", 32)+`"}`); code != 401 {
		t.Errorf("admin token polled: %d", code)
	}
	// A host that holds the admin token does not get response actions at all.
	o := h.agent.opt
	o.Credential = rbacToken
	if _, err := newResponseAgent(o); err == nil {
		t.Error("the agent accepted the admin token as its credential")
	}
}

func TestResponseIsOffByDefault(t *testing.T) {
	h := newResponseHarness(t, bothAllowed)
	t.Setenv(responseEnv, "")
	mux := http.NewServeMux()
	reg, _ := OpenCredentialRegistry(t.TempDir() + "/a.json")
	store, _ := testStore(t, t.TempDir()+"/f.jsonl", 10)
	registerResponseRoutes(mux, rbacToken, store, reg)
	h.api = mux
	if code, _ := h.call(rbacToken, "POST", "/v1/response/commands", `{"host":"h1","action":"release"}`); code != 409 {
		t.Errorf("server without %s took an order: %d", responseEnv, code)
	}
}

func TestResponseHostPolicyWins(t *testing.T) {
	h := newResponseHarness(t, bothAllowed)
	id := h.order(`{"host":"h1","action":"kill","pid":4242,"process_start":"99"}`)
	// Turned off on the host after the order was approved.
	if err := os.WriteFile(h.agent.opt.PolicyFile, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h.poll()
	if len(h.killed) != 0 || h.status(id) != "failed" {
		t.Fatalf("killed %v, status %s", h.killed, h.status(id))
	}
}

func TestResponseIsolationLifecycle(t *testing.T) {
	isolate := func(t *testing.T) (*responseHarness, string) {
		h := newResponseHarness(t, bothAllowed)
		id := h.order(`{"host":"h1","action":"isolate","minutes":200}`)
		h.poll()
		if !h.fw.table || h.status(id) != "done" || h.agent.state.Isolation == nil {
			t.Fatalf("not isolated: %s", h.status(id))
		}
		if d := h.agent.state.Isolation.Deadline.Sub(h.clock); d != 30*time.Minute {
			t.Fatalf("the host's maximum was not applied: %v", d)
		}
		rules := h.fw.applied[0]
		for _, want := range []string{"ip saddr 192.0.2.10/32 accept", "ip daddr 192.0.2.10/32 accept", "ip daddr 127.0.0.1 tcp dport", "meta nfproto @lease drop", "timeout 120s", "policy accept"} {
			if !strings.Contains(rules, want) {
				t.Fatalf("rules lack %q:\n%s", want, rules)
			}
		}
		h.clock = h.clock.Add(responseRenewEvery)
		h.poll()
		if len(h.fw.applied) != 2 || !strings.HasPrefix(h.fw.applied[1], "delete table") {
			t.Fatalf("not renewed: %d", len(h.fw.applied))
		}
		return h, id
	}
	ended := func(t *testing.T, h *responseHarness, id string) {
		t.Helper()
		if h.fw.table || h.agent.state.Isolation != nil {
			t.Fatal("still isolated")
		}
		h.down = false
		h.poll()
		h.poll()
		if h.fw.table {
			t.Fatal("isolated again")
		}
		if got := h.status(id); got != "lifted" {
			t.Fatalf("status %s", got)
		}
	}
	t.Run("server lost", func(t *testing.T) {
		h, id := isolate(t)
		h.down = true
		h.clock = h.clock.Add(responseLease)
		h.poll()
		ended(t, h, id)
	})
	t.Run("time ran out", func(t *testing.T) {
		h, id := isolate(t)
		h.clock = h.clock.Add(31 * time.Minute)
		h.poll()
		ended(t, h, id)
	})
	t.Run("removed on the host", func(t *testing.T) {
		h, id := isolate(t)
		h.fw.table = false
		h.clock = h.clock.Add(responseRenewEvery)
		h.poll()
		ended(t, h, id)
	})
	t.Run("turned off on the host", func(t *testing.T) {
		h, id := isolate(t)
		if err := os.WriteFile(h.agent.opt.PolicyFile, []byte(`{"kill":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		h.poll()
		ended(t, h, id)
	})
	t.Run("released from the console", func(t *testing.T) {
		h, id := isolate(t)
		h.order(`{"host":"h1","action":"release"}`)
		h.poll()
		ended(t, h, id)
	})
	t.Run("rules that cut the server are rolled back", func(t *testing.T) {
		h := newResponseHarness(t, bothAllowed)
		id := h.order(`{"host":"h1","action":"isolate","minutes":10}`)
		h.agent.fw = &cuttingFirewall{h.fw, h}
		h.poll()
		if h.fw.table || h.agent.state.Isolation != nil {
			t.Fatal("still isolated")
		}
		h.down = false
		h.poll()
		if got := h.status(id); got != "failed" {
			t.Fatalf("status %s", got)
		}
	})
}

// cuttingFirewall is a rule set that loses the server.
type cuttingFirewall struct {
	*fakeFirewall
	h *responseHarness
}

func (c *cuttingFirewall) Apply(ctx context.Context, rules string) error {
	c.h.down = true
	return c.fakeFirewall.Apply(ctx, rules)
}

// With roles on, asking needs write permission, approving needs an administrator, and nobody approves their own.
func TestResponseRoles(t *testing.T) {
	t.Setenv(responseEnv, "1")
	h := newRBACHarness(t)
	w := h.do(h.master, "POST", "/v1/agents/enroll", `{"host":"h1"}`)
	var enrolled struct{ Token string }
	if json.Unmarshal(w.Body.Bytes(), &enrolled) != nil || enrolled.Token == "" {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	host := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+enrolled.Token) }
	if w := h.do(host, "POST", "/v1/response/agent/poll", `{"host":"h1","nonce":"`+strings.Repeat("a", 32)+`","kill":true}`); w.Code != 200 {
		t.Fatalf("poll: %d %s", w.Code, w.Body)
	}
	body := `{"host":"h1","action":"kill","pid":7,"process_start":"1"}`
	for _, who := range []string{"viewer/console", "viewer/token", "mssp/console"} {
		if w := h.do(h.cred[who], "POST", "/v1/response/commands", body); w.Code != 403 {
			t.Errorf("%s asking: %d", who, w.Code)
		}
	}
	w = h.do(h.cred["admin/console"], "POST", "/v1/response/commands", body)
	var o responseOrder
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &o) != nil {
		t.Fatalf("ask: %d %s", w.Code, w.Body)
	}
	path, approve := "/v1/response/commands/"+o.ID+"/decision", `{"decision":"approve","confirm":"h1"}`
	for _, who := range []string{"analyst/console", "viewer/token", "mssp/console", "admin/console"} {
		if w := h.do(h.cred[who], "POST", path, approve); w.Code != 403 {
			t.Errorf("%s approving: %d", who, w.Code)
		}
	}
	if w := h.do(h.master, "POST", path, approve); w.Code != 200 {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
}
