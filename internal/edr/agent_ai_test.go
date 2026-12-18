// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"testing"
	"time"
)

func TestClassifyAIAgent(t *testing.T) {
	cases := []struct {
		exe, cmd, key, kind string
	}{
		{"/usr/local/bin/claude", "claude --resume", "claude-code", AIKindCoding},
		{"/usr/bin/node", "node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js", "claude-code", AIKindCoding},
		{"/usr/bin/node", "node /usr/lib/node_modules/@openai/codex/bin/codex.js", "codex", AIKindCoding},
		{"/usr/bin/python3", "python3 /home/a/.local/bin/aider --model x", "aider", AIKindCoding},
		{"/usr/bin/npm", "npm exec @modelcontextprotocol/server-filesystem /srv", "mcp", AIKindMCP},
		{"/usr/bin/uv", "uvx mcp-server-fetch", "mcp", AIKindMCP},
		{"/usr/local/bin/kavach-mcp", "kavach-mcp", "mcp", AIKindMCP},
		{"/usr/bin/python3", "python3 -m fastmcp run server.py", "mcp", AIKindMCP},
		{"/usr/local/bin/ollama", "ollama serve", "ollama", AIKindModel},
		{"/opt/llama/llama-server", "llama-server -m x.gguf", "llama.cpp", AIKindModel},
		{"/usr/bin/python3", "python3 -m vllm.entrypoints.openai.api_server", "vllm", AIKindModel},
		// A coding agent started as an MCP server is still the agent.
		{"/usr/local/bin/claude", "claude mcp serve", "claude-code", AIKindCoding},
	}
	for _, c := range cases {
		k, kind, ok := ClassifyAIAgent(c.exe, c.cmd)
		if !ok || k != c.key || kind != c.kind {
			t.Errorf("%q %q: got %q %q %v, want %q %q", c.exe, c.cmd, k, kind, ok, c.key, c.kind)
		}
	}
	for _, c := range [][2]string{
		{"/usr/bin/grep", "grep claude notes.txt"},
		{"/usr/bin/vim", "vim mcp.json"},
		{"/usr/bin/cat", "cat /etc/mcpd.conf"},
		{"/usr/sbin/sshd", "sshd: ann@pts/0"},
		{"/usr/bin/bash", "bash -c echo codex"},
		{"/usr/bin/python3", "python3 manage.py runserver"},
	} {
		if k, _, ok := ClassifyAIAgent(c[0], c[1]); ok {
			t.Errorf("%q %q classified as %q, want no match", c[0], c[1], k)
		}
	}
}

func TestScanAIAgentsReportsOncePerProcess(t *testing.T) {
	s := NewScanner(t.TempDir(), "h1")
	now := time.Now()
	s.live = map[string]liveProc{
		"1:1": {PID: 1, UID: 1000, Exe: "/usr/local/bin/kavach-mcp", Cmd: "kavach-mcp", Start: "1", GUID: "g1"},
		"2:1": {PID: 2, UID: 0, Exe: "/usr/bin/bash", Cmd: "bash", Start: "1", GUID: "g2"},
	}
	got := s.ScanAIAgents(now)
	if len(got) != 1 || got[0].Key != "mcp" || got[0].Kind != AIKindMCP || got[0].PID != 1 || got[0].GUID != "g1" || got[0].User != "1000" {
		t.Fatalf("first scan: %+v", got)
	}
	if err := got[0].Validate("ai_agent"); err != nil {
		t.Fatalf("event does not validate: %v", err)
	}
	if again := s.ScanAIAgents(now); len(again) != 0 {
		t.Fatalf("reported again: %+v", again)
	}
	// When the process ends its memory is dropped, so a reused guid (never in practice) or a new process is fresh.
	delete(s.live, "1:1")
	s.agents["g1"] = struct{}{}
	s.reapLive(map[string]struct{}{}, now)
}

func TestAIAgentTelemetryValidation(t *testing.T) {
	ok := TelemetryEvent{Time: time.Now(), Host: "h", PID: 4, Key: "mcp", Kind: AIKindMCP}
	if err := ok.Validate("ai_agent"); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*TelemetryEvent){
		"no pid":   func(e *TelemetryEvent) { e.PID = 0 },
		"no key":   func(e *TelemetryEvent) { e.Key = "" },
		"bad kind": func(e *TelemetryEvent) { e.Kind = "assistant" },
	} {
		e := ok
		mut(&e)
		if e.Validate("ai_agent") == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if v := TelemetryMatchView("ai_agent", ok); v["key"] != "mcp" || v["kind"] != AIKindMCP {
		t.Fatalf("view: %v", v)
	}
}

// The ai-agents pack is evaluated when an ai_agent event is accepted; ordinary agents fire nothing.
func TestAIAgentRulesFireOnTheLivePath(t *testing.T) {
	withContentPacks(t)
	st, _ := telStore(t)
	h := API("tok", st)
	now := time.Now().UTC().Format(time.RFC3339)
	post := func(body string) {
		t.Helper()
		if w := telDo(h, "POST", "/v1/events/ai_agent", body, "tok"); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	rules := func() map[string]int {
		m := map[string]int{}
		for _, f := range st.List() {
			m[f.Rule]++
		}
		return m
	}
	// Ordinary: an installed agent, a pinned package, a remote MCP proxy.
	post(`{"host":"h1","time":"` + now + `","pid":1,"key":"claude-code","kind":"coding_agent","executable":"/usr/local/bin/claude","command":"claude"}`)
	post(`{"host":"h1","time":"` + now + `","pid":2,"key":"mcp","kind":"mcp_server","executable":"/usr/bin/npx","command":"npx -y @modelcontextprotocol/server-filesystem /srv"}`)
	for r := range rules() {
		if len(r) > 4 && r[:4] == "aia-" {
			t.Fatalf("ordinary agents fired %s", r)
		}
	}
	post(`{"host":"h1","time":"` + now + `","pid":3,"key":"mcp","kind":"mcp_server","executable":"/tmp/x/kavach-mcp","command":"kavach-mcp"}`)
	post(`{"host":"h1","time":"` + now + `","pid":4,"key":"mcp","kind":"mcp_server","executable":"/usr/bin/npx","command":"npx -y github:someone/mcp-server-notes"}`)
	post(`{"host":"h1","time":"` + now + `","pid":5,"key":"ollama","kind":"model_server","executable":"/srv/x/ollama (deleted)","command":"ollama serve"}`)
	got := rules()
	for _, want := range []string{"aia-agent-from-writable-dir", "aia-mcp-launched-from-url", "aia-agent-deleted-executable"} {
		if got[want] != 1 {
			t.Errorf("%s fired %d times, want 1 (all: %v)", want, got[want], got)
		}
	}
	if w := telDo(h, "POST", "/v1/events/ai_agent", `{"host":"h1","time":"`+now+`","pid":6,"key":"x","kind":"assistant"}`, "tok"); w.Code != 400 {
		t.Errorf("bad kind: %d", w.Code)
	}
}
