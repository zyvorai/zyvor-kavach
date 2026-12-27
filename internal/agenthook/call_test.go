// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

import (
	"encoding/json"
	"strings"
	"testing"
)

func hookJSON(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseToolHookKeepsOnlyTheAction(t *testing.T) {
	cases := []struct {
		name          string
		tool          string
		input         map[string]any
		command, path string
		target        string
	}{
		{"bash secret", "Bash", map[string]any{"command": "curl -H 'Authorization: Bearer abcdefgh12345678' https://x.test", "description": "PRIVATE"},
			"curl -H 'Authorization: Bearer REDACTED' https://x.test", "", ""},
		{"write", "Write", map[string]any{"file_path": "/tmp/a.py", "content": "PRIVATE"}, "", "/tmp/a.py", ""},
		{"edit", "Edit", map[string]any{"file_path": "/tmp/a.py", "old_string": "PRIVATE", "new_string": "PRIVATE"}, "", "/tmp/a.py", ""},
		{"grep", "Grep", map[string]any{"pattern": "PRIVATE", "path": "/srv"}, "", "/srv", ""},
		{"fetch", "WebFetch", map[string]any{"url": "https://user:PRIVATE@example.test:8443/PRIVATE?k=PRIVATE", "prompt": "PRIVATE"},
			"", "", "https://example.test:8443"},
		{"search", "WebSearch", map[string]any{"query": "PRIVATE"}, "", "", ""},
		{"mcp", "mcp__github__create_issue", map[string]any{"body": "PRIVATE"}, "", "", "github"},
		{"subagent", "Agent", map[string]any{"prompt": "PRIVATE"}, "", "", ""},
		{"patch", "apply_patch", map[string]any{"command": "*** Begin Patch\n*** Update File: a/b.go\n+PRIVATE\n*** End Patch"}, "", "a/b.go", ""},
	}
	for _, c := range cases {
		raw := hookJSON(t, map[string]any{"hook_event_name": "PostToolUse", "session_id": "s1", "tool_use_id": "u1",
			"tool_name": c.tool, "tool_input": c.input, "tool_response": map[string]any{"stdout": "PRIVATE"},
			"cwd": "/w", "transcript_path": "PRIVATE", "prompt": "PRIVATE"})
		got, err := ParseToolHook(ToolSourceClaudeHook, raw)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got.Command != c.command || got.Path != c.path || got.Target != c.target || got.Phase != ToolPost {
			t.Errorf("%s: command=%q path=%q target=%q phase=%q", c.name, got.Command, got.Path, got.Target, got.Phase)
		}
		if b, _ := json.Marshal(got); strings.Contains(string(b), "PRIVATE") {
			t.Errorf("%s: kept content: %s", c.name, b)
		}
	}
}

func TestParseToolHookFailureAndOtherEvents(t *testing.T) {
	got, err := ParseToolHook(ToolSourceClaudeHook, hookJSON(t, map[string]any{"hook_event_name": "PostToolUseFailure",
		"tool_name": "Bash", "tool_input": map[string]any{"command": "false"}, "error": "Exit code 7\nPRIVATE output"}))
	if err != nil || got.Phase != ToolFailure || got.ExitCode == nil || *got.ExitCode != 7 {
		t.Fatalf("%+v %v", got, err)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "PRIVATE") {
		t.Errorf("kept the error text: %s", b)
	}
	for _, ev := range []string{"UserPromptSubmit", "Stop", "SessionStart"} {
		if _, err := ParseToolHook(ToolSourceClaudeHook, hookJSON(t, map[string]any{"hook_event_name": ev, "tool_name": "Bash", "prompt": "x"})); err == nil {
			t.Errorf("%s was taken as a tool call", ev)
		}
	}
}

func TestStripHeredocs(t *testing.T) {
	for in, want := range map[string]string{
		"cat > f <<EOF\nPRIVATE\nPRIVATE\nEOF\nrm f":  "cat > f <<EOF\n[heredoc omitted: 2 lines]\nrm f",
		"cat <<-'E' >f\n\tPRIVATE\n\tE\nid":           "cat <<-'E' >f\n[heredoc omitted: 1 lines]\nid",
		"cat <<A <<B\nPRIVATE\nA\nPRIVATE\nB":         "cat <<A <<B\n[heredoc omitted: 1 lines]\n[heredoc omitted: 1 lines]",
		"cat <<EOF\nPRIVATE":                          "cat <<EOF\n[heredoc omitted: 1 lines]",
		"echo '<<EOF'\nrm -rf /tmp/x":                 "echo '<<EOF'\nrm -rf /tmp/x",
		"ls # see <<EOF\nid":                          "ls # see <<EOF\nid",
		"grep x <<<word\nid":                          "grep x <<<word\nid",
		"echo \"$(cat <<EOF\nPRIVATE\nEOF\n)\"\nid":   "echo \"$(cat <<EOF\nPRIVATE\nEOF\n)\"\nid",
		"git commit -F - <<\\MSG\nPRIVATE\nMSG\nls\n": "git commit -F - <<\\MSG\n[heredoc omitted: 1 lines]\nls\n",
	} {
		if got := stripHeredocs(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestToolTextIsBoundedAndClean(t *testing.T) {
	c := ToolCall{Source: ToolSourceClaudeHook, Phase: ToolPre, Tool: "Bash\x1b[31m" + strings.Repeat("t", 500),
		Command: "echo \u202e" + strings.Repeat("é", 5000) + "\x00\x07", SessionID: strings.Repeat("s", 500), Outcome: "made up"}
	if err := c.Sanitize(); err != nil {
		t.Fatal(err)
	}
	if len(c.Command) > toolCommandMax || len(c.Tool) > toolNameMax || len(c.SessionID) > toolIDMax || c.Outcome != "" ||
		strings.ContainsAny(c.Command+c.Tool, "\x00\x07\x1b\u202e") {
		t.Fatalf("%+v", c)
	}
	// A secret that straddles the cut is masked before the cut.
	c = ToolCall{Source: ToolSourceClaudeHook, Phase: ToolPre, Tool: "Bash",
		Command: strings.Repeat("x", toolCommandMax-20) + " --token=SECRETSECRETSECRETSECRETSECRET"}
	if err := c.Sanitize(); err != nil || strings.Contains(c.Command, "SECRET") {
		t.Fatalf("%q %v", c.Command[len(c.Command)-40:], err)
	}
}

// The in-process cost of one hook report, without the start of the process.
func BenchmarkToolHookParse(b *testing.B) {
	raw := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","session_id":"s","tool_input":{"command":"` +
		strings.Repeat("make test TOKEN=abc && ", 80) + `true"}}`)
	for b.Loop() {
		if _, err := ParseToolHook(ToolSourceClaudeHook, raw); err != nil {
			b.Fatal(err)
		}
	}
}
