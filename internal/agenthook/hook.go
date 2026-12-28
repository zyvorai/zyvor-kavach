// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

// The hook side: kavach-hook, run by the AI agent for each tool call. It must never noticeably delay or fail the
// agent, so it gives up quickly and always exits 0. A panic would exit 2, which these agents read as "block the
// call", so it is recovered.
//
// It prints nothing unless it was run with -enforce and the host's policy is in block mode and a rule matches: then
// it prints the agents' documented PreToolUse deny decision. Everything else, including every error, allows the call
// (fail open). The decision is made here, from the local policy file, and does not wait for Kavach.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultListen is where kavach-hook looks for the host agent's receiver.
const DefaultListen = "127.0.0.1:8097"

const (
	stdinMax    = 16 << 20 // a Write call carries the whole file
	postTimeout = 500 * time.Millisecond
	// With -enforce the agent is waiting for this process.
	enforcePostTimeout = 200 * time.Millisecond
	deadline           = 2 * time.Second
)

// send reads one hook event and hands it to the host agent's receiver.
func send(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("kavach-hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	source := fs.String("source", "claude-code", "claude-code or codex")
	endpoint := fs.String("url", "http://"+DefaultListen, "")
	tokenFile := fs.String("token-file", "/etc/kavach/agent-hooks.token", "")
	enforce := fs.Bool("enforce", false, "judge PreToolUse calls against the policy file; the hook must then be synchronous")
	policyFile := fs.String("policy", DefaultPolicyFile, "")
	fs.Bool("debug", false, "say on stderr why a call was not delivered")
	if err := fs.Parse(args); err != nil {
		return err
	}
	src := ToolSourceClaudeHook
	switch *source {
	case "claude-code":
	case "codex":
		src = ToolSourceCodexHook
	default:
		return errors.New("unknown -source")
	}
	u, err := url.Parse(*endpoint)
	if err != nil {
		return err
	}
	// The token and the calls stay on this machine.
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
		return errors.New("-url must be http on a loopback address")
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, stdinMax))
	if err != nil {
		return err
	}
	call, err := ParseToolHook(src, raw)
	if err != nil {
		return err
	}
	call.CallerPID = os.Getppid()
	var judged error
	if *enforce && call.Phase == ToolPre {
		judged = judge(*policyFile, raw, &call, stdout)
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		return errors.Join(judged, err)
	}
	body, err := json.Marshal(call)
	if err != nil {
		return err
	}
	timeout := postTimeout
	if *enforce {
		timeout = enforcePostTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(*endpoint, "/")+"/v1/hook", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.Join(judged, errors.New("receiver returned "+resp.Status))
	}
	return judged
}

// judge applies the policy to a PreToolUse call: it marks the call, logs it, and in block mode writes the deny
// decision. A block that cannot be logged is not made.
func judge(policyFile string, raw []byte, call *ToolCall, stdout io.Writer) error {
	policy, err := LoadPolicy(policyFile)
	if err != nil || policy.Mode == ModeOff {
		return err
	}
	var h struct {
		Input ToolInput `json:"tool_input"`
		Cwd   string    `json:"cwd"`
		Tool  string    `json:"tool_name"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	project := os.Getenv("CLAUDE_PROJECT_DIR")
	if project == "" {
		project = h.Cwd
	}
	dir := filepath.Dir(policyFile)
	x := ruleContext{policy: policy, cwd: h.Cwd, project: project, home: home,
		guarded: []string{filepath.Clean(policyFile), filepath.Join(dir, OffSwitch)}}
	rule := x.check(h.Tool, h.Input)
	if rule == "" {
		return nil
	}
	call.Rule, call.Outcome = rule, OutcomeWouldHave
	if policy.Mode == ModeBlock {
		call.Outcome = OutcomeBlocked
	}
	if err := logBlock(policy, *call); err != nil {
		call.Outcome = OutcomeWouldHave
		return fmt.Errorf("not blocked, the record could not be written: %w", err)
	}
	if policy.Mode != ModeBlock {
		return nil
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"hookSpecificOutput": map[string]string{
		"hookEventName":      "PreToolUse",
		"permissionDecision": "deny",
		"permissionDecisionReason": "Kavach blocked this call (rule " + rule + "): " + ruleReasons[rule] +
			". The block is recorded. If this is intended, ask the person running you.",
	}})
}

// Run is the whole of hook mode: it returns the exit code, which is always 0 except for -check-policy. With -debug the reason a call
// was not delivered is written to stderr.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	defer func() { _ = recover() }()
	for _, a := range args {
		if a == "-check-policy" || a == "--check-policy" {
			return checkPolicy(args, stdout, stderr)
		}
	}
	if err := send(args, stdin, stdout); err != nil {
		for _, a := range args {
			if a == "-debug" || a == "--debug" {
				_, _ = io.WriteString(stderr, "kavach-hook: "+err.Error()+"\n")
			}
		}
	}
	return 0
}

// checkPolicy is for a person: it says what the policy file does.
func checkPolicy(args []string, stdout, stderr io.Writer) int {
	file := DefaultPolicyFile
	for i, a := range args {
		if (a == "-policy" || a == "--policy") && i+1 < len(args) {
			file = args[i+1]
		}
	}
	p, err := LoadPolicy(file)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "not usable, so every call is allowed:", err)
		return 1
	}
	rules := p.Rules
	if len(rules) == 0 {
		rules = []string{RuleCredentialRead, RulePipeToShell, RuleAgentConfig, RuleUnknownRemote}
	}
	_, _ = fmt.Fprintf(stdout, "mode: %s\n", p.Mode)
	kernel := p.Kernel
	if kernel == "" {
		kernel = ModeOff
	}
	_, _ = fmt.Fprintf(stdout, "kernel: %s\n", kernel)
	if p.Mode != ModeOff || kernel != ModeOff {
		_, _ = fmt.Fprintf(stdout, "rules: %s\nallowed remotes: %s\n", strings.Join(rules, ", "), strings.Join(p.AllowedRemotes, ", "))
	}
	return 0
}

// Main runs hook mode for this process and ends it, within a fixed time even if stdin never closes.
func Main(args []string) {
	time.AfterFunc(deadline, func() { os.Exit(0) })
	os.Exit(Run(args, os.Stdin, os.Stdout, os.Stderr))
}
