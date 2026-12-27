// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Package agenthook is the sender's side of AI tool-call reports: what an AI coding agent says about its own tool
// calls, reduced to what may be kept. It is small on purpose, because the kavach-hook program starts for every call.
//
// All of it is untrusted. The agent being watched can read the sender token, leave a call out, or make one up.
// Nothing here may be used to decide that something did not happen.
//
// Only what names the action is kept: the tool, a masked shell command, a file path, the server part of a URL.
// Prompts, model output, tool results, file contents and heredoc bodies are dropped before anything is sent or
// stored. See docs/agent-tool-events.md.
package agenthook

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zyvorai/zyvor-kavach/internal/secretmask"
)

// Phases are the values ToolCall.Phase may have.
var Phases = []string{ToolPre, ToolPost, ToolFailure, ToolDenied, ToolDecision}

// Where a tool call was heard from.
const (
	ToolSourceClaudeHook = "claude-code-hook"
	ToolSourceCodexHook  = "codex-hook"
	ToolSourceClaudeOTel = "claude-code-otel"
)

// The phases of a tool call, stored in TelemetryEvent.Operation.
const (
	ToolPre      = "pre"      // about to run (PreToolUse)
	ToolPost     = "post"     // ran (PostToolUse, or an OpenTelemetry tool_result that succeeded)
	ToolFailure  = "failure"  // ran and failed
	ToolDenied   = "denied"   // refused by the auto mode classifier (PermissionDenied)
	ToolDecision = "decision" // an OpenTelemetry tool_decision; Outcome is accept or reject
)

const (
	toolNameMax    = 128
	toolIDMax      = 128
	toolCommandMax = 2048
	toolPathMax    = 1024
	toolTargetMax  = 256
	// toolScanMax is how much of a command is looked at. It is masked before it is cut to toolCommandMax.
	toolScanMax = 64 << 10
)

// ToolCall is one report, reduced to what may be kept. It is what a hook process sends to the host agent.
type ToolCall struct {
	Source    string `json:"source"`
	Phase     string `json:"phase"`
	SessionID string `json:"session_id,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Tool      string `json:"tool"`
	Command   string `json:"command,omitempty"`
	Path      string `json:"path,omitempty"`
	Target    string `json:"target,omitempty"`
	Cwd       string `json:"cwd,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	ExitCode  *int   `json:"exit_code,omitempty"`
	// Rule is the blocking rule a call broke; Outcome is then "blocked" or "would_block".
	Rule string `json:"rule,omitempty"`
	// CallerPID is the process that started the hook. The host agent uses it to find the AI agent process.
	CallerPID int `json:"caller_pid,omitempty"`
}

var errNotToolCall = errors.New("not a tool call")

// cleanToolText makes s safe to store and print: valid UTF-8, no control characters, at most max bytes.
func cleanToolText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Bidi_Control) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) > max {
		s = s[:max]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return strings.TrimSpace(s)
}

var heredocDelim = regexp.MustCompile(`^<<(-?)[ \t]*\\?["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?`)

// stripHeredocs replaces the body of each here-document, which is usually the content of a file being written, with
// a count of its lines. A body with no end line is dropped to the end of the command. It follows quotes and comments
// well enough that "<<" inside them does not start one; it is not a shell parser.
func stripHeredocs(cmd string) string {
	if !strings.Contains(cmd, "<<") {
		return cmd
	}
	type pending struct {
		word string
		tabs bool
	}
	lines := strings.Split(cmd, "\n")
	var out []string
	var waiting []pending
	var quote byte
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		out = append(out, line)
		for j := 0; j < len(line); j++ {
			c := line[j]
			switch {
			case c == '\\' && quote != '\'':
				j++
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '\'' || c == '"':
				quote = c
			case c == '#' && (j == 0 || line[j-1] == ' ' || line[j-1] == '\t'):
				j = len(line)
			case strings.HasPrefix(line[j:], "<<<"):
				j += 2
			case strings.HasPrefix(line[j:], "<<"):
				if m := heredocDelim.FindStringSubmatch(line[j:]); m != nil {
					waiting = append(waiting, pending{m[2], m[1] == "-"})
					j += len(m[0]) - 1
				}
			}
		}
		for len(waiting) > 0 && i+1 < len(lines) {
			p, n := waiting[0], 0
			waiting = waiting[1:]
			for i++; i < len(lines); i++ {
				end := strings.TrimSuffix(lines[i], "\r")
				if p.tabs {
					end = strings.TrimLeft(end, "\t")
				}
				if end == p.word {
					break
				}
				n++
			}
			out = append(out, "[heredoc omitted: "+strconv.Itoa(n)+" lines]")
		}
	}
	return strings.Join(out, "\n")
}

// toolCommand is a shell command as it may be kept.
func toolCommand(s string) string {
	if len(s) > toolScanMax {
		s = s[:toolScanMax]
	}
	return cleanToolText(secretmask.Mask(stripHeredocs(s)), toolCommandMax)
}

// urlTarget keeps the scheme and server of a URL. The path and query can carry secrets.
func urlTarget(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// patchPaths are the files an apply_patch call names; the patch itself is file content and is not kept.
func patchPaths(patch string) string {
	var paths []string
	for _, line := range strings.Split(patch, "\n") {
		for _, prefix := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "} {
			if p, ok := strings.CutPrefix(line, prefix); ok && len(paths) < 20 {
				paths = append(paths, strings.TrimSpace(p))
			}
		}
	}
	return strings.Join(paths, ", ")
}

// ToolInput is what is read of a call's arguments.
type ToolInput struct {
	Command      any    `json:"command"`
	FilePath     string `json:"file_path"`
	NotebookPath string `json:"notebook_path"`
	Path         string `json:"path"`
	URL          string `json:"url"`
}

// CommandString reads a command given as a string or as an argument list.
func CommandString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var words []string
		for _, w := range x {
			if s, ok := w.(string); ok {
				words = append(words, s)
			}
		}
		return strings.Join(words, " ")
	}
	return ""
}

// Describe fills in what the tool was asked to act on, by tool. A tool that is not listed is kept by name only.
func (c *ToolCall) Describe(in ToolInput) {
	switch c.Tool {
	case "Bash", "PowerShell", "Monitor", "shell", "exec_command":
		c.Command = CommandString(in.Command)
	case "apply_patch":
		c.Path = patchPaths(CommandString(in.Command))
	case "Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "NotebookRead", "Glob", "Grep", "LS":
		for _, p := range []string{in.FilePath, in.NotebookPath, in.Path} {
			if p != "" {
				c.Path = p
				break
			}
		}
	case "WebFetch":
		c.Target = urlTarget(in.URL)
	default:
		if rest, ok := strings.CutPrefix(c.Tool, "mcp__"); ok {
			c.Target, _, _ = strings.Cut(rest, "__")
		}
	}
}

// Sanitize applies the masking and the limits. It is run by the sender and again by the receiver, which does not
// trust the sender. Running it twice changes nothing.
func (c *ToolCall) Sanitize() error {
	switch c.Source {
	case ToolSourceClaudeHook, ToolSourceCodexHook, ToolSourceClaudeOTel:
	default:
		return errors.New("unknown source")
	}
	if !slices.Contains(Phases, c.Phase) {
		return errors.New("unknown phase")
	}
	c.Tool = cleanToolText(c.Tool, toolNameMax)
	if c.Tool == "" {
		return errNotToolCall
	}
	c.SessionID = cleanToolText(c.SessionID, toolIDMax)
	c.ToolUseID = cleanToolText(c.ToolUseID, toolIDMax)
	c.Command = toolCommand(c.Command)
	c.Path = cleanToolText(secretmask.Mask(c.Path), toolPathMax)
	c.Cwd = cleanToolText(secretmask.Mask(c.Cwd), toolPathMax)
	c.Target = cleanToolText(secretmask.Mask(c.Target), toolTargetMax)
	switch c.Outcome {
	case "", "ok", "error", "denied", "accept", "reject", OutcomeBlocked, OutcomeWouldHave:
	default:
		c.Outcome = ""
	}
	if _, ok := ruleReasons[c.Rule]; !ok {
		c.Rule = ""
	}
	if c.ExitCode != nil && (*c.ExitCode < 0 || *c.ExitCode > 255) {
		c.ExitCode = nil
	}
	if c.CallerPID < 0 {
		c.CallerPID = 0
	}
	return nil
}

var toolExitCode = regexp.MustCompile(`^Exit code (\d{1,3})\b`)

// ParseToolHook reduces the JSON a hook is given on stdin. source is ToolSourceClaudeHook or ToolSourceCodexHook,
// whose tool events share their field names. Events that are not about a tool call give an error.
func ParseToolHook(source string, raw []byte) (ToolCall, error) {
	var h struct {
		Event     string          `json:"hook_event_name"`
		SessionID string          `json:"session_id"`
		ToolUseID string          `json:"tool_use_id"`
		Tool      string          `json:"tool_name"`
		Input     json.RawMessage `json:"tool_input"`
		Cwd       string          `json:"cwd"`
		Error     any             `json:"error"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return ToolCall{}, err
	}
	c := ToolCall{Source: source, SessionID: h.SessionID, ToolUseID: h.ToolUseID, Tool: h.Tool, Cwd: h.Cwd}
	switch h.Event {
	case "PreToolUse":
		c.Phase = ToolPre
	case "PostToolUse":
		c.Phase, c.Outcome = ToolPost, "ok"
	case "PostToolUseFailure":
		c.Phase, c.Outcome = ToolFailure, "error"
		// Only the exit code is taken from the error: the rest is command output.
		if s, ok := h.Error.(string); ok {
			if m := toolExitCode.FindStringSubmatch(s); m != nil {
				n, _ := strconv.Atoi(m[1])
				c.ExitCode = &n
			}
		}
	case "PermissionDenied":
		c.Phase, c.Outcome = ToolDenied, "denied"
	default:
		return ToolCall{}, errNotToolCall
	}
	var in ToolInput
	_ = json.Unmarshal(h.Input, &in) // an unexpected shape leaves the call named but undescribed
	c.Describe(in)
	return c, c.Sanitize()
}
