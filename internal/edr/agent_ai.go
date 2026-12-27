// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Which running processes are AI agents, MCP servers or local model servers. This is a name-shape guess over what
// the agent already reads of every process (the executable and the first words of the command line): it finds the
// common products and anything named for the Model Context Protocol, and it will miss an agent that is renamed or
// wrapped. It reads no configuration file, no environment and no tool list, and it never talks to the process.
// Opt-in with -report-ai-agents; each process is reported once.

const (
	AIKindMCP    = "mcp_server"
	AIKindCoding = "coding_agent"
	AIKindModel  = "model_server"

	maxAIAgentsPerScan = 200
	aiProgramWords     = 5 // the executable and the first four words of the command line
)

type aiPattern struct {
	key, kind string
	re        *regexp.Regexp
}

// Order matters: the first match wins, so a coding agent that is started as an MCP server is still the agent.
var aiPatterns = []aiPattern{
	{"claude-code", AIKindCoding, regexp.MustCompile(`(?i)(^|/)claude(-code)?(\s|$)|@anthropic-ai/claude-code`)},
	{"codex", AIKindCoding, regexp.MustCompile(`(?i)(^|/)codex(\s|$)|@openai/codex`)},
	{"gemini-cli", AIKindCoding, regexp.MustCompile(`(?i)(^|/)gemini(-cli)?(\s|$)|@google/gemini-cli`)},
	{"aider", AIKindCoding, regexp.MustCompile(`(?i)(^|/)aider(\s|$)`)},
	{"goose", AIKindCoding, regexp.MustCompile(`(?i)(^|/)goose(\s|$)`)},
	{"opencode", AIKindCoding, regexp.MustCompile(`(?i)(^|/)opencode(\s|$)`)},
	{"copilot-cli", AIKindCoding, regexp.MustCompile(`(?i)@github/copilot`)},
	{"cursor-agent", AIKindCoding, regexp.MustCompile(`(?i)(^|/)cursor-agent(\s|$)`)},
	{"mcp", AIKindMCP, regexp.MustCompile(`(?i)modelcontextprotocol|fastmcp|mcp[-_](server|proxy|remote)|[-_]mcp(\s|$)|(^|/)mcp(\s|$)`)},
	{"ollama", AIKindModel, regexp.MustCompile(`(?i)(^|/)ollama(\s|$)`)},
	{"llama.cpp", AIKindModel, regexp.MustCompile(`(?i)(^|/)(llama-server|llamafile|llama-cpp-server)(\s|$)`)},
	{"vllm", AIKindModel, regexp.MustCompile(`(?i)(^|[\s/.])vllm([\s.]|$)`)},
}

// ClassifyAIAgent says what a process is, from its executable and command line. ok is false for anything else,
// which is nearly every process.
func ClassifyAIAgent(exe, cmd string) (key, kind string, ok bool) {
	words := strings.Fields(cmd)
	if len(words) > aiProgramWords-1 {
		words = words[:aiProgramWords-1]
	}
	// Only the words that look like programs or packages count; "grep claude file" must not match, so a bare
	// word after a flag-free first word is checked as a path/name only when it is the first or follows a runner.
	prog := []string{filepath.Base(strings.TrimSuffix(exe, " (deleted)"))}
	for i, w := range words {
		if strings.HasPrefix(w, "-") && i > 0 {
			continue
		}
		prog = append(prog, w)
	}
	text := strings.Join(prog, " ")
	for _, p := range aiPatterns {
		if p.re.MatchString(text) {
			return p.key, p.kind, true
		}
	}
	return "", "", false
}

// ScanAIAgents reports the live processes that look like AI agents, MCP servers or model servers, once each.
func (s *Scanner) ScanAIAgents(now time.Time) []TelemetryEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agents == nil {
		s.agents = map[string]struct{}{}
	}
	keys := make([]string, 0, len(s.live))
	for k := range s.live {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []TelemetryEvent
	for _, k := range keys {
		lp := s.live[k]
		if _, done := s.agents[lp.GUID]; done {
			continue
		}
		key, kind, ok := ClassifyAIAgent(lp.Exe, lp.Cmd)
		s.agents[lp.GUID] = struct{}{} // classified once, whatever the answer
		if !ok {
			continue
		}
		if len(out) >= maxAIAgentsPerScan {
			delete(s.agents, lp.GUID) // next scan
			continue
		}
		out = append(out, TelemetryEvent{Time: now.UTC(), Host: s.Host, PID: lp.PID, User: strconv.Itoa(lp.UID), GUID: lp.GUID,
			Executable: lp.Exe, Command: lp.Cmd, Key: key, Kind: kind})
	}
	return out
}
