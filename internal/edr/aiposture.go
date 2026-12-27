// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Discovery and posture of AI coding agents on a Linux host or CI runner: which agents are installed and running,
// and what their configuration files allow (MCP servers, hooks, permission settings). See docs/ai-agent-posture.md.
//
// The files are untrusted input, and what leaves the machine is deliberately little: names, settings that decide
// what the agent may do without asking, the program and package an MCP server or hook runs, URL scheme and host,
// and the names (never the values) of environment variables and headers. Command lines, arguments, prompts and file
// contents are never copied into a snapshot; a digest of the masked command is what makes a change visible.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
	"unicode"
)

const (
	aipMaxFiles     = 500
	aipMaxItems     = 100 // servers, hooks or rules kept per file
	aipMaxAgents    = 32
	aipMaxProcesses = 100
	aipStringMax    = 200
)

// AIPosture is one look at a host.
type AIPosture struct {
	Host      string         `json:"host"`
	Time      time.Time      `json:"time"`
	Agents    []AIAgentSeen  `json:"agents,omitempty"`
	Files     []AIConfigFile `json:"files,omitempty"`
	Processes []AIProcess    `json:"processes,omitempty"`
	// Truncated says a limit was reached, so that a file missing from Files is not taken to have been removed.
	Truncated bool `json:"truncated,omitempty"`
}

// AIAgentSeen is an agent that is installed or running.
type AIAgentSeen struct {
	Agent     string `json:"agent"`
	Installed string `json:"installed,omitempty"` // where the program was found; it is never executed
	Running   int    `json:"running,omitempty"`
}

// AIConfigFile is what one configuration file says, as far as security is concerned.
type AIConfigFile struct {
	Agent  string `json:"agent"`
	Path   string `json:"path"`
	Scope  string `json:"scope"` // managed, user or project
	Digest string `json:"digest"`
	Error  string `json:"error,omitempty"`
	// SHA256 is of the whole file, to show that it changed. Not taken of ~/.claude.json, which also holds history.
	SHA256        string         `json:"sha256,omitempty"`
	WorldWritable bool           `json:"world_writable,omitempty"`
	Servers       []AIMCPServer  `json:"mcp_servers,omitempty"`
	Hooks         []AIHook       `json:"hooks,omitempty"`
	Permissions   *AIPermissions `json:"permissions,omitempty"`
}

// AIMCPServer is one configured MCP server.
type AIMCPServer struct {
	Name       string   `json:"name"`
	Transport  string   `json:"transport"` // stdio or remote
	Program    string   `json:"program,omitempty"`
	Package    string   `json:"package,omitempty"` // what a package runner (npx, uvx, docker run ...) fetches
	Unpinned   bool     `json:"unpinned,omitempty"`
	URL        string   `json:"url,omitempty"` // scheme and host only
	Plaintext  bool     `json:"plaintext,omitempty"`
	EnvNames   []string `json:"env_names,omitempty"`
	Headers    []string `json:"header_names,omitempty"`
	Literals   []string `json:"literal_secrets,omitempty"` // names whose value is written in the file
	Risks      []string `json:"risks,omitempty"`           // download-and-run, writable-path
	AutoAccept bool     `json:"auto_accept,omitempty"`     // tool calls run without asking
	Disabled   bool     `json:"disabled,omitempty"`
	Digest     string   `json:"digest"`
}

// AIHook is a command or endpoint that the agent runs by itself.
type AIHook struct {
	Event   string   `json:"event"`
	Matcher string   `json:"matcher,omitempty"`
	Type    string   `json:"type"` // command, http, mcp_tool, prompt, agent
	Program string   `json:"program,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Risks   []string `json:"risks,omitempty"` // download-and-run, network, writable-path
	Digest  string   `json:"digest"`
}

// AIPermissions is what the agent may do without asking.
type AIPermissions struct {
	Mode       string   `json:"mode,omitempty"`        // defaultMode, approval_policy, defaultApprovalMode
	Sandbox    string   `json:"sandbox,omitempty"`     // sandbox_mode, or "disabled"
	BroadAllow []string `json:"broad_allow,omitempty"` // only the allow rules that cover a whole tool
	Allow      int      `json:"allow_rules,omitempty"`
	Deny       int      `json:"deny_rules,omitempty"`
	Settings   []string `json:"settings,omitempty"` // switches that weaken confirmation, by name
	Digest     string   `json:"digest"`
}

// AIProcess is a running coding agent or MCP server.
type AIProcess struct {
	Agent      string `json:"agent"`
	Kind       string `json:"kind"` // coding_agent or mcp_server
	PID        int    `json:"pid"`
	PPID       int    `json:"ppid,omitempty"`
	Parent     string `json:"parent,omitempty"` // the parent's program
	User       string `json:"user,omitempty"`
	Executable string `json:"executable,omitempty"`
	SHA256     string `json:"sha256,omitempty"` // of the program file; the interpreter's, for a script
	Cwd        string `json:"cwd,omitempty"`
	// Command is the masked command line of an MCP server. For a coding agent it is the program and the names of
	// its flags only, because the rest can be a prompt.
	Command  string   `json:"command,omitempty"`
	Package  string   `json:"package,omitempty"`
	Unpinned bool     `json:"unpinned,omitempty"`
	Origin   []string `json:"origin,omitempty"` // deleted, temp-dir, git-url
	Flags    []string `json:"flags,omitempty"`  // arguments that switch confirmation or the sandbox off
}

// aipClean makes a string from a configuration file safe to store and show: secrets masked, control and
// formatting characters removed, cut to a bounded length.
func aipClean(s string) string {
	s = MaskSecrets(s)
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if len(s) > aipStringMax {
		s = strings.ToValidUTF8(s[:aipStringMax], "")
	}
	return s
}

// aipDigest is a short stable digest of already-masked values.
func aipDigest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:12])
}

func aipCleanList(in []string, max int) []string {
	if len(in) > max {
		in = in[:max]
	}
	var out []string
	for _, s := range in {
		if s = aipClean(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Sanitize bounds and masks a snapshot, so that a server does not rely on the sender having done it.
// Items past a limit are dropped and the snapshot is marked truncated.
func (p *AIPosture) Sanitize() {
	p.Host = aipClean(p.Host)
	p.Time = p.Time.UTC()
	if len(p.Agents) > aipMaxAgents {
		p.Agents, p.Truncated = p.Agents[:aipMaxAgents], true
	}
	if len(p.Files) > aipMaxFiles {
		p.Files, p.Truncated = p.Files[:aipMaxFiles], true
	}
	if len(p.Processes) > aipMaxProcesses {
		p.Processes, p.Truncated = p.Processes[:aipMaxProcesses], true
	}
	for i := range p.Agents {
		a := &p.Agents[i]
		a.Agent, a.Installed = aipClean(a.Agent), aipClean(a.Installed)
	}
	for i := range p.Processes {
		x := &p.Processes[i]
		x.Agent, x.Kind, x.User = aipClean(x.Agent), aipClean(x.Kind), aipClean(x.User)
		x.Parent, x.Executable, x.SHA256 = aipClean(x.Parent), aipClean(x.Executable), aipClean(x.SHA256)
		x.Cwd, x.Command, x.Package = aipClean(x.Cwd), aipClean(x.Command), aipClean(x.Package)
		x.Origin, x.Flags = aipCleanList(x.Origin, 8), aipCleanList(x.Flags, 8)
	}
	for i := range p.Files {
		f := &p.Files[i]
		f.Agent, f.Path, f.Scope = aipClean(f.Agent), aipClean(f.Path), aipClean(f.Scope)
		f.Digest, f.Error, f.SHA256 = aipClean(f.Digest), aipClean(f.Error), aipClean(f.SHA256)
		if len(f.Servers) > aipMaxItems {
			f.Servers, p.Truncated = f.Servers[:aipMaxItems], true
		}
		if len(f.Hooks) > aipMaxItems {
			f.Hooks, p.Truncated = f.Hooks[:aipMaxItems], true
		}
		for j := range f.Servers {
			s := &f.Servers[j]
			s.Name, s.Transport, s.Program = aipClean(s.Name), aipClean(s.Transport), aipClean(s.Program)
			s.Package, s.URL, s.Digest = aipClean(s.Package), aipClean(s.URL), aipClean(s.Digest)
			s.EnvNames, s.Headers = aipCleanList(s.EnvNames, aipMaxItems), aipCleanList(s.Headers, aipMaxItems)
			s.Literals, s.Risks = aipCleanList(s.Literals, aipMaxItems), aipCleanList(s.Risks, aipMaxItems)
		}
		for j := range f.Hooks {
			h := &f.Hooks[j]
			h.Event, h.Matcher, h.Type = aipClean(h.Event), aipClean(h.Matcher), aipClean(h.Type)
			h.Program, h.Digest = aipClean(h.Program), aipClean(h.Digest)
			h.Hosts, h.Risks = aipCleanList(h.Hosts, aipMaxItems), aipCleanList(h.Risks, aipMaxItems)
		}
		if q := f.Permissions; q != nil {
			q.Mode, q.Sandbox, q.Digest = aipClean(q.Mode), aipClean(q.Sandbox), aipClean(q.Digest)
			q.BroadAllow, q.Settings = aipCleanList(q.BroadAllow, aipMaxItems), aipCleanList(q.Settings, aipMaxItems)
		}
	}
	sort.SliceStable(p.Files, func(i, j int) bool { return p.Files[i].Path < p.Files[j].Path })
}
