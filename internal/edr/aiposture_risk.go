// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"fmt"
	"sort"
	"strings"
)

// AIRisk is one thing about a snapshot that somebody should look at.
type AIRisk struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Agent    string `json:"agent"`
	Path     string `json:"path,omitempty"`
	PID      int    `json:"pid,omitempty"`
	Detail   string `json:"detail"`
	digest   string
}

// AIPostureRisks judges a snapshot. It is the same on the server and in a CI job.
func AIPostureRisks(p AIPosture) []AIRisk {
	var out []AIRisk
	for _, f := range p.Files {
		add := func(rule, sev, digest, format string, args ...any) {
			out = append(out, AIRisk{Rule: rule, Severity: sev, Agent: f.Agent, Path: f.Path, Detail: fmt.Sprintf(format, args...), digest: digest})
		}
		if f.WorldWritable {
			add("aip-config-world-writable", "high", "", "the file can be changed by any user")
		}
		if f.Error != "" {
			add("aip-config-unread", "low", f.Error, "not assessed: %s", f.Error)
		}
		if q := f.Permissions; q != nil {
			bypass := q.Mode == "bypassPermissions"
			switch {
			case bypass && f.Agent == "claude-code" && f.Scope == "project":
				add("aip-permission-bypass", "medium", q.Digest, "asks for bypassPermissions (current Claude Code ignores this in a project file, versions before 2.1.257 did not)")
			case bypass:
				add("aip-permission-bypass", "high", q.Digest, "permission prompts are off (defaultMode bypassPermissions)")
			case f.Agent == "codex" && q.Mode == "never" && q.Sandbox == "danger-full-access":
				add("aip-permission-bypass", "high", q.Digest, "no approval prompts and no sandbox")
			case f.Agent == "codex" && q.Mode == "never":
				add("aip-approval-disabled", "medium", q.Digest, "approval_policy is never")
			}
			if q.Sandbox == "danger-full-access" && q.Mode != "never" {
				add("aip-sandbox-disabled", "medium", q.Digest, "sandbox_mode is danger-full-access")
			}
			if len(q.BroadAllow) > 0 {
				add("aip-broad-allow", "medium", q.Digest, "whole tools are allowed without asking: %s", strings.Join(q.BroadAllow, ", "))
			}
			for _, s := range q.Settings {
				switch {
				case s == "enableAllProjectMcpServers":
					add("aip-project-mcp-auto-approve", "medium", q.Digest, "every MCP server a project declares is approved without a prompt")
				case s == "skipDangerousModePermissionPrompt":
					add("aip-approval-disabled", "low", q.Digest, "the warning before bypassPermissions mode is skipped")
				case s == "security.folderTrust.enabled=false":
					add("aip-approval-disabled", "medium", q.Digest, "folder trust is off")
				case strings.HasPrefix(s, "profile "):
					add("aip-approval-disabled", "medium", q.Digest, "%s", s)
				}
			}
		}
		for _, s := range f.Servers {
			if s.Disabled {
				continue
			}
			if s.Unpinned {
				add("aip-mcp-unpinned", "medium", s.Digest, "MCP server %q runs %s at whatever version is current", s.Name, s.Package)
			}
			if s.Plaintext {
				add("aip-mcp-plaintext", "high", s.Digest, "MCP server %q is reached without TLS at %s", s.Name, s.URL)
			} else if s.Transport == "remote" && !localOrigin(s.URL) {
				add("aip-mcp-remote", "low", s.Digest, "MCP server %q is remote: %s", s.Name, s.URL)
			}
			if inList("download-and-run", s.Risks) {
				add("aip-mcp-download-run", "high", s.Digest, "MCP server %q is started by running something downloaded", s.Name)
			}
			if inList("writable-path", s.Risks) {
				add("aip-mcp-writable-path", "medium", s.Digest, "MCP server %q runs from a world-writable directory", s.Name)
			}
			if s.AutoAccept {
				add("aip-mcp-auto-accept", "medium", s.Digest, "tool calls of MCP server %q run without confirmation", s.Name)
			}
			if len(s.Literals) > 0 {
				add("aip-inline-secret", "medium", s.Digest, "MCP server %q has a secret written in the file: %s", s.Name, strings.Join(s.Literals, ", "))
			}
		}
		for _, h := range f.Hooks {
			what := h.Program
			if len(h.Hosts) > 0 {
				what = strings.TrimSpace(what + " " + strings.Join(h.Hosts, " "))
			}
			for _, r := range h.Risks {
				switch r {
				case "download-and-run":
					add("aip-hook-download-run", "high", h.Digest, "%s hook runs something it downloads: %s", h.Event, what)
				case "network":
					add("aip-hook-network", "medium", h.Digest, "%s hook talks to the network: %s", h.Event, what)
				case "writable-path":
					add("aip-hook-writable-path", "medium", h.Digest, "%s hook uses a world-writable directory: %s", h.Event, what)
				}
			}
		}
	}
	for _, x := range p.Processes {
		add := func(rule, sev, digest, detail string) {
			out = append(out, AIRisk{Rule: rule, Severity: sev, Agent: x.Agent, PID: x.PID, Detail: detail, digest: digest})
		}
		for _, flag := range x.Flags {
			add("aip-process-bypass-flag", "high", flag, x.Agent+" is running with "+flag)
		}
		if len(x.Origin) > 0 {
			o := strings.Join(x.Origin, ", ")
			add("aip-process-origin", "medium", o, fmt.Sprintf("%s process from an unusual origin (%s): %s", x.Agent, o, x.Executable))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return aipSevRank(out[i].Severity) > aipSevRank(out[j].Severity) })
	return out
}

func aipSevRank(s string) int {
	return map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}[s]
}

func localOrigin(o string) bool {
	_, host, _ := aipOrigin(o)
	return loopbackHost(host)
}

// AIConfigChange is a difference between two snapshots of one configuration file.
type AIConfigChange struct {
	Path   string `json:"path"`
	Agent  string `json:"agent"`
	Change string `json:"change"` // added, changed, removed
	Detail string `json:"detail"`
	// Servers are the MCP servers present before and after whose definition differs: a changed command, package
	// version, address or approval (what a "rug pull" through configuration looks like).
	Servers []string `json:"servers_changed,omitempty"`
	digest  string
}

// DiffAIPosture lists the configuration files that differ. A file that is only missing from a truncated snapshot is
// not taken to have been removed.
func DiffAIPosture(before, after AIPosture) []AIConfigChange {
	old := map[string]AIConfigFile{}
	for _, f := range before.Files {
		old[f.Path] = f
	}
	var out []AIConfigChange
	for _, f := range after.Files {
		o, had := old[f.Path]
		delete(old, f.Path)
		switch {
		case !had && !before.Truncated:
			out = append(out, AIConfigChange{Path: f.Path, Agent: f.Agent, Change: "added", Detail: aipDescribe(AIConfigFile{}, f), digest: f.Digest})
		case had && o.Digest != f.Digest:
			out = append(out, AIConfigChange{Path: f.Path, Agent: f.Agent, Change: "changed", Detail: aipDescribe(o, f),
				Servers: aipChangedServers(o, f), digest: o.Digest + ">" + f.Digest})
		case had && o.SHA256 != "" && f.SHA256 != "" && o.SHA256 != f.SHA256:
			out = append(out, AIConfigChange{Path: f.Path, Agent: f.Agent, Change: "changed",
				Detail: "the file's contents changed outside the settings that are read", digest: o.SHA256 + ">" + f.SHA256})
		}
	}
	if !after.Truncated {
		for path, f := range old {
			out = append(out, AIConfigChange{Path: path, Agent: f.Agent, Change: "removed", Detail: "the file is gone or no longer configures anything", digest: f.Digest})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func aipChangedServers(a, b AIConfigFile) []string {
	was := map[string]string{}
	for _, s := range a.Servers {
		was[s.Name] = s.Digest
	}
	var out []string
	for _, s := range b.Servers {
		if d, ok := was[s.Name]; ok && d != s.Digest {
			out = append(out, s.Name)
		}
	}
	return out
}

func aipDescribe(a, b AIConfigFile) string {
	var parts []string
	names := func(f AIConfigFile) map[string]string {
		m := map[string]string{}
		for _, s := range f.Servers {
			m[s.Name] = s.Digest
		}
		return m
	}
	was, is := names(a), names(b)
	for _, n := range aipNames(is) {
		if d, ok := was[n]; !ok {
			parts = append(parts, "MCP server "+n+" added")
		} else if d != is[n] {
			change := "MCP server " + n + " changed"
			var old, now string
			for _, s := range a.Servers {
				if s.Name == n {
					old = s.Package
				}
			}
			for _, s := range b.Servers {
				if s.Name == n {
					now = s.Package
				}
			}
			if old != now {
				change += " (package " + old + " -> " + now + ")"
			}
			parts = append(parts, change)
		}
	}
	for _, n := range aipNames(was) {
		if _, ok := is[n]; !ok {
			parts = append(parts, "MCP server "+n+" removed")
		}
	}
	hooks := map[string]int{}
	for _, h := range a.Hooks {
		hooks[h.Digest]++
	}
	added := 0
	for _, h := range b.Hooks {
		if hooks[h.Digest] > 0 {
			hooks[h.Digest]--
		} else {
			added++
			parts = append(parts, h.Event+" hook added or changed")
		}
	}
	if len(b.Hooks)-added < len(a.Hooks) {
		parts = append(parts, "hook removed or changed")
	}
	perm := func(f AIConfigFile) string {
		if f.Permissions == nil {
			return ""
		}
		return f.Permissions.Digest
	}
	if perm(a) != perm(b) {
		parts = append(parts, "permission settings changed")
	}
	if a.WorldWritable != b.WorldWritable && b.WorldWritable {
		parts = append(parts, "became world-writable")
	}
	if a.Error != b.Error && b.Error != "" {
		parts = append(parts, b.Error)
	}
	if len(parts) > 8 {
		parts = append(parts[:8], "and more")
	}
	return strings.Join(parts, "; ")
}

func aipNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
