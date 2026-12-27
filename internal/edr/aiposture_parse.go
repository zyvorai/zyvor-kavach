// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Parsing of the agents' configuration files. Formats as published by each project in December 2026:
// Claude Code https://code.claude.com/docs/en/settings, /hooks and /mcp; Codex
// https://learn.chatgpt.com/docs/config-file/config-reference and /hooks; Gemini CLI
// https://geminicli.com/docs/reference/configuration and /hooks/reference; OpenCode
// https://opencode.ai/docs/config (v1 and v2); Cursor mcp.json and hooks.json; VS Code .vscode/mcp.json.

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// aipFormat says how a file is read.
type aipFormat int

const (
	aipJSON      aipFormat = iota // settings, hooks and MCP servers in JSON (comments and trailing commas allowed)
	aipCodexTOML                  // Codex config.toml
)

var errAIPParse = errors.New("parse error") // never carries the parser's message, which quotes the file

// parseAIConfig reads one file into f.
func parseAIConfig(f *AIConfigFile, format aipFormat, data []byte) error {
	var doc map[string]any
	if format == aipCodexTOML {
		if err := toml.Unmarshal(data, &doc); err != nil {
			return errAIPParse
		}
	} else if err := json.Unmarshal(stripJSONC(data), &doc); err != nil {
		return errAIPParse
	}
	p := &AIPermissions{}
	var allow, deny []string
	servers := func(v any) {
		m := aipMap(v)
		for _, name := range aipKeys(m) {
			if len(f.Servers) < aipMaxItems {
				f.Servers = append(f.Servers, aipServer(name, aipMap(m[name])))
			}
		}
	}
	helper := func(event string, v any) {
		if s := aipString(v); s != "" && len(f.Hooks) < aipMaxItems {
			f.Hooks = append(f.Hooks, aipHook(event, "", map[string]any{"type": "command", "command": s}))
		}
	}

	switch f.Agent {
	case "codex":
		p.Mode = aipString(doc["approval_policy"])
		if aipMap(doc["approval_policy"]) != nil {
			p.Mode = "granular"
		}
		p.Sandbox = aipString(doc["sandbox_mode"])
		if d := aipString(doc["default_permissions"]); d == ":danger-full-access" {
			p.Sandbox = "danger-full-access"
		}
		if aipBool(aipMap(doc["sandbox_workspace_write"])["network_access"]) {
			p.Settings = append(p.Settings, "sandbox_workspace_write.network_access")
		}
		for _, name := range aipKeys(aipMap(doc["profiles"])) {
			pr := aipMap(aipMap(doc["profiles"])[name])
			if aipString(pr["sandbox_mode"]) == "danger-full-access" || aipString(pr["approval_policy"]) == "never" {
				p.Settings = append(p.Settings, "profile "+name+" drops sandbox or approval")
			}
		}
		servers(doc["mcp_servers"])
		for _, name := range aipKeys(aipMap(doc["mcp_servers"])) {
			helper("mcp http_headers_helper", aipMap(aipMap(doc["mcp_servers"])[name])["http_headers_helper"])
		}
		aipHooks(f, doc["hooks"])
		helper("notify", strings.Join(aipStrings(doc["notify"]), " "))
	case "opencode":
		m := aipMap(doc["mcp"])
		if inner := aipMap(m["servers"]); inner != nil {
			m = inner // v2
		}
		servers(m)
		switch v := doc["permission"].(type) { // v1
		case string:
			if v == "allow" {
				allow = append(allow, "*")
			}
		case map[string]any:
			for _, tool := range aipKeys(v) {
				rule := aipString(v[tool])
				if rule == "" {
					rule = aipString(aipMap(v[tool])["*"])
				}
				switch rule {
				case "allow":
					allow = append(allow, tool)
				case "deny":
					deny = append(deny, tool)
				}
			}
		}
		rules, _ := doc["permissions"].([]any) // v2
		for _, r := range rules {
			m := aipMap(r)
			rule := aipString(m["action"])
			if res := aipString(m["resource"]); res != "*" {
				rule += "(" + res + ")"
			}
			switch aipString(m["effect"]) {
			case "allow":
				allow = append(allow, rule)
			case "deny":
				deny = append(deny, rule)
			}
		}
	default: // claude-code, gemini-cli, cursor, vscode
		servers(doc["mcpServers"])
		if f.Agent == "vscode" {
			servers(doc["servers"])
		}
		// ~/.claude.json keeps per-project (local scope) servers under projects.<path>.
		for _, dir := range aipKeys(aipMap(doc["projects"])) {
			servers(aipMap(aipMap(doc["projects"])[dir])["mcpServers"])
		}
		aipHooks(f, doc["hooks"])
		helper("apiKeyHelper", doc["apiKeyHelper"])
		helper("statusLine", aipMap(doc["statusLine"])["command"])

		perms := aipMap(doc["permissions"])
		p.Mode = aipString(perms["defaultMode"])
		allow = append(aipStrings(perms["allow"]), allow...)
		deny = append(aipStrings(perms["deny"]), deny...)
		if len(aipStrings(perms["additionalDirectories"])) > 0 {
			p.Settings = append(p.Settings, "permissions.additionalDirectories")
		}
		for _, k := range []string{"enableAllProjectMcpServers", "skipDangerousModePermissionPrompt", "disableAllHooks"} {
			if aipBool(doc[k]) {
				p.Settings = append(p.Settings, k)
			}
		}
		if v, ok := aipMap(doc["sandbox"])["enabled"].(bool); ok && !v {
			p.Sandbox = "disabled"
		}
		if f.Agent == "gemini-cli" {
			p.Mode = aipString(aipMap(doc["general"])["defaultApprovalMode"])
			allow = append(allow, aipStrings(aipMap(doc["tools"])["allowed"])...)
			if v, ok := aipMap(aipMap(doc["security"])["folderTrust"])["enabled"].(bool); ok && !v {
				p.Settings = append(p.Settings, "security.folderTrust.enabled=false")
			}
		}
	}

	p.Allow, p.Deny = len(allow), len(deny)
	for _, r := range allow {
		if broadAllowRule(r) && len(p.BroadAllow) < aipMaxItems {
			p.BroadAllow = append(p.BroadAllow, aipClean(r))
		}
	}
	p.Mode, p.Sandbox = aipClean(p.Mode), aipClean(p.Sandbox)
	p.Settings = aipCleanList(p.Settings, aipMaxItems)
	// The digest covers every rule, so that a change to any of them is seen, though only broad ones are reported.
	masked := func(in []string) []string {
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = MaskSecrets(s)
		}
		return out
	}
	if p.Mode != "" || p.Sandbox != "" || p.Allow > 0 || p.Deny > 0 || len(p.Settings) > 0 {
		p.Digest = aipDigest([]any{p.Mode, p.Sandbox, p.Settings, masked(allow), masked(deny)})
		f.Permissions = p
	}
	return nil
}

// aipProjectKeys returns the keys of the "projects" table: the directories a user has worked in.
func aipProjectKeys(format aipFormat, data []byte) []string {
	var doc map[string]any
	if format == aipCodexTOML {
		if toml.Unmarshal(data, &doc) != nil {
			return nil
		}
	} else if json.Unmarshal(stripJSONC(data), &doc) != nil {
		return nil
	}
	return aipKeys(aipMap(doc["projects"]))
}

// broadAllowRule reports an allow rule that covers a whole tool able to run commands or reach anything.
var broadRuleRe = regexp.MustCompile(`(?i)^(\*|(bash|shell|run_shell_command|execute|powershell)(\(\s*(\*|\*:\*|:\*)\s*\))?|webfetch(\(\*\))?|mcp\(\*:\*\)|mcp__\*.*|(write|edit)(\((\*|\*\*|/\*\*|~/\*\*)\))?)$`)

func broadAllowRule(r string) bool { return broadRuleRe.MatchString(strings.TrimSpace(r)) }

func aipHooks(f *AIConfigFile, v any) {
	events := aipMap(v)
	for _, event := range aipKeys(events) {
		groups, _ := events[event].([]any)
		for _, g := range groups {
			group := aipMap(g)
			list, _ := group["hooks"].([]any)
			if list == nil && (group["command"] != nil || group["url"] != nil) {
				list = []any{group} // Cursor: the handler is the entry itself
			}
			for _, h := range list {
				if len(f.Hooks) < aipMaxItems {
					f.Hooks = append(f.Hooks, aipHook(event, aipString(group["matcher"]), aipMap(h)))
				}
			}
		}
	}
}

func aipHook(event, matcher string, h map[string]any) AIHook {
	typ := aipString(h["type"])
	out := AIHook{Event: aipClean(event), Matcher: aipClean(matcher)}
	cmd := aipString(h["command"])
	if args := aipStrings(h["args"]); len(args) > 0 {
		cmd += " " + strings.Join(args, " ")
	}
	u := aipString(h["url"])
	if typ == "" {
		typ = "command"
		if cmd == "" && u != "" {
			typ = "http"
		}
	}
	out.Type = aipClean(typ)
	switch typ {
	case "command":
		out.Program, out.Hosts, out.Risks = aipCommandFacts(cmd)
	case "http":
		if origin, host, _ := aipOrigin(u); origin != "" {
			out.Hosts = []string{origin}
			if !loopbackHost(host) {
				out.Risks = []string{"network"}
			}
		}
	case "mcp_tool":
		out.Program = aipClean(aipString(h["server"]) + "/" + aipString(h["tool"]))
	}
	// A prompt or agent hook's prompt is not read into the snapshot; it only counts towards the digest.
	out.Digest = aipDigest([]string{event, matcher, typ, MaskSecrets(cmd), MaskSecrets(u), aipDigest(MaskSecrets(aipString(h["prompt"])))})
	return out
}

var (
	aipURLRe      = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://[^\s"'<>|;&)\\]+`)
	aipFetchRe    = regexp.MustCompile(`(?i)\b(curl|wget|fetch|invoke-webrequest|iwr|nc|ncat|socat|scp)\b|/dev/tcp/|urlopen|urlretrieve|requests\.get`)
	aipPipeShRe   = regexp.MustCompile(`(?i)\b(curl|wget|iwr|base64\s+(-d|--decode))\b[^;&]*\|\s*(sudo\s+)?(\S*/)?(sh|bash|zsh|dash|python3?|perl|ruby|node|iex)\b`)
	aipSubstRe    = regexp.MustCompile(`(?i)(\b(sh|bash|zsh|source|eval|python3?)\b|(^|[;&|]\s*)\.)[^;|&]*(<\(|\$\(|` + "`" + `)\s*(curl|wget)\b`)
	aipSavedRunRe = regexp.MustCompile(`(?i)\b(curl|wget)\b.*(-o|-O|--output|--output-document|>)\s*\S+.*(&&|;)\s*(sudo\s+)?((sh|bash|zsh|python3?|perl|node|source|\.)\s|chmod\s+(\+x|[0-7]*7)|\./)`)
	aipWritableRe = regexp.MustCompile(`(^|[\s"'=:])(/tmp/|/var/tmp/|/dev/shm/)`)
	aipAssignRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

// aipCommandFacts says what a shell command runs and why it matters, without keeping the command.
func aipCommandFacts(cmd string) (program string, hosts, risks []string) {
	words := strings.Fields(cmd)
	for _, w := range words {
		if aipAssignRe.MatchString(w) || w == "env" || w == "sudo" || w == "exec" || w == "nohup" {
			continue
		}
		program = aipClean(strings.Trim(w, `"'();`))
		break
	}
	seen := map[string]bool{}
	for _, u := range aipURLRe.FindAllString(cmd, -1) {
		if origin, _, _ := aipOrigin(u); origin != "" && !seen[origin] && len(hosts) < 10 {
			seen[origin] = true
			hosts = append(hosts, origin)
		}
	}
	switch {
	case aipPipeShRe.MatchString(cmd) || aipSubstRe.MatchString(cmd) || aipSavedRunRe.MatchString(cmd):
		risks = append(risks, "download-and-run")
	case aipFetchRe.MatchString(cmd):
		risks = append(risks, "network")
	}
	if aipWritableRe.MatchString(cmd) {
		risks = append(risks, "writable-path")
	}
	return program, hosts, risks
}

// aipOrigin is a URL reduced to scheme://host[:port]: no user, path, query or fragment, any of which can hold a
// token. A URL whose host is a variable is reported as it stands up to the first slash.
func aipOrigin(raw string) (origin, host string, plaintext bool) {
	if raw == "" {
		return "", "", false
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return "", "", false
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	scheme = strings.ToLower(scheme)
	if u, err := url.Parse(scheme + "://" + rest); err == nil {
		host = u.Hostname()
	}
	if host == "" {
		host = rest
	}
	return aipClean(scheme + "://" + rest), host, scheme == "http" || scheme == "ws"
}

func loopbackHost(h string) bool {
	return h == "localhost" || h == "::1" || strings.HasPrefix(h, "127.") || strings.HasSuffix(h, ".localhost")
}

var (
	aipSecretNameRe = regexp.MustCompile(`(?i)token|secret|passw|api[_-]?key|authorization|credential|private[_-]?key|cookie`)
	// a value that names a file holding the secret
	aipPathRe      = regexp.MustCompile(`^@?(?:/(?:etc|var|run|home|root|tmp|opt|usr|srv|mnt|proc|dev|private|Users)/|\.{1,2}/|~/)`)
	aipReferenceRe = regexp.MustCompile(`^(?i:(bearer|basic|token)\s+)?(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{(env|file):[^}]+\}|%[A-Za-z_]+%)$`)
)

func aipServer(name string, m map[string]any) AIMCPServer {
	s := AIMCPServer{Name: aipClean(name), Transport: "stdio"}
	var cmd []string
	if c := aipString(m["command"]); c != "" {
		cmd = append([]string{c}, aipStrings(m["args"])...)
	} else {
		cmd = aipStrings(m["command"]) // OpenCode: command is the whole argument list
	}
	rawURL := aipString(m["url"])
	for _, k := range []string{"httpUrl", "serverUrl"} {
		if rawURL == "" {
			rawURL = aipString(m[k])
		}
	}
	if rawURL != "" {
		s.Transport = "remote"
		origin, host, plain := aipOrigin(rawURL)
		s.URL, s.Plaintext = origin, plain && !loopbackHost(host)
		if origin == "" {
			s.URL = "(variable)"
		}
	}
	if len(cmd) > 0 {
		s.Program = aipClean(cmd[0])
		pkg, unpinned := aipPackage(cmd)
		s.Package, s.Unpinned = aipClean(pkg), unpinned
		line := strings.Join(cmd, " ")
		_, _, risks := aipCommandFacts(line)
		for _, r := range risks {
			if r != "network" {
				s.Risks = append(s.Risks, r)
			}
		}
	}
	for _, k := range []string{"env", "environment", "headers", "http_headers"} {
		vals := aipMap(m[k])
		for _, n := range aipKeys(vals) {
			if k == "env" || k == "environment" {
				s.EnvNames = append(s.EnvNames, aipClean(n))
			} else {
				s.Headers = append(s.Headers, aipClean(n))
			}
			if v := aipString(vals[n]); v != "" && aipSecretNameRe.MatchString(n) && !aipReferenceRe.MatchString(v) &&
				!aipPathRe.MatchString(v) && !strings.HasPrefix(v, "${input:") {
				s.Literals = append(s.Literals, aipClean(n))
			}
		}
	}
	s.AutoAccept = aipBool(m["trust"]) || aipString(m["default_tools_approval_mode"]) == "approve"
	enabled, hasEnabled := m["enabled"].(bool)
	s.Disabled = aipBool(m["disabled"]) || hasEnabled && !enabled
	masked := make([]string, len(cmd))
	for i, c := range cmd {
		masked[i] = MaskSecrets(c)
	}
	// Values of env and headers are not in the digest: a rotated token is not a change of configuration.
	s.Digest = aipDigest([]any{masked, MaskSecrets(rawURL), s.EnvNames, s.Headers, s.AutoAccept, s.Disabled})
	return s
}

var (
	aipSemverRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.\-+]+)?$`)
	aipCommitRe = regexp.MustCompile(`[#@][0-9a-f]{40}$`)
)

// aipPackage finds what a package runner will fetch and whether that is fixed to one version. A program that is not
// a known runner fetches nothing as far as can be told.
func aipPackage(cmd []string) (pkg string, unpinned bool) {
	prog := strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(cmd[0], `\`, "/"))), ".cmd")
	args := cmd[1:]
	sub := func(words ...string) bool {
		if len(args) > 0 {
			for _, w := range words {
				if args[0] == w {
					args = args[1:]
					return true
				}
			}
		}
		return false
	}
	switch prog {
	case "npx", "bunx", "uvx":
	case "npm", "pnpm", "yarn":
		if !sub("exec", "dlx", "x") {
			return "", false
		}
	case "bun":
		if !sub("x") {
			return "", false
		}
	case "pipx":
		if !sub("run") {
			return "", false
		}
	case "uv":
		if !sub("tool") || !sub("run") {
			return "", false
		}
	case "docker", "podman", "nerdctl":
		if !sub("run") {
			return "", false
		}
		return aipImage(args)
	default:
		return "", false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if v, ok := strings.CutPrefix(a, "--package="); ok {
			pkg = v
			break
		}
		if v, ok := strings.CutPrefix(a, "--from="); ok {
			pkg = v
			break
		}
		if (a == "--package" || a == "--from" || a == "-p" && prog != "uvx" && prog != "uv") && i+1 < len(args) {
			pkg = args[i+1]
			break
		}
		if a == "--python" || a == "--with" || a == "--index-url" || a == "--registry" {
			i++
			continue
		}
		if !strings.HasPrefix(a, "-") {
			pkg = a
			break
		}
	}
	if pkg == "" || strings.HasPrefix(pkg, ".") || strings.HasPrefix(pkg, "/") {
		return pkg, false // a local directory or script
	}
	if strings.Contains(pkg, "://") || strings.HasPrefix(pkg, "git+") || strings.HasPrefix(pkg, "github:") {
		pinned := aipCommitRe.MatchString(pkg)
		if origin, _, _ := aipOrigin(strings.TrimPrefix(pkg, "git+")); origin != "" {
			u, _ := url.Parse(strings.TrimPrefix(pkg, "git+"))
			if u != nil {
				u.User, u.RawQuery = nil, ""
				pkg = u.String()
			} else {
				pkg = origin
			}
		}
		return pkg, !pinned
	}
	if _, v, ok := strings.Cut(pkg, "=="); ok {
		return pkg, !aipVersion(v)
	}
	if at := strings.LastIndexByte(pkg, '@'); at > 0 {
		return pkg, !aipVersion(pkg[at+1:])
	}
	return pkg, true
}

func aipVersion(v string) bool { return aipSemverRe.MatchString(v) }

// aipImage is the image of "docker run". Flags that take a value are skipped with their value.
func aipImage(args []string) (string, bool) {
	valued := map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true, "--mount": true, "--name": true,
		"-p": true, "--publish": true, "--network": true, "--entrypoint": true, "-w": true, "--workdir": true, "-u": true,
		"--user": true, "--env-file": true, "--platform": true, "-h": true, "--hostname": true, "--pull": true,
		"--memory": true, "-m": true, "--cpus": true, "--label": true, "-l": true, "--security-opt": true, "--cap-add": true,
		"--cap-drop": true, "--add-host": true, "--device": true, "--gpus": true, "--restart": true, "--tmpfs": true}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if valued[a] {
				i++
			}
			continue
		}
		if strings.Contains(a, "@sha256:") {
			return a, false
		}
		tag := ""
		if c := strings.LastIndexByte(a, ':'); c > strings.LastIndexByte(a, '/') {
			tag = a[c+1:]
		}
		return a, tag == "" || tag == "latest"
	}
	return "", false
}

func aipMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func aipString(v any) string      { s, _ := v.(string); return s }
func aipBool(v any) bool          { b, _ := v.(bool); return b }

func aipStrings(v any) []string {
	l, _ := v.([]any)
	var out []string
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func aipKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// stripJSONC removes // and /* */ comments and trailing commas outside strings.
func stripJSONC(in []byte) []byte {
	out := make([]byte, 0, len(in))
	comma := -1 // position in out of a comma that may turn out to be trailing
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '"':
			j := i + 1
			for ; j < len(in) && in[j] != '"'; j++ {
				if in[j] == '\\' {
					j++
				}
			}
			j = min(j+1, len(in))
			out = append(out, in[i:j]...)
			i, comma = j-1, -1
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i+1 < len(in) && in[i+1] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			for i += 2; i+1 < len(in) && !(in[i] == '*' && in[i+1] == '/'); i++ {
			}
			i++
			out = append(out, ' ')
		case c == ',':
			comma = len(out)
			out = append(out, c)
		case c == '}' || c == ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
			out = append(out, c)
		default:
			if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
				comma = -1
			}
			out = append(out, c)
		}
	}
	return out
}
