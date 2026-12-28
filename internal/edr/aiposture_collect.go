// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AIPostureCollector looks for AI coding agents and reads their configuration. It reads only the file names listed
// here, never executes anything it finds and never talks to an MCP server.
type AIPostureCollector struct {
	Host string
	// Root is where the host's filesystem is, "/" unless it is mounted into a container. ProcRoot is its /proc; ""
	// leaves processes out.
	Root, ProcRoot string
	// Homes and Projects are looked at in addition to what is discovered. With NoDiscovery only they are (CI).
	Homes, Projects []string
	NoDiscovery     bool
	noHostHomes     bool // tests: discover projects from processes without reading the real accounts' homes
	// System includes the machine-wide (managed) files and program directories.
	System bool

	exes *exeHashes // program hashes, kept between snapshots
}

const (
	aipMaxFileBytes  = 1 << 20
	aipMaxStateBytes = 32 << 20 // ~/.claude.json also holds history, which is not read into anything
	aipMaxHomes      = 200
	aipMaxProjects   = 200
)

type aipCandidate struct {
	agent, rel string
	format     aipFormat
}

var aipUserFiles = []aipCandidate{
	{"claude-code", ".claude/settings.json", aipJSON},
	{"claude-code", ".claude/settings.local.json", aipJSON},
	{"claude-code", ".claude.json", aipJSON},
	{"codex", ".codex/config.toml", aipCodexTOML},
	{"codex", ".codex/hooks.json", aipJSON},
	{"gemini-cli", ".gemini/settings.json", aipJSON},
	{"cursor", ".cursor/mcp.json", aipJSON},
	{"cursor", ".cursor/hooks.json", aipJSON},
	{"cursor", ".cursor/cli-config.json", aipJSON},
	{"opencode", ".config/opencode/opencode.json", aipJSON},
	{"opencode", ".config/opencode/opencode.jsonc", aipJSON},
}

var aipProjectFiles = []aipCandidate{
	{"claude-code", ".claude/settings.json", aipJSON},
	{"claude-code", ".claude/settings.local.json", aipJSON},
	{"claude-code", ".mcp.json", aipJSON},
	{"codex", ".codex/config.toml", aipCodexTOML},
	{"codex", ".codex/hooks.json", aipJSON},
	{"gemini-cli", ".gemini/settings.json", aipJSON},
	{"cursor", ".cursor/mcp.json", aipJSON},
	{"cursor", ".cursor/hooks.json", aipJSON},
	{"cursor", ".cursor/cli.json", aipJSON},
	{"opencode", "opencode.json", aipJSON},
	{"opencode", "opencode.jsonc", aipJSON},
	{"opencode", ".opencode/opencode.json", aipJSON},
	{"vscode", ".vscode/mcp.json", aipJSON},
}

var aipSystemFiles = []aipCandidate{
	{"claude-code", "etc/claude-code/managed-settings.json", aipJSON},
	{"claude-code", "etc/claude-code/managed-mcp.json", aipJSON},
	{"claude-code", "Library/Application Support/ClaudeCode/managed-settings.json", aipJSON}, // macOS
	{"claude-code", "Library/Application Support/ClaudeCode/managed-mcp.json", aipJSON},
	{"codex", "etc/codex/config.toml", aipCodexTOML},
	{"codex", "etc/codex/hooks.json", aipJSON},
	{"gemini-cli", "etc/gemini-cli/system-defaults.json", aipJSON},
	{"gemini-cli", "etc/gemini-cli/settings.json", aipJSON},
	{"opencode", "etc/opencode/opencode.json", aipJSON},
	{"opencode", "etc/opencode/opencode.jsonc", aipJSON},
}

var aipPrograms = map[string]string{"claude": "claude-code", "codex": "codex", "gemini": "gemini-cli", "aider": "aider",
	"goose": "goose", "opencode": "opencode", "cursor-agent": "cursor-agent"}

var aipSystemBins = []string{"usr/local/bin", "usr/bin", "opt/homebrew/bin"}
var aipUserBins = []string{".local/bin", ".npm-global/bin", ".claude/local", ".bun/bin", ".cargo/bin", ".opencode/bin", ".nvm/versions/node/*/bin"}

// aipHome is a home or project directory: path is where it is now, shown is what the host calls it.
type aipDir struct{ path, shown string }

func (c *AIPostureCollector) under(p string) string {
	if c.Root == "" || c.Root == "/" {
		return p
	}
	return filepath.Join(c.Root, p)
}

func (c *AIPostureCollector) shown(p string) string {
	if c.Root == "" || c.Root == "/" {
		return p
	}
	if r, err := filepath.Rel(c.Root, p); err == nil && !strings.HasPrefix(r, "..") {
		return "/" + r
	}
	return p
}

// Collect takes one snapshot.
func (c *AIPostureCollector) Collect(now time.Time) AIPosture {
	out := AIPosture{Host: c.Host, Time: now.UTC()}
	projects := map[string]bool{}
	addProject := func(p string) {
		if filepath.IsAbs(p) && filepath.Clean(p) != "/" && !projects[filepath.Clean(p)] {
			if len(projects) >= aipMaxProjects {
				out.Truncated = true
				return
			}
			projects[filepath.Clean(p)] = true
		}
	}
	for _, p := range c.Projects {
		if a, err := filepath.Abs(p); err == nil {
			addProject(a)
		}
	}

	seen := map[string]*AIAgentSeen{}
	agent := func(name string) *AIAgentSeen {
		if seen[name] == nil {
			seen[name] = &AIAgentSeen{Agent: name}
		}
		return seen[name]
	}
	c.processes(&out, agent, func(cwd string) {
		if !c.NoDiscovery {
			addProject(cwd)
		}
	})

	homes := c.homes()
	if len(homes) > aipMaxHomes {
		homes, out.Truncated = homes[:aipMaxHomes], true
	}
	read := map[string]bool{}
	// read one candidate file; within is the directory a project file must stay inside.
	readFile := func(cand aipCandidate, full, scope, within string) []string {
		if read[full] {
			return nil
		}
		limit := int64(aipMaxFileBytes)
		if filepath.Base(full) == ".claude.json" {
			limit = aipMaxStateBytes
		}
		data, worldWritable, problem := c.readConfig(full, within, limit)
		if data == nil && problem == "" {
			return nil // not there
		}
		read[full] = true
		if len(out.Files) >= aipMaxFiles {
			out.Truncated = true
			return nil
		}
		f := AIConfigFile{Agent: cand.agent, Path: c.shown(full), Scope: scope, Error: problem, WorldWritable: worldWritable}
		var dirs []string
		if problem == "" {
			if filepath.Base(full) != ".claude.json" {
				f.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
			}
			if err := parseAIConfig(&f, cand.format, data); err != nil {
				f.Error = err.Error()
			}
			dirs = aipProjectDirs(cand, data)
		}
		f.Digest = aipFileDigest(f)
		// A file that says nothing about servers, hooks or permissions is not worth a row, unless it is at risk.
		if f.Error != "" || f.WorldWritable || len(f.Servers) > 0 || len(f.Hooks) > 0 || f.Permissions != nil {
			out.Files = append(out.Files, f)
		}
		return dirs
	}

	if c.System {
		for _, cand := range aipSystemFiles {
			readFile(cand, c.under("/"+cand.rel), "managed", "")
		}
	}
	for _, h := range homes {
		for _, cand := range aipUserFiles {
			for _, p := range readFile(cand, filepath.Join(h.path, cand.rel), "user", "") {
				if !c.NoDiscovery {
					addProject(p)
				}
			}
		}
		profiles, _ := filepath.Glob(filepath.Join(aipGlobEscape(h.path), ".codex", "*.config.toml"))
		for _, p := range profiles {
			readFile(aipCandidate{"codex", "", aipCodexTOML}, p, "user", "")
		}
	}
	list := make([]string, 0, len(projects))
	for p := range projects {
		list = append(list, p)
	}
	sort.Strings(list)
	for _, p := range list {
		dir := c.under(p)
		for _, cand := range aipProjectFiles {
			readFile(cand, filepath.Join(dir, cand.rel), "project", dir)
		}
	}

	c.installed(homes, agent)
	for _, f := range out.Files {
		if f.Agent != "vscode" && f.Agent != "cursor" {
			agent(f.Agent)
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out.Agents = append(out.Agents, *seen[n])
	}
	out.Sanitize()
	out.fit(aipBodyMax - 64<<10)
	return out
}

// fit drops the largest files until the snapshot is small enough for the server to accept.
func (p *AIPosture) fit(max int) {
	size := func(v any) int { b, _ := json.Marshal(v); return len(b) }
	for total := size(p); total > max && len(p.Files) > 0; {
		big, n := 0, 0
		for i, f := range p.Files {
			if s := size(f); s > n {
				big, n = i, s
			}
		}
		p.Files = append(p.Files[:big], p.Files[big+1:]...)
		p.Truncated = true
		total -= n
	}
}

func aipFileDigest(f AIConfigFile) string {
	var parts []string
	parts = append(parts, f.Error, strconv.FormatBool(f.WorldWritable))
	for _, s := range f.Servers {
		parts = append(parts, s.Name, s.Digest)
	}
	for _, h := range f.Hooks {
		parts = append(parts, h.Digest)
	}
	if f.Permissions != nil {
		parts = append(parts, f.Permissions.Digest)
	}
	return aipDigest(parts)
}

// aipProjectDirs lists the project directories that a user's own state file names.
func aipProjectDirs(cand aipCandidate, data []byte) []string {
	if cand.rel != ".claude.json" && cand.rel != ".codex/config.toml" {
		return nil
	}
	return aipProjectKeys(cand.format, data)
}

func aipGlobEscape(p string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(p)
}

// homes are the home directories on the host: those of root and ordinary accounts, and what is under /home.
func (c *AIPostureCollector) homes() []aipDir {
	var out []aipDir
	seen := map[string]bool{}
	add := func(p string) {
		p = filepath.Clean(p)
		if seen[p] || p == filepath.Clean(c.under("/")) {
			return
		}
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			seen[p] = true
			out = append(out, aipDir{p, c.shown(p)})
		}
	}
	for _, h := range c.Homes {
		if a, err := filepath.Abs(h); err == nil {
			add(a)
		}
	}
	if c.NoDiscovery || c.noHostHomes {
		return out
	}
	if b, _, _ := c.readConfig(c.under("/etc/passwd"), "", aipMaxFileBytes); b != nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 7 || !filepath.IsAbs(f[5]) {
				continue
			}
			if uid, err := strconv.Atoi(f[2]); err == nil && (uid == 0 || uid >= 500 && uid != 65534) {
				add(c.under(f[5]))
			}
		}
	}
	// macOS keeps accounts in its directory service, not /etc/passwd, and homes under /Users.
	for _, base := range []string{"/home", "/Users"} {
		more, _ := filepath.Glob(aipGlobEscape(c.under(base)) + "/*")
		for _, p := range more {
			if name := filepath.Base(p); base == "/Users" && (name == "Shared" || name == "Guest" || strings.HasPrefix(name, ".")) {
				continue
			}
			add(p)
		}
	}
	return out
}

// installed records where each agent's program is. The file is only looked for, not run.
func (c *AIPostureCollector) installed(homes []aipDir, agent func(string) *AIAgentSeen) {
	var dirs []string
	if c.System {
		for _, d := range aipSystemBins {
			dirs = append(dirs, c.under("/"+d))
		}
	}
	for _, h := range homes {
		for _, d := range aipUserBins {
			if strings.Contains(d, "*") {
				m, _ := filepath.Glob(filepath.Join(aipGlobEscape(h.path), d))
				dirs = append(dirs, m...)
				continue
			}
			dirs = append(dirs, filepath.Join(h.path, d))
		}
	}
	names := make([]string, 0, len(aipPrograms))
	for n := range aipPrograms {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, d := range dirs {
		for _, n := range names {
			p := filepath.Join(d, n)
			if fi, err := os.Lstat(p); err == nil && !fi.IsDir() {
				if a := agent(aipPrograms[n]); a.Installed == "" {
					a.Installed = c.shown(p)
				}
			}
		}
	}
}

// processes lists the running coding agents and MCP servers.
func (c *AIPostureCollector) processes(out *AIPosture, agent func(string) *AIAgentSeen, cwd func(string)) {
	if c.ProcRoot == "" {
		return
	}
	pids, err := listPIDs(c.ProcRoot)
	if err != nil {
		return
	}
	if c.exes == nil {
		c.exes = &exeHashes{}
	}
	for _, pid := range pids {
		p, err := readProcess(c.ProcRoot, pid)
		if err != nil {
			continue
		}
		key, kind, ok := ClassifyAIAgent(p.Exe, p.Cmd)
		if !ok || kind == AIKindModel {
			continue
		}
		dir := filepath.Join(c.ProcRoot, strconv.Itoa(pid))
		wd, _ := os.Readlink(filepath.Join(dir, "cwd"))
		wd = strings.TrimSuffix(wd, " (deleted)")
		if kind == AIKindCoding {
			agent(key).Running++
			if wd != "" {
				cwd(wd)
			}
		}
		if len(out.Processes) >= aipMaxProcesses {
			out.Truncated = true
			continue
		}
		exe := filepath.Join(dir, "exe")
		var argv []string
		if c.ProcRoot == NativeProcRoot {
			// Without /proc the arguments come from the masked command line, split at spaces.
			argv = strings.Fields(p.Cmd)
			if exe = ""; filepath.IsAbs(p.Exe) {
				exe = p.Exe
			}
		} else {
			f, err := os.Open(filepath.Join(dir, "cmdline"))
			if err != nil {
				continue
			}
			raw, _ := io.ReadAll(io.LimitReader(f, 64<<10))
			f.Close()
			argv = strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		}
		x := AIProcess{Agent: key, Kind: kind, PID: pid, PPID: p.PPID, Parent: p.PExe, User: strconv.Itoa(p.UID),
			Executable: p.Exe, Cwd: wd, Command: aipProcessCommand(kind, argv), SHA256: c.exes.hash(exe, p.Exe),
			Origin: aipProcessOrigin(p.Exe, argv)}
		if kind == AIKindMCP && len(argv) > 0 {
			pkg, unpinned := aipPackage(argv)
			x.Package, x.Unpinned = aipStripURLs(pkg), unpinned
		} else {
			x.Flags = aipBypassFlags(key, argv)
		}
		out.Processes = append(out.Processes, x)
	}
	sort.Slice(out.Processes, func(i, j int) bool { return out.Processes[i].PID < out.Processes[j].PID })
}

// aipProcessCommand is the command line as it may be reported. An agent's arguments can be a prompt, so only the
// program and its flag names are kept.
func aipProcessCommand(kind string, argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	if kind == AIKindCoding {
		kept := []string{filepath.Base(argv[0])}
		for _, a := range argv[1:] {
			if a == "--" {
				break
			}
			if strings.HasPrefix(a, "-") && !strings.ContainsAny(a, " \t\n") {
				name, _, _ := strings.Cut(a, "=")
				kept = append(kept, name)
			}
		}
		return strings.Join(kept, " ")
	}
	return aipStripURLs(MaskSecrets(strings.Join(argv, " ")))
}

// aipStripURLs removes the user and query of every URL in s.
func aipStripURLs(s string) string {
	return aipURLRe.ReplaceAllStringFunc(s, func(raw string) string {
		scheme, rest, _ := strings.Cut(raw, "://")
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
		host, path, slash := strings.Cut(rest, "/")
		if i := strings.LastIndexByte(host, '@'); i >= 0 {
			host = host[i+1:]
		}
		if slash {
			host += "/" + path
		}
		return scheme + "://" + host
	})
}

// aipProcessOrigin says where a process came from, when that is somewhere an installed server would not.
func aipProcessOrigin(exe string, argv []string) []string {
	var out []string
	if strings.HasSuffix(exe, " (deleted)") {
		out = append(out, "deleted")
	}
	temp := aipWritableRe.MatchString(exe)
	git := false
	for i, a := range argv {
		if i < aiProgramWords && aipWritableRe.MatchString(a) && filepath.Ext(a) != "" {
			temp = true
		}
		if strings.HasPrefix(a, "git+") || strings.HasPrefix(a, "github:") || strings.HasPrefix(a, "git://") ||
			strings.Contains(a, "://") && strings.HasSuffix(a, ".git") {
			git = true
		}
	}
	if temp {
		out = append(out, "temp-dir")
	}
	if git {
		out = append(out, "git-url")
	}
	return out
}

// aipBypassFlags returns the arguments that switch confirmation or the sandbox off. Only whole arguments before
// "--" count, so that a prompt that merely mentions a flag does not.
func aipBypassFlags(agent string, argv []string) []string {
	exact := map[string][]string{
		"claude-code": {"--dangerously-skip-permissions", "--permission-mode=bypassPermissions"},
		"codex":       {"--dangerously-bypass-approvals-and-sandbox", "--yolo", "--dangerously-bypass-hook-trust", "--sandbox=danger-full-access"},
		"gemini-cli":  {"--yolo", "--approval-mode=yolo"},
		"opencode":    {"--auto"},
	}[agent]
	pairs := map[string]map[string]string{
		"claude-code": {"--permission-mode": "bypassPermissions"},
		"codex":       {"--sandbox": "danger-full-access", "-s": "danger-full-access"},
		"gemini-cli":  {"--approval-mode": "yolo"},
	}[agent]
	var out []string
	for i, a := range argv {
		if a == "--" {
			break
		}
		if inList(a, exact) {
			out = append(out, a)
		} else if v, ok := pairs[a]; ok && i+1 < len(argv) && argv[i+1] == v {
			out = append(out, a+" "+v)
		}
	}
	return out
}

// readConfig reads a regular file of bounded size. A missing file is (nil, false, ""). The collector often runs as
// root over directories that ordinary users control, so a symbolic link is followed only to a file that the owner
// of the link's directory owns or that everyone may read, and a project file must stay inside its project.
func (c *AIPostureCollector) readConfig(path, within string, limit int64) (data []byte, worldWritable bool, problem string) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, false, ""
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		if li.Mode()&os.ModeSymlink != 0 {
			return nil, false, ""
		}
		return nil, false, "unreadable"
	}
	inside := func(dir string) bool {
		d, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return false
		}
		r, err := filepath.Rel(d, target)
		return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
	}
	if within != "" && !inside(within) || c.Root != "" && c.Root != "/" && !inside(c.Root) {
		return nil, false, "links outside its directory, not read"
	}
	f, err := openNonblock(target)
	if err != nil {
		return nil, false, "unreadable"
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false, "not a regular file"
	}
	if fi.Mode().Perm()&0o004 == 0 && !sameOwner(filepath.Dir(path), fi) {
		return nil, false, "links to another user's private file, not read"
	}
	worldWritable = fi.Mode().Perm()&0o002 != 0
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, worldWritable, "unreadable"
	}
	if int64(len(b)) > limit {
		return nil, worldWritable, "too large, not read"
	}
	return b, worldWritable, ""
}
