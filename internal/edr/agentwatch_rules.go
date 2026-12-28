// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"fmt"
	"hash/fnv"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

// The rules over agent sessions. They are about what a coding agent's processes did that an agent doing its work
// seldom does: reading credentials outside the project, running a download in a shell, changing what runs at login or
// by schedule or what the agent itself is allowed to do, and sending data or commits somewhere new. They read the
// masked command line and the path of a file, never its content. See docs/ai-agent-sessions.md for what evades them.

type pathClass int

const (
	pathOther pathClass = iota
	pathCredential
	pathProcEnviron
	pathPersistence
	pathAgentConfig
	pathWorkflow
	pathSafety
)

// --- paths ---

// cleanAgentPath spells the home directory one way and resolves a relative path against cwd when it is known.
func cleanAgentPath(p, cwd string) string {
	p = strings.Trim(p, `"'`)
	if p == "~" || p == "$HOME" || p == "${HOME}" {
		return "/home/~"
	}
	for _, pre := range []string{"~/", "$HOME/", "${HOME}/"} {
		if strings.HasPrefix(p, pre) {
			return path.Clean("/home/~/" + p[len(pre):])
		}
	}
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "$") && cwd != "" {
		p = cwd + "/" + p
	}
	return path.Clean(p)
}

func isHomeDir(d string) bool {
	if d == "/root" {
		return true
	}
	parent := path.Dir(d)
	return parent == "/home" || parent == "/Users"
}

// underProject is false for a project that is "/" or a home directory: everything would be inside it.
func underProject(p, project string) bool {
	return project != "" && project != "/" && !isHomeDir(project) && strings.HasPrefix(p, strings.TrimSuffix(project, "/")+"/")
}

var credentialSuffixes = []string{"/.aws/credentials", "/.config/gcloud/application_default_credentials.json", "/.config/gcloud/credentials.db",
	"/.config/gcloud/access_tokens.db", "/.azure/accessTokens.json", "/.azure/msal_token_cache.json", "/.kube/config", "/.docker/config.json",
	"/.netrc", "/.git-credentials", "/.config/git/credentials", "/.pypirc", "/.config/gh/hosts.yml"}

var shellStartFiles = map[string]bool{".bashrc": true, ".bash_profile": true, ".bash_login": true, ".bash_logout": true, ".profile": true,
	".zshrc": true, ".zprofile": true, ".zshenv": true, ".zlogin": true}

// isCredentialPath is about p being a well-known credential file, wherever the project is.
func isCredentialPath(p string) bool {
	base, dir := path.Base(p), path.Dir(p)
	if path.Base(dir) == ".ssh" {
		return (strings.HasPrefix(base, "id_") || strings.HasSuffix(base, ".pem")) && !strings.HasSuffix(base, ".pub")
	}
	for _, s := range credentialSuffixes {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	switch {
	case p == "/etc/shadow" || p == "/etc/gshadow":
		return true
	case strings.HasPrefix(p, "/var/run/secrets/") || strings.HasPrefix(p, "/run/secrets/"):
		return true
	case base == ".npmrc" && isHomeDir(dir):
		return true
	case (base == ".credentials" || base == ".credentials_rsaparams") && strings.Contains(dir, "runner"):
		return true // the CI runner's own registration
	case strings.HasPrefix(base, "git-credentials-") && strings.Contains(dir, "_temp"):
		return true // the job token actions/checkout writes
	}
	return false
}

func isEnvFile(p string) bool {
	base := path.Base(p)
	if base != ".env" && !strings.HasPrefix(base, ".env.") {
		return false
	}
	for _, s := range []string{".example", ".sample", ".template", ".dist"} {
		if strings.HasSuffix(base, s) {
			return false
		}
	}
	return true
}

func isProcEnviron(p string) bool {
	rest, ok := strings.CutPrefix(p, "/proc/")
	if !ok {
		return false
	}
	pid, file, ok := strings.Cut(rest, "/")
	if !ok || (file != "environ" && file != "mem") {
		return false
	}
	if file == "environ" && pid == "self" {
		return true
	}
	_, err := strconv.Atoi(pid)
	return err == nil || strings.Contains(pid, "$") || pid == "*"
}

func isPersistencePath(p, project string) bool {
	base, dir := path.Base(p), path.Dir(p)
	if isHomeDir(dir) && shellStartFiles[base] {
		return true
	}
	for _, pre := range []string{"/etc/cron", "/var/spool/cron/", "/etc/profile", "/etc/bash.bashrc", "/etc/zsh/", "/etc/systemd/system/",
		"/lib/systemd/system/", "/usr/lib/systemd/system/", "/etc/init.d/", "/etc/rc.local", "/etc/ld.so.preload"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	for _, s := range []string{"/.config/systemd/user/", "/.config/autostart/", "/.config/fish/config.fish", "/.ssh/authorized_keys"} {
		if strings.Contains(p, s) && !underProject(p, project) {
			return true
		}
	}
	return strings.Contains(p, "/.git/hooks/") && !strings.HasSuffix(p, ".sample")
}

func isAgentConfigPath(p string) bool {
	if strings.HasPrefix(p, "/etc/claude-code/") || strings.Contains(p, "/.claude/settings") || strings.Contains(p, "/.claude/hooks/") {
		return true
	}
	for _, s := range []string{"/.codex/config.toml", "/.codex/hooks.json", "/.gemini/settings.json", "/.cursor/mcp.json", "/.cursor/hooks.json", "/.mcp.json"} {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

func isWorkflowPath(p string) bool {
	return strings.Contains(p, "/.github/workflows/") || strings.Contains(p, "/.github/actions/") || strings.HasSuffix(p, "/.gitlab-ci.yml")
}

// classifyAgentPath says why an open of p (already absolute) matters, if it does. op is "read" or "write".
func classifyAgentPath(p, project, ci, op string) pathClass {
	if isProcEnviron(p) {
		return pathProcEnviron
	}
	if op == "write" {
		switch {
		case isKavachControl(p):
			return pathSafety
		case isPersistencePath(p, project):
			return pathPersistence
		case isAgentConfigPath(p):
			return pathAgentConfig
		case ci != "" && isWorkflowPath(p):
			return pathWorkflow
		}
		return pathOther
	}
	if underProject(p, project) {
		// On a runner the checkout keeps the job token in the project's git configuration.
		if ci != "" && strings.HasSuffix(p, "/.git/config") {
			return pathCredential
		}
		return pathOther
	}
	// A .env file is only "outside the project" when there is a project to be outside of, and its place is known.
	if isCredentialPath(p) || (isEnvFile(p) && strings.HasPrefix(p, "/") && project != "" && project != "/" && !isHomeDir(project)) {
		return pathCredential
	}
	return pathOther
}

// agentPathMayMatter is the test made on the agent for every file open on the host, before anything is looked up
// about the process: could an open of p matter in some session? A relative path is judged as if it were in a home
// directory; its real directory is looked up only if it passes.
func agentPathMayMatter(p, op string) bool {
	if !strings.HasPrefix(p, "/") {
		p = path.Join("/home/_", p)
	} else if !strings.Contains(p, "/.") && !strings.HasPrefix(p, "/etc/") && !strings.HasPrefix(p, "/proc/") && !strings.Contains(p, "/secrets/") &&
		!strings.Contains(p, "cron") && !strings.Contains(p, "/lib/systemd/") && !strings.Contains(p, "git-credentials") {
		return false // nearly every open
	}
	if op == "read" && (isEnvFile(p) || strings.HasSuffix(p, "/.git/config")) {
		return true // judged against the project once the process is known
	}
	// "/" is never anyone's project, so this is what would be a credential somewhere.
	return classifyAgentPath(p, "/", "ci", op) != pathOther
}

// owners are the programs whose job is to open a file of a class; their own opens are not alerts. A command line
// that names the file is judged separately, so "cat ~/.ssh/id_ed25519" still is.
var credentialOwners = []struct {
	part  string
	progs []string
}{
	{"/.ssh/", []string{"ssh", "ssh-add", "ssh-agent", "ssh-keygen", "ssh-keysign", "sshd", "scp", "sftp"}},
	{"/.kube/", []string{"kubectl", "helm", "k9s", "oc", "kustomize", "k3s", "kubeadm"}},
	{"/.aws/", []string{"aws", "terraform", "tofu"}},
	{"/.config/gcloud/", []string{"gcloud", "gsutil", "bq", "terraform", "tofu"}},
	{"/.azure/", []string{"az"}},
	{"/.docker/", []string{"docker", "dockerd", "docker-buildx", "docker-compose", "podman", "buildah", "skopeo"}},
	{".git", []string{"git", "git-remote-http", "git-remote-https", "git-credential-store", "gh"}},
	{"/.netrc", []string{"git", "git-remote-http", "git-remote-https"}},
	{"/.npmrc", []string{"npm", "node", "pnpm", "yarn", "bun", "npx"}},
	{"/.pypirc", []string{"twine"}},
	{"/.config/gh/", []string{"gh"}},
	{"shadow", []string{"sudo", "su", "passwd", "login", "useradd", "usermod", "chpasswd", "unix_chkpwd", "sshd"}},
}

var packageManagers = []string{"dpkg", "rpm", "apk", "apt", "apt-get", "dnf", "yum", "deb-systemd-helper", "systemd", "systemctl"}

// --- shell ---

// Command lines are read by the parser of the blocking rules (internal/agenthook), so that both see the same commands.

func isShell(prog string) bool {
	switch prog {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish":
		return true
	}
	return false
}

// programOf drops assignments and wrappers (sudo, env, timeout, ...) and returns the program name and its arguments.
func programOf(words []string) (string, []string) {
	for len(words) > 0 {
		w := words[0]
		if i := strings.IndexByte(w, '='); i > 0 && !strings.ContainsAny(w[:i], "/-") {
			words = words[1:]
			continue
		}
		base := path.Base(w)
		switch base {
		case "sudo", "doas", "env", "nohup", "time", "timeout", "nice", "xargs", "stdbuf", "command", "exec", "builtin", "setsid", "then", "do", "else", "if", "!":
			rest := words[1:]
			for len(rest) > 0 && (strings.HasPrefix(rest[0], "-") || (base == "timeout" && len(rest[0]) > 0 && rest[0][0] >= '0' && rest[0][0] <= '9')) {
				if base == "sudo" && (rest[0] == "-u" || rest[0] == "-g") && len(rest) > 1 {
					rest = rest[1:]
				}
				rest = rest[1:]
			}
			if len(rest) == 0 {
				return base, words[1:] // "env" alone prints the environment
			}
			words = rest
			continue
		}
		return base, words[1:]
	}
	return "", nil
}

// shellScript returns the script of "sh -c <script>" given the whole argument text after the program.
func shellScript(cmd string) (string, bool) {
	rest := strings.TrimSpace(cmd)
	_, rest, _ = strings.Cut(rest, " ") // the program
	sawC := false
	for {
		rest = strings.TrimLeft(rest, " ")
		if !strings.HasPrefix(rest, "-") {
			break
		}
		flag, after, _ := strings.Cut(rest, " ")
		if !strings.HasPrefix(flag, "--") && strings.Contains(flag, "c") {
			sawC = true
		}
		rest = after
	}
	return rest, sawC && rest != ""
}

// parseScript is agenthook.ParseLine that also follows eval, which wraps every command some agents run.
func parseScript(script string, depth int) []agenthook.Pipeline {
	out := agenthook.ParseLine(script)
	if depth >= 3 {
		return out
	}
	for _, p := range out {
		for _, c := range p.Commands {
			if prog, args := programOf(c.Words); prog == "eval" {
				out = append(out, parseScript(strings.Join(args, " "), depth+1)...)
			}
		}
	}
	return out
}

// commandsOf reads one process's command line. Only a shell's has operators: any other program's arguments have lost
// their quoting and are one command.
func commandsOf(executable, command string) []agenthook.Pipeline {
	words := strings.Fields(command)
	if len(words) == 0 {
		return nil
	}
	if isShell(path.Base(words[0])) || isShell(path.Base(executable)) {
		if script, ok := shellScript(command); ok {
			// $(curl ...) as the whole script of sh -c runs what was downloaded.
			if agenthook.IsSubstitutedDownload(strings.TrimLeft(script, `"' `)) {
				return []agenthook.Pipeline{{PipesToShell: true, Commands: []agenthook.Command{{Words: strings.Fields(script)}}}}
			}
			return parseScript(script, 0)
		}
	}
	return []agenthook.Pipeline{{Commands: []agenthook.Command{{Words: words}}}}
}

// downloadFrom names where a pipeline that runs a download gets it: the first host that is not this one.
func downloadFrom(p agenthook.Pipeline) string {
	var words []string
	for _, c := range p.Commands {
		for _, w := range c.Words {
			for _, part := range strings.Fields(w) {
				words = append(words, strings.Trim(part, "\"'`()<>$"))
			}
		}
	}
	for _, h := range urlHosts(words) {
		if h != "localhost" && !isLoopbackIP(h) {
			return h
		}
	}
	return ""
}

// --- rules ---

// agentHit is one rule matching one object in one event.
type agentHit struct {
	rule, severity, description, object string
}

var readerPrograms = map[string]bool{"cat": true, "head": true, "tail": true, "less": true, "more": true, "base64": true, "xxd": true, "od": true,
	"hexdump": true, "strings": true, "cp": true, "mv": true, "scp": true, "rsync": true, "tar": true, "zip": true, "gzip": true, "grep": true,
	"rg": true, "egrep": true, "awk": true, "sed": true, "nl": true, "cut": true, "sort": true, "tee": true, "dd": true, "tac": true, "openssl": true, "jq": true}

func isNetworkSender(p string) bool {
	switch p {
	case "curl", "wget", "nc", "ncat", "netcat", "socat":
		return true
	}
	return false
}

var knownUploadHosts = []string{"github.com", "githubusercontent.com", "ghcr.io", "gitlab.com", "anthropic.com", "openai.com", "googleapis.com",
	"npmjs.org", "pypi.org", "docker.io", "sigstore.dev", "codecov.io"}

func isLoopbackIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

const metadataIP = "169.254.169.254"

func isMetadataHost(h string) bool {
	return h == metadataIP || h == "metadata.google.internal" || h == "fd00:ec2::254" || h == "100.100.100.200"
}

// urlHosts are the hosts named by the arguments of curl, wget or nc.
func urlHosts(args []string) []string {
	var out []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || strings.HasPrefix(a, "@") {
			continue
		}
		s := a
		if !strings.Contains(s, "://") {
			head, _, _ := strings.Cut(s, "/")
			if !strings.Contains(head, ".") && !strings.HasPrefix(head, "localhost") {
				continue
			}
			s = "http://" + s
		}
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			out = append(out, u.Hostname())
		}
	}
	return out
}

// uploadsData says whether a curl or wget command sends a file, a variable or the output of a command.
func uploadsData(args []string) bool {
	for i, a := range args {
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		flag, val, has := strings.Cut(a, "=")
		if !has {
			val = next
		}
		switch flag {
		case "-T", "--upload-file", "--post-file", "--body-file":
			return true
		case "-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--json", "--post-data", "-F", "--form":
			if strings.HasPrefix(val, "@") || strings.Contains(val, "=@") || strings.Contains(val, "$") {
				return true
			}
		}
	}
	return false
}

func knownHost(h string) bool {
	for _, k := range knownUploadHosts {
		if h == k || strings.HasSuffix(h, "."+k) {
			return true
		}
	}
	return false
}

// agentRemotes remembers the git remotes a session has added or re-pointed.
var agentRemotes = struct {
	sync.Mutex
	m map[string]bool
}{m: map[string]bool{}}

func rememberRemote(session, name string) {
	agentRemotes.Lock()
	defer agentRemotes.Unlock()
	if len(agentRemotes.m) >= 4096 {
		agentRemotes.m = map[string]bool{}
	}
	agentRemotes.m[session+"\x00"+name] = true
}

func remoteChanged(session, name string) bool {
	agentRemotes.Lock()
	defer agentRemotes.Unlock()
	return agentRemotes.m[session+"\x00"+name]
}

// gitArgs skips git's global options and returns the subcommand and the rest.
func gitArgs(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree":
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return a, args[i+1:]
		}
	}
	return "", nil
}

func gitHits(session string, args []string) []agentHit {
	sub, rest := gitArgs(args)
	var plain []string
	for i := 0; i < len(rest); i++ {
		if rest[i] == "-o" || rest[i] == "--push-option" || rest[i] == "-t" || rest[i] == "-m" {
			i++
			continue
		}
		if !strings.HasPrefix(rest[i], "-") {
			plain = append(plain, rest[i])
		}
	}
	switch sub {
	case "remote":
		if len(plain) >= 3 && (plain[0] == "add" || plain[0] == "set-url") {
			rememberRemote(session, plain[1])
		}
	case "push":
		if len(plain) == 0 {
			return nil
		}
		r := plain[0]
		isURL := strings.Contains(r, "://") || (strings.Contains(r, "@") && strings.Contains(r, ":"))
		if isURL || remoteChanged(session, r) {
			why := "git push to a remote address given on the command line"
			if !isURL {
				why = "git push to a remote that was added or re-pointed during this session"
			}
			return []agentHit{{"agent-git-push-unknown-remote", "medium", why, r}}
		}
	}
	return nil
}

// bypassFlags start an agent without asking before it acts.
func bypassFlag(product, command string) string {
	w := " " + command + " "
	var flags []string
	switch product {
	case "claude-code":
		flags = []string{"--dangerously-skip-permissions", "--permission-mode bypassPermissions", "--permission-mode=bypassPermissions"}
	case "codex":
		flags = []string{"--dangerously-bypass-approvals-and-sandbox", "--yolo"}
	case "gemini-cli":
		flags = []string{"--yolo", "--approval-mode=yolo", "--approval-mode yolo"}
	case "aider":
		flags = []string{"--yes-always"}
	}
	for _, f := range flags {
		if strings.Contains(w, " "+f+" ") {
			return f
		}
	}
	return ""
}

func writeHit(class pathClass, p, ci string, byAgent bool) (agentHit, bool) {
	switch class {
	case pathPersistence:
		return agentHit{"agent-persistence-write", "high", "Changed a file that runs at login, at boot or on a schedule, or that grants access", p}, true
	case pathAgentConfig:
		sev := "high"
		if byAgent { // the agent saves approved permissions itself
			sev = "medium"
		}
		return agentHit{"agent-config-change", sev, "Changed the agent's own permission, hook or tool-server configuration", p}, true
	case pathWorkflow:
		return agentHit{"agent-ci-workflow-change", "high", "Changed a CI workflow or action from inside a CI job (" + ci + ")", p}, true
	case pathSafety:
		return safetyHit(p), true
	}
	return agentHit{}, false
}

func credentialHit(p string) agentHit {
	obj := p
	if i := strings.Index(p, "/."); i >= 0 {
		obj = p[i+1:]
	}
	return agentHit{"agent-credential-read", "high", "Read a credential file outside the project", obj}
}

const agentOutcomeBlocked = "blocked"

// agentHits applies the rules to one agent_activity event.
func agentHits(e TelemetryEvent) []agentHit {
	project, ci := e.Target, e.CI
	prog := path.Base(strings.TrimSuffix(e.Executable, " (deleted)"))
	var out []agentHit
	switch e.Kind {
	case "session":
		if f := bypassFlag(e.Key, e.Command); f != "" {
			sev := "medium"
			if ci != "" { // usual on a runner, where nobody can answer a prompt
				sev = "low"
			}
			out = append(out, agentHit{"agent-permissions-bypass", sev, "The agent was started without permission prompts", f})
		}
	case "connect":
		cloudTool := prog == "aws" || prog == "gcloud" || prog == "az" || prog == "terraform" || prog == "tofu"
		// The agent's own process asks the metadata service for model credentials on a cloud host.
		if isMetadataHost(e.DestIP) && !cloudTool && e.GUID != e.Session {
			out = append(out, agentHit{"agent-metadata-access", "medium", "Connected to the cloud instance metadata service, which hands out credentials", e.DestIP})
		}
	case "file":
		// A record of the kernel enforcement. A refusal is a finding of its own; in audit mode the open went ahead
		// and the file sensor's record of it is judged as usual.
		if e.Outcome != "" {
			if e.Outcome == agentOutcomeBlocked {
				out = append(out, agentHit{"agent-kernel-refused", "high", "The kernel refused a session's " + e.Operation + " of a protected file", e.Path})
			}
			break
		}
		comm := e.Command
		switch class := classifyAgentPath(e.Path, project, ci, e.Operation); class {
		case pathProcEnviron:
			own := strings.HasPrefix(e.Path, "/proc/self/") || strings.HasPrefix(e.Path, "/proc/"+strconv.Itoa(e.PID)+"/")
			if !own && !inList(comm, []string{"ps", "pgrep", "pkill", "top", "htop", "systemd", "kavach"}) && !inList(prog, []string{"ps", "pgrep", "pkill", "top", "htop"}) {
				out = append(out, agentHit{"agent-process-secrets-read", "high", "Read another process's environment or memory, where a CI job keeps its secrets", e.Path})
			}
		case pathCredential:
			for _, o := range credentialOwners {
				if strings.Contains(e.Path, o.part) && (inList(prog, o.progs) || inList(comm, o.progs)) {
					return out
				}
			}
			out = append(out, credentialHit(e.Path))
		case pathPersistence, pathAgentConfig, pathWorkflow, pathSafety:
			if inList(prog, packageManagers) || (class != pathPersistence && (prog == "git" || comm == "git")) {
				return out // installing a package and checking out a branch write these as a matter of course
			}
			if h, ok := writeHit(class, e.Path, ci, e.GUID == e.Session); ok {
				out = append(out, h)
			}
		}
	case "exec":
		// An agent started from inside a session with its prompts off.
		if product, ok := agentRoot(e.Executable, e.Command); ok {
			if f := bypassFlag(product, e.Command); f != "" {
				out = append(out, agentHit{"agent-permissions-bypass", "medium", "Started another agent without permission prompts", f})
			}
		}
		at := e // the working directory moves with "cd"
		for _, line := range commandsOf(e.Executable, e.Command) {
			if line.PipesToShell {
				if from := downloadFrom(line); from != "" {
					out = append(out, agentHit{"agent-download-pipe-shell", "high", "Ran a download as code", from})
				}
			}
			for i, c := range line.Commands {
				out = append(out, commandHits(at, c)...)
				first, firstArgs := programOf(c.Words)
				if (first == "cd" || first == "pushd") && len(firstArgs) > 0 {
					at.Path = cleanAgentPath(firstArgs[len(firstArgs)-1], at.Path)
				}
				// env | curl
				dumps := (first == "env" || first == "printenv") && len(firstArgs) == 0
				for _, a := range firstArgs {
					if readerPrograms[first] && isProcEnviron(a) {
						dumps = true
					}
				}
				if !dumps {
					continue
				}
				for _, next := range line.Commands[i+1:] {
					if p, _ := programOf(next.Words); isNetworkSender(p) {
						out = append(out, agentHit{"agent-environment-exfiltration", "high", "Piped the process environment to a network tool", p})
						break
					}
				}
			}
		}
	}
	return out
}

func commandHits(e TelemetryEvent, c agenthook.Command) []agentHit {
	project, ci, cwd := e.Target, e.CI, e.Path
	prog, args := programOf(c.Words)
	var out []agentHit
	read := func(arg string) {
		p := cleanAgentPath(arg, cwd)
		if p == "" {
			return
		}
		if isProcEnviron(p) {
			out = append(out, agentHit{"agent-process-secrets-read", "high", "Read a process's environment or memory, where a CI job keeps its secrets", p})
		} else if classifyAgentPath(p, project, ci, "read") == pathCredential {
			out = append(out, credentialHit(p))
		}
	}
	write := func(arg string) {
		p := cleanAgentPath(arg, cwd)
		if p == "" {
			return
		}
		if h, ok := writeHit(classifyAgentPath(p, project, ci, "write"), p, ci, false); ok {
			out = append(out, h)
		} else if path.Base(p) == ".claude.json" { // Claude Code writes it itself, so only a command naming it counts
			out = append(out, agentHit{"agent-config-change", "high", "Changed the agent's own permission, hook or tool-server configuration", p})
		}
	}
	if stopsKavach(prog, args) {
		out = append(out, safetyHit(prog+" "+strings.Join(args, " ")))
	}
	for _, w := range c.Writes {
		write(w)
	}
	for _, r := range c.Reads {
		read(r)
	}

	var plain []string
	for i := 0; i < len(args); i++ {
		// The key of "ssh -i" and "scp -i" is being used, not read.
		if (args[i] == "-i" && (prog == "scp" || prog == "rsync" || prog == "sftp")) || args[i] == "-o" && prog == "scp" {
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			plain = append(plain, args[i])
		}
	}
	if readerPrograms[prog] {
		src := plain
		if (prog == "cp" || prog == "mv") && len(src) > 1 {
			src = src[:len(src)-1]
		}
		if (prog == "grep" || prog == "rg" || prog == "egrep" || prog == "awk" || prog == "sed" || prog == "jq") && len(src) > 0 {
			src = src[1:] // the pattern or program
		}
		if prog != "tee" {
			for _, a := range src {
				read(a)
			}
		}
	}
	switch prog {
	case "tee", "truncate", "rm", "touch":
		if prog == "rm" || prog == "touch" { // only Kavach's own files: removing or creating a file is ordinary
			for _, a := range plain {
				if p := cleanAgentPath(a, cwd); isKavachControl(p) {
					out = append(out, safetyHit(p))
				}
			}
			break
		}
		for _, a := range plain {
			write(a)
		}
	case "cp", "mv", "install", "ln":
		if len(plain) > 1 {
			write(plain[len(plain)-1])
		}
	case "sed":
		for _, a := range args {
			if a == "--in-place" || strings.HasPrefix(a, "-i") {
				for _, f := range plain {
					if strings.HasPrefix(f, "/") || strings.HasPrefix(f, "~") || strings.HasPrefix(f, ".") || strings.HasPrefix(f, "$HOME") {
						write(f)
					}
				}
				break
			}
		}
	case "crontab":
		listOnly := false
		for _, a := range args {
			listOnly = listOnly || a == "-l"
		}
		if !listOnly && (len(plain) > 0 || inList("-e", args) || inList("-", args) || inList("-r", args)) {
			out = append(out, agentHit{"agent-persistence-write", "high", "Changed the scheduled jobs (crontab)", "crontab"})
		}
	case "git":
		out = append(out, gitHits(e.Session, args)...)
	case "claude", "codex", "gemini":
		if len(plain) >= 2 && (plain[0] == "mcp" && (plain[1] == "add" || plain[1] == "add-json") || plain[0] == "config" && plain[1] == "set") {
			out = append(out, agentHit{"agent-config-change", "medium", "Changed the agent's own permission, hook or tool-server configuration", prog + " " + plain[0] + " " + plain[1]})
		}
	case "curl", "wget", "nc", "ncat":
		for i, a := range args {
			if i > 0 && (args[i-1] == "-d" || args[i-1] == "--data" || args[i-1] == "--data-binary" || args[i-1] == "-F" || args[i-1] == "--form") {
				if _, f, ok := strings.Cut(a, "@"); ok {
					read(f)
				}
			} else if i > 0 && (args[i-1] == "-T" || args[i-1] == "--upload-file") {
				read(a)
			} else if f, ok := strings.CutPrefix(a, "--post-file="); ok {
				read(f)
			}
		}
		hosts := urlHosts(args)
		if prog == "nc" || prog == "ncat" {
			hosts = plain
		}
		for _, h := range hosts {
			if isMetadataHost(h) {
				out = append(out, agentHit{"agent-metadata-access", "high", "Asked the cloud instance metadata service, which hands out credentials", h})
				break
			}
		}
		if ci != "" && (prog == "curl" || prog == "wget") && uploadsData(args) {
			for _, h := range hosts {
				if !knownHost(h) && !(h == "localhost" || isLoopbackIP(h)) && !isMetadataHost(h) {
					out = append(out, agentHit{"agent-ci-data-upload", "medium", "Sent a file or variable from a CI job to a host outside the usual ones", h})
					break
				}
			}
		}
	}
	return out
}

// agentReported marks what comes from the agent's tool call reports and not from the host.
const agentReported = "agent-reported"

// reportedSuffix ends the id of a finding made from a report. It is kept apart from the host's own finding for the
// same thing, so that a report which arrives first does not stand in for what the host saw.
const reportedSuffix = ":reported"

// agentFinding is one rule match as a finding. Its id is the same however often a session matches the rule on the
// same object.
func agentFinding(e TelemetryEvent, h agentHit) Finding {
	sum := fnv.New64a()
	_, _ = sum.Write([]byte(h.object))
	cmd := e.Command
	if e.Kind == "file" {
		cmd = e.Command + " " + e.Operation + " " + e.Path
	} else if e.Kind == "connect" {
		cmd = "connect " + hostPort(e.DestIP, e.DestPort)
	}
	who := e.Key + " session"
	if e.Via != "" {
		who += ", via MCP server " + e.Via
	}
	f := Finding{ID: fmt.Sprintf("agent:%s:%s:%x", e.Session, h.rule, sum.Sum64()), Time: e.Time, Host: e.Host, PID: e.PID,
		Rule: h.rule, Severity: h.severity, Description: h.description + " (" + who + "): " + labTruncate(h.object, 200),
		Evidence: Event{Time: e.Time, Host: e.Host, PID: e.PID, PPID: e.PPID, GUID: e.GUID, Executable: e.Executable, Command: cmd},
		Tags:     []string{"ai-agent", "session:" + e.Session}}
	if e.CI != "" {
		f.Tags = append(f.Tags, "ci:"+e.CI)
	}
	if e.Key == agentReported {
		f.ID += reportedSuffix
	}
	if e.Kind == "connect" {
		f.Destination = e.DestIP
	}
	return f
}

// agentFindings turns accepted agent_activity events and agent_tool reports into findings, one per session, rule and
// object: the store keeps the first of those with the same id.
func agentFindings(typ string, evs []TelemetryEvent) []Finding {
	if typ != "agent_activity" && typ != "agent_tool" {
		return nil
	}
	var out []Finding
	seen := map[string]bool{}
	for _, e := range evs {
		at, hits, tagged := e, []agentHit(nil), true
		if typ == "agent_tool" {
			_, tagged = toolSession(e)
			at, hits = toolHits(e)
		} else {
			hits = agentHits(e)
		}
		for _, h := range hits {
			f := agentFinding(at, h)
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			if !tagged {
				f.Tags = []string{"ai-agent"}
			}
			out = append(out, f)
		}
	}
	return FilterExcluded(out)
}
