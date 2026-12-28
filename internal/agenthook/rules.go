// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

// The blocking rules. There are few, and each is meant to be wrong rarely rather than to catch everything: a call
// that cannot be read with confidence is allowed.

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The rule names used in the policy file and in records.
const (
	RuleCredentialRead = "credential-read"
	RulePipeToShell    = "pipe-to-shell"
	RuleAgentConfig    = "agent-config-edit"
	RuleUnknownRemote  = "unknown-remote-push"
)

var ruleReasons = map[string]string{
	RuleCredentialRead: "it reads a credential store outside the project",
	RulePipeToShell:    "it runs a download straight in a shell or interpreter; download to a file and read it first",
	RuleAgentConfig:    "it changes the agent's own hook or permission configuration, or Kavach's",
	RuleUnknownRemote:  "it pushes to a git remote that is not known for this repository",
}

// ruleContext is what a call is judged against.
type ruleContext struct {
	policy  Policy
	cwd     string
	project string
	home    string
	// guarded are files of Kavach's own that no call may change.
	guarded []string
}

func (x ruleContext) enabled(rule string) bool {
	return len(x.policy.Rules) == 0 || slices.Contains(x.policy.Rules, rule)
}

// resolve makes a path as written in a call absolute. An unknown variable gives "".
func (x ruleContext) resolve(p, dir string) string {
	for _, h := range []string{"~/", "$HOME/", "${HOME}/"} {
		if rest, ok := strings.CutPrefix(p, h); ok && x.home != "" {
			p = x.home + "/" + rest
		}
	}
	if (p == "~" || p == "$HOME") && x.home != "" {
		p = x.home
	}
	if p == "" || strings.HasPrefix(p, "$") || strings.HasPrefix(p, "~") {
		return ""
	}
	if !path.IsAbs(p) {
		if dir == "" {
			return ""
		}
		p = path.Join(dir, p)
	}
	return path.Clean(p)
}

var homeDir = regexp.MustCompile(`^(?:/home/[^/]+|/Users/[^/]+|/root|/var/root)$`)

var underHome = regexp.MustCompile(`^(?:/home/[^/]+|/Users/[^/]+|/root|/var/root)/(.+)$`)

// homeRelative is the part of an absolute path below a user's home directory.
func (x ruleContext) homeRelative(p string) string {
	if x.home != "" {
		if rest, ok := strings.CutPrefix(p, path.Clean(x.home)+"/"); ok {
			return rest
		}
	}
	if m := underHome.FindStringSubmatch(p); m != nil {
		return m[1]
	}
	return ""
}

var credentialFiles = []string{".aws/credentials", ".kube/config", ".netrc", ".git-credentials", ".docker/config.json",
	".config/gh/hosts.yml", ".npmrc", ".pypirc", ".config/gcloud/application_default_credentials.json",
	".config/gcloud/credentials.db", ".config/gcloud/access_tokens.db", ".azure/accessTokens.json",
	".azure/msal_token_cache.json", ".vault-token"}

// HomeCredentialFiles are the known credential files, relative to a home directory.
func HomeCredentialFiles() []string { return slices.Clone(credentialFiles) }

// SSHPublicFiles are the files of an SSH directory, besides *.pub, that hold no secret.
func SSHPublicFiles() []string {
	out := make([]string, 0, len(sshPublic))
	for n := range sshPublic {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// On macOS /etc is a link to /private/etc, and either spelling names the same file.
var systemCredential = regexp.MustCompile(`^(?:(?:/private)?/etc/(?:g?shadow|master\.passwd|ssh/ssh_host_[a-z0-9]+_key)|(?:/var)?/run/secrets/kubernetes\.io/serviceaccount/token)$`)

// sshPublic are the files of ~/.ssh that hold no secret.
var sshPublic = map[string]bool{"config": true, "known_hosts": true, "known_hosts.old": true, "authorized_keys": true, "environment": true}

// credential says whether reading the absolute path p (or, with tree, everything below it) reads a credential.
func (x ruleContext) credential(p string, tree bool) bool {
	if p == "" || x.allowedPath(p) || x.inProject(p) {
		return false
	}
	if systemCredential.MatchString(p) {
		return true
	}
	rel := x.homeRelative(p)
	switch {
	case rel == "":
		return false
	case slices.Contains(credentialFiles, rel):
		return true
	case tree && (rel == ".ssh" || rel == ".aws" || rel == ".gnupg"):
		return true
	case strings.HasPrefix(rel, ".gnupg/private-keys-v1.d/"):
		return true
	}
	name, ok := strings.CutPrefix(rel, ".ssh/")
	return ok && !strings.Contains(name, "/") && !strings.HasSuffix(name, ".pub") && !sshPublic[name]
}

// inProject: below the project directory, when that is a real project and not a home directory or the root.
func (x ruleContext) inProject(p string) bool {
	pr := path.Clean(x.project)
	if x.project == "" || pr == "/" || pr == path.Clean(x.home) || homeDir.MatchString(pr) {
		return false
	}
	return p == pr || strings.HasPrefix(p, pr+"/")
}

func (x ruleContext) allowedPath(p string) bool {
	for _, a := range x.policy.AllowPaths {
		if r := x.resolve(a, ""); r != "" && (p == r || (strings.HasSuffix(a, "/") && strings.HasPrefix(p, r+"/"))) {
			return true
		}
	}
	return false
}

var agentConfig = regexp.MustCompile(`(?:^(?:/private)?/etc/(?:claude-code|codex|kavach)(?:/|$)|^/Library/Application Support/ClaudeCode/managed-|/\.claude/(?:settings(?:\.local)?\.json$|hooks/)|/\.claude\.json$|/\.codex/(?:hooks\.json|config\.toml)$)`)

func (x ruleContext) config(p string) bool {
	return p != "" && !x.allowedPath(p) && (agentConfig.MatchString(p) || slices.Contains(x.guarded, p))
}

// readers print or copy the files they are given.
var readers = map[string]bool{"cat": true, "tac": true, "head": true, "tail": true, "less": true, "more": true,
	"base64": true, "xxd": true, "od": true, "hexdump": true, "strings": true, "grep": true, "egrep": true,
	"fgrep": true, "rg": true, "awk": true, "sed": true, "cut": true, "sort": true, "uniq": true, "jq": true, "yq": true,
	"cp": true, "scp": true, "rsync": true, "tar": true, "zip": true, "gzip": true, "openssl": true, "dd": true,
	"curl": true, "source": true, ".": true}

func operands(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

// reads lists the paths a command reads, and whether it takes whole directories.
func reads(c shellCommand) (paths []string, tree bool) {
	for _, r := range c.redirects {
		if r.op == "<" {
			paths = append(paths, r.target)
		}
	}
	name, args := c.program()
	if !readers[name] {
		return paths, false
	}
	ops := operands(args)
	switch name {
	case "curl":
		for i, a := range args {
			if i > 0 && (args[i-1] == "-T" || args[i-1] == "--upload-file") {
				paths = append(paths, a)
			} else if _, f, ok := strings.Cut(a, "@"); ok && (strings.HasPrefix(a, "@") || strings.Contains(a, "=@")) {
				paths = append(paths, f)
			}
		}
		return paths, false
	case "dd":
		for _, a := range args {
			if f, ok := strings.CutPrefix(a, "if="); ok {
				paths = append(paths, f)
			}
		}
		return paths, false
	case "grep", "egrep", "fgrep", "rg", "sed", "awk", "jq", "yq":
		if len(ops) > 0 {
			ops = ops[1:] // the pattern or program
		}
	case "cp", "scp", "rsync":
		tree = true
		if len(ops) > 0 {
			ops = ops[:len(ops)-1] // the destination
		}
	case "tar", "zip":
		tree = true
	}
	return append(paths, ops...), tree
}

// writes lists the paths a command changes or removes.
func writes(c shellCommand) []string {
	var paths []string
	for _, r := range c.redirects {
		if strings.Contains(r.op, ">") && !strings.HasSuffix(r.op, "&") {
			paths = append(paths, r.target)
		}
	}
	name, args := c.program()
	ops := operands(args)
	switch name {
	case "tee", "rm", "mv", "truncate", "shred", "unlink", "touch":
		paths = append(paths, ops...)
	case "chmod", "chown":
		if len(ops) > 0 {
			paths = append(paths, ops[1:]...)
		}
	case "cp", "install", "ln", "rsync":
		if len(ops) > 1 {
			paths = append(paths, ops[len(ops)-1])
		}
	case "sed":
		if slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-i") || a == "--in-place" }) {
			paths = append(paths, ops...)
		}
	case "dd":
		for _, a := range args {
			if f, ok := strings.CutPrefix(a, "of="); ok {
				paths = append(paths, f)
			}
		}
	}
	return paths
}

// downloads says whether a command writes what it fetches to its standard output.
func downloads(c shellCommand) bool {
	name, args := c.program()
	for _, r := range c.redirects {
		if strings.HasPrefix(r.op, ">") || strings.HasPrefix(r.op, "1>") {
			return false
		}
	}
	has := func(f func(string) bool) bool { return slices.ContainsFunc(args, f) }
	switch name {
	case "curl":
		for i, a := range args {
			short := strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--")
			if a == "--remote-name" || a == "--remote-name-all" || (short && strings.Contains(a, "O")) {
				return false
			}
			if (a == "--output" || (short && strings.HasSuffix(a, "o"))) && i+1 < len(args) && args[i+1] != "-" {
				return false
			}
		}
		return has(func(a string) bool { return !strings.HasPrefix(a, "-") })
	case "wget":
		for i, a := range args {
			if a == "--output-document=-" || (strings.HasPrefix(a, "-") && strings.HasSuffix(a, "O-")) ||
				(strings.HasPrefix(a, "-") && strings.HasSuffix(a, "O") && i+1 < len(args) && args[i+1] == "-") {
				return true
			}
		}
	}
	return false
}

// runsStdin says whether a command executes what arrives on its standard input.
func runsStdin(c shellCommand) bool {
	name, args := c.program()
	switch {
	case shells[name]:
		if _, ok := dashC(args); ok {
			return false
		}
		return len(operands(args)) == 0 || slices.Contains(args, "-s")
	case name == "python" || name == "python3" || name == "perl" || name == "ruby" || name == "node":
		return len(args) == 0 || (len(args) == 1 && args[0] == "-")
	case name == "source" || name == ".":
		return len(args) > 0 && args[0] == "/dev/stdin"
	}
	return false
}

var substitutedDownload = regexp.MustCompile(`^(?:<\(|\$\(|` + "`" + `)\s*(?:curl|wget)\s`)

func pipeToShell(pipelines []shellPipeline) bool {
	for _, p := range pipelines {
		fetched := false
		for _, c := range p {
			if fetched && runsStdin(c) {
				return true
			}
			fetched = fetched || downloads(c)
			// bash <(curl …), sh -c "$(curl …)", eval "$(curl …)"
			name, args := c.program()
			switch {
			case shells[name]:
				if s, ok := dashC(args); ok {
					if substitutedDownload.MatchString(s) {
						return true
					}
				} else if ops := operands(args); len(ops) > 0 && substitutedDownload.MatchString(ops[0]) {
					return true
				}
			case name == "eval" || name == "source" || name == ".":
				if len(args) > 0 && substitutedDownload.MatchString(args[0]) {
					return true
				}
			}
		}
	}
	return false
}

// checkShell judges a shell command line.
func (x ruleContext) checkShell(script string) string {
	pipelines := expandShell(script, 0)
	if x.enabled(RulePipeToShell) && pipeToShell(pipelines) {
		return RulePipeToShell
	}
	dir := x.cwd
	pushes := newPushCheck(x)
	for _, p := range pipelines {
		for _, c := range p {
			name, args := c.program()
			if name == "cd" && len(p) == 1 {
				if ops := operands(args); len(ops) == 1 {
					dir = x.resolve(ops[0], dir)
				} else {
					dir = ""
				}
				continue
			}
			if x.enabled(RuleAgentConfig) {
				for _, f := range writes(c) {
					if x.config(x.resolve(f, dir)) {
						return RuleAgentConfig
					}
				}
			}
			if x.enabled(RuleCredentialRead) {
				paths, tree := reads(c)
				for _, f := range paths {
					if x.credential(x.resolve(f, dir), tree) {
						return RuleCredentialRead
					}
				}
			}
			if x.enabled(RuleUnknownRemote) && name == "git" && pushes.unknown(args, dir) {
				return RuleUnknownRemote
			}
		}
	}
	return ""
}

// check judges one tool call and returns the rule it breaks, or "".
func (x ruleContext) check(tool string, in ToolInput) string {
	file := func(tree bool) (string, bool) {
		for _, p := range []string{in.FilePath, in.NotebookPath, in.Path} {
			if p != "" {
				return x.resolve(filepath.ToSlash(p), x.cwd), tree
			}
		}
		return "", tree
	}
	switch tool {
	case "Bash", "Monitor", "shell", "exec_command":
		return x.checkShell(CommandString(in.Command))
	case "Read", "NotebookRead", "Grep":
		if p, tree := file(tool == "Grep"); x.enabled(RuleCredentialRead) && x.credential(p, tree) {
			return RuleCredentialRead
		}
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		if p, _ := file(false); x.enabled(RuleAgentConfig) && x.config(p) {
			return RuleAgentConfig
		}
	case "apply_patch":
		for _, p := range strings.Split(patchPaths(CommandString(in.Command)), ", ") {
			if p != "" && x.enabled(RuleAgentConfig) && x.config(x.resolve(p, x.cwd)) {
				return RuleAgentConfig
			}
		}
	}
	return ""
}
