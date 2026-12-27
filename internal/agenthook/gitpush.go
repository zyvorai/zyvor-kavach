// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

// Whether "git push" sends to a place this repository is known to push to. The repository's config file is read;
// git is not run.

import (
	"bufio"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const gitConfigMax = 1 << 20

type gitRepo struct {
	config map[string]string // "remote.origin.url" and so on
	branch string
}

func readSmall(p string) (string, error) {
	// Not a pipe or device: the path comes from the call being judged.
	if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
		return "", os.ErrNotExist
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, gitConfigMax))
	return string(b), err
}

var gitSection = regexp.MustCompile(`^\[\s*([A-Za-z0-9.-]+)(?:\s+"(.*)")?\s*\]$`)

// openRepo finds the repository holding dir.
func openRepo(dir string) (gitRepo, bool) {
	r := gitRepo{config: map[string]string{}}
	for d := dir; d != ""; {
		git := filepath.Join(d, ".git")
		st, err := os.Stat(git)
		if err != nil {
			parent := filepath.Dir(d)
			if parent == d {
				break
			}
			d = parent
			continue
		}
		if !st.IsDir() { // a worktree or submodule: "gitdir: <path>"
			s, err := readSmall(git)
			if err != nil {
				return r, false
			}
			p := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "gitdir:"))
			if !filepath.IsAbs(p) {
				p = filepath.Join(d, p)
			}
			git = p
		}
		if head, err := readSmall(filepath.Join(git, "HEAD")); err == nil {
			r.branch, _ = strings.CutPrefix(strings.TrimSpace(head), "ref: refs/heads/")
		}
		if common, err := readSmall(filepath.Join(git, "commondir")); err == nil {
			p := strings.TrimSpace(common)
			if !filepath.IsAbs(p) {
				p = filepath.Join(git, p)
			}
			git = p
		}
		s, err := readSmall(filepath.Join(git, "config"))
		if err != nil {
			return r, false
		}
		section := ""
		sc := bufio.NewScanner(strings.NewReader(s))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] == '#' || line[0] == ';' {
				continue
			}
			if m := gitSection.FindStringSubmatch(line); m != nil {
				section = strings.ToLower(m[1])
				if m[2] != "" {
					section += "." + m[2]
				}
				continue
			}
			k, v, _ := strings.Cut(line, "=")
			r.config[section+"."+strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
		}
		return r, true
	}
	return r, false
}

var scpRemote = regexp.MustCompile(`^(?:[^/@:]+@)?([^/:]{2,}):(.*)$`)

// remoteKey reduces a remote to "host/path". local is true for a directory on this machine, and ok is false for a
// word that is not a location at all, such as a remote's name.
func remoteKey(s string) (key string, local, ok bool) {
	var host, p string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", false, false
		}
		if u.Scheme == "file" {
			return "", true, true
		}
		host, p = u.Hostname(), u.Path
	} else if strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") {
		return "", true, true
	} else if m := scpRemote.FindStringSubmatch(s); m != nil {
		host, p = m[1], m[2]
	} else {
		return "", false, false
	}
	p = strings.TrimSuffix(strings.Trim(p, "/"), ".git")
	return strings.ToLower(host) + "/" + p, false, true
}

// pushCheck follows one command line, so that "git remote add x URL && git push x" is judged by URL.
type pushCheck struct {
	x     ruleContext
	added map[string]string
}

func newPushCheck(x ruleContext) *pushCheck { return &pushCheck{x: x, added: map[string]string{}} }

// allowedKey says whether a remote matches an entry of allowed_remotes, on whole path segments.
func allowedKey(key string, allowed []string) bool {
	for _, a := range allowed {
		a = strings.TrimSpace(a)
		if k, _, ok := remoteKey(a); ok {
			a = k
		} else {
			host, p, _ := strings.Cut(a, "/")
			a = strings.ToLower(host) + "/" + p
		}
		a = strings.TrimSuffix(strings.TrimSuffix(a, "/"), ".git")
		if a != "" && (key == a || strings.HasPrefix(key, a+"/")) {
			return true
		}
	}
	return false
}

// unknown is given the arguments of one git command.
func (c *pushCheck) unknown(args []string, dir string) bool {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		switch a := args[0]; {
		case a == "-C" && len(args) > 1:
			dir, args = c.x.resolve(args[1], dir), args[2:]
		case a == "-c" && len(args) > 1:
			args = args[2:]
		case strings.HasPrefix(a, "--git-dir") || strings.HasPrefix(a, "--work-tree"):
			return false // another repository than the one here: not judged
		default:
			args = args[1:]
		}
	}
	if len(args) == 0 {
		return false
	}
	if args[0] == "remote" {
		if ops := operands(args[1:]); len(ops) >= 3 && (ops[0] == "add" || ops[0] == "set-url") {
			c.added[ops[1]] = ops[2]
		}
		return false
	}
	if args[0] != "push" {
		return false
	}
	target, repoFlag := "", ""
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-o" || a == "--push-option" || a == "--receive-pack" || a == "--exec":
			i++
		case a == "--repo" && i+1 < len(args):
			repoFlag = args[i+1]
			i++
		case strings.HasPrefix(a, "--repo="):
			repoFlag = strings.TrimPrefix(a, "--repo=")
		case a == "-n" || a == "--dry-run":
			return false
		case strings.HasPrefix(a, "-"):
		case target == "":
			target = a
		}
	}
	if target == "" {
		target = repoFlag
	}
	repo, found := openRepo(dir)
	if target == "" {
		if !found {
			return false
		}
		for _, k := range []string{"branch." + repo.branch + ".pushremote", "remote.pushdefault", "branch." + repo.branch + ".remote"} {
			if target = repo.config[k]; target != "" {
				break
			}
		}
		if target == "" {
			target = "origin"
		}
	}
	location := target
	if _, _, isLocation := remoteKey(target); !isLocation {
		if u, ok := c.added[target]; ok {
			location = u
		} else if u = repo.config["remote."+target+".pushurl"]; u != "" {
			location = u
		} else if u = repo.config["remote."+target+".url"]; u != "" {
			location = u
		} else {
			return false // a name nothing here defines: git will say so, or it comes from a file not read
		}
	}
	key, local, ok := remoteKey(location)
	if !ok || local {
		return false
	}
	if len(c.x.policy.AllowedRemotes) > 0 {
		return !allowedKey(key, c.x.policy.AllowedRemotes)
	}
	// With no list, the repository's own origin and upstream are what is known, as they are before this command.
	known := false
	for _, k := range []string{"remote.origin.url", "remote.origin.pushurl", "remote.upstream.url", "remote.upstream.pushurl"} {
		if have, _, ok := remoteKey(repo.config[k]); ok && have != "" {
			if have == key {
				return false
			}
			known = true
		}
	}
	return known // nothing known to compare with: allowed
}
