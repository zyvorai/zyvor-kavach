// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

// Enough of shell syntax for the blocking rules to see which programs a command line runs, with which arguments and
// redirections. It is not a shell: variables other than HOME, aliases, functions, globs, encodings and scripts in
// files are not followed, and a command written to hide from it will.

import (
	"path"
	"strings"
)

const (
	shellScanMax  = 64 << 10
	shellDepthMax = 3
)

type shellRedirect struct{ op, target string }

type shellCommand struct {
	words     []string
	redirects []shellRedirect
}

// shellPipeline is commands joined by "|".
type shellPipeline []shellCommand

// parseShell returns the pipelines of script in order, followed by those of its command and process substitutions.
func parseShell(script string, depth int) []shellPipeline {
	if len(script) > shellScanMax {
		script = script[:shellScanMax]
	}
	script = strings.ReplaceAll(stripHeredocs(script), "\\\n", "")
	var (
		out      []shellPipeline
		pipe     shellPipeline
		cmd      shellCommand
		word     strings.Builder
		haveWord bool
		redirect string
		subs     []string
	)
	endWord := func() {
		if !haveWord {
			return
		}
		if redirect != "" {
			cmd.redirects = append(cmd.redirects, shellRedirect{redirect, word.String()})
			redirect = ""
		} else {
			cmd.words = append(cmd.words, word.String())
		}
		word.Reset()
		haveWord = false
	}
	endCommand := func() {
		endWord()
		if len(cmd.words) > 0 || len(cmd.redirects) > 0 {
			pipe = append(pipe, cmd)
		}
		cmd, redirect = shellCommand{}, ""
	}
	endPipeline := func() {
		endCommand()
		if len(pipe) > 0 {
			out = append(out, pipe)
		}
		pipe = nil
	}
	// substitution consumes "$(…)", "<(…)" or "`…`" starting at i, keeping its text in the word.
	substitution := func(i int) int {
		open := 2
		if script[i] == '`' {
			open = 1
		}
		j, level, quote := i+open, 1, byte(0)
		for ; j < len(script); j++ {
			c := script[j]
			switch {
			case c == '\\' && quote != '\'':
				j++
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '\'' || c == '"':
				quote = c
			case open == 2 && c == '(':
				level++
			case open == 2 && c == ')':
				level--
			case open == 1 && c == '`':
				level--
			}
			if level == 0 {
				break
			}
		}
		end := min(j, len(script))
		subs = append(subs, script[min(i+open, end):end])
		word.WriteString(script[i:min(j+1, len(script))])
		haveWord = true
		return j
	}
	quote := byte(0)
	for i := 0; i < len(script); i++ {
		c := script[i]
		rest := script[i:]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		if c == '\\' && i+1 < len(script) {
			i++
			word.WriteByte(script[i])
			haveWord = true
			continue
		}
		if strings.HasPrefix(rest, "$(") || c == '`' {
			i = substitution(i)
			continue
		}
		if quote == '"' {
			if c == '"' {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		switch {
		case c == '\'' || c == '"':
			quote, haveWord = c, true
		case strings.HasPrefix(rest, "<("):
			i = substitution(i)
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		case c == '#' && !haveWord:
			for i+1 < len(script) && script[i+1] != '\n' {
				i++
			}
		case strings.HasPrefix(rest, "&&") || strings.HasPrefix(rest, "||"):
			endPipeline()
			i++
		case strings.HasPrefix(rest, "&>"):
			endWord()
			redirect = ">"
			i++
		case c == '|':
			endCommand()
			if strings.HasPrefix(rest, "|&") {
				i++
			}
		case c == ';' || c == '&' || c == '\n' || c == '(' || c == ')':
			endPipeline()
		case c == '<' || c == '>':
			// A number stuck to the operator is a file descriptor, not an argument.
			fd := ""
			if haveWord && strings.Trim(word.String(), "0123456789") == "" {
				fd = word.String()
				word.Reset()
				haveWord = false
			}
			endWord()
			op := string(c)
			for i+1 < len(script) && (script[i+1] == c || script[i+1] == '&' || script[i+1] == '|') {
				i++
				op += string(script[i])
			}
			redirect = fd + op
		default:
			word.WriteByte(c)
			haveWord = true
		}
	}
	endPipeline()
	if depth < shellDepthMax {
		for _, s := range subs {
			out = append(out, parseShell(s, depth+1)...)
		}
	}
	return out
}

// wrappers run the command that follows them. The value is the options of theirs that take the next word.
var wrappers = map[string]string{
	"sudo": " -u -g -h -p -C -D -r -t -U ", "doas": " -u -C ", "env": " -u -C -S ", "nohup": "", "nice": " -n ",
	"time": "", "timeout": " -s -k ", "command": "", "exec": "", "stdbuf": "", "setsid": "",
}

// program returns the name of the program a command runs and its arguments, past assignments and wrappers.
func (c shellCommand) program() (string, []string) {
	w := c.words
	for len(w) > 0 {
		name, _, assignment := strings.Cut(w[0], "=")
		if assignment && name != "" && !strings.ContainsAny(name, "/-.") {
			w = w[1:]
			continue
		}
		base := path.Base(w[0])
		valued, isWrapper := wrappers[base]
		if !isWrapper {
			return base, w[1:]
		}
		w = w[1:]
		for len(w) > 0 && strings.HasPrefix(w[0], "-") {
			if strings.Contains(valued, " "+w[0]+" ") && len(w) > 1 {
				w = w[1:]
			}
			w = w[1:]
		}
		if base == "timeout" && len(w) > 0 {
			w = w[1:] // the duration
		}
	}
	return "", nil
}

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true}

// dashC is the script given to a shell with -c.
func dashC(args []string) (string, bool) {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			break
		}
		if !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c") && i+1 < len(args) {
			return args[i+1], true
		}
	}
	return "", false
}

// expandShell is parseShell, with the scripts given to "bash -c" and its like read too.
func expandShell(script string, depth int) []shellPipeline {
	out := parseShell(script, 0)
	if depth >= shellDepthMax {
		return out
	}
	for _, p := range out {
		for _, c := range p {
			if name, args := c.program(); shells[name] {
				if s, ok := dashC(args); ok {
					out = append(out, expandShell(s, depth+1)...)
				}
			}
		}
	}
	return out
}
