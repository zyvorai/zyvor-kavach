// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

import "strings"

// The shell reading of the blocking rules, for the host's rules over agent sessions (internal/edr), so that both see
// a command line the same way.

// Command is one command of a line: its words and the files it is redirected to and from.
type Command struct {
	Words, Writes, Reads []string
}

// Pipeline is commands joined by "|".
type Pipeline struct {
	Commands []Command
	// PipesToShell says a download in it is run as code (the pipe-to-shell rule).
	PipesToShell bool
}

// ParseLine reads a shell script as the blocking rules do, including command and process substitutions and the
// scripts given to "sh -c".
func ParseLine(script string) []Pipeline {
	var out []Pipeline
	for _, p := range expandShell(script, 0) {
		x := Pipeline{PipesToShell: pipeToShell([]shellPipeline{p})}
		for _, c := range p {
			cmd := Command{Words: c.words}
			for _, r := range c.redirects {
				switch {
				case r.op == "<":
					cmd.Reads = append(cmd.Reads, r.target)
				case strings.Contains(r.op, ">") && !strings.HasSuffix(r.op, "&"):
					cmd.Writes = append(cmd.Writes, r.target)
				}
			}
			x.Commands = append(x.Commands, cmd)
		}
		out = append(out, x)
	}
	return out
}

// IsSubstitutedDownload says whether s is a download substituted into a command line, as in sh -c "$(curl …)".
func IsSubstitutedDownload(s string) bool { return substitutedDownload.MatchString(s) }
