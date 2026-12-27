// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"regexp"
	"strings"
	"time"
)

// A self-test probe is a harmless process whose command line looks like an attack. It takes the same path as a real
// one (the host's sensor, the agent's queue, the server's rules), so a break anywhere in that path shows up. The
// probes are compiled in: the server names one by ID and supplies a single-use code, never a command. See
// docs/self-test.md.

const (
	// selfTestMarker precedes the single-use code in a probe's command line.
	selfTestMarker = "kavach-selftest:"
	// selfTestTag labels every finding a probe raised.
	selfTestTag = "selftest-probe"
	// selfTestHold is how long a probe stays alive, so that a polling sensor can see it.
	selfTestHold = 30 * time.Second
)

var selfTestCode = regexp.MustCompile(`^[0-9a-f]{32}$`)

// selfTestProbe is one compiled-in look-alike and the rule it proves.
type selfTestProbe struct {
	ID       string
	Rule     string
	Programs []string // the only paths it may be run from
	args     func(code string) []string
}

// selfTestShellScript waits on the shell's own standard input, so the probe starts no second process, and then hands
// its argument to ":", which does nothing. The argument is quoted and never parsed as shell, so nothing is redirected
// and no connection is opened. 192.0.2.1 is a documentation-only address (RFC 5737).
const selfTestShellScript = `read -r -t 30 _; : "$1"`

var selfTestProbes = []selfTestProbe{{
	ID:       "shell-network-redirection",
	Rule:     "shell-network-redirection",
	Programs: []string{"/bin/bash", "/usr/bin/bash"},
	args: func(code string) []string {
		return []string{"--noprofile", "--norc", "-c", selfTestShellScript, "kavach-selftest", "/dev/tcp/192.0.2.1/9 " + selfTestMarker + code}
	},
}}

func selfTestProbeByID(id string) (selfTestProbe, bool) {
	for _, p := range selfTestProbes {
		if p.ID == id {
			return p, true
		}
	}
	return selfTestProbe{}, false
}

// command is the command line a sensor reports for this probe run from program.
func (p selfTestProbe) command(program, code string) string {
	return strings.Join(append([]string{program}, p.args(code)...), " ")
}

// parseSelfTestCommand says whether a command line is exactly a compiled-in probe, and with which code. Anything
// added to, removed from or changed in the command line makes it not a probe.
func parseSelfTestCommand(command string) (probe selfTestProbe, code string, ok bool) {
	i := strings.LastIndex(command, selfTestMarker)
	if i < 0 {
		return selfTestProbe{}, "", false
	}
	code = command[i+len(selfTestMarker):]
	if !selfTestCode.MatchString(code) {
		return selfTestProbe{}, "", false
	}
	for _, p := range selfTestProbes {
		for _, program := range p.Programs {
			if command == p.command(program, code) {
				return p, code, true
			}
		}
	}
	return selfTestProbe{}, "", false
}
