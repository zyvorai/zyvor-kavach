// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

import "testing"

// The macOS locations of the files the rules protect.
func TestMacOSPaths(t *testing.T) {
	x := ruleContext{cwd: "/Users/u/proj", project: "/Users/u/proj", home: "/Users/u"}
	for _, p := range []string{"/private/etc/master.passwd", "/etc/master.passwd", "/private/etc/ssh/ssh_host_ed25519_key", "/Users/u/.ssh/id_ed25519"} {
		if !x.credential(p, false) {
			t.Errorf("%s: not treated as a credential", p)
		}
	}
	for _, p := range []string{"/private/etc/kavach/agent-block.json", "/private/etc/claude-code/managed-settings.json",
		"/Library/Application Support/ClaudeCode/managed-settings.json"} {
		if !x.config(p) {
			t.Errorf("%s: not treated as agent configuration", p)
		}
	}
	for _, p := range []string{"/private/etc/hosts", "/Library/Application Support/ClaudeCode/cache"} {
		if x.credential(p, false) || x.config(p) {
			t.Errorf("%s: an ordinary file matched", p)
		}
	}
}
