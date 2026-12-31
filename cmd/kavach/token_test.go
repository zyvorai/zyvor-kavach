// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"os"
	"regexp"
	"testing"
)

func TestCheckToken(t *testing.T) {
	for _, bad := range []string{"", "short", "REPLACE_WITH_RANDOM_32_PLUS_CHARS"} {
		if checkToken(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := checkToken("0123456789abcdef0123456789abcdef"); err != nil {
		t.Error(err)
	}
}

// Whatever the example env files ship as KAVACH_TOKEN must not start the program.
func TestExampleEnvTokensAreRefused(t *testing.T) {
	for _, f := range []string{"server.env.example", "agent.env.example"} {
		b, err := os.ReadFile("../../deploy/env/" + f)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`(?m)^KAVACH_TOKEN=(.*)$`).FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s: no KAVACH_TOKEN", f)
		}
		if checkToken(string(m[1])) == nil {
			t.Errorf("%s: placeholder accepted", f)
		}
	}
}
