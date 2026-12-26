// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import "testing"

func TestIndiaFinanceFilterAndMapping(t *testing.T) {
	for _, c := range []struct {
		rule, desc string
		want       bool
	}{
		{"fin-in-upi-vpa-harvest", "", true},
		{"x", "UPI collect burst", true},
		{"x", "address occupied; logstash restarted; arbitrary", false},
	} {
		if got := isIndiaFinance(Finding{Rule: c.rule, Description: c.desc}); got != c.want {
			t.Fatalf("%q %q: %v", c.rule, c.desc, got)
		}
	}
	reg := contentReg.Load()
	if reg == nil {
		t.Skip("content not loaded")
	}
	for _, ref := range indiaReferences {
		for _, id := range ref.Rules {
			if reg.byID[id] == nil {
				t.Fatalf("mapping names a rule that does not exist: %s", id)
			}
		}
	}
}

func TestIOARuleName(t *testing.T) {
	if ioaRuleName("ioa-2") != "ioa-2" || ioaRuleName("lolbin") != "ioa-lolbin" {
		t.Fatal(ioaRuleName("ioa-2"))
	}
}
