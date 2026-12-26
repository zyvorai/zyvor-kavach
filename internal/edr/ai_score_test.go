// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import "testing"

func TestScoreFindingFollowsSeverity(t *testing.T) {
	rules := []string{"ioa-bash-dev-tcp-redirect", "mass-file-activity", "shell-network-redirection"}
	for _, uid := range []int{0, 1000} {
		prev := -1
		for _, sev := range []string{"low", "medium", "high", "critical"} {
			lowest, highest := 101, -1
			for _, rule := range rules {
				f := Finding{Severity: sev, Rule: rule}
				f.Evidence.UID = uid
				s := ScoreFinding(f).Score
				lowest, highest = min(lowest, s), max(highest, s)
			}
			// A critical finding never ranks below a high one, whatever the rule.
			if sev == "critical" && lowest < prev {
				t.Errorf("uid %d: lowest critical score %d is below highest high score %d", uid, lowest, prev)
			}
			prev = highest
		}
	}
	got := ScoreFinding(Finding{Severity: "critical", Rule: "ioa-bash-dev-tcp-redirect"})
	if got.Level != "critical" {
		t.Errorf("critical finding has level %q (score %d)", got.Level, got.Score)
	}
}
