// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"regexp"
	"strings"
	"testing"
)

// Static guards for display defects found in a browser pass over every console page.
func TestDashboardDisplayRules(t *testing.T) {
	src := dashSrc(t)
	rule := func(selector string) string {
		t.Helper()
		m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(selector) + `\s*\{([^}]*)\}`).FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("CSS rule %q not found", selector)
		}
		return m[1]
	}
	// A filter bar wraps to several rows on narrow screens; a pill radius turns it into an ellipse.
	if strings.Contains(rule(".toolbar-pill"), "--radius-pill") {
		t.Error(".toolbar-pill must not use the pill radius")
	}
	// overflow-wrap:anywhere lets a column shrink to one letter wide.
	if strings.Contains(rule(".table-wrap td"), "overflow-wrap: anywhere") {
		t.Error("table cells must wrap at word boundaries")
	}
	for _, want := range []string{
		".table-wrap > h3, .table-wrap > .hint { padding:", // headings in table cards are not flush with the edge
		"if (d.getUTCFullYear() <= 1) return '—';",         // a zero time is not shown as year 0001
		"'Newest ' + d.rows.length + ' of ' + total",       // a capped table says so
	} {
		if !strings.Contains(src, want) {
			t.Errorf("dashboard.html lost %q", want)
		}
	}
	for _, tb := range []string{"tbody", "pBody", "nBody"} {
		if !strings.Contains(src, tb+".dataset.total = ") {
			t.Errorf("no total recorded for %s", tb)
		}
	}
}
