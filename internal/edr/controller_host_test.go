// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import "testing"

// The source labels are the ones the collectors really write.
func TestControllerInventoryDoesNotFollowPodNames(t *testing.T) {
	if got := controllerHost("kavach-9464b6865-8wnn8", true); got != controllerHostName {
		t.Fatalf("in a cluster got %q", got)
	}
	if got := controllerHost("web-01", false); got != "web-01" {
		t.Fatalf("outside a cluster got %q", got)
	}
	d := &DomainInventory{rows: map[string][]map[string]any{"sbom": {
		{"host": "kavach-7c46c9d579-nxlkc", "source": "bootstrap"},
		{"host": "kavach-6d778bf6c6-q9zc4"},
		{"host": "kavach-84c78bfc94-xxsv4", "source": "agent"},
		{"host": "kavach-7c46c9d579-nxlkc", "source": "sbom-upload"},
		{"host": "kavach-agent-x7k2p"},
		{"host": "web-01"},
		{"host": controllerHostName},
	}}}
	d.dropFormerPods("kavach-9464b6865-8wnn8")
	for _, r := range CollectPackages("kavach-7c46c9d579-nxlkc") {
		if r["source"] != "agent" {
			t.Fatalf("collector source changed: %v", r["source"])
		}
	}
	var hosts []string
	for _, r := range d.rows["sbom"] {
		hosts = append(hosts, r["host"].(string))
	}
	want := []string{"kavach-7c46c9d579-nxlkc", "kavach-agent-x7k2p", "web-01", controllerHostName}
	if len(hosts) != len(want) {
		t.Fatalf("kept %v, want %v", hosts, want)
	}
	for i := range want {
		if hosts[i] != want[i] {
			t.Fatalf("kept %v, want %v", hosts, want)
		}
	}
}
