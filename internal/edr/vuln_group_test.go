package edr

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic fixture shaped like an Ubuntu host: one kernel source package built
// into many binaries, a newer running kernel and an older installed one, and a
// userspace source package with several binaries. All CVE ids are invented.
const (
	vgHost    = "vg-host"
	vgRunning = "7.0.0-48-generic"
)

func vgInventory(running string) []map[string]any {
	var out []map[string]any
	add := func(bin, ver, src string) {
		r := map[string]any{"host": vgHost, "component": bin, "version": ver, "source_package": src,
			"source_version": ver, "manager": "dpkg", "distro": "ubuntu-26.04"}
		if running != "" {
			r["running_kernel"] = running
		}
		out = append(out, r)
	}
	add("linux-image-7.0.0-48-generic", "7.0.0-48.48", "linux-signed")
	add("linux-modules-7.0.0-48-generic", "7.0.0-48.48", "linux")
	add("linux-headers-7.0.0-48", "7.0.0-48.48", "linux")
	add("linux-headers-7.0.0-48-generic", "7.0.0-48.48", "linux")
	add("linux-libc-dev", "7.0.0-48.48", "linux")
	add("linux-tools-common", "7.0.0-48.48", "linux")
	add("linux-modules-7.0.0-44-generic", "7.0.0-44.44", "linux")
	add("linux-headers-7.0.0-44-generic", "7.0.0-44.44", "linux")
	add("openssl", "3.5.0-1", "openssl")
	add("libssl3t64", "3.5.0-1", "openssl")
	add("linux-firmware", "2026-0ubuntu1", "linux-firmware")
	return out
}

// vgFindings matches every CVE to every binary built from its source and version,
// which is what OSV matching by source package does.
func vgFindings(inv []map[string]any) []VMFinding {
	var out []VMFinding
	add := func(src, ver, cve, fixed string, kev bool) {
		for _, r := range inv {
			if rowStr(r, "source_package") == src && (ver == "" || rowStr(r, "version") == ver) {
				out = append(out, VMFinding{Host: vgHost, Package: rowStr(r, "component"), Version: rowStr(r, "version"),
					CVE: cve, CVSS: 5, FixedIn: fixed, KnownExploited: kev})
			}
		}
	}
	add("linux", "", "CVE-2099-0001", "", false)                       // both kernels, no fix
	add("linux", "7.0.0-44.44", "CVE-2099-0002", "7.0.0-48.48", false) // old kernel only, fixed
	add("linux", "7.0.0-44.44", "CVE-2099-0003", "7.0.0-48.48", true)  // old kernel only, exploited
	add("linux", "7.0.0-48.48", "CVE-2099-0004", "7.0.0-50.50", false) // running, fix available
	add("openssl", "", "CVE-2099-0005", "3.5.1-1", false)              // userspace, fix available
	add("linux-firmware", "", "CVE-2099-0006", "", false)              // not the kernel
	for i := 0; i < 300; i++ {                                         // the long tail without a fix
		add("linux", "", fmt.Sprintf("CVE-2098-%04d", i), "", false)
	}
	return out
}

func vgByCVE(g []VMGroup) map[string]VMGroup {
	m := map[string]VMGroup{}
	for _, x := range g {
		m[x.CVE] = x
	}
	return m
}

func TestVMGroupSyntheticHost(t *testing.T) {
	inv := vgInventory(vgRunning)
	raw := vgFindings(inv)
	groups := vmGroup(raw, inv)
	if len(groups) != 306 {
		t.Fatalf("groups = %d from %d rows, want 306", len(groups), len(raw))
	}
	t.Logf("%d matched rows -> %d groups", len(raw), len(groups))
	m := vgByCVE(groups)
	for cve, want := range map[string]struct {
		pkg, status string
		bins        int
		actionable  bool
	}{
		"CVE-2099-0001": {"linux", vmKernelRunning, 7, false},
		"CVE-2099-0002": {"linux", vmKernelNotRunning, 2, false},
		"CVE-2099-0003": {"linux", vmKernelNotRunning, 2, true},
		"CVE-2099-0004": {"linux", vmKernelRunning, 5, true},
		"CVE-2099-0005": {"openssl", "", 2, true},
		"CVE-2099-0006": {"linux-firmware", "", 1, false},
	} {
		g := m[cve]
		if g.Package != want.pkg || g.KernelStatus != want.status || len(g.Binaries) != want.bins || g.actionable() != want.actionable {
			t.Errorf("%s = %s %q %v actionable=%v, want %+v", cve, g.Package, g.KernelStatus, g.Binaries, g.actionable(), want)
		}
	}
	if v := m["CVE-2099-0001"].Versions; len(v) != 2 {
		t.Errorf("both kernel versions should be listed, got %v", v)
	}
	if groups[0].CVE != "CVE-2099-0003" {
		t.Errorf("known exploited must sort first, got %s", groups[0].CVE)
	}
	// Nothing is lost: every matched binary appears in its group.
	for _, f := range raw {
		if !strings.Contains(" "+strings.Join(m[f.CVE].Binaries, " ")+" ", " "+f.Package+" ") {
			t.Fatalf("%s %s dropped", f.CVE, f.Package)
		}
	}
}

func TestVMGroupUnknownKernelKeepsEverything(t *testing.T) {
	for _, running := range []string{"", "9.9.9-custom"} {
		inv := vgInventory(running)
		m := vgByCVE(vmGroup(vgFindings(inv), inv))
		g := m["CVE-2099-0002"]
		if len(m) != 306 || g.KernelStatus != vmKernelUnknown || !g.actionable() {
			t.Fatalf("running=%q: %d groups, %+v", running, len(m), g)
		}
	}
}

func TestVMKernelFamily(t *testing.T) {
	for _, c := range [][3]string{
		{"linux-image-7.0.0-48-generic", "linux-signed", "linux"},
		{"linux-image-generic", "linux-meta", "linux"},
		{"linux-image-6.1.0-18-amd64", "linux-signed-amd64", "linux"},
		{"linux-image-6.8.0-40-generic", "linux-signed-hwe-6.8", "linux-hwe-6.8"},
		{"linux-aws-headers-6.8.0-1001", "linux-aws", "linux-aws"},
		{"linux-headers-7.0.0-48", "", "linux"},
		{"linux-libc-dev", "linux", "linux"},
		{"kernel-core", "kernel", "kernel"},
		{"linux-firmware", "linux-firmware", ""},
		{"linux-base", "linux-base", ""},
		{"util-linux", "util-linux", ""},
	} {
		if got := vmKernelFamily(c[0], c[1]); got != c[2] {
			t.Errorf("family(%s, %s) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestVMFindingsAPIPagesFiltersAndExports(t *testing.T) {
	Live.ReplaceHost("sbom", vgHost, []map[string]any{
		{"component": "openssl", "version": "1.0.0", "source_package": "openssl", "host": vgHost},
		{"component": "libssl3", "version": "1.0.0", "source_package": "openssl", "host": vgHost},
		{"component": "zlib", "version": "1.0.0", "source_package": "zlib", "host": vgHost},
	})
	t.Cleanup(func() { Live.ReplaceHost("sbom", vgHost, nil) })
	var adv []VMAdvisory
	for i := 0; i < 250; i++ {
		for _, p := range []string{"openssl", "libssl3"} {
			adv = append(adv, VMAdvisory{CVE: fmt.Sprintf("CVE-2097-%04d", i), Package: p, FixedIn: "2.0.0", CVSS: 7})
		}
	}
	file := filepath.Join(t.TempDir(), "adv.json")
	b, _ := json.Marshal(adv)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KAVACH_CVE_FILE", file)

	mux := http.NewServeMux()
	RegisterVulnMgmt(mux, "tok")
	get := func(path string, code int) string {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("GET %s = %d: %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	var page struct {
		Count    int       `json:"count"`
		Next     int       `json:"next_offset"`
		Findings []VMGroup `json:"findings"`
		Summary  struct {
			Total int `json:"total"`
			Raw   int `json:"matched_rows"`
		} `json:"summary"`
	}
	base := "/v1/vulns/findings?host=" + vgHost
	_ = json.Unmarshal([]byte(get(base, 200)), &page)
	if page.Count != 250 || len(page.Findings) != vmPageDefault || page.Next != 100 || page.Summary.Raw != 500 || page.Summary.Total != 250 {
		t.Fatalf("first page: count=%d returned=%d next=%d %+v", page.Count, len(page.Findings), page.Next, page.Summary)
	}
	page.Next = 0
	_ = json.Unmarshal([]byte(get(base+"&view=actionable&offset=200", 200)), &page)
	if len(page.Findings) != 50 || page.Next != 0 {
		t.Fatalf("last page: returned=%d next=%d", len(page.Findings), page.Next)
	}
	get(base+"&offset=9999", 200)
	get(base+"&limit=1001", 400)
	get(base+"&view=some", 400)

	rows, err := csv.NewReader(strings.NewReader(get("/v1/vulns/findings/export?format=csv&host="+vgHost, 200))).ReadAll()
	if err != nil || len(rows) != 501 {
		t.Fatalf("csv export: %d rows, %v", len(rows), err)
	}
	if n := strings.Count(get("/v1/vulns/findings/export?host="+vgHost, 200), `"cve"`); n != 500 {
		t.Fatalf("json export: %d rows", n)
	}
}

func TestSBOMCarriesRunningKernel(t *testing.T) {
	sb, err := ExpParseSBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"properties":[{"name":"kavach:running_kernel","value":"7.0.0-48-generic"}]},"components":[]}`))
	if err != nil || sb.RunningKernel != vgRunning {
		t.Fatalf("running kernel = %+v, %v", sb, err)
	}
}
