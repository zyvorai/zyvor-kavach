package edr

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Software inventory and vulnerability management (observation only:
// remediation text is advice, nothing is patched or changed by Kavach).
// Complements posture_plus.go (which prioritises Spotlight rows) by matching
// the per-host package inventory against an advisory dataset.

// VMAdvisory is one CVE/advisory entry; versions below FixedIn are affected.
type VMAdvisory struct {
	CVE       string  `json:"cve"`
	Package   string  `json:"package"`
	FixedIn   string  `json:"fixed_in"`
	CVSS      float64 `json:"cvss"`
	Summary   string  `json:"summary"`
	Remediate string  `json:"remediation,omitempty"`
}

// vmSampleAdvisories is a SAMPLE dataset for demonstration only; it is not a
// complete or authoritative feed. Load a real one via KAVACH_CVE_FILE.
var vmSampleAdvisories = []VMAdvisory{
	{CVE: "CVE-2022-0778", Package: "openssl", FixedIn: "1.1.1n", CVSS: 7.5, Summary: "BN_mod_sqrt infinite loop (SAMPLE entry)"},
	{CVE: "CVE-2023-38545", Package: "curl", FixedIn: "8.4.0", CVSS: 9.8, Summary: "SOCKS5 heap buffer overflow (SAMPLE entry)"},
	{CVE: "CVE-2024-6387", Package: "openssh", FixedIn: "9.8", CVSS: 8.1, Summary: "regreSSHion signal handler race (SAMPLE entry)"},
	{CVE: "CVE-2021-3156", Package: "sudo", FixedIn: "1.9.5", CVSS: 7.8, Summary: "Baron Samedit heap overflow (SAMPLE entry)"},
	{CVE: "CVE-2022-37434", Package: "zlib", FixedIn: "1.2.12", CVSS: 9.8, Summary: "inflate heap overflow (SAMPLE entry)"},
}

// vmLoadAdvisories returns advisories from KAVACH_CVE_FILE or the sample set.
func vmLoadAdvisories() ([]VMAdvisory, string) {
	a, s, _ := vmLoadAdvisoriesErr()
	return a, s
}

// vmLoadAdvisoriesErr is like vmLoadAdvisories but reports load/parse
// failures (also logged) instead of silently falling back.
func vmLoadAdvisoriesErr() ([]VMAdvisory, string, error) {
	if p := os.Getenv("KAVACH_CVE_FILE"); p != "" {
		b, err := os.ReadFile(p)
		if err == nil {
			var a []VMAdvisory
			if err = json.Unmarshal(b, &a); err == nil && len(a) == 0 {
				err = errors.New("no advisories in file")
			}
			if err == nil {
				return a, "file:" + p, nil
			}
		}
		err = fmt.Errorf("KAVACH_CVE_FILE %s: %w; using embedded sample", p, err)
		log.Printf("kavach vuln: %v", err)
		return vmSampleAdvisories, "embedded-sample", err
	}
	return vmSampleAdvisories, "embedded-sample", nil
}

// vmCmpVersion compares versions part by part; numeric parts numerically,
// letter parts lexically (1.1.1n); epoch and -release suffixes are ignored.
func vmCmpVersion(a, b string) int {
	pa, pb := vmSplitVersion(a), vmSplitVersion(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		xn, xe := strconv.Atoi(x)
		yn, ye := strconv.Atoi(y)
		switch {
		case xe == nil && ye == nil:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		case x != y:
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func vmSplitVersion(v string) []string {
	if i := strings.IndexAny(v, "-+~"); i >= 0 {
		v = v[:i]
	}
	if i := strings.Index(v, ":"); i >= 0 {
		v = v[i+1:]
	}
	var out []string
	var cur strings.Builder
	kind := 0
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range v {
		if r == '.' {
			flush()
			kind = 0
			continue
		}
		k := 2
		if r >= '0' && r <= '9' {
			k = 1
		}
		if k != kind {
			flush()
		}
		kind = k
		cur.WriteRune(r)
	}
	flush()
	return out
}

// VMFinding is one matched vulnerable package on a host.
type VMFinding struct {
	Host     string  `json:"host"`
	Package  string  `json:"package"`
	Version  string  `json:"version"`
	CVE      string  `json:"cve"`
	CVSS     float64 `json:"cvss"`
	FixedIn  string  `json:"fixed_in"`
	Summary  string  `json:"summary"`
	Guidance string  `json:"remediation_guidance"`

	Source         string `json:"source,omitempty"`
	KnownExploited bool   `json:"known_exploited,omitempty"`
	KEVDateAdded   string `json:"kev_date_added,omitempty"`
}

// vmInventory is every package Kavach has been told about: what agents and /v1/inventory reported, then the SBOMs
// posted to /v1/exposure/sboms/{host}. A package in both is listed once.
func vmInventory() []map[string]any {
	out := Live.List("sbom")
	hook := expInventoryHook.Load()
	if hook == nil {
		return out
	}
	key := func(r map[string]any) string {
		return rowStr(r, "host") + "\x00" + strings.ToLower(rowStr(r, "component")) + "\x00" + rowStr(r, "version")
	}
	seen := map[string]bool{}
	for _, r := range out {
		seen[key(r)] = true
	}
	rows, _ := (*hook)()
	for _, r := range rows {
		if !seen[key(r)] {
			seen[key(r)] = true
			out = append(out, r)
		}
	}
	return out
}

func vmPackages(host string) []map[string]any {
	var out []map[string]any
	for _, r := range vmInventory() {
		if host == "" || rowStr(r, "host") == host {
			out = append(out, r)
		}
	}
	return out
}

func vmMatch(pkgs []map[string]any, adv []VMAdvisory) []VMFinding {
	out := []VMFinding{}
	for _, p := range pkgs {
		name := strings.ToLower(rowStr(p, "component"))
		ver := rowStr(p, "version")
		if _, _, typ, _ := expParsePURL(rowStr(p, "purl")); !expOSPurl[typ] {
			continue // a language package is matched by its purl, not by name
		}
		for _, a := range adv {
			if name != strings.ToLower(a.Package) || ver == "" || vmCmpVersion(ver, a.FixedIn) >= 0 {
				continue
			}
			g := a.Remediate
			if g == "" {
				g = "Advice only: upgrade " + a.Package + " to " + a.FixedIn + " or later via your package manager, then re-run inventory. Kavach does not apply patches."
			}
			out = append(out, VMFinding{Host: rowStr(p, "host"), Package: a.Package, Version: ver, CVE: a.CVE,
				CVSS: a.CVSS, FixedIn: a.FixedIn, Summary: a.Summary, Guidance: g})
		}
	}
	return out
}

// vmExposure scores 0-100 from the worst CVSS plus a count-based bump.
func vmExposure(f []VMFinding) int {
	if len(f) == 0 {
		return 0
	}
	mx := 0.0
	for _, x := range f {
		if x.CVSS > mx {
			mx = x.CVSS
		}
	}
	sc := int(mx*8) + len(f)*2
	for _, x := range f {
		if x.KnownExploited {
			sc += 20 // CISA KEV: exploitation observed in the wild
			break
		}
	}
	return minInt(sc, 100)
}

func vmHosts() []string {
	seen := map[string]bool{}
	var hs []string
	for _, r := range vmInventory() {
		if h := rowStr(r, "host"); h != "" && !seen[h] {
			seen[h] = true
			hs = append(hs, h)
		}
	}
	sort.Strings(hs)
	return hs
}

const vmTopCVEs = 20

type vmTop struct {
	Package  string   `json:"package"`
	Hosts    int      `json:"affected_hosts"`
	CVEs     []string `json:"cves"`
	MaxCVSS  float64  `json:"max_cvss"`
	CVECount int      `json:"cve_count"`
	Fix      string   `json:"remediation_guidance"`
}

// RegisterVulnMgmt registers /v1/vulns/* and /v1/sbom/{host}.
func RegisterVulnMgmt(mux *http.ServeMux, token string) {
	get := func(path string, fn func(r *http.Request) any) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			if !requireAuth(w, r, token) {
				return
			}
			writeJSON(w, fn(r))
		})
	}
	get("/v1/vulns/software", func(r *http.Request) any {
		p := vmPackages(r.URL.Query().Get("host"))
		return map[string]any{"count": len(p), "software": p}
	})
	get("/v1/vulns/advisories", func(r *http.Request) any {
		a, src := vmLoadAdvisories()
		_, st := vmFindings(nil)
		if st["advisory_source"] == "osv" {
			a, src = []VMAdvisory{}, "osv" // the sample set is not used; OSV matches are in findings
		}
		return map[string]any{"source": src, "source_status": st, "feed_errors": st["feed_errors"], "note": "sample dataset unless KAVACH_CVE_FILE or KAVACH_VULN_FEED is set", "count": len(a), "advisories": a}
	})
	registerVulnFindingRoutes(mux, token)
	get("/v1/vulns/exposure", func(r *http.Request) any {
		rows := []map[string]any{}
		var st map[string]any
		for _, h := range vmHosts() {
			var f []VMFinding
			pkgs := vmPackages(h)
			f, st = vmFindings(pkgs)
			groups := vmGroup(f, pkgs)
			// A kernel that is installed but not running does not drive the score unless it is known exploited.
			live, actionable, idle := []VMFinding{}, 0, 0
			for _, g := range groups {
				if g.actionable() {
					actionable++
				}
				if g.KernelStatus == vmKernelNotRunning && !g.KnownExploited {
					idle++
					continue
				}
				live = append(live, g.VMFinding)
			}
			rows = append(rows, map[string]any{"host": h, "exposure_score": vmExposure(live), "vulnerabilities": len(groups), "actionable": actionable,
				"not_running_kernel": idle, "known_exploited": vmAnyKEV(f)})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i]["exposure_score"].(int) > rows[j]["exposure_score"].(int) })
		if st == nil {
			_, st = vmFindings(nil)
		}
		return map[string]any{"advisory_source": st["advisory_source"], "source_status": st, "feed_errors": st["feed_errors"], "hosts": rows}
	})
	get("/v1/vulns/top", func(r *http.Request) any {
		pkgs := vmPackages("")
		allF, st := vmFindings(pkgs)
		hosts := map[string]map[string]bool{}
		m := map[string]*vmTop{}
		for _, f := range vmGroup(allF, pkgs) {
			g := m[f.SourcePackage]
			if g == nil {
				g = &vmTop{Package: f.SourcePackage, Fix: f.Guidance}
				m[f.SourcePackage] = g
				hosts[f.SourcePackage] = map[string]bool{}
			}
			hosts[f.SourcePackage][f.Host] = true
			if !slices.Contains(g.CVEs, f.CVE) {
				g.CVEs = append(g.CVEs, f.CVE)
			}
			if f.CVSS > g.MaxCVSS {
				g.MaxCVSS = f.CVSS
			}
		}
		out := []*vmTop{}
		for k, g := range m {
			g.Hosts = len(hosts[k])
			g.CVECount = len(g.CVEs)
			g.CVEs = g.CVEs[:min(len(g.CVEs), vmTopCVEs)] // the export has all of them
			out = append(out, g)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Hosts != out[j].Hosts {
				return out[i].Hosts > out[j].Hosts
			}
			if out[i].MaxCVSS != out[j].MaxCVSS {
				return out[i].MaxCVSS > out[j].MaxCVSS
			}
			return out[i].Package < out[j].Package
		})
		return map[string]any{"advisory_source": st["advisory_source"], "source_status": st, "feed_errors": st["feed_errors"], "top": out}
	})
	registerVulnFeedRoutes(mux, token)
	mux.HandleFunc("GET /v1/sbom/{host}", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		writeJSON(w, vmCycloneDX(r.PathValue("host")))
	})
}

// vmCycloneDX builds a CycloneDX 1.5-style BOM with matched vulnerabilities.
func vmCycloneDX(host string) map[string]any {
	pkgs := vmPackages(host)
	comps := []map[string]any{}
	for _, p := range pkgs {
		n, v := rowStr(p, "component"), rowStr(p, "version")
		purl := rowStr(p, "purl")
		if purl == "" {
			purl = "pkg:generic/" + n + "@" + v
		}
		comps = append(comps, map[string]any{"type": "library", "name": n, "version": v,
			"bom-ref": n + "@" + v, "purl": purl})
	}
	vulns := []map[string]any{}
	for _, f := range vmFindingsOnly(pkgs) {
		vulns = append(vulns, map[string]any{"id": f.CVE, "description": f.Summary,
			"ratings":        []map[string]any{{"score": f.CVSS, "method": "CVSSv3"}},
			"recommendation": f.Guidance,
			"affects":        []map[string]any{{"ref": f.Package + "@" + f.Version}}})
	}
	return map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata":   map[string]any{"component": map[string]any{"type": "device", "name": host}, "tools": []map[string]any{{"name": "kavach"}}},
		"components": comps, "vulnerabilities": vulns}
}
