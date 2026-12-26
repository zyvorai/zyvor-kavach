package edr

import (
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"sort"
	"strings"
)

// Turning inventory rows into OSV queries, and OSV records into findings.
//
// OSV keys Linux distribution packages by release ("Debian:12") and by SOURCE
// package ("openssl", not "libssl3"). A query without the release matches
// advisories of every release, and a binary name usually matches nothing.

const (
	vfSkipNoRelease   = "no distro release"
	vfSkipUnsupported = "unsupported ecosystem or distro"
	vfSkipIncomplete  = "no name or version"
)

var vfCodenames = map[string]string{
	"buster": "debian-10", "bullseye": "debian-11", "bookworm": "debian-12", "trixie": "debian-13", "forky": "debian-14",
	"focal": "ubuntu-20.04", "jammy": "ubuntu-22.04", "noble": "ubuntu-24.04", "resolute": "ubuntu-26.04",
}

// vfDistroEcosystem maps "ubuntu-22.04", "debian-12.4", "alpine-3.19.1",
// "rocky-9.3" or "almalinux-9" to the OSV ecosystem. No guessing: a distro
// OSV does not cover, or one without a release number, gives "".
func vfDistroEcosystem(distro string) (eco, skip string) {
	d := strings.ToLower(strings.TrimSpace(distro))
	if c, ok := vfCodenames[d]; ok {
		d = c
	}
	id, ver, _ := strings.Cut(d, "-")
	if c, ok := vfCodenames[ver]; ok { // "debian-bookworm", "ubuntu-jammy"
		_, ver, _ = strings.Cut(c, "-")
	}
	parts := strings.Split(ver, ".")
	switch id {
	case "":
		return "", vfSkipNoRelease
	case "debian", "ubuntu", "alpine", "rocky", "almalinux":
	default:
		return "", vfSkipUnsupported
	}
	if !lfIsDigits(parts[0]) {
		return "", vfSkipNoRelease
	}
	switch id {
	case "debian":
		return "Debian:" + parts[0], ""
	case "rocky":
		return "Rocky Linux:" + parts[0], ""
	case "almalinux":
		return "AlmaLinux:" + parts[0], ""
	}
	if len(parts) < 2 || !lfIsDigits(parts[1]) {
		return "", vfSkipNoRelease
	}
	if id == "alpine" {
		return "Alpine:v" + parts[0] + "." + parts[1], ""
	}
	eco = "Ubuntu:" + parts[0] + "." + parts[1]
	if parts[1] == "04" && int(parts[0][len(parts[0])-1]-'0')%2 == 0 {
		eco += ":LTS"
	}
	return eco, ""
}

func vfPURLQualifiers(purl string) url.Values {
	_, q, ok := strings.Cut(purl, "?")
	if !ok {
		return url.Values{}
	}
	q, _, _ = strings.Cut(q, "#")
	// "+" is literal in purl values (Debian versions use it), unlike in a query string.
	v, err := url.ParseQuery(strings.ReplaceAll(q, "+", "%2B"))
	if err != nil {
		return url.Values{}
	}
	return v
}

// vfTarget maps an inventory row to what OSV is asked about. skip is non-empty
// when the row cannot be matched reliably.
func vfTarget(row map[string]any) (p vfPkg, skip string) {
	name, ver, purl := rowStr(row, "component"), rowStr(row, "version"), rowStr(row, "purl")
	e := strings.ToLower(rowStr(row, "ecosystem"))
	if e == "" {
		e = strings.ToLower(rowStr(row, "manager"))
	}
	key, _, typ, _ := expParsePURL(purl)
	if e == "" {
		e = typ
	}
	q := vfPURLQualifiers(purl)
	distro := q.Get("distro")
	if distro == "" {
		distro = rowStr(row, "distro")
	}
	lang := map[string]string{"pip": "PyPI", "pypi": "PyPI", "python": "PyPI", "npm": "npm", "go": "Go", "golang": "Go",
		"cargo": "crates.io", "crates.io": "crates.io", "gem": "RubyGems", "rubygems": "RubyGems", "maven": "Maven", "nuget": "NuGet"}
	switch e {
	case "dpkg", "deb", "debian", "apt", "ubuntu", "apk", "alpine", "rpm", "rocky", "almalinux", "", "generic":
		eco, why := vfDistroEcosystem(distro)
		if eco == "" {
			return p, why
		}
		if src := rowStr(row, "source_package"); src != "" {
			name = src
			if v := rowStr(row, "source_version"); v != "" {
				ver = v
			}
		} else if up := q.Get("upstream"); up != "" {
			if strings.HasSuffix(up, ".src.rpm") { // name-version-release.src.rpm
				s := strings.Split(strings.TrimSuffix(up, ".src.rpm"), "-")
				if len(s) > 2 {
					name = strings.Join(s[:len(s)-2], "-")
				}
			} else {
				n, v, _ := strings.Cut(up, "@")
				name = n
				if v != "" {
					ver = v
				}
			}
		}
		if ep := q.Get("epoch"); ep != "" && ep != "0" && !strings.Contains(ver, ":") {
			ver = ep + ":" + ver
		}
		p = vfPkg{eco, name, ver}
	default:
		eco, ok := lang[e]
		if !ok {
			return p, vfSkipUnsupported
		}
		if eco == "Maven" && key != "" {
			parts := strings.Split(strings.TrimPrefix(key, "maven/"), "/")
			if len(parts) == 2 {
				name = parts[0] + ":" + parts[1]
			}
		}
		p = vfPkg{eco, name, ver}
	}
	if p.name == "" || p.ver == "" {
		return vfPkg{}, vfSkipIncomplete
	}
	return p, ""
}

// vfRecord is the part of an OSV record Kavach keeps. One record can cover
// many CVEs (DSA, DLA, USN, RLSA) and many releases.
type vfRecord struct {
	CVEs     []string     `json:"cves"`
	Summary  string       `json:"summary"`
	CVSS     float64      `json:"cvss,omitempty"` // 0: the record states no severity
	Affected []vfAffected `json:"affected"`
}

type vfAffected struct {
	Eco   string `json:"eco"`
	Name  string `json:"name"`
	Fixed string `json:"fixed,omitempty"`
}

// vfDefaultCVSS stands in when a record states no severity.
const vfDefaultCVSS = 5.0

func vfParseOSV(b []byte) (string, vfRecord, error) {
	type sev struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	}
	var v struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Upstream []string `json:"upstream"`
		Summary  string   `json:"summary"`
		Details  string   `json:"details"`
		Severity []sev    `json:"severity"`
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Type   string              `json:"type"`
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
		DB struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	var r vfRecord
	if err := json.Unmarshal(b, &v); err != nil {
		return "", r, err
	}
	if v.ID == "" {
		return "", r, errors.New("missing id")
	}
	// Debian, Ubuntu, Alpine and Rocky put the CVE in "upstream"; GHSA and PyPA in "aliases".
	seen := map[string]bool{}
	for _, id := range append(append([]string{v.ID}, v.Aliases...), v.Upstream...) {
		if id = strings.ToUpper(id); strings.HasPrefix(id, "CVE-") && !seen[id] {
			seen[id] = true
			r.CVEs = append(r.CVEs, id)
		}
	}
	if len(r.CVEs) == 0 {
		r.CVEs = []string{v.ID}
	}
	r.Summary = v.Summary
	if r.Summary == "" {
		r.Summary = v.Details
	}
	r.Summary = expClip(strings.ToValidUTF8(r.Summary, ""), 200)

	labels := map[string]float64{"LOW": 3.5, "MODERATE": 5.5, "MEDIUM": 5.5, "HIGH": 8.0, "CRITICAL": 9.5}
	for _, s := range v.Severity {
		if sc, ok := vfCVSS3(s.Score); ok && s.Type == "CVSS_V3" {
			r.CVSS = sc
			break
		}
	}
	if r.CVSS == 0 {
		r.CVSS = labels[strings.ToUpper(v.DB.Severity)]
	}
	if r.CVSS == 0 {
		for _, s := range v.Severity {
			if s.Type == "Ubuntu" {
				r.CVSS = labels[strings.ToUpper(s.Score)]
			}
		}
	}

	for _, af := range v.Affected {
		a := vfAffected{Eco: af.Package.Ecosystem, Name: af.Package.Name}
		n := 0
		for _, rg := range af.Ranges {
			if rg.Type == "GIT" {
				continue
			}
			for _, e := range rg.Events {
				if fx := e["fixed"]; fx != "" {
					a.Fixed = fx
					r.Affected = append(r.Affected, a)
					n++
				}
			}
		}
		if n == 0 {
			r.Affected = append(r.Affected, a)
		}
	}
	return v.ID, r, nil
}

// fixedFor returns the fixed version for this package on this release, "" if
// the record names none. With several ranges it is the lowest fix above the
// installed version.
func (r vfRecord) fixedFor(p vfPkg) string {
	lfe := map[string]string{"Debian": "deb", "Ubuntu": "deb", "Alpine": "apk", "Rocky Linux": "rpm", "AlmaLinux": "rpm",
		"PyPI": "pypi", "npm": "npm", "Go": "go", "crates.io": "cargo", "RubyGems": "gem", "Maven": "maven", "NuGet": "nuget"}
	base, _, _ := strings.Cut(p.eco, ":")
	eco := lfe[base]
	best, fallback := "", ""
	for _, a := range r.Affected {
		if a.Fixed == "" || a.Eco != p.eco || !strings.EqualFold(a.Name, p.name) {
			continue
		}
		fallback = a.Fixed
		if c, ok := lfCompare(eco, p.ver, a.Fixed); ok && c < 0 {
			if best == "" {
				best = a.Fixed
			} else if d, ok := lfCompare(eco, a.Fixed, best); ok && d < 0 {
				best = a.Fixed
			}
		}
	}
	if best == "" {
		return fallback
	}
	return best
}

// vfCVSS3 computes the CVSS v3.x base score from its vector.
func vfCVSS3(vec string) (float64, bool) {
	parts := strings.Split(vec, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:3.") {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, _ := strings.Cut(p, ":")
		m[k] = v
	}
	changed := m["S"] == "C"
	w := func(k string, t map[string]float64) (float64, bool) { v, ok := t[m[k]]; return v, ok }
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	av, ok1 := w("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac, ok2 := w("AC", map[string]float64{"L": 0.77, "H": 0.44})
	p, ok3 := w("PR", pr)
	ui, ok4 := w("UI", map[string]float64{"N": 0.85, "R": 0.62})
	c, ok5 := w("C", cia)
	i, ok6 := w("I", cia)
	a, ok7 := w("A", cia)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || (m["S"] != "U" && !changed) {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	score := impact + 8.22*av*ac*p*ui
	if changed {
		score *= 1.08
	}
	// CVSS "roundup": smallest number with one decimal that is >= the value.
	n := int(math.Round(math.Min(score, 10) * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000, true
	}
	return float64(n/10000+1) / 10, true
}

// vfMergeFindings turns the records matched for one package into one finding
// per CVE. Single-CVE records are read first; bundles only fill gaps.
func vfMergeFindings(host string, row map[string]any, p vfPkg, ids []string, recs map[string]vfRecord) []VMFinding {
	ids = append([]string{}, ids...)
	sort.SliceStable(ids, func(i, j int) bool {
		a, b := len(recs[ids[i]].CVEs), len(recs[ids[j]].CVEs)
		if a != b {
			return a < b
		}
		return ids[i] < ids[j]
	})
	name, ver := rowStr(row, "component"), rowStr(row, "version")
	at := map[string]int{}
	var out []VMFinding
	for _, id := range ids {
		rec, ok := recs[id]
		if !ok {
			continue
		}
		fix := rec.fixedFor(p)
		for _, cve := range rec.CVEs {
			if k, dup := at[cve]; dup {
				if out[k].FixedIn == "" {
					out[k].FixedIn = fix
				}
				if out[k].CVSS == 0 {
					out[k].CVSS = rec.CVSS
				}
				continue
			}
			at[cve] = len(out)
			out = append(out, VMFinding{Host: host, Package: name, Version: ver, CVE: cve, CVSS: rec.CVSS,
				FixedIn: fix, Summary: rec.Summary, Source: "osv"})
		}
	}
	for i := range out {
		if out[i].CVSS == 0 {
			out[i].CVSS = vfDefaultCVSS
		}
		to := out[i].FixedIn
		if to == "" {
			to = "a fixed release (none listed yet)"
		}
		out[i].Guidance = "Advice only: upgrade " + name + " to " + to + " via your package manager. Kavach does not apply patches."
	}
	return out
}
