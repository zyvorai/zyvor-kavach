package edr

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

// A distribution advisory names a source package, but the inventory lists every
// binary built from it, so one kernel CVE shows up once each for headers,
// libc-dev, tools and modules. vmGroup folds the matched rows into one row per
// host, source package and CVE. It only folds: every input row is represented
// by exactly one group, and the raw rows stay available from the export.

// Kernel status of a group. Empty for packages that are not the kernel.
const (
	vmKernelRunning    = "running"     // applies to the kernel the host reports it is running
	vmKernelNotRunning = "not_running" // only installed packages of another kernel version
	vmKernelUnknown    = "unknown"     // the host has not said which kernel it runs
)

// VMGroup is one CVE in one source package on one host. The embedded fields
// describe the most relevant binary (the running kernel where there is one).
type VMGroup struct {
	VMFinding
	SourcePackage string   `json:"source_package"`
	Binaries      []string `json:"binaries"`
	Versions      []string `json:"versions"`
	EPSS          *float64 `json:"epss,omitempty"`
	FixAvailable  bool     `json:"fix_available"`
	KernelStatus  string   `json:"kernel_status,omitempty"`
	RunningKernel string   `json:"running_kernel,omitempty"`
}

// actionable is the default view: something can be done, or it is being
// exploited. A fix that only concerns a kernel which is not running is left to
// the full view, unless the CVE is known exploited.
func (g VMGroup) actionable() bool {
	return g.KnownExploited || (g.FixAvailable && g.KernelStatus != vmKernelNotRunning)
}

var (
	// linux-image-7.0.0-48-generic, linux-headers-7.0.0-48, linux-modules-extra-6.1.0-18-amd64
	vmReleaseRe = regexp.MustCompile(`^linux-.*?-(\d+\.\d+\.\d+[\w.+~-]*)$`)
	vmKernelBin = regexp.MustCompile(`^(linux(-[a-z0-9.]+)*-(image|modules|headers|tools|cloud-tools|buildinfo|libc-dev|source|perf|kbuild)(-|$)|kernel(-(core|modules|devel|headers|tools|rt)|$))`)
)

// vmKernelFamily returns the kernel source package a row belongs to, or "" when
// it is not part of a kernel (linux-firmware and linux-base are not).
func vmKernelFamily(binary, source string) string {
	binary, source = strings.ToLower(binary), strings.ToLower(source)
	for _, p := range []string{"linux-signed", "linux-meta"} {
		if rest, ok := strings.CutPrefix(source, p); ok {
			switch rest {
			case "", "-amd64", "-arm64", "-i386":
				return "linux"
			}
			return "linux" + rest
		}
	}
	switch {
	case source == "linux" || source == "kernel":
		return source
	case !vmKernelBin.MatchString(binary):
		return ""
	case source == "" || source == binary:
		if strings.HasPrefix(binary, "kernel") {
			return "kernel"
		}
		return "linux"
	case strings.HasPrefix(source, "linux-") || strings.HasPrefix(source, "kernel-"):
		return source
	}
	return ""
}

// vmKernelRelease is the kernel release a package belongs to, "" for packages
// not tied to one (linux-libc-dev, linux-tools-common).
func vmKernelRelease(binary, version string) string {
	if m := vmReleaseRe.FindStringSubmatch(strings.ToLower(binary)); m != nil {
		return m[1]
	}
	if strings.HasPrefix(binary, "kernel") { // rpm: the version is the release
		if _, v, ok := strings.Cut(version, ":"); ok {
			return v
		}
		return version
	}
	return ""
}

// vmReleaseRuns reports whether a package release is the running kernel. rpm
// releases lack the architecture that uname adds; Ubuntu's common headers lack
// the flavour.
func vmReleaseRuns(rel, running string) bool {
	return rel != "" && (rel == running || strings.HasPrefix(running, rel+"-") || strings.HasPrefix(running, rel+"."))
}

// vmSource is the source package and source version of an inventory row.
func vmSource(row map[string]any) (name, version string) {
	name, version = rowStr(row, "source_package"), rowStr(row, "source_version")
	if name == "" {
		q := vfPURLQualifiers(rowStr(row, "purl"))
		up := q.Get("upstream")
		if s, ok := strings.CutSuffix(up, ".src.rpm"); ok {
			if p := strings.Split(s, "-"); len(p) > 2 {
				name = strings.Join(p[:len(p)-2], "-")
			}
		} else {
			name, version, _ = strings.Cut(up, "@")
		}
	}
	if version == "" {
		version = rowStr(row, "version")
	}
	return name, version
}

type vmHostKernel struct {
	release  string
	versions map[string]bool // family + NUL + source version of the running release's packages
}

// vmKernels reads each host's running kernel from the inventory (the agent
// reports it, an SBOM may). A release no installed package matches (a custom
// kernel) is left out, so that host's kernel rows stay "unknown".
func vmKernels(inv []map[string]any) map[string]vmHostKernel {
	running := map[string]string{}
	for _, r := range inv {
		if k := rowStr(r, "running_kernel"); k != "" {
			running[rowStr(r, "host")] = k
		}
	}
	out := map[string]vmHostKernel{}
	for _, r := range inv {
		host := rowStr(r, "host")
		rk := running[host]
		if rk == "" {
			continue
		}
		bin := strings.ToLower(rowStr(r, "component"))
		src, ver := vmSource(r)
		fam := vmKernelFamily(bin, src)
		rel := vmKernelRelease(bin, rowStr(r, "version"))
		if fam == "" || !(rel == rk || (strings.HasPrefix(bin, "kernel") && vmReleaseRuns(rel, rk))) {
			continue
		}
		k := out[host]
		if k.versions == nil {
			k = vmHostKernel{release: rk, versions: map[string]bool{}}
		}
		k.versions[fam+"\x00"+ver] = true
		out[host] = k
	}
	return out
}

// vmRank orders the members of a group: the running kernel image first, then
// its other packages, then other images, then the rest.
func vmRank(bin, rel, running string) int {
	image := strings.HasPrefix(bin, "linux-image") || bin == "kernel" || bin == "kernel-core"
	n := 0
	if running != "" && vmReleaseRuns(rel, running) {
		n += 4
	}
	if image {
		n += 2
	}
	if strings.Contains(bin, "modules") {
		n++
	}
	return n
}

// vmGroup folds findings into one row per host, source package and CVE, sorted
// by known exploited, EPSS, then CVSS. inv is the inventory the findings came from.
func vmGroup(finds []VMFinding, inv []map[string]any) []VMGroup {
	rows := map[string]map[string]any{}
	key := func(host, name, ver string) string { return host + "\x00" + strings.ToLower(name) + "\x00" + ver }
	for _, r := range inv {
		k := key(rowStr(r, "host"), rowStr(r, "component"), rowStr(r, "version"))
		if old, ok := rows[k]; !ok || rowStr(old, "source_package") == "" {
			rows[k] = r
		}
	}
	kernels := vmKernels(inv)
	type acc struct {
		g         VMGroup
		rank      int
		runs      bool
		bins, ver map[string]bool
	}
	at := map[string]*acc{}
	var order []*acc
	for _, f := range finds {
		row := rows[key(f.Host, f.Package, f.Version)]
		src, srcVer := "", f.Version
		purlType := ""
		if row != nil {
			src, srcVer = vmSource(row)
			_, _, purlType, _ = expParsePURL(rowStr(row, "purl"))
		}
		bin := strings.ToLower(f.Package)
		group, fam, rel := src, "", ""
		if group == "" {
			group = f.Package
		}
		if expOSPurl[purlType] {
			if fam = vmKernelFamily(bin, src); fam != "" {
				group, rel = fam, vmKernelRelease(bin, f.Version)
			}
		} else {
			// A language package never merges with an OS package or another version of itself.
			group = f.Package
			purlType += "@" + f.Version
		}
		if expOSPurl[purlType] {
			purlType = ""
		}
		k := f.Host + "\x00" + purlType + "\x00" + strings.ToLower(group) + "\x00" + strings.ToUpper(f.CVE)
		hk := kernels[f.Host]
		rank := vmRank(bin, rel, hk.release)
		runs := fam != "" && (vmReleaseRuns(rel, hk.release) || hk.versions[fam+"\x00"+srcVer])
		a := at[k]
		if a == nil {
			a = &acc{g: VMGroup{VMFinding: f}, rank: -1, bins: map[string]bool{}, ver: map[string]bool{}}
			a.g.SourcePackage = group
			if fam != "" {
				a.g.KernelStatus, a.g.RunningKernel = vmKernelUnknown, hk.release
			}
			at[k] = a
			order = append(order, a)
		}
		a.bins[f.Package] = true
		a.ver[f.Version] = true
		a.runs = a.runs || runs
		// Evidence from any member counts for the group.
		best := a.g.VMFinding
		if rank > a.rank || (rank == a.rank && f.Package < best.Package) {
			a.rank = rank
			a.g.VMFinding = f
		}
		a.g.CVSS = max(best.CVSS, f.CVSS)
		a.g.KnownExploited = best.KnownExploited || f.KnownExploited
		if a.g.KEVDateAdded == "" {
			a.g.KEVDateAdded = max(best.KEVDateAdded, f.KEVDateAdded)
		}
		if a.g.FixedIn == "" {
			a.g.FixedIn = max(best.FixedIn, f.FixedIn)
		}
	}
	out := make([]VMGroup, 0, len(order))
	for _, a := range order {
		g := a.g
		for b := range a.bins {
			g.Binaries = append(g.Binaries, b)
		}
		for v := range a.ver {
			g.Versions = append(g.Versions, v)
		}
		slices.Sort(g.Binaries)
		slices.Sort(g.Versions)
		if g.KernelStatus != "" && g.RunningKernel != "" {
			g.KernelStatus = vmKernelNotRunning
			if a.runs {
				g.KernelStatus = vmKernelRunning
			}
		}
		g.FixAvailable = g.FixedIn != ""
		if len(g.Binaries) > 1 || g.KernelStatus != "" {
			g.Package = g.SourcePackage
			to := g.FixedIn
			if to == "" {
				to = "a fixed release (none listed yet)"
			}
			g.Guidance = "Advice only: upgrade the packages built from " + g.SourcePackage + " to " + to + " via your package manager. Kavach does not apply patches."
			if g.KernelStatus == vmKernelNotRunning {
				g.Guidance = "Advice only: the running kernel " + g.RunningKernel + " did not match. Remove the other kernel packages, or upgrade them to " + to + " before booting them."
			}
		}
		if s, ok := vpEPSS.Lookup(g.CVE); ok {
			e := s.EPSS
			g.EPSS = &e
		}
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.KnownExploited != b.KnownExploited {
			return a.KnownExploited
		}
		if x, y := fval(a.EPSS), fval(b.EPSS); x != y {
			return x > y
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		if a.CVE != b.CVE {
			return a.CVE > b.CVE // newer first
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.SourcePackage < b.SourcePackage
	})
	return out
}
