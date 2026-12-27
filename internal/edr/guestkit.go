// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// GuestKit offline VM inspection ingest. POST /v1/guestkit/report takes what GuestKit writes and turns it into
// findings, a score and an "offline VM" asset. Nothing is booted, executed or fetched.
//
// Accepted shapes:
//   - `guestkit inspect IMAGE --output json` (InspectionReport: an "os" object with "root")
//   - `guestkit inspect IMAGE --profile security --output json` (ProfileReport: "profile_name", "sections";
//     it has no host name, so ?host= is required)
//   - the earlier Kavach summary ({"host": ..., "findings": [...]})
//   - `guestkit inspect IMAGE --export html|pdf` (inventory only, no findings; guestkit_reports.go)

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	gkMaxBody   = 4 << 20
	gkMaxAssets = 500
	gkMaxIssues = 200
	gkMaxList   = 200
)

// GuestKitReport is the earlier structured summary, still accepted.
type GuestKitReport struct {
	Host     string   `json:"host"`
	OS       string   `json:"os,omitempty"`
	Packages []string `json:"packages,omitempty"`
	Users    []string `json:"users,omitempty"`
	SSHKeys  []string `json:"ssh_keys,omitempty"`
	Services []string `json:"services,omitempty"`
	Findings []struct {
		Rule        string `json:"rule"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
	} `json:"findings,omitempty"`
}

// gkInspect is the part of GuestKit's InspectionReport Kavach reads; other fields are ignored.
type gkInspect struct {
	ImagePath string `json:"image_path"`
	OS        struct {
		Root         string `json:"root"`
		OSType       string `json:"os_type"`
		Distribution string `json:"distribution"`
		ProductName  string `json:"product_name"`
		Architecture string `json:"architecture"`
		Hostname     string `json:"hostname"`
		Version      *struct {
			Major int `json:"major"`
			Minor int `json:"minor"`
		} `json:"version"`
	} `json:"os"`
	SystemConfig *struct {
		SELinux string `json:"selinux"`
	} `json:"system_config"`
	Users *struct {
		Regular []struct {
			Username string `json:"username"`
		} `json:"regular_users"`
		Total int `json:"total_users"`
	} `json:"users"`
	SSH *struct {
		Config map[string]string `json:"config"`
	} `json:"ssh"`
	Services *struct {
		Enabled []struct {
			Name string `json:"name"`
		} `json:"enabled_services"`
	} `json:"services"`
	Scheduled *struct {
		Cron []string `json:"cron_jobs"`
	} `json:"scheduled_tasks"`
	Packages *struct {
		Format  string   `json:"format"`
		Count   int      `json:"count"`
		Kernels []string `json:"kernels"`
	} `json:"packages"`
}

// gkProfile is GuestKit's ProfileReport.
type gkProfile struct {
	ProfileName string `json:"profile_name"`
	Sections    []struct {
		Title    string `json:"title"`
		Findings []struct {
			Item      string `json:"item"`
			Status    string `json:"status"` // Pass | Warning | Fail | Info
			Message   string `json:"message"`
			RiskLevel string `json:"risk_level"` // Critical | High | Medium | Low | Info
		} `json:"findings"`
	} `json:"sections"`
}

type gkIssue struct {
	Rule        string   `json:"rule"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Points      int      `json:"points"`
	tags        []string // extra finding tags
}

// OfflineAsset is a VM known only from an offline inspection.
type OfflineAsset struct {
	Host       string    `json:"host"`
	Kind       string    `json:"kind"` // always "offline-vm"
	IngestedAt time.Time `json:"ingested_at"`
	ImagePath  string    `json:"image_path,omitempty"`

	OSType       string `json:"os_type,omitempty"`
	Distribution string `json:"distribution,omitempty"`
	Product      string `json:"product_name,omitempty"`
	Version      string `json:"version,omitempty"`
	Arch         string `json:"architecture,omitempty"`

	PackageFormat string   `json:"package_format,omitempty"`
	PackageCount  int      `json:"package_count"`
	Kernels       []string `json:"kernels,omitempty"`
	Users         []string `json:"users,omitempty"`
	TotalUsers    int      `json:"total_users"`
	Services      []string `json:"services,omitempty"`

	// Issues are kept per report format, so a security profile and an inventory report add up and a newer
	// report of one format replaces only its own.
	Issues map[string][]gkIssue `json:"issues"`
	Score  int                  `json:"score"` // 0..100, sum of issue points
	Level  string               `json:"level"`
}

var gkPoints = map[string]int{"critical": 40, "high": 20, "medium": 10, "low": 3, "info": 0}

func gkSeverity(s, def string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, ok := gkPoints[s]; ok {
		return s
	}
	return def
}

func gkNewIssue(rule, sev, desc string, tags ...string) gkIssue {
	return gkIssue{Rule: "guestkit-" + apClip(rule, 80), Severity: sev, Description: apClip(desc, 500), Points: gkPoints[sev], tags: tags}
}

func gkSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

// Services that send credentials or files in clear text.
var gkClearTextServices = map[string]bool{"telnet": true, "telnet.socket": true, "telnetd": true, "rsh.socket": true,
	"rlogin.socket": true, "rexec.socket": true, "tftp": true, "tftp.socket": true, "tftpd-hpa": true}

func gkInspectIssues(r *gkInspect) []gkIssue {
	var out []gkIssue
	if r.SSH != nil {
		cfg := map[string]string{}
		for k, v := range r.SSH.Config {
			cfg[strings.ToLower(k)] = strings.ToLower(v)
		}
		if cfg["permitrootlogin"] == "yes" {
			out = append(out, gkNewIssue("ssh-root-login", "high", "sshd_config sets PermitRootLogin yes", "t1078"))
		}
		if cfg["permitemptypasswords"] == "yes" {
			out = append(out, gkNewIssue("ssh-empty-passwords", "critical", "sshd_config sets PermitEmptyPasswords yes", "t1078"))
		}
		if cfg["passwordauthentication"] == "yes" {
			out = append(out, gkNewIssue("ssh-password-auth", "medium", "sshd_config sets PasswordAuthentication yes"))
		}
	}
	if r.SystemConfig != nil {
		switch v := strings.ToLower(strings.Trim(r.SystemConfig.SELinux, `"' `)); v {
		// GuestKit also says "disabled" when there is no SELinux configuration at all, so only a configured
		// permissive mode is reported.
		case "permissive":
			out = append(out, gkNewIssue("selinux-permissive", "low", "SELinux is configured permissive"))
		}
	}
	if r.Services != nil {
		for _, s := range r.Services.Enabled {
			if gkClearTextServices[strings.ToLower(s.Name)] {
				out = append(out, gkNewIssue("cleartext-service-"+gkSlug(s.Name), "medium", "Clear-text remote service enabled: "+s.Name))
			}
		}
	}
	if r.Scheduled != nil {
		for _, line := range r.Scheduled.Cron {
			l := strings.ToLower(line)
			if (strings.Contains(l, "curl ") || strings.Contains(l, "wget ")) && strings.Contains(l, "|") && (strings.Contains(l, "sh") || strings.Contains(l, "python")) {
				sum := sha256.Sum256([]byte(line))
				out = append(out, gkNewIssue("cron-download-exec-"+hex.EncodeToString(sum[:4]), "high", "Crontab entry pipes a download into an interpreter: "+apClip(MaskSecrets(line), 300), "persistence"))
			}
		}
	}
	return out
}

func gkProfileIssues(r *gkProfile) []gkIssue {
	var out []gkIssue
	for _, sec := range r.Sections {
		for _, f := range sec.Findings {
			var def string
			switch f.Status {
			case "Fail":
				def = "high"
			case "Warning":
				def = "medium"
			default:
				continue // Pass and Info are not findings
			}
			var tags []string
			if strings.Contains(strings.ToLower(f.Item), "root") {
				tags = []string{"t1078"}
			}
			out = append(out, gkNewIssue(gkSlug(f.Item), gkSeverity(f.RiskLevel, def), sec.Title+": "+f.Item+": "+f.Message, tags...))
		}
	}
	return out
}

func gkCleanList(in []string) []string {
	out := make([]string, 0, min(len(in), gkMaxList))
	for _, s := range in {
		if len(out) == gkMaxList {
			break
		}
		out = append(out, apClip(s, 200))
	}
	return out
}

func gkHostOK(h string) bool {
	if h == "" || len(h) > 253 || h == "localhost" || h == "localhost.localdomain" {
		return false
	}
	return !strings.ContainsFunc(h, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// gkParsed is a report reduced to what Kavach stores.
type gkParsed struct {
	format string
	asset  OfflineAsset
	issues []gkIssue
}

func parseGuestKit(body []byte, hostParam string) (gkParsed, error) {
	var p gkParsed
	host := strings.TrimSpace(hostParam)
	trimmed := bytes.TrimSpace(body)
	var exported func([]byte) (OfflineAsset, error)
	switch {
	case bytes.HasPrefix(trimmed, []byte("%PDF-")):
		p.format, exported = "pdf-export", parseGuestKitPDF
	case bytes.HasPrefix(trimmed, []byte("<")):
		p.format, exported = "html-export", parseGuestKitHTML
	}
	if exported != nil {
		a, err := exported(trimmed)
		if err != nil {
			return p, err
		}
		if host == "" {
			host = strings.TrimSpace(a.Host)
		}
		a.Users, a.Kernels = gkCleanList(a.Users), gkCleanList(a.Kernels)
		a.TotalUsers = len(a.Users)
		if !gkHostOK(host) {
			return p, errors.New("no usable host name: pass ?host=NAME")
		}
		a.Host = host
		p.asset = a
		return p, nil
	}
	var keys map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&keys); err != nil {
		return p, errors.New("body is not a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return p, errors.New("body must hold one JSON report")
	}
	switch {
	case keys["profile_name"] != nil && keys["sections"] != nil:
		var r gkProfile
		if err := json.Unmarshal(body, &r); err != nil {
			return p, errors.New("invalid GuestKit profile report")
		}
		if !strings.HasPrefix(strings.ToLower(r.ProfileName), "security") {
			return p, errors.New("only the security profile is supported")
		}
		p.format, p.issues = "security-profile", gkProfileIssues(&r)
	case len(keys["os"]) > 0 && keys["os"][0] == '{':
		var r gkInspect
		if err := json.Unmarshal(body, &r); err != nil || r.OS.Root == "" {
			return p, errors.New("invalid GuestKit inspection report")
		}
		if host == "" {
			host = strings.TrimSpace(r.OS.Hostname)
		}
		p.format, p.issues = "inspect", gkInspectIssues(&r)
		a := &p.asset
		a.ImagePath, a.OSType, a.Distribution = apClip(r.ImagePath, 500), apClip(r.OS.OSType, 64), apClip(r.OS.Distribution, 64)
		a.Product, a.Arch = apClip(r.OS.ProductName, 200), apClip(r.OS.Architecture, 32)
		if v := r.OS.Version; v != nil {
			a.Version = strconv.Itoa(v.Major) + "." + strconv.Itoa(v.Minor)
		}
		if r.Packages != nil {
			a.PackageFormat, a.PackageCount, a.Kernels = apClip(r.Packages.Format, 16), max(r.Packages.Count, 0), gkCleanList(r.Packages.Kernels)
		}
		if r.Users != nil {
			var u []string
			for _, x := range r.Users.Regular {
				u = append(u, x.Username)
			}
			a.Users, a.TotalUsers = gkCleanList(u), max(r.Users.Total, 0)
		}
		if r.Services != nil {
			var s []string
			for _, x := range r.Services.Enabled {
				s = append(s, x.Name)
			}
			a.Services = gkCleanList(s)
		}
	default:
		var r GuestKitReport
		if err := json.Unmarshal(body, &r); err != nil || r.Host == "" {
			return p, errors.New("not a GuestKit report: expected inspect or security-profile JSON")
		}
		if host == "" {
			host = r.Host
		}
		p.format = "summary"
		p.asset.OSType, p.asset.PackageCount = apClip(r.OS, 64), len(r.Packages)
		p.asset.Users, p.asset.Services = gkCleanList(r.Users), gkCleanList(r.Services)
		for _, f := range r.Findings {
			p.issues = append(p.issues, gkNewIssue(f.Rule, gkSeverity(f.Severity, "medium"), f.Description))
		}
	}
	if !gkHostOK(host) {
		return p, errors.New("no usable host name: pass ?host=NAME")
	}
	p.asset.Host = host
	if len(p.issues) > gkMaxIssues {
		p.issues = p.issues[:gkMaxIssues]
	}
	for i := range p.issues {
		p.issues[i].Description = MaskSecrets(p.issues[i].Description)
	}
	return p, nil
}

type gkRegistry struct {
	mu     sync.Mutex
	path   string
	assets map[string]OfflineAsset
}

func loadGKRegistry(path string) *gkRegistry {
	g := &gkRegistry{path: path, assets: map[string]OfflineAsset{}}
	b, err := stateReadFile(path)
	if err != nil {
		return g
	}
	var list []OfflineAsset
	if json.Unmarshal(b, &list) != nil {
		log.Printf("guestkit: %s is corrupt; starting empty", path)
		return g
	}
	for _, a := range list {
		for _, issues := range a.Issues {
			for i := range issues {
				issues[i].Description = MaskSecrets(issues[i].Description)
			}
		}
		g.assets[a.Host] = a
	}
	return g
}

// list returns assets ordered by score (highest first), then host.
func (g *gkRegistry) list() []OfflineAsset {
	out := make([]OfflineAsset, 0, len(g.assets))
	for _, a := range g.assets {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// put merges a parsed report into the host's asset and saves the registry.
func (g *gkRegistry) put(p gkParsed, now time.Time) (OfflineAsset, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	old, had := g.assets[p.asset.Host]
	a := p.asset
	if had && p.format == "security-profile" { // a profile carries no inventory: keep what is known
		a = old
	}
	if had && (p.format == "html-export" || p.format == "pdf-export") {
		a = gkOverlay(old, p.asset)
	}
	a.Kind, a.IngestedAt = "offline-vm", now
	a.Issues = map[string][]gkIssue{}
	for k, v := range old.Issues {
		a.Issues[k] = v
	}
	a.Issues[p.format] = p.issues
	a.Score = 0
	for _, list := range a.Issues {
		for _, i := range list {
			a.Score += i.Points
		}
	}
	a.Score = min(a.Score, 100)
	a.Level = apLevel(float64(a.Score))
	if !had && len(g.assets) >= gkMaxAssets {
		oldest := g.list()
		sort.Slice(oldest, func(i, j int) bool { return oldest[i].IngestedAt.Before(oldest[j].IngestedAt) })
		delete(g.assets, oldest[0].Host)
	}
	g.assets[a.Host] = a
	return a, govWriteAtomic(g.path, g.list())
}

// addGuestKitFindings stores the report's findings. An identical finding already held is not added again.
func (s *Store) addGuestKitFindings(host string, issues []gkIssue, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held := map[string]bool{}
	for _, f := range s.findings {
		held[f.ID] = true
	}
	added := 0
	for _, i := range issues {
		sum := sha256.Sum256([]byte(host + "\x00" + i.Rule + "\x00" + i.Description))
		id := "guestkit:" + hex.EncodeToString(sum[:12])
		if held[id] {
			continue
		}
		held[id] = true
		f := Finding{ID: id, Time: now, Host: host, Rule: i.Rule, Severity: i.Severity, Description: i.Description,
			Tags: append([]string{"guestkit", "offline-vm"}, i.tags...)}
		if err := s.appendFindingLocked(f); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

// RegisterGuestKit wires the ingest (admin) and asset list (any authenticated user) routes.
func RegisterGuestKit(mux *http.ServeMux, token string, store *Store) {
	reg := loadGKRegistry(store.path + ".guestkit.json")
	mux.HandleFunc("POST /v1/guestkit/report", func(w http.ResponseWriter, r *http.Request) {
		admin, ok := requireAdminOrSession(w, r, token)
		if !ok {
			return
		}
		if !admin {
			http.Error(w, "forbidden: admin token required", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, gkMaxBody))
		if err != nil {
			var mb *http.MaxBytesError
			if errors.As(err, &mb) {
				http.Error(w, "report too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		p, err := parseGuestKit(body, r.URL.Query().Get("host"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		added, err := store.addGuestKitFindings(p.asset.Host, p.issues, now)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		asset, err := reg.put(p, now)
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ingested", "host": asset.Host, "format": p.format,
			"findings": added, "issues": len(p.issues), "score": asset.Score, "level": asset.Level,
		})
	})
	mux.HandleFunc("GET /v1/guestkit/assets", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		reg.mu.Lock()
		list := reg.list()
		reg.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count": len(list), "assets": list,
			"note": "Offline VM images as last inspected. The score adds points per issue (critical 40, high 20, medium 10, low 3, capped at 100); it orders review work and is not a probability.",
		})
	})
}
