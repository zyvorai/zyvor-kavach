package edr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Real vulnerability feeds (observation only). Network feeds are OPT-IN via
// KAVACH_VULN_FEED=kev,osv. Default (unset) keeps the embedded SAMPLE set.
//
// Privacy: to api.osv.dev Kavach sends ONLY {package name, ecosystem (with the
// distro release), version} tuples, OSV ids and paging tokens. No hostnames,
// IPs or tenant data. To cisa.gov
// it sends a plain GET with no inventory data. Only the fixed hosts below are
// contacted, over https, with limited redirects.

var (
	vfKEVURL   = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	vfOSVBase  = "https://api.osv.dev"
	vfInsecure = false // tests only: allow http to httptest servers
	vfHosts    = map[string]bool{"www.cisa.gov": true, "cisa.gov": true, "api.osv.dev": true}
)

const (
	vfBatchSize   = 500
	vfMaxDetails  = 5000 // detail records fetched per refresh
	vfDetailConc  = 8
	vfMaxPages    = 20
	vfStaleAfter  = 48 * time.Hour
	vfMaxKEVBytes = 16 << 20
	vfMaxOSVBytes = 8 << 20
	vfCacheTTL    = 24 * time.Hour
	vfInterval    = 6 * time.Hour
)

type vfOSVEntry struct {
	IDs     []string  `json:"ids"`
	Fetched time.Time `json:"fetched"`
}

type vfCache struct {
	KEV        map[string]string     `json:"kev"` // CVE -> dateAdded
	KEVFetched time.Time             `json:"kev_fetched"`
	OSV        map[string]vfOSVEntry `json:"osv"` // eco|name|version
	Vulns      map[string]vfRecord   `json:"records"`
}

// VulnFeedStatus is exposed on /v1/vulns/feeds/status.
type VulnFeedStatus struct {
	Enabled     []string  `json:"enabled"`
	Source      string    `json:"source"`
	LastRefresh time.Time `json:"last_refresh"`
	KEVCount    int       `json:"kev_count"`
	OSVPackages int       `json:"osv_cached_packages"`
	OSVVulns    int       `json:"osv_cached_vulns"`
	FeedErrors  []string  `json:"feed_errors"`
	OfflineFile string    `json:"offline_file,omitempty"`
	Note        string    `json:"note"`

	// Freshness and coverage.
	Feeds          []VulnFeedInfo `json:"feeds"`
	Skipped        map[string]int `json:"skipped_packages"` // reason -> inventory packages OSV is not asked about
	OSVPending     int            `json:"osv_pending_packages"`
	DetailsPending int            `json:"osv_pending_vulns"`
}

// VulnFeedInfo says how old one data source is. AsOf is when Kavach fetched it
// (network feeds) or when it was imported or last modified (offline sources).
type VulnFeedInfo struct {
	Name     string    `json:"name"`
	Mode     string    `json:"mode"` // network | offline
	AsOf     time.Time `json:"as_of"`
	AgeHours float64   `json:"age_hours"`
	Entries  int       `json:"entries"`
	Stale    bool      `json:"stale"`
	Detail   string    `json:"detail,omitempty"`
}

type vulnFeeds struct {
	mu        sync.Mutex
	cache     vfCache
	cachePath string
	last      time.Time
	errs      []string
	started   bool
	client    *http.Client
}

var vmFeeds = &vulnFeeds{cache: vfNewCache()}

func vfNewCache() vfCache {
	return vfCache{KEV: map[string]string{}, OSV: map[string]vfOSVEntry{}, Vulns: map[string]vfRecord{}}
}

// SetVulnCachePath sets the on-disk cache location and loads it.
func SetVulnCachePath(p string) {
	f := vmFeeds
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cachePath = p
	b, err := stateReadFile(p)
	if err != nil {
		return
	}
	c := vfNewCache()
	if err := json.Unmarshal(b, &c); err != nil {
		f.errs = append(f.errs, "cache parse: "+err.Error())
		log.Printf("kavach vuln feeds: cache parse error: %v", err)
		return
	}
	if c.KEV == nil {
		c.KEV = map[string]string{}
	}
	if c.OSV == nil {
		c.OSV = map[string]vfOSVEntry{}
	}
	if c.Vulns == nil {
		c.Vulns = map[string]vfRecord{}
	}
	f.cache = c
}

// vfEnabled parses KAVACH_VULN_FEED.
func vfEnabled() (kev, osv bool, names []string) {
	for _, s := range strings.Split(os.Getenv("KAVACH_VULN_FEED"), ",") {
		switch strings.TrimSpace(strings.ToLower(s)) {
		case "kev":
			kev = true
			names = append(names, "kev")
		case "osv":
			osv = true
			names = append(names, "osv")
		}
	}
	return
}

func (f *vulnFeeds) httpClient() *http.Client {
	if f.client != nil {
		return f.client
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		return vfCheckURL(req.URL)
	}}
}

func vfCheckURL(u *url.URL) error {
	if vfInsecure {
		return nil
	}
	if u.Scheme != "https" || !vfHosts[strings.ToLower(u.Hostname())] {
		return fmt.Errorf("blocked outbound url (host %q not allowlisted or not https)", u.Hostname())
	}
	return nil
}

func (f *vulnFeeds) do(ctx context.Context, method, rawurl string, body []byte, limit int64) ([]byte, error) {
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, err
	}
	if err := vfCheckURL(u); err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawurl, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kavach-vuln-feed")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: http %d", u.Hostname(), resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: response exceeds %d bytes", u.Hostname(), limit)
	}
	return b, nil
}

type vfPkg struct{ eco, name, ver string }

func (p vfPkg) key() string { return p.eco + "|" + p.name + "|" + p.ver }

// vfInventory is the distinct packages OSV can be asked about, and how many
// inventory packages are left out, by reason.
func vfInventory() ([]vfPkg, map[string]int) {
	seen := map[string]bool{}
	skipped := map[string]int{}
	var out []vfPkg
	for _, r := range vmInventory() {
		p, why := vfTarget(r)
		if why != "" {
			skipped[why]++
			continue
		}
		if seen[p.key()] {
			continue
		}
		seen[p.key()] = true
		out = append(out, p)
	}
	return out, skipped
}

// Refresh fetches enabled feeds and updates the cache. Errors are recorded.
func (f *vulnFeeds) Refresh(ctx context.Context) VulnFeedStatus {
	kev, osv, _ := vfEnabled()
	errs := []string{}
	if kev {
		if err := f.refreshKEV(ctx); err != nil {
			errs = append(errs, "kev: "+err.Error())
		}
	}
	if osv {
		errs = append(errs, f.refreshOSV(ctx)...)
	}
	f.mu.Lock()
	f.errs = errs
	f.last = time.Now().UTC()
	f.mu.Unlock()
	for _, e := range errs {
		log.Printf("kavach vuln feeds: %s", e)
	}
	f.save()
	return f.Status()
}

func (f *vulnFeeds) refreshKEV(ctx context.Context) error {
	b, err := f.do(ctx, "GET", vfKEVURL, nil, vfMaxKEVBytes)
	if err != nil {
		return err
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE       string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return errors.New("parse: no vulnerabilities in catalog")
	}
	m := make(map[string]string, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		m[strings.ToUpper(v.CVE)] = v.DateAdded
	}
	f.mu.Lock()
	f.cache.KEV, f.cache.KEVFetched = m, time.Now().UTC()
	f.mu.Unlock()
	return nil
}

type vfQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

// queryBatch asks OSV for the ids affecting each package, following pages.
func (f *vulnFeeds) queryBatch(ctx context.Context, batch []vfPkg) ([][]string, error) {
	ids := make([][]string, len(batch))
	qs := make([]vfQuery, len(batch))
	idx := make([]int, len(batch))
	for j, p := range batch {
		qs[j].Package.Name, qs[j].Package.Ecosystem, qs[j].Version = p.name, p.eco, p.ver
		ids[j], idx[j] = []string{}, j
	}
	for page := 0; len(qs) > 0; page++ {
		if page >= vfMaxPages {
			return nil, fmt.Errorf("more than %d result pages", vfMaxPages)
		}
		body, _ := json.Marshal(map[string]any{"queries": qs})
		b, err := f.do(ctx, "POST", vfOSVBase+"/v1/querybatch", body, vfMaxOSVBytes)
		if err != nil {
			return nil, err
		}
		var res struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				Next string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, fmt.Errorf("parse: %w", err)
		}
		if len(res.Results) != len(qs) {
			return nil, fmt.Errorf("got %d results for %d queries", len(res.Results), len(qs))
		}
		var moreQ []vfQuery
		var moreI []int
		for j, r := range res.Results {
			for _, v := range r.Vulns {
				ids[idx[j]] = append(ids[idx[j]], v.ID)
			}
			if r.Next != "" {
				q := qs[j]
				q.PageToken = r.Next
				moreQ, moreI = append(moreQ, q), append(moreI, idx[j])
			}
		}
		qs, idx = moreQ, moreI
	}
	return ids, nil
}

// pendingDetails lists OSV ids matched by the inventory whose record is not cached.
func (f *vulnFeeds) pendingDetails(pkgs []vfPkg) []string {
	need := map[string]bool{}
	for _, p := range pkgs {
		for _, id := range f.cache.OSV[p.key()].IDs {
			if _, ok := f.cache.Vulns[id]; !ok {
				need[id] = true
			}
		}
	}
	ids := make([]string, 0, len(need))
	for id := range need {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (f *vulnFeeds) refreshOSV(ctx context.Context) []string {
	var errs []string
	inv, _ := vfInventory()
	f.mu.Lock()
	var todo []vfPkg
	for _, p := range inv {
		if e, ok := f.cache.OSV[p.key()]; !ok || time.Since(e.Fetched) > vfCacheTTL {
			todo = append(todo, p)
		}
	}
	f.mu.Unlock()
	for i := 0; i < len(todo); i += vfBatchSize {
		batch := todo[i:min(i+vfBatchSize, len(todo))]
		res, err := f.queryBatch(ctx, batch)
		if err != nil {
			errs = append(errs, "osv querybatch: "+err.Error())
			continue
		}
		f.mu.Lock()
		for j, ids := range res {
			f.cache.OSV[batch[j].key()] = vfOSVEntry{IDs: ids, Fetched: time.Now().UTC()}
		}
		f.mu.Unlock()
	}
	f.mu.Lock()
	ids := f.pendingDetails(inv)
	f.mu.Unlock()
	if len(ids) > vfMaxDetails {
		errs = append(errs, fmt.Sprintf("osv details: %d ids pending, fetching first %d (rest next refresh)", len(ids), vfMaxDetails))
		ids = ids[:vfMaxDetails]
	}
	var (
		wg      sync.WaitGroup
		emu     sync.Mutex
		failed  int
		firstEr string
		sem     = make(chan struct{}, vfDetailConc)
	)
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(id string) {
			defer func() { <-sem; wg.Done() }()
			b, err := f.do(ctx, "GET", vfOSVBase+"/v1/vulns/"+url.PathEscape(id), nil, vfMaxOSVBytes)
			var rec vfRecord
			if err == nil {
				_, rec, err = vfParseOSV(b)
			}
			if err != nil {
				emu.Lock()
				if failed++; firstEr == "" {
					firstEr = id + ": " + err.Error()
				}
				emu.Unlock()
				return
			}
			f.mu.Lock()
			f.cache.Vulns[id] = rec
			f.mu.Unlock()
		}(id)
	}
	wg.Wait()
	if failed > 0 {
		errs = append(errs, fmt.Sprintf("osv details: %d failed, first %s", failed, firstEr))
	}
	if err := ctx.Err(); err != nil {
		errs = append(errs, "osv: refresh stopped early: "+err.Error())
	}
	return errs
}

func (f *vulnFeeds) save() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cachePath == "" {
		return
	}
	b, err := json.Marshal(f.cache)
	if err == nil {
		err = stateWriteFile(f.cachePath, b)
	}
	if err != nil {
		f.errs = append(f.errs, "cache write: "+err.Error())
		log.Printf("kavach vuln feeds: cache write: %v", err)
	}
}

// Status reports feed state.
func (f *vulnFeeds) Status() VulnFeedStatus {
	kev, osv, names := vfEnabled()
	inv, skipped := vfInventory()
	now := time.Now().UTC()
	info := func(name, mode string, asOf time.Time, n int, stale bool, detail string) VulnFeedInfo {
		i := VulnFeedInfo{Name: name, Mode: mode, AsOf: asOf, Entries: n, Stale: stale, Detail: detail}
		if !asOf.IsZero() {
			i.AgeHours = math.Round(now.Sub(asOf).Hours()*10) / 10
		}
		return i
	}
	old := func(t time.Time) bool { return t.IsZero() || now.Sub(t) > vfStaleAfter }

	f.mu.Lock()
	st := VulnFeedStatus{Enabled: names, LastRefresh: f.last, KEVCount: len(f.cache.KEV),
		OSVPackages: len(f.cache.OSV), OSVVulns: len(f.cache.Vulns), FeedErrors: append([]string{}, f.errs...),
		OfflineFile: os.Getenv("KAVACH_CVE_FILE"), Skipped: skipped, Feeds: []VulnFeedInfo{}}
	if kev {
		st.Feeds = append(st.Feeds, info("CISA KEV", "network", f.cache.KEVFetched, len(f.cache.KEV), old(f.cache.KEVFetched), ""))
	}
	if osv {
		// The oldest answer among the current packages: that is how fresh the matches are.
		var oldest time.Time
		for _, p := range inv {
			e, ok := f.cache.OSV[p.key()]
			if !ok {
				st.OSVPending++
				continue
			}
			if oldest.IsZero() || e.Fetched.Before(oldest) {
				oldest = e.Fetched
			}
		}
		st.DetailsPending = len(f.pendingDetails(inv))
		st.Feeds = append(st.Feeds, info("OSV", "network", oldest, len(inv)-st.OSVPending, len(inv) > 0 && (old(oldest) || st.OSVPending > 0),
			fmt.Sprintf("%d of %d packages checked, %d advisory records pending", len(inv)-st.OSVPending, len(inv), st.DetailsPending)))
	}
	f.mu.Unlock()

	if vpEPSSEnabled() {
		vpEPSS.mu.Lock()
		at, n, date := vpEPSS.cache.Fetched, len(vpEPSS.cache.Scores), vpEPSS.cache.ScoreDate
		vpEPSS.mu.Unlock()
		if date != "" {
			date = "scores dated " + date
		}
		st.Feeds = append(st.Feeds, info("EPSS", "network", at, n, old(at), date))
	}
	xiIntel.mu.Lock()
	for _, x := range []struct {
		name string
		m    *XIRecord
		n    int
	}{{"Imported KEV", xiIntel.d.KEVMeta, len(xiIntel.d.KEV)}, {"Imported EPSS", xiIntel.d.EPSSMet, len(xiIntel.d.EPSS)}} {
		if x.m == nil {
			continue
		}
		expired := !xiIntel.active(x.m)
		detail := "expires " + x.m.Expires.UTC().Format("2006-01-02")
		if expired {
			detail = "expired, ignored"
		}
		st.Feeds = append(st.Feeds, info(x.name, "offline", x.m.Imported, x.n,
			expired || xiIntel.now().Sub(x.m.Imported) >= xiStaleDays*24*time.Hour, detail))
	}
	xiIntel.mu.Unlock()
	if p := st.OfflineFile; p != "" {
		var at time.Time
		if fi, err := os.Stat(p); err == nil {
			at = fi.ModTime().UTC()
		}
		a, src := vmLoadAdvisories()
		n := len(a)
		if src == "embedded-sample" {
			n = 0
		}
		st.Feeds = append(st.Feeds, info("Advisory file", "offline", at, n, at.IsZero() || n == 0, "KAVACH_CVE_FILE"))
	}

	if st.Enabled == nil {
		st.Enabled = []string{}
	}
	if len(names) == 0 {
		st.Source = "embedded-sample"
		st.Note = "network feeds disabled (set KAVACH_VULN_FEED=kev,osv to opt in); results use the small embedded SAMPLE set unless KAVACH_CVE_FILE is set"
	} else {
		st.Source = "feeds:" + strings.Join(names, ",")
		st.Note = "osv.dev receives package name, ecosystem with distro release, and version only; cisa.gov receives a plain GET"
		if !osv {
			st.Note += "; osv is off, so matching still uses the SAMPLE set unless KAVACH_CVE_FILE is set"
		}
	}
	return st
}

// Start launches the 6h background refresh when feeds are enabled.
func (f *vulnFeeds) Start() {
	if _, _, n := vfEnabled(); len(n) == 0 {
		return
	}
	f.mu.Lock()
	if f.started {
		f.mu.Unlock()
		return
	}
	f.started = true
	f.mu.Unlock()
	lctx := LifecycleContext()
	lc.bg.Add(1)
	go func() {
		defer lc.bg.Done()
		for lctx.Err() == nil {
			ctx, cancel := context.WithTimeout(lctx, 10*time.Minute)
			f.Refresh(ctx)
			// EPSS keeps only matched CVEs, so fetch it again once matches exist.
			if vpEPSSEnabled() && vpEPSS.wanted != nil {
				vpEPSS.Refresh(ctx)
			}
			cancel()
			lcSleep(lctx, vfInterval)
		}
	}()
}

// osvFindings returns OSV-derived findings from the cache.
func (f *vulnFeeds) osvFindings(pkgs []map[string]any) []VMFinding {
	_, osv, _ := vfEnabled()
	if !osv {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []VMFinding
	for _, r := range pkgs {
		p, why := vfTarget(r)
		if why != "" {
			continue
		}
		out = append(out, vfMergeFindings(rowStr(r, "host"), r, p, f.cache.OSV[p.key()].IDs, f.cache.Vulns)...)
	}
	return out
}

// markKEV flags findings whose CVE is in the CISA KEV catalog.
func (f *vulnFeeds) markKEV(fs []VMFinding) {
	kev, _, _ := vfEnabled()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range fs {
		if kev {
			if d, ok := f.cache.KEV[strings.ToUpper(fs[i].CVE)]; ok {
				fs[i].KnownExploited, fs[i].KEVDateAdded = true, d
				continue
			}
		}
		// operator-imported KEV catalogue (offline)
		if k, ok := xiKEVLookup(fs[i].CVE); ok {
			fs[i].KnownExploited, fs[i].KEVDateAdded = true, k.Added
		}
	}
}

// vmSBOMFindings adds the purl matches of the posted SBOMs for the hosts in pkgs, leaving out what the name and
// OSV matching already found.
func vmSBOMFindings(pkgs []map[string]any, have []VMFinding) []VMFinding {
	hook := expInventoryHook.Load()
	if hook == nil {
		return nil
	}
	hosts, seen := map[string]bool{}, map[string]bool{}
	for _, r := range pkgs {
		hosts[rowStr(r, "host")] = true
	}
	key := func(f VMFinding) string { return f.Host + "\x00" + strings.ToUpper(f.CVE) + "\x00" + f.Version }
	for _, f := range have {
		seen[key(f)] = true
	}
	var out []VMFinding
	_, finds := (*hook)()
	for _, f := range finds {
		if hosts[f.Host] && !seen[key(f)] {
			seen[key(f)] = true
			out = append(out, f)
		}
	}
	return out
}

// vmFindings is the pluggable advisory source: advisory set (sample or
// KAVACH_CVE_FILE) + OSV cache, with KEV marking, plus a source_status map.
func vmFindings(pkgs []map[string]any) ([]VMFinding, map[string]any) {
	adv, src, loadErr := vmLoadAdvisoriesErr()
	// With OSV on, the demonstration entries would only add name-only guesses next to real matches.
	if _, osv, _ := vfEnabled(); osv && src == "embedded-sample" {
		adv, src = nil, "osv"
	}
	fs := vmMatch(pkgs, adv)
	for i := range fs {
		fs[i].Source = src
	}
	fs = append(fs, vmFeeds.osvFindings(pkgs)...)
	fs = append(fs, vmSBOMFindings(pkgs, fs)...)
	vmFeeds.markKEV(fs)
	st := vmFeeds.Status()
	errs := st.FeedErrors
	if loadErr != nil {
		errs = append(errs, loadErr.Error())
	}
	return fs, map[string]any{"feeds": st.Feeds, "skipped_packages": st.Skipped, "advisory_source": src, "source": st.Source, "enabled_feeds": st.Enabled,
		"last_refresh": st.LastRefresh, "kev_count": st.KEVCount, "feed_errors": errs, "note": st.Note}
}

func vmFindingsOnly(pkgs []map[string]any) []VMFinding { f, _ := vmFindings(pkgs); return f }

func vmAnyKEV(f []VMFinding) bool {
	for _, x := range f {
		if x.KnownExploited {
			return true
		}
	}
	return false
}

// registerVulnFeedRoutes adds /v1/vulns/feeds/{refresh,status}.
func registerVulnFeedRoutes(mux *http.ServeMux, token string) {
	mux.HandleFunc("GET /v1/vulns/feeds/status", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		writeJSON(w, vmFeeds.Status())
	})
	mux.HandleFunc("POST /v1/vulns/feeds/refresh", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		if _, _, n := vfEnabled(); len(n) == 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "network feeds disabled; set KAVACH_VULN_FEED=kev,osv", "status": vmFeeds.Status()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		st := vmFeeds.Refresh(ctx)
		if vpEPSSEnabled() && vpEPSS.wanted != nil {
			vpEPSS.Refresh(ctx)
			st = vmFeeds.Status()
		}
		writeJSON(w, st)
	})
	vmFeeds.Start()
}
