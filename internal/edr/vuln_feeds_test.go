package edr

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func vfTestSetup(t *testing.T, handler http.Handler) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	oldK, oldO, oldI := vfKEVURL, vfOSVBase, vfInsecure
	vfKEVURL, vfOSVBase, vfInsecure = srv.URL+"/kev.json", srv.URL, true
	oldF := vmFeeds
	vmFeeds = &vulnFeeds{cache: vfNewCache()}
	SetVulnCachePath(filepath.Join(t.TempDir(), "x.vulncache.json"))
	t.Cleanup(func() { vfKEVURL, vfOSVBase, vfInsecure, vmFeeds = oldK, oldO, oldI, oldF })
	Live.ReplaceHost("sbom", "h1", []map[string]any{
		{"component": "libfoo", "version": "1.0", "host": "h1", "ecosystem": "dpkg", "distro": "debian-12"},
		{"component": "leftpad", "version": "2.0", "host": "h1", "ecosystem": "npm"},
	})
	t.Cleanup(func() { Live.ReplaceHost("sbom", "h1", nil) })
}

func fakeFeeds() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/kev.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2099-0001","dateAdded":"2024-01-02"}]}`))
	})
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string }
				Version string
			}
		}
		json.NewDecoder(r.Body).Decode(&q)
		res := []map[string]any{}
		for _, x := range q.Queries {
			if x.Package.Name == "libfoo" && x.Package.Ecosystem == "Debian:12" {
				res = append(res, map[string]any{"vulns": []map[string]any{{"id": "DSA-1"}}})
			} else {
				res = append(res, map[string]any{})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	mux.HandleFunc("/v1/vulns/DSA-1", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"id":"DSA-1","aliases":["CVE-2099-0001"],"summary":"bad","database_specific":{"severity":"HIGH"},
		"affected":[{"package":{"name":"libfoo","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.5"}]}]}]}`))
	})
	return mux
}

func TestVulnFeedsKEVAndOSV(t *testing.T) {
	vfTestSetup(t, fakeFeeds())
	t.Setenv("KAVACH_VULN_FEED", "kev,osv")
	st := vmFeeds.Refresh(context.Background())
	if len(st.FeedErrors) != 0 || st.KEVCount != 1 || st.OSVVulns != 1 {
		t.Fatalf("status %+v", st)
	}
	f, status := vmFindings(vmPackages("h1"))
	var got *VMFinding
	for i := range f {
		if f[i].CVE == "CVE-2099-0001" {
			got = &f[i]
		}
	}
	if got == nil || !got.KnownExploited || got.FixedIn != "1.5" || got.CVSS != 8.0 || got.Source != "osv" {
		t.Fatalf("finding %+v", f)
	}
	if status["source"] != "feeds:kev,osv" {
		t.Fatalf("status %v", status)
	}
	if vmExposure([]VMFinding{{CVSS: 5}}) >= vmExposure([]VMFinding{{CVSS: 5, KnownExploited: true}}) {
		t.Fatal("kev should boost exposure")
	}
	// cache persisted
	b, err := os.ReadFile(vmFeeds.cachePath)
	if err != nil || !strings.Contains(string(b), "DSA-1") {
		t.Fatalf("cache not written: %v", err)
	}
}

func TestVulnFeedsParseErrorReported(t *testing.T) {
	vfTestSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("not json")) }))
	t.Setenv("KAVACH_VULN_FEED", "kev")
	st := vmFeeds.Refresh(context.Background())
	if len(st.FeedErrors) == 0 || !strings.Contains(st.FeedErrors[0], "kev") {
		t.Fatalf("expected kev error, got %+v", st)
	}
}

func TestVulnFeedsDisabledByDefault(t *testing.T) {
	vfTestSetup(t, fakeFeeds())
	t.Setenv("KAVACH_VULN_FEED", "")
	_, st := vmFindings(vmPackages("h1"))
	if st["source"] != "embedded-sample" {
		t.Fatalf("%v", st)
	}
	mux := http.NewServeMux()
	registerVulnFeedRoutes(mux, "tok")
	req := httptest.NewRequest("POST", "/v1/vulns/feeds/refresh", nil)
	req.Header.Set("Authorization", "Bearer tok")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("code %d", w.Code)
	}
	req = httptest.NewRequest("POST", "/v1/vulns/feeds/refresh", nil)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("code %d", w.Code)
	}
}

func TestVulnCVEFileParseErrorNotSilent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(p, []byte("{nope"), 0o600)
	t.Setenv("KAVACH_CVE_FILE", p)
	_, status := vmFindings(nil)
	errs, _ := status["feed_errors"].([]string)
	if len(errs) == 0 || !strings.Contains(errs[len(errs)-1], "KAVACH_CVE_FILE") {
		t.Fatalf("%v", status)
	}
}

func TestVulnFeedsBlocksNonAllowlisted(t *testing.T) {
	vfInsecure = false
	f := &vulnFeeds{cache: vfNewCache()}
	if _, err := f.do(context.Background(), "GET", "http://127.0.0.1:1/x", nil, 100); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("err %v", err)
	}
	if _, err := f.do(context.Background(), "GET", "https://evil.example/x", nil, 100); err == nil {
		t.Fatal("expected block")
	}
}

func TestVulnFeedsSizeLimit(t *testing.T) {
	vfTestSetup(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 500)) }))
	if _, err := vmFeeds.do(context.Background(), "GET", vfKEVURL, nil, 100); err == nil {
		t.Fatal("expected size error")
	}
}

func TestVfTarget(t *testing.T) {
	row := func(purl, eco, name, ver string) map[string]any {
		return map[string]any{"component": name, "version": ver, "purl": purl, "ecosystem": eco}
	}
	for _, c := range []struct {
		row  map[string]any
		want vfPkg
		skip string
	}{
		{row("pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=amd64&upstream=openssl&distro=debian-12", "deb", "libssl3", "3.0.11-1~deb12u1"), vfPkg{"Debian:12", "openssl", "3.0.11-1~deb12u1"}, ""},
		{row("pkg:deb/debian/libgcc-s1@12.2.0-14?upstream=gcc-12%4012.2.0-14%2Bdeb12u1&distro=debian-12.4", "deb", "libgcc-s1", "12.2.0-14"), vfPkg{"Debian:12", "gcc-12", "12.2.0-14+deb12u1"}, ""},
		{row("pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?upstream=openssl&distro=ubuntu-22.04", "ubuntu", "libssl3", "3.0.2-0ubuntu1"), vfPkg{"Ubuntu:22.04:LTS", "openssl", "3.0.2-0ubuntu1"}, ""},
		{row("pkg:deb/ubuntu/bash@5.2?distro=ubuntu-23.10", "ubuntu", "bash", "5.2"), vfPkg{"Ubuntu:23.10", "bash", "5.2"}, ""},
		{row("pkg:apk/alpine/libssl3@3.1.4-r5?upstream=openssl&distro=alpine-3.19.1", "apk", "libssl3", "3.1.4-r5"), vfPkg{"Alpine:v3.19", "openssl", "3.1.4-r5"}, ""},
		{row("pkg:rpm/rocky/openssl-libs@3.0.7-27.el9?epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm&distro=rocky-9.3", "rpm", "openssl-libs", "3.0.7-27.el9"), vfPkg{"Rocky Linux:9", "openssl", "1:3.0.7-27.el9"}, ""},
		{row("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven", "org.apache.logging.log4j/log4j-core", "2.14.1"), vfPkg{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"}, ""},
		{map[string]any{"component": "libc6", "version": "2.36-9", "manager": "dpkg", "source_package": "glibc", "source_version": "2.36-9", "distro": "debian-12"}, vfPkg{"Debian:12", "glibc", "2.36-9"}, ""},
		{row("pkg:deb/debian/openssl@3.0.11", "deb", "openssl", "3.0.11"), vfPkg{}, vfSkipNoRelease},
		{row("pkg:rpm/redhat/openssl@3.0.7?distro=rhel-9.3", "rpm", "openssl", "3.0.7"), vfPkg{}, vfSkipUnsupported},
		{row("", "weird", "x", "1"), vfPkg{}, vfSkipUnsupported},
	} {
		got, skip := vfTarget(c.row)
		if got != c.want || skip != c.skip {
			t.Errorf("%v: got %v %q, want %v %q", c.row["purl"], got, skip, c.want, c.skip)
		}
	}
	if got := parseOSRelease("ID=ubuntu\nVERSION_ID=\"22.04\"\n"); got != "ubuntu-22.04" {
		t.Errorf("os-release: %q", got)
	}
}

// Distro records name the CVE in "upstream", carry only a CVSS vector, and may
// cover several CVEs and releases at once.
func TestVfDistroRecords(t *testing.T) {
	parse := func(j string) (string, vfRecord) {
		id, r, err := vfParseOSV([]byte(j))
		if err != nil {
			t.Fatal(err)
		}
		return id, r
	}
	oneID, one := parse(`{"id":"DEBIAN-CVE-2023-5363","upstream":["CVE-2023-5363"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
		"affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u2"}]}]},
		{"package":{"name":"openssl","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.12-1"}]}]}]}`)
	bundleID, bundle := parse(`{"id":"DSA-5532-1","upstream":["CVE-2023-5363","CVE-2099-0002","DEBIAN-CVE-2023-5363"],"affected":[]}`)
	p := vfPkg{"Debian:12", "openssl", "3.0.11-1~deb12u1"}
	fs := vfMergeFindings("h", map[string]any{"component": "libssl3", "version": p.ver}, p, []string{bundleID, oneID}, map[string]vfRecord{oneID: one, bundleID: bundle})
	if len(fs) != 2 {
		t.Fatalf("want one finding per CVE, got %+v", fs)
	}
	f := fs[0]
	if f.CVE != "CVE-2023-5363" || f.Package != "libssl3" || f.FixedIn != "3.0.11-1~deb12u2" || f.CVSS != 7.5 {
		t.Fatalf("finding %+v", f)
	}
	if fs[1].CVE != "CVE-2099-0002" || fs[1].CVSS != vfDefaultCVSS {
		t.Fatalf("bundle finding %+v", fs[1])
	}
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": 5.4,
	} {
		if got, ok := vfCVSS3(vec); !ok || got != want {
			t.Errorf("%s: %v %v, want %v", vec, got, ok, want)
		}
	}
}

func TestVulnFeedsFreshnessPagingAndSample(t *testing.T) {
	h := http.NewServeMux()
	h.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Queries []vfQuery }
		json.NewDecoder(r.Body).Decode(&q)
		res := []map[string]any{}
		for _, x := range q.Queries {
			switch {
			case x.PageToken == "p2":
				res = append(res, map[string]any{"vulns": []map[string]any{{"id": "B"}}})
			case x.Package.Name == "openssl":
				res = append(res, map[string]any{"vulns": []map[string]any{{"id": "A"}}, "next_page_token": "p2"})
			default:
				res = append(res, map[string]any{})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	h.HandleFunc("/v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"id":"` + r.PathValue("id") + `"}`))
	})
	vfTestSetup(t, h)
	Live.ReplaceHost("sbom", "h1", []map[string]any{
		{"component": "openssl", "version": "1.0", "host": "h1", "manager": "dpkg", "distro": "debian-12"},
		{"component": "curl", "version": "1.0", "host": "h1", "manager": "dpkg"},
	})
	t.Setenv("KAVACH_VULN_FEED", "osv")
	st := vmFeeds.Refresh(context.Background())
	if len(st.FeedErrors) != 0 || st.OSVVulns != 2 || st.Skipped[vfSkipNoRelease] < 1 {
		t.Fatalf("status %+v", st)
	}
	var osv *VulnFeedInfo
	for i := range st.Feeds {
		if st.Feeds[i].Name == "OSV" {
			osv = &st.Feeds[i]
		}
	}
	if osv == nil || osv.AsOf.IsZero() || osv.Stale {
		t.Fatalf("feeds %+v", st.Feeds)
	}
	f, src := vmFindings(vmPackages("h1"))
	if len(f) != 2 || src["advisory_source"] != "osv" {
		t.Fatalf("sample entries must not mix with OSV matches: %v %+v", src["advisory_source"], f)
	}
	for k, e := range vmFeeds.cache.OSV {
		e.Fetched = e.Fetched.Add(-72 * time.Hour)
		vmFeeds.cache.OSV[k] = e
	}
	for _, i := range vmFeeds.Status().Feeds {
		if i.Name == "OSV" && (!i.Stale || i.AgeHours < 71) {
			t.Fatalf("old data not flagged: %+v", i)
		}
	}
}
