// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// An SBOM posted to the exposure API is what the Vulnerabilities page shows too.
func TestPostedSBOMReachesTheVulnerabilityPages(t *testing.T) {
	store, err := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 50)
	if err != nil {
		t.Fatal(err)
	}
	old := expInventoryHook.Load()
	t.Cleanup(func() { expInventoryHook.Store(old) })
	mux := http.NewServeMux()
	RegisterVulnMgmt(mux, "tok-12345678")
	RegisterExposure(mux, "tok-12345678", store)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	const sbom = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	 {"type":"library","group":"org.apache.logging.log4j","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
	 {"type":"library","name":"openssl","version":"1.1.1k","purl":"pkg:deb/debian/openssl@1.1.1k"},
	 {"type":"library","name":"curl","version":"1.0.0","purl":"pkg:npm/curl@1.0.0"}]}`
	if r, b := send(t, "POST", srv.URL+"/v1/exposure/sboms/sbom-only-host", "tok-12345678", sbom); r.StatusCode != 200 {
		t.Fatalf("posting: %d %s", r.StatusCode, b)
	}
	get := func(path string) string {
		r, b := send(t, "GET", srv.URL+path, "tok-12345678", "")
		if r.StatusCode != 200 {
			t.Fatalf("%s: %d %s", path, r.StatusCode, b)
		}
		return b
	}
	if b := get("/v1/vulns/software?host=sbom-only-host"); !strings.Contains(b, `"count":3`) {
		t.Fatalf("software: %s", b)
	}
	finds := get("/v1/vulns/findings?host=sbom-only-host")
	for _, want := range []string{"CVE-2021-44228", "CVE-2022-0778"} { // by purl, and by name for an OS package
		if !strings.Contains(finds, want) {
			t.Errorf("findings lack %s: %s", want, finds)
		}
	}
	if strings.Contains(finds, "CVE-2023-38545") {
		t.Errorf("an npm package named curl matched the curl library: %s", finds)
	}
	for _, path := range []string{"/v1/vulns/exposure", "/v1/vulns/top", "/v1/sbom/sbom-only-host"} {
		if b := get(path); !strings.Contains(b, "log4j") && !strings.Contains(b, "sbom-only-host") {
			t.Errorf("%s does not know the host: %s", path, b)
		}
	}
	if r, _ := send(t, "DELETE", srv.URL+"/v1/exposure/sboms/sbom-only-host", "tok-12345678", ""); r.StatusCode != 200 {
		t.Fatal("delete")
	}
	if b := get("/v1/vulns/software?host=sbom-only-host"); !strings.Contains(b, `"count":0`) {
		t.Fatalf("still listed after deletion: %s", b)
	}
}
