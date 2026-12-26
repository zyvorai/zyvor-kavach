// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"compress/zlib"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The fixtures were written by GuestKit's own HTML and PDF exporters from made-up inspection data.
func TestGuestKitExports(t *testing.T) {
	for file, format := range map[string]string{"inspect.html": "html-export", "inspect.pdf": "pdf-export"} {
		body, err := os.ReadFile("testdata/guestkit/" + file)
		if err != nil {
			t.Fatal(err)
		}
		p, err := parseGuestKit(body, "")
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		a := p.asset
		if p.format != format || a.Host != "app01" || a.OSType != "linux" || a.Distribution != "ubuntu" || a.Version != "22.4" ||
			a.Arch != "x86_64" || a.PackageFormat != "deb" || len(p.issues) != 0 {
			t.Errorf("%s: %q %+v, %d issues", file, p.format, a, len(p.issues))
		}
		if !reflect.DeepEqual(a.Users, []string{"ubuntu", "deploy"}) ||
			!reflect.DeepEqual(a.Kernels, []string{"vmlinuz-5.15.0-91-generic", "vmlinuz-5.15.0-89-generic"}) {
			t.Errorf("%s: users %v kernels %v", file, a.Users, a.Kernels)
		}
		if format == "pdf-export" && a.Product != `Ubuntu 22.04 (Jammy) <LTS> \ "x"` {
			t.Errorf("product %q", a.Product)
		}
		if p, err := parseGuestKit(body, "vm-7"); err != nil || p.asset.Host != "vm-7" {
			t.Errorf("%s: ?host= gave %q, %v", file, p.asset.Host, err)
		}
	}
}

func TestGuestKitExportKeepsKnownInventory(t *testing.T) {
	reg := loadGKRegistry(t.TempDir() + "/gk.json")
	full := gkParsed{format: "inspect", asset: OfflineAsset{Host: "app01", PackageCount: 900, TotalUsers: 30, Services: []string{"sshd"}},
		issues: []gkIssue{gkNewIssue("ssh-root-login", "high", "x")}}
	if _, err := reg.put(full, time.Now()); err != nil {
		t.Fatal(err)
	}
	a, err := reg.put(gkParsed{format: "html-export", asset: OfflineAsset{Host: "app01", OSType: "linux", Users: []string{"ubuntu"}}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if a.PackageCount != 900 || a.TotalUsers != 30 || len(a.Services) != 1 || a.OSType != "linux" || a.Score != 20 {
		t.Fatalf("%+v", a)
	}
}

func TestGuestKitExportRefused(t *testing.T) {
	var bomb bytes.Buffer
	bomb.WriteString("%PDF-1.3\nstream\n")
	zw := zlib.NewWriter(&bomb)
	_, _ = zw.Write(make([]byte, gkMaxPDFText+1))
	_ = zw.Close()
	bomb.WriteString("\nendstream\n")
	for name, body := range map[string]string{
		"other html":  "<!DOCTYPE html><html><title>x</title></html>",
		"empty title": "<title>VM Inspection Report - a</title>",
		"other pdf":   "%PDF-1.7\nstream\nBT (Invoice) Tj ET\nendstream\n",
		"cut off":     "%PDF-1.3\nstream\n",
		"bomb":        bomb.String(),
	} {
		if _, err := parseGuestKit([]byte(body), "h"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if got := gkPDFString([]byte(`(a\(b\)\101)`)); got != "a(b)A" || !strings.EqualFold(gkPDFString([]byte("<4142>")), "ab") {
		t.Errorf("decoded %q", got)
	}
}
