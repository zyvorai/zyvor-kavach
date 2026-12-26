// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestXDRTimelineCommand(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.RequestURI())
		_, _ = w.Write([]byte(`{"total":3,"truncated":true,"timeline":[{"time":"2026-12-26T10:00:00Z","kind":"network","source":"netra","host":"web1","pid":7,"detail":"outbound tcp 10.0.0.2"}]}`))
	}))
	defer srv.Close()
	t.Setenv("KAVACH_URL", srv.URL)
	t.Setenv("KAVACH_TOKEN", "test-token-123456")

	if err := xdrCmd([]string{"timeline", "--host", "web1", "--kind=network", "--limit", "1"}); err != nil {
		t.Fatal(err)
	}
	if err := xdrCmd([]string{"edges", "--host", "web1"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"/v1/xdr/storyline?host=web1&kind=network&limit=1", "/v1/xdr/edges?host=web1"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("requests %v, want %v", got, want)
	}
	for _, bad := range [][]string{nil, {"nope"}, {"timeline", "--hots", "web1"}, {"timeline", "web1"}, {"edges", "--pid", "1"}} {
		if err := xdrCmd(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestXDRPrint(t *testing.T) {
	var out bytes.Buffer
	body := `{"total":5,"truncated":true,"timeline":[{"time":"2026-12-26T10:00:00Z","kind":"finding","severity":"high","host":"web1","detail":"r: a\u001b[31mred\nsecond"}]}`
	if err := xdrPrint(&out, []byte(body)); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.ContainsRune(s, 0x1b) || strings.Count(s, "\n") != 2 || !strings.Contains(s, "finding/high") || !strings.Contains(s, "newest 1 of 5") {
		t.Fatalf("output %q", s)
	}
}
