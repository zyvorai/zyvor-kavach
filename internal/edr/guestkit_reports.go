// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// GuestKit's HTML and PDF exports (`guestkit inspect IMAGE --export html|pdf`). Both are summaries of an inspection:
// host name, OS, kernels and regular users. They carry no SSH, service or scheduled task data, so they describe an
// offline VM asset and never add findings. Both readers accept only GuestKit's own fixed layout.

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"errors"
	"html"
	"io"
	"regexp"
	"strings"
)

const gkMaxPDFText = 4 << 20 // cap on inflated page content

var (
	errGKHTML = errors.New("not a GuestKit HTML report")
	errGKPDF  = errors.New("not a GuestKit PDF report")

	gkHTMLRow  = regexp.MustCompile(`(?s)<tr>\s*((?:<td[^>]*>.*?</td>\s*)+)</tr>`)
	gkHTMLCell = regexp.MustCompile(`(?s)<td[^>]*>(.*?)</td>`)
	gkPDFText  = regexp.MustCompile(`(?s)(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f]*>)\s*Tj`)
	gkPDFDate  = regexp.MustCompile(` - \d{4}-\d{2}-\d{2}$`)
	gkPDFUser  = regexp.MustCompile(`^(\S+) \(UID: [^)]*\) - `)
	gkPDFKern  = regexp.MustCompile(`^(.+) - \S+ package \([^)]*\)$`)
)

// gkHTMLRows returns the cells of every data row in the section with this id.
func gkHTMLRows(doc, id string) [][]string {
	_, rest, ok := strings.Cut(doc, `<section id="`+id+`"`)
	if !ok {
		return nil
	}
	sec, _, ok := strings.Cut(rest, "</section>")
	if !ok {
		return nil
	}
	var out [][]string
	for _, row := range gkHTMLRow.FindAllStringSubmatch(sec, -1) {
		var cells []string
		for _, c := range gkHTMLCell.FindAllStringSubmatch(row[1], -1) {
			v := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(c[1]), "<code>"), "</code>")
			cells = append(cells, html.UnescapeString(v))
		}
		out = append(out, cells)
	}
	return out
}

func parseGuestKitHTML(body []byte) (OfflineAsset, error) {
	var a OfflineAsset
	doc := string(body)
	if !strings.Contains(doc, "<title>VM Inspection Report - ") {
		return a, errGKHTML
	}
	system := map[string]string{}
	for _, c := range gkHTMLRows(doc, "system") {
		if len(c) == 2 {
			system[c[0]] = gkKnown(c[1])
		}
	}
	if len(system) == 0 {
		return a, errGKHTML
	}
	gkSetSystem(&a, system)
	for _, c := range gkHTMLRows(doc, "users") {
		if len(c) == 4 {
			a.Users = append(a.Users, c[0])
		}
	}
	// The package table of an inspection export lists kernels, with "<format> package" as the version.
	for _, c := range gkHTMLRows(doc, "packages") {
		if len(c) == 3 && strings.HasSuffix(c[1], " package") {
			a.Kernels = append(a.Kernels, c[0])
		}
	}
	return a, nil
}

// gkPDFLines returns the strings the PDF draws, in order.
func gkPDFLines(body []byte) ([]string, error) {
	var lines []string
	left := int64(gkMaxPDFText)
	for rest := body; ; {
		i := bytes.Index(rest, []byte("stream"))
		if i < 0 {
			return lines, nil
		}
		rest = bytes.TrimLeft(rest[i+len("stream"):], "\r\n")
		end := bytes.Index(rest, []byte("endstream"))
		if end < 0 {
			return lines, nil
		}
		data := rest[:end]
		rest = rest[end+len("endstream"):]
		if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
			plain, err := io.ReadAll(io.LimitReader(zr, left+1))
			if int64(len(plain)) > left {
				return nil, errors.New("PDF text is too large")
			}
			if err != nil {
				continue
			}
			data = plain
		}
		left -= int64(len(data))
		if left < 0 {
			return nil, errors.New("PDF text is too large")
		}
		for _, m := range gkPDFText.FindAllSubmatch(data, -1) {
			lines = append(lines, gkPDFString(m[1]))
		}
	}
}

// gkPDFString decodes a literal "(...)" or hex "<...>" string in WinAnsi encoding, read as Latin-1.
func gkPDFString(s []byte) string {
	in := s[1 : len(s)-1]
	var raw []byte
	if s[0] == '<' {
		if len(in)%2 == 1 {
			in = append(append([]byte{}, in...), '0')
		}
		raw, _ = hex.DecodeString(string(in))
	} else {
		for i := 0; i < len(in); i++ {
			c := in[i]
			if c == '\\' && i+1 < len(in) {
				i++
				switch c = in[i]; c {
				case 'n':
					c = '\n'
				case 'r':
					c = '\r'
				case 't':
					c = '\t'
				default:
					if c >= '0' && c <= '7' {
						v := int(c - '0')
						for n := 0; n < 2 && i+1 < len(in) && in[i+1] >= '0' && in[i+1] <= '7'; n++ {
							i++
							v = v*8 + int(in[i]-'0')
						}
						c = byte(v)
					}
				}
			}
			raw = append(raw, c)
		}
	}
	r := make([]rune, len(raw))
	for i, c := range raw {
		r[i] = rune(c)
	}
	return string(r)
}

func parseGuestKitPDF(body []byte) (OfflineAsset, error) {
	var a OfflineAsset
	lines, err := gkPDFLines(body)
	if err != nil {
		return a, err
	}
	if len(lines) < 3 || lines[0] != "VM Inspection Report" || !gkPDFDate.MatchString(lines[1]) {
		return a, errGKPDF
	}
	system := map[string]string{"Hostname": gkKnown(gkPDFDate.ReplaceAllString(lines[1], ""))}
	section := ""
	for _, l := range lines[2:] {
		switch l {
		case "System Information", "Filesystems", "Installed Packages", "User Accounts", "Network Interfaces":
			section = l
			continue
		}
		switch section {
		case "System Information":
			if k, v, ok := strings.Cut(l, ": "); ok {
				system[k] = gkKnown(v)
			}
		case "Installed Packages":
			if m := gkPDFKern.FindStringSubmatch(l); m != nil {
				a.Kernels = append(a.Kernels, m[1])
			}
		case "User Accounts":
			if m := gkPDFUser.FindStringSubmatch(l); m != nil {
				a.Users = append(a.Users, m[1])
			}
		}
	}
	gkSetSystem(&a, system)
	return a, nil
}

// gkKnown drops the placeholder GuestKit writes for a value it did not find.
func gkKnown(s string) string {
	if s == "Unknown" {
		return ""
	}
	return s
}

func gkSetSystem(a *OfflineAsset, s map[string]string) {
	a.Host, a.OSType, a.Distribution = s["Hostname"], apClip(s["OS Type"], 64), apClip(s["Distribution"], 64)
	a.Version, a.Arch = apClip(s["Version"], 32), apClip(s["Architecture"], 32)
	a.Product, a.PackageFormat = apClip(s["Product"], 200), apClip(s["Package Format"], 16)
}

// gkOverlay adds what a summary report says to what is already known, without erasing anything.
func gkOverlay(old, n OfflineAsset) OfflineAsset {
	for _, f := range []struct {
		dst *string
		src string
	}{{&old.OSType, n.OSType}, {&old.Distribution, n.Distribution}, {&old.Version, n.Version}, {&old.Arch, n.Arch},
		{&old.Product, n.Product}, {&old.PackageFormat, n.PackageFormat}} {
		if f.src != "" {
			*f.dst = f.src
		}
	}
	if len(n.Kernels) > 0 {
		old.Kernels = n.Kernels
	}
	if len(n.Users) > 0 {
		old.Users = n.Users
	}
	old.Host, old.TotalUsers = n.Host, max(old.TotalUsers, len(old.Users))
	return old
}
