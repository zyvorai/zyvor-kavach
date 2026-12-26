package edr

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
)

const (
	vmPageDefault = 100
	vmPageMax     = 1000
)

// registerVulnFindingRoutes adds the grouped, paged findings and the complete export.
//
//	GET /v1/vulns/findings?host=&view=all|actionable&limit=&offset=
//	GET /v1/vulns/findings/export?host=&format=json|csv   every matched row, ungrouped
func registerVulnFindingRoutes(mux *http.ServeMux, token string) {
	mux.HandleFunc("GET /v1/vulns/findings", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		q := r.URL.Query()
		view := q.Get("view")
		if view == "" {
			view = "all" // API clients see everything; the console asks for "actionable"
		}
		if view != "all" && view != "actionable" {
			http.Error(w, "view must be all or actionable", http.StatusBadRequest)
			return
		}
		num := func(name string, def, lo, hi int) (int, bool) {
			s := q.Get(name)
			if s == "" {
				return def, true
			}
			n, err := strconv.Atoi(s)
			if err != nil || n < lo || n > hi {
				http.Error(w, name+" must be "+strconv.Itoa(lo)+"-"+strconv.Itoa(hi), http.StatusBadRequest)
				return 0, false
			}
			return n, true
		}
		limit, ok := num("limit", vmPageDefault, 1, vmPageMax)
		if !ok {
			return
		}
		offset, ok := num("offset", 0, 0, 1<<30)
		if !ok {
			return
		}
		pkgs := vmPackages(q.Get("host"))
		raw, st := vmFindings(pkgs)
		groups := vmGroup(raw, pkgs)

		shown := []VMGroup{}
		actionable, kev, noFix, idle := 0, 0, 0, 0
		unknown := map[string]bool{}
		for _, g := range groups {
			if g.KnownExploited {
				kev++
			}
			if g.KernelStatus == vmKernelUnknown {
				unknown[g.Host] = true
			}
			switch {
			case g.actionable():
				actionable++
			case g.FixAvailable:
				idle++
			default:
				noFix++
			}
			if view == "all" || g.actionable() {
				shown = append(shown, g)
			}
		}
		total := len(shown)
		page := shown[min(offset, total):min(offset+limit, total)]
		resp := map[string]any{"advisory_source": st["advisory_source"], "source_status": st, "feed_errors": st["feed_errors"],
			"view": view, "count": total, "returned": len(page), "limit": limit, "offset": offset, "findings": page,
			"summary": map[string]any{
				"total": len(groups), "matched_rows": len(raw), "actionable": actionable, "known_exploited": kev,
				"filtered_out": len(groups) - actionable, "filtered_no_fix": noFix, "filtered_kernel_not_running": idle,
				"hosts_running_kernel_unknown": len(unknown),
			}}
		if offset+len(page) < total {
			resp["next_offset"] = offset + len(page)
		}
		writeJSON(w, resp)
	})

	mux.HandleFunc("GET /v1/vulns/findings/export", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		format := r.URL.Query().Get("format")
		if format != "" && format != "json" && format != "csv" {
			http.Error(w, "format must be json or csv", http.StatusBadRequest)
			return
		}
		raw, st := vmFindings(vmPackages(r.URL.Query().Get("host")))
		if raw == nil {
			raw = []VMFinding{}
		}
		if format != "csv" {
			w.Header().Set("Content-Disposition", `attachment; filename="kavach-vulnerabilities.json"`)
			writeJSON(w, map[string]any{"advisory_source": st["advisory_source"], "count": len(raw), "findings": raw})
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="kavach-vulnerabilities.csv"`)
		c := csv.NewWriter(w)
		_ = c.Write([]string{"host", "package", "version", "cve", "cvss", "fixed_in", "known_exploited", "kev_date_added", "source", "summary", "remediation_guidance"})
		for _, f := range raw {
			row := []string{f.Host, f.Package, f.Version, f.CVE, strconv.FormatFloat(f.CVSS, 'f', -1, 64), f.FixedIn,
				strconv.FormatBool(f.KnownExploited), f.KEVDateAdded, f.Source, strings.ToValidUTF8(f.Summary, ""), f.Guidance}
			for i := range row {
				row[i] = csvSafe(row[i])
			}
			_ = c.Write(row)
		}
		c.Flush()
	})
}
