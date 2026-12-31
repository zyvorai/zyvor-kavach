// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"net/http"
	"strconv"
)

// newestParams reads ?limit= and ?offset=. A limit of 0 means none was asked for.
func newestParams(w http.ResponseWriter, r *http.Request) (limit, offset int, ok bool) {
	for _, p := range []struct {
		name string
		to   *int
		min  int
	}{{"limit", &limit, 1}, {"offset", &offset, 0}} {
		v := r.URL.Query().Get(p.name)
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < p.min {
			http.Error(w, p.name+" must be a number of at least "+strconv.Itoa(p.min), http.StatusBadRequest)
			return 0, 0, false
		}
		*p.to = n
	}
	return limit, offset, true
}

// newestPage cuts a list held oldest first: the newest offset are skipped, then the newest limit kept.
func newestPage[T any](in []T, limit, offset int) []T {
	in = in[:len(in)-min(offset, len(in))]
	if limit > 0 && limit < len(in) {
		in = in[len(in)-limit:]
	}
	return in
}
