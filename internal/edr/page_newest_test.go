// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"slices"
	"testing"
)

func TestNewestPage(t *testing.T) {
	in := []int{1, 2, 3, 4, 5}
	for _, c := range []struct {
		limit, offset int
		want          []int
	}{{0, 0, in}, {2, 0, []int{4, 5}}, {2, 2, []int{2, 3}}, {0, 4, []int{1}}, {3, 9, []int{}}} {
		if got := newestPage(slices.Clone(in), c.limit, c.offset); !slices.Equal(got, c.want) {
			t.Errorf("limit %d offset %d = %v, want %v", c.limit, c.offset, got, c.want)
		}
	}
}

func TestShortIDSeparatesFindingsOfOneHost(t *testing.T) {
	a, b := shortID("nldw4-4-16-36:1:r:1"), shortID("nldw4-4-16-36:2:r:2")
	if a == b {
		t.Fatalf("same short id %q", a)
	}
}
