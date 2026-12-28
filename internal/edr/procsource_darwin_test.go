// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/binary"
	"slices"
	"testing"
)

// Only the counted arguments are taken from a procargs2 answer; the environment behind them is not.
func TestParseProcArgsLeavesTheEnvironment(t *testing.T) {
	b := binary.NativeEndian.AppendUint32(nil, 3)
	b = append(b, "/bin/tool\x00\x00\x00\x00tool\x00\x00-v\x00SECRET_TOKEN=abc\x00"...)
	exe, args, ok := parseProcArgs(b)
	if !ok || exe != "/bin/tool" || !slices.Equal(args, []string{"tool", "", "-v"}) {
		t.Fatalf("got %q %q %v", exe, args, ok)
	}
	for _, bad := range [][]byte{nil, {1, 0}, binary.NativeEndian.AppendUint32(nil, 1), append(binary.NativeEndian.AppendUint32(nil, 1<<31), "/x\x00"...)} {
		if _, _, ok := parseProcArgs(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}
