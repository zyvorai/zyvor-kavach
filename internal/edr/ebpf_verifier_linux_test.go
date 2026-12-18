// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && kavachbpf

package edr

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// Loads every kavach_*.o in KAVACH_BPF_TEST_OBJ into the running kernel, which makes the verifier check each
// program, and closes it again. Nothing is attached, so nothing is observed and nothing runs. Needs root.
func TestEveryBPFObjectPassesTheVerifier(t *testing.T) {
	dir := os.Getenv("KAVACH_BPF_TEST_OBJ")
	if dir == "" || os.Geteuid() != 0 {
		t.Skip("needs root and KAVACH_BPF_TEST_OBJ")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	objs, _ := filepath.Glob(filepath.Join(dir, "kavach_*.o"))
	if len(objs) != 5 {
		t.Fatalf("found %d objects in %s, want 5: %v", len(objs), dir, objs)
	}
	for _, path := range objs {
		name := filepath.Base(path)
		spec, err := ebpf.LoadCollectionSpec(path)
		if err != nil {
			t.Errorf("%s: read: %v", name, err)
			continue
		}
		coll, err := ebpf.NewCollection(spec)
		if err != nil {
			var ve *ebpf.VerifierError
			if errors.As(err, &ve) {
				t.Errorf("%s: verifier rejected it:\n%+v", name, ve)
			} else {
				t.Errorf("%s: load: %v", name, err)
			}
			continue
		}
		t.Logf("%s: verified %d program(s), %d map(s)", name, len(coll.Programs), len(coll.Maps))
		coll.Close()
	}
}
