// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && kavachbpf

package edr

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// KernelExitsAvailable is true in a build that can load the exit sensor.
const KernelExitsAvailable = true

const (
	exitProgram = "kavach_sched_process_exit"
	forkProgram = "kavach_sched_process_fork"
)

// StartKernelExits loads bpf/kavach_process.o from objDir, attaches its process-exit program and, with forks, its
// fork program (which agent sessions need to follow a process that forks and never runs another program) and calls sink for every record the kernel writes. It needs root or
// CAP_BPF and CAP_PERFMON and a kernel with BTF. The returned function detaches everything. The sensor only
// observes: it never signals, blocks or changes a process. An error means no kernel exits are reported and the
// caller keeps polling.
func StartKernelExits(ctx context.Context, objDir string, forks bool, sink func(KernelEvent), lost func(uint64)) (stop func(), err error) {
	if binary.NativeEndian.Uint32([]byte{1, 0, 0, 0}) != 1 {
		return nil, errors.New("the kernel sensor reads little-endian records; this host is big-endian")
	}
	if objDir == "" {
		objDir = os.Getenv("KAVACH_BPF_OBJ")
	}
	var path string
	for _, d := range []string{objDir, "bpf", "/usr/lib/kavach/bpf"} {
		if d == "" {
			continue
		}
		if p := filepath.Join(d, "kavach_process.o"); fileExists(p) {
			path = p
			break
		}
	}
	if path == "" {
		return nil, errors.New("kavach_process.o not found (build it with scripts/build-bpf.sh; searched KAVACH_BPF_OBJ, bpf/, /usr/lib/kavach/bpf)")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise the locked-memory limit: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if _, ok := spec.Programs[exitProgram]; !ok {
		return nil, fmt.Errorf("%s has no %s program", path, exitProgram)
	}
	for name := range spec.Programs {
		if name != exitProgram && !(forks && name == forkProgram) {
			delete(spec.Programs, name)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", path, err)
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[exitProgram]})
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("attach %s: %w", exitProgram, err)
	}
	var forkLink link.Link
	if forks {
		if p := coll.Programs[forkProgram]; p != nil {
			forkLink, err = link.AttachTracing(link.TracingOptions{Program: p})
		} else {
			err = fmt.Errorf("%s has no %s program", path, forkProgram)
		}
		if err != nil { // exits still work; sessions are followed by exec and poll alone
			log.Printf("agent: kernel fork sensor not started: %v", err)
			forkLink = nil
		}
	}
	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		if forkLink != nil {
			forkLink.Close()
		}
		l.Close()
		coll.Close()
		return nil, fmt.Errorf("open the events ring buffer: %w", err)
	}
	done := make(chan struct{})
	quit, lostDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(lostDone)
		watchLost(coll.Maps["lost_events"], quit, lost)
	}()
	go func() {
		defer close(done)
		for {
			rec, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				log.Printf("agent: kernel exit sensor read: %v", err)
				continue
			}
			ev, derr := DecodeKernelEvent(rec.RawSample)
			if derr != nil {
				continue
			}
			sink(ev)
		}
	}()
	var stopped bool
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		close(quit)
		<-lostDone
		rd.Close() // ends the reader goroutine
		<-done
		if forkLink != nil {
			forkLink.Close()
		}
		l.Close()
		coll.Close()
	}
	go func() { <-ctx.Done(); stop() }()
	return stop, nil
}
