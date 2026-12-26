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
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// KernelSensorsAvailable is true in a build that can load the exec, file, priv and net sensors.
const KernelSensorsAvailable = true

// StartKernelSensors loads each named sensor's object (see KernelSensors) from objDir (or KAVACH_BPF_OBJ, bpf/,
// /usr/lib/kavach/bpf), attaches every program in it and calls sink(sensor, event) for each record the kernel
// writes. A sensor that cannot start (object missing, verifier or attach error on all its programs) is reported in
// the statuses and does not stop the others; the error is non-nil only when no sensor started. A program of a
// sensor that fails to attach while its siblings attach is reported in Failed and the sensor keeps running with the
// rest. The returned function detaches everything and is safe to call twice.
//
// Needs root or CAP_BPF and CAP_PERFMON (CAP_SYS_ADMIN on older kernels) and kernel BTF. The programs only observe:
// they read arguments and write a record into a ring buffer; nothing signals, blocks, denies or modifies.
//
// lost, if not nil, is called with the number of records a sensor's programs could not put into the ring buffer
// since the last call (read from the object's lost_events map every few seconds and once more on stop).
func StartKernelSensors(ctx context.Context, objDir string, names []string, sink func(sensor string, ev KernelEvent), lost func(sensor string, n uint64)) (stop func(), statuses []KernelSensorStatus, err error) {
	if binary.NativeEndian.Uint32([]byte{1, 0, 0, 0}) != 1 {
		return nil, nil, errors.New("the kernel sensors read little-endian records; this host is big-endian")
	}
	if len(names) == 0 {
		return nil, nil, errors.New("no kernel sensors named")
	}
	for _, n := range names {
		if _, ok := KernelSensorByName(n); !ok {
			return nil, nil, fmt.Errorf("unknown kernel sensor %q", n)
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, nil, fmt.Errorf("raise the locked-memory limit: %w", err)
	}
	if objDir == "" {
		objDir = os.Getenv("KAVACH_BPF_OBJ")
	}
	var running []*runningSensor
	started := 0
	for _, n := range names {
		spec, _ := KernelSensorByName(n)
		rs, st := startSensor(spec, objDir, sink, lost)
		statuses = append(statuses, st)
		if rs != nil {
			running = append(running, rs)
			started++
		}
	}
	if started == 0 {
		var why []string
		for _, st := range statuses {
			why = append(why, fmt.Sprintf("%s: %v", st.Sensor, st.Err))
		}
		return nil, statuses, errors.New("no kernel sensor started: " + strings.Join(why, "; "))
	}
	var once sync.Once
	stop = func() {
		once.Do(func() {
			for _, rs := range running {
				rs.close()
			}
		})
	}
	go func() { <-ctx.Done(); stop() }()
	return stop, statuses, nil
}

type runningSensor struct {
	coll  *ebpf.Collection
	links []link.Link
	rd    *ringbuf.Reader
	done  chan struct{}
	quit  chan struct{}
	lost  chan struct{}
}

func (r *runningSensor) close() {
	close(r.quit)
	<-r.lost     // the last read of lost_events happens before the maps close
	r.rd.Close() // ends the reader goroutine
	<-r.done
	for _, l := range r.links {
		l.Close()
	}
	r.coll.Close()
}

func startSensor(spec KernelSensorSpec, objDir string, sink func(string, KernelEvent), lost func(string, uint64)) (*runningSensor, KernelSensorStatus) {
	st := KernelSensorStatus{Sensor: spec.Name, Object: spec.Object, Failed: map[string]string{}}
	var path string
	for _, d := range []string{objDir, "bpf", "/usr/lib/kavach/bpf"} {
		if d == "" {
			continue
		}
		if p := filepath.Join(d, spec.Object); fileExists(p) {
			path = p
			break
		}
	}
	if path == "" {
		st.Err = fmt.Errorf("%s not found (build it with scripts/build-bpf.sh; searched KAVACH_BPF_OBJ, bpf/, /usr/lib/kavach/bpf)", spec.Object)
		return nil, st
	}
	cs, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		st.Err = fmt.Errorf("read %s: %w", path, err)
		return nil, st
	}
	// Refuse an object whose programs are not the ones this loader knows: an unknown program would be loaded and
	// attached without anyone having reviewed what it does.
	for name, ps := range cs.Programs {
		want, ok := spec.Hooks[name]
		if !ok || want != ps.SectionName {
			st.Err = fmt.Errorf("%s: program %q in section %q is not one the %s sensor expects", path, name, ps.SectionName, spec.Name)
			return nil, st
		}
	}
	if len(cs.Programs) == 0 || cs.Maps["events"] == nil {
		st.Err = fmt.Errorf("%s has no programs or no events ring buffer", path)
		return nil, st
	}
	coll, err := ebpf.NewCollection(cs)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			st.Err = fmt.Errorf("verifier rejected %s: %w", path, err)
		} else {
			st.Err = fmt.Errorf("load %s: %w", path, err)
		}
		return nil, st
	}
	var links []link.Link
	names := make([]string, 0, len(cs.Programs))
	for n := range cs.Programs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		l, err := attachHook(cs.Programs[n].SectionName, coll.Programs[n])
		if err != nil {
			st.Failed[n] = err.Error()
			continue
		}
		links = append(links, l)
		st.Attached = append(st.Attached, n)
	}
	if len(links) == 0 {
		coll.Close()
		st.Err = fmt.Errorf("no program of %s attached: %v", spec.Object, st.Failed)
		return nil, st
	}
	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		for _, l := range links {
			l.Close()
		}
		coll.Close()
		st.Err = fmt.Errorf("open the events ring buffer: %w", err)
		return nil, st
	}
	rs := &runningSensor{coll: coll, links: links, rd: rd, done: make(chan struct{}), quit: make(chan struct{}), lost: make(chan struct{})}
	go func() {
		defer close(rs.lost)
		var report func(uint64)
		if lost != nil {
			report = func(n uint64) { lost(spec.Name, n) }
		}
		watchLost(coll.Maps["lost_events"], rs.quit, report)
	}()
	go func() {
		defer close(rs.done)
		for {
			rec, err := rd.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				log.Printf("agent: kernel %s sensor read: %v", spec.Name, err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			ev, derr := DecodeKernelEvent(rec.RawSample)
			if derr != nil {
				continue
			}
			sink(spec.Name, ev)
		}
	}()
	return rs, st
}

func attachHook(section string, prog *ebpf.Program) (link.Link, error) {
	h, err := parseHookSection(section)
	if err != nil {
		return nil, err
	}
	switch h.Kind {
	case "tp_btf":
		l, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			return nil, fmt.Errorf("attach %s: %w", section, err)
		}
		return l, nil
	default: // "tracepoint"
		l, err := link.Tracepoint(h.Group, h.Name, prog, nil)
		if err != nil {
			return nil, fmt.Errorf("attach %s: %w", section, err)
		}
		if needsEveryCPU(h) {
			w, err := spreadOverCPUs(l, h.Group, h.Name)
			if err != nil {
				l.Close()
				return nil, fmt.Errorf("every-CPU events for %s: %w", section, err)
			}
			return w, nil
		}
		return l, nil
	}
}

// perCPULink is a tracepoint link together with the perf events that make it run on every CPU. It watches the online
// CPU list and opens an event on a CPU that comes online (or comes back) after the start, and drops the event of one
// that went away. Closing it closes all of them.
type perCPULink struct {
	link.Link
	group, name string
	id          uint64

	mu   sync.Mutex
	fds  map[int]int // cpu -> perf event
	quit chan struct{}
	done chan struct{}
}

// cpuRecheck is how often the online CPU list is read again.
const cpuRecheck = 10 * time.Second

func (l *perCPULink) Close() error {
	l.mu.Lock()
	select {
	case <-l.quit:
		l.mu.Unlock()
		return nil
	default:
		close(l.quit)
	}
	l.mu.Unlock()
	<-l.done
	var errs []error
	for _, fd := range l.fds {
		if err := unix.Close(fd); err != nil {
			errs = append(errs, err)
		}
	}
	l.fds = nil
	errs = append(errs, l.Link.Close())
	return errors.Join(errs...)
}

// reconcile brings the perf events in line with the online CPUs. CPU 0 is the link's own.
func (l *perCPULink) reconcile(online []int) error {
	open, gone := diffCPUs(l.fds, online)
	for _, cpu := range gone {
		unix.Close(l.fds[cpu])
		delete(l.fds, cpu)
	}
	for _, cpu := range open {
		attr := unix.PerfEventAttr{Type: unix.PERF_TYPE_TRACEPOINT, Config: l.id, Sample: 1, Sample_type: unix.PERF_SAMPLE_RAW, Wakeup: 1}
		attr.Size = uint32(unsafe.Sizeof(attr))
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			if errors.Is(err, syscall.ENODEV) { // went offline since the list was read
				continue
			}
			return fmt.Errorf("cpu %d: perf_event_open: %w", cpu, err)
		}
		l.fds[cpu] = fd
	}
	return nil
}

func onlineCPUs() []int {
	if b, err := os.ReadFile("/sys/devices/system/cpu/online"); err == nil {
		if cpus, err := parseCPUList(string(b)); err == nil {
			return cpus
		}
	}
	cpus := make([]int, runtime.NumCPU())
	for i := range cpus {
		cpus[i] = i
	}
	return cpus
}

func tracepointID(group, name string) (uint64, error) {
	var last error
	for _, root := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		b, err := os.ReadFile(root + "/events/" + group + "/" + name + "/id")
		if err != nil {
			last = err
			continue
		}
		return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	return 0, last
}

// spreadOverCPUs opens a perf event for the tracepoint on every online CPU but 0 (which l already has). The
// programs on a tracepoint are shared by all its events, so no program is attached to these: they only make the
// tracepoint fire on their CPU. On error nothing is left open and l is untouched for the caller to close.
func spreadOverCPUs(l link.Link, group, name string) (link.Link, error) {
	id, err := tracepointID(group, name)
	if err != nil {
		return l, fmt.Errorf("tracepoint id: %w", err)
	}
	w := &perCPULink{Link: l, group: group, name: name, id: id, fds: map[int]int{}, quit: make(chan struct{}), done: make(chan struct{})}
	if err := w.reconcile(onlineCPUs()); err != nil {
		for _, fd := range w.fds {
			unix.Close(fd)
		}
		return l, err
	}
	go func() {
		defer close(w.done)
		t := time.NewTicker(cpuRecheck)
		defer t.Stop()
		var last string
		for {
			select {
			case <-w.quit:
				return
			case <-t.C:
				msg := ""
				if err := w.reconcile(onlineCPUs()); err != nil {
					msg = err.Error()
				}
				if msg != "" && msg != last {
					log.Printf("agent: %s/%s not observed on every CPU: %s", w.group, w.name, msg)
				}
				last = msg
			}
		}
	}()
	return w, nil
}

// watchLost reports increases of a per-CPU lost-record counter until quit closes, with one last read then.
func watchLost(m *ebpf.Map, quit <-chan struct{}, report func(uint64)) {
	if m == nil || report == nil {
		<-quit
		return
	}
	var last uint64
	read := func() {
		var per []uint64
		if err := m.Lookup(uint32(0), &per); err != nil {
			return
		}
		var sum uint64
		for _, v := range per {
			sum += v
		}
		if sum > last {
			report(sum - last)
			last = sum
		}
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-quit:
			read()
			return
		case <-t.C:
			read()
		}
	}
}
