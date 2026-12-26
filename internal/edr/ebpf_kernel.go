// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Kernel sensors for the programs beyond process exits: bpf/kavach_exec.bpf.c, kavach_file.bpf.c, kavach_priv.bpf.c
// and kavach_net.bpf.c. This file is the part that needs no kernel: which program belongs to which sensor, how a
// hook section is read, the every-CPU rule for syscall tracepoints, option validation and the per-type counters.
// Loading and attaching is ebpf_kernel_load_linux.go, behind the kavachbpf build tag. All of it only observes.

// Event types in bpf/kavach_common.h (KAVACH_EVT_*). Exit (3) is in ebpf_exit.go.
const (
	kernelEvtExec   = 1
	kernelEvtFork   = 2
	kernelEvtFile   = 4
	kernelEvtPriv   = 5
	kernelEvtNet    = 6
	kernelEvtMemfd  = 7
	kernelEvtPtrace = 8
	kernelEvtModule = 9
	kernelEvtBPF    = 10
)

var kernelEventNames = map[uint32]string{
	kernelEvtExec: "exec", kernelEvtFork: "fork", kernelEvtExit: "exit", kernelEvtFile: "file", kernelEvtPriv: "priv",
	kernelEvtNet: "net", kernelEvtMemfd: "memfd", kernelEvtPtrace: "ptrace", kernelEvtModule: "module", kernelEvtBPF: "bpf",
}

// KernelEventName names a KAVACH_EVT_* value ("exec", "file", ...), or "type<N>" for one this build does not know.
func KernelEventName(t uint32) string {
	if n, ok := kernelEventNames[t]; ok {
		return n
	}
	return "type" + strconv.FormatUint(uint64(t), 10)
}

// KernelSensorSpec is one opt-in sensor: an object file and the programs in it. Every program in the object is
// attached, and each program is one hook (its section name).
type KernelSensorSpec struct {
	Name   string
	Object string
	// Hooks maps each program's name in the object to its section, the hook it attaches to.
	Hooks map[string]string
	// Types are the event types the object's programs write.
	Types []uint32
}

// KernelSensors is the catalogue, in the order sensors are started. The hooks are checked against the .bpf.c
// sources by a test.
var KernelSensors = []KernelSensorSpec{
	{Name: "exec", Object: "kavach_exec.o", Types: []uint32{kernelEvtExec},
		Hooks: map[string]string{"kavach_sched_process_exec": "tp_btf/sched_process_exec"}},
	{Name: "file", Object: "kavach_file.o", Types: []uint32{kernelEvtFile},
		Hooks: map[string]string{"kavach_openat": "tracepoint/syscalls/sys_enter_openat"}},
	{Name: "priv", Object: "kavach_priv.o", Types: []uint32{kernelEvtPriv, kernelEvtMemfd, kernelEvtPtrace, kernelEvtModule, kernelEvtBPF},
		Hooks: map[string]string{
			"kavach_setuid":      "tracepoint/syscalls/sys_enter_setuid",
			"kavach_memfd":       "tracepoint/syscalls/sys_enter_memfd_create",
			"kavach_ptrace":      "tracepoint/syscalls/sys_enter_ptrace",
			"kavach_init_module": "tracepoint/syscalls/sys_enter_init_module",
			"kavach_bpf_syscall": "tracepoint/syscalls/sys_enter_bpf",
		}},
	{Name: "net", Object: "kavach_net.o", Types: []uint32{kernelEvtNet},
		Hooks: map[string]string{"kavach_connect": "tracepoint/syscalls/sys_enter_connect"}},
}

// KernelSensorByName finds a sensor in the catalogue.
func KernelSensorByName(name string) (KernelSensorSpec, bool) {
	for _, s := range KernelSensors {
		if s.Name == name {
			return s, true
		}
	}
	return KernelSensorSpec{}, false
}

// ParseKernelSensors reads the -ebpf-sensors value: a comma-separated list of sensor names, or "all". Empty means
// none. The result is in catalogue order without duplicates. An unknown name is an error, so a typo does not
// silently leave a sensor off.
func ParseKernelSensors(v string) ([]string, error) {
	want := map[string]bool{}
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "all" {
			for _, s := range KernelSensors {
				want[s.Name] = true
			}
			continue
		}
		if _, ok := KernelSensorByName(p); !ok {
			names := make([]string, 0, len(KernelSensors))
			for _, s := range KernelSensors {
				names = append(names, s.Name)
			}
			return nil, fmt.Errorf("unknown kernel sensor %q (have %s, or all)", p, strings.Join(names, ", "))
		}
		want[p] = true
	}
	var out []string
	for _, s := range KernelSensors {
		if want[s.Name] {
			out = append(out, s.Name)
		}
	}
	return out, nil
}

// hookSection is a program's SEC() name taken apart.
type hookSection struct {
	Kind  string // "tp_btf" or "tracepoint"
	Group string // tracepoint only: "syscalls"
	Name  string
}

// parseHookSection reads "tp_btf/<name>" and "tracepoint/<group>/<name>"; anything else is an error, so a program
// added to an object with a hook this loader cannot attach is refused and never silently skipped.
func parseHookSection(sec string) (hookSection, error) {
	parts := strings.Split(sec, "/")
	switch {
	case len(parts) == 2 && parts[0] == "tp_btf" && parts[1] != "":
		return hookSection{Kind: "tp_btf", Name: parts[1]}, nil
	case len(parts) == 3 && parts[0] == "tracepoint" && parts[1] != "" && parts[2] != "":
		return hookSection{Kind: "tracepoint", Group: parts[1], Name: parts[2]}, nil
	}
	return hookSection{}, fmt.Errorf("unsupported program section %q (supported: tp_btf/<name>, tracepoint/<group>/<name>)", sec)
}

// A syscalls:sys_enter_* tracepoint runs its programs only on CPUs that have a perf event open for it, and the
// library's tracepoint link opens one, on CPU 0. Spread over every online CPU by the loader (see
// ebpf_kernel_load_linux.go). Other tracepoints are not limited this way. Found in Shukra (internal/bpfgen,
// "run the syscall tracepoint hooks on every CPU, not only CPU 0").
func needsEveryCPU(h hookSection) bool { return h.Kind == "tracepoint" && h.Group == "syscalls" }

// parseCPUList reads a kernel CPU list such as "0-3,5,8-9" (the format of /sys/devices/system/cpu/online) into the
// CPU numbers it names, ascending. An empty list is an error: a machine always has a CPU.
func parseCPUList(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty cpu list")
	}
	var out []int
	last := -1
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil || a < 0 {
			return nil, fmt.Errorf("bad cpu list %q", s)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil || b < a {
				return nil, fmt.Errorf("bad cpu list %q", s)
			}
		}
		if a <= last || b-a > 4095 {
			return nil, fmt.Errorf("bad cpu list %q", s)
		}
		for c := a; c <= b; c++ {
			out = append(out, c)
		}
		last = b
	}
	return out, nil
}

// KernelSensorStatus is how one sensor started.
type KernelSensorStatus struct {
	Sensor   string
	Object   string
	Attached []string          // program names attached
	Failed   map[string]string // program name -> why it did not attach
	Err      error             // the sensor as a whole did not start
}

// KernelEventCounter counts the events each sensor delivers, by type. It is safe for concurrent use. The agent
// uses it to show that a sensor is alive; no event content is kept.
type KernelEventCounter struct {
	mu sync.Mutex
	n  map[string]*atomic.Uint64
}

// Add counts one event of a type.
func (c *KernelEventCounter) Add(t uint32) {
	name := KernelEventName(t)
	c.mu.Lock()
	if c.n == nil {
		c.n = map[string]*atomic.Uint64{}
	}
	p := c.n[name]
	if p == nil {
		p = new(atomic.Uint64)
		c.n[name] = p
	}
	c.mu.Unlock()
	p.Add(1)
}

// Snapshot returns the counts by type name.
func (c *KernelEventCounter) Snapshot() map[string]uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]uint64, len(c.n))
	for k, v := range c.n {
		out[k] = v.Load()
	}
	return out
}

// diffCPUs says which CPUs need a perf event opened and which held events belong to CPUs that are no longer online.
// CPU 0 is never opened: the tracepoint link has it.
func diffCPUs(held map[int]int, online []int) (open, gone []int) {
	on := map[int]bool{}
	for _, c := range online {
		on[c] = true
		if _, ok := held[c]; !ok && c != 0 {
			open = append(open, c)
		}
	}
	for c := range held {
		if !on[c] {
			gone = append(gone, c)
		}
	}
	sort.Ints(gone)
	return open, gone
}
