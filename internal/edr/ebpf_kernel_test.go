// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/binary"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestParseKernelSensors(t *testing.T) {
	good := map[string][]string{
		"":              nil,
		" , ":           nil,
		"net":           {"net"},
		"net,exec":      {"exec", "net"}, // catalogue order
		"file, file":    {"file"},
		"all":           {"exec", "file", "priv", "net"},
		"priv,all,exec": {"exec", "file", "priv", "net"},
	}
	for in, want := range good {
		got, err := ParseKernelSensors(in)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v, %v want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"exits", "exec,bogus", "ALL", "process"} {
		if got, err := ParseKernelSensors(bad); err == nil {
			t.Errorf("%q accepted: %v", bad, got)
		}
	}
}

func TestParseHookSection(t *testing.T) {
	h, err := parseHookSection("tp_btf/sched_process_exec")
	if err != nil || h != (hookSection{Kind: "tp_btf", Name: "sched_process_exec"}) || needsEveryCPU(h) {
		t.Errorf("tp_btf: %+v %v", h, err)
	}
	h, err = parseHookSection("tracepoint/syscalls/sys_enter_openat")
	if err != nil || h != (hookSection{Kind: "tracepoint", Group: "syscalls", Name: "sys_enter_openat"}) || !needsEveryCPU(h) {
		t.Errorf("syscall tracepoint: %+v %v", h, err)
	}
	if needsEveryCPU(hookSection{Kind: "tracepoint", Group: "sched", Name: "sched_switch"}) {
		t.Error("only syscalls tracepoints are spread over CPUs")
	}
	for _, bad := range []string{"", "kprobe/do_sys_open", "tp_btf/", "tracepoint/syscalls", "tracepoint/syscalls/", "tp_btf/a/b", "lsm/file_open", "fentry/x"} {
		if _, err := parseHookSection(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParseCPUList(t *testing.T) {
	good := map[string][]int{"0": {0}, "0-3": {0, 1, 2, 3}, "0-1,4,6-7": {0, 1, 4, 6, 7}, " 2-3\n": {2, 3}}
	for in, want := range good {
		got, err := parseCPUList(in)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v, %v want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "x", "3-1", "0-3,2", "-1", "1,,2", "0-99999"} {
		if got, err := parseCPUList(bad); err == nil {
			t.Errorf("%q accepted: %v", bad, got)
		}
	}
}

// The catalogue must describe the programs in the .bpf.c sources: every SEC() hook is claimed by exactly one
// sensor, under the right object, and every catalogue hook exists in the source. The source is read as text (there
// is no clang here), so this catches a renamed program or hook, not a miscompile.
func TestKernelSensorCatalogueMatchesTheSources(t *testing.T) {
	secRe := regexp.MustCompile(`(?m)^SEC\("([^"]+)"\)\s*\n\s*int\s+(?:BPF_PROG\()?(\w+)`)
	for _, s := range KernelSensors {
		src, err := os.ReadFile("../../bpf/" + s.Object[:len(s.Object)-2] + ".bpf.c")
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]string{}
		for _, m := range secRe.FindAllStringSubmatch(string(src), -1) {
			found[m[2]] = m[1]
		}
		if !reflect.DeepEqual(found, s.Hooks) {
			t.Errorf("%s: sources have %v, catalogue has %v", s.Name, found, s.Hooks)
		}
		for name, sec := range s.Hooks {
			if _, err := parseHookSection(sec); err != nil {
				t.Errorf("%s/%s: %v", s.Name, name, err)
			}
		}
		if len(s.Types) == 0 {
			t.Errorf("%s: no event types", s.Name)
		}
	}
}

// Each program writes the event type the catalogue lists for its sensor.
func TestKernelSensorEventTypesMatchTheSources(t *testing.T) {
	typeRe := regexp.MustCompile(`e->type = (KAVACH_EVT_\w+);`)
	header, err := os.ReadFile("../../bpf/kavach_common.h")
	if err != nil {
		t.Fatal(err)
	}
	vals := map[string]uint32{}
	for _, m := range regexp.MustCompile(`#define (KAVACH_EVT_\w+)\s+(\d+)`).FindAllStringSubmatch(string(header), -1) {
		n, _ := strconv.Atoi(m[2])
		vals[m[1]] = uint32(n)
	}
	for _, s := range KernelSensors {
		src, _ := os.ReadFile("../../bpf/" + s.Object[:len(s.Object)-2] + ".bpf.c")
		var got []uint32
		for _, m := range typeRe.FindAllStringSubmatch(string(src), -1) {
			v, ok := vals[m[1]]
			if !ok {
				t.Errorf("%s: %s is not in kavach_common.h", s.Name, m[1])
			}
			got = append(got, v)
		}
		want := append([]uint32(nil), s.Types...)
		sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
		sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: sources write types %v, catalogue lists %v", s.Name, got, want)
		}
		for _, ty := range s.Types {
			if strings.HasPrefix(KernelEventName(ty), "type") {
				t.Errorf("%s: type %d has no name", s.Name, ty)
			}
		}
	}
	if KernelEventName(99) != "type99" {
		t.Error("unknown type name")
	}
}

// The connect tuple and every other field decode from the offsets in kavach_common.h.
func TestDecodeKernelEventAllFields(t *testing.T) {
	b := make([]byte, kernelEventSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], kernelEvtNet)
	le.PutUint32(b[4:], 77)
	le.PutUint32(b[12:], 1000)
	le.PutUint64(b[24:], 0xabcdef)
	copy(b[32:], "curl")
	copy(b[48:], "/etc/shadow")
	le.PutUint32(b[176:], 0x0100007f)
	le.PutUint16(b[180:], 443)
	le.PutUint16(b[182:], 51000)
	b[184] = 6
	ev, err := DecodeKernelEvent(b)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Type != kernelEvtNet || ev.PID != 77 || ev.UID != 1000 || ev.CgroupID != 0xabcdef || ev.Comm != "curl" || ev.Path != "/etc/shadow" ||
		ev.DAddr != 0x0100007f || ev.DPort != 443 || ev.SPort != 51000 || ev.Protocol != 6 {
		t.Errorf("decoded %+v", ev)
	}
}

func TestKernelEventCounter(t *testing.T) {
	var c KernelEventCounter
	c.Add(kernelEvtFile)
	c.Add(kernelEvtFile)
	c.Add(kernelEvtPtrace)
	c.Add(77)
	if got := c.Snapshot(); !reflect.DeepEqual(got, map[string]uint64{"file": 2, "ptrace": 1, "type77": 1}) {
		t.Errorf("%v", got)
	}
}
