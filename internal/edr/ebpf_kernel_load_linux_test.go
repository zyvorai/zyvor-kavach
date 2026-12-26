// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && kavachbpf

package edr

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These tests run only as root, in a build with -tags kavachbpf, with KAVACH_BPF_TEST_OBJ naming a directory that
// holds kavach_exec.o, kavach_file.o, kavach_priv.o and kavach_net.o. They load the sensors into the running kernel,
// make the system calls themselves, and check what comes out. Everything the calls do is harmless (a probe open of a
// path that does not exist, a refused connect to loopback, an invalid ptrace request, a bpf command that does not
// exist, an init_module with no image, a setuid to the current uid). Written without a kernel to run them on:
// until they have been run, the sensors are verified only to compile and pass the verifier.

type sensorHarness struct {
	t      *testing.T
	mu     sync.Mutex
	events []KernelEvent
	stop   func()
	status []KernelSensorStatus
}

func startHarness(t *testing.T, names ...string) *sensorHarness {
	t.Helper()
	obj := os.Getenv("KAVACH_BPF_TEST_OBJ")
	if obj == "" || os.Geteuid() != 0 {
		t.Skip("needs root and KAVACH_BPF_TEST_OBJ")
	}
	h := &sensorHarness{t: t}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stop, st, err := StartKernelSensors(ctx, obj, names, func(_ string, ev KernelEvent) {
		h.mu.Lock()
		h.events = append(h.events, ev)
		h.mu.Unlock()
	}, nil)
	h.status = st
	if err != nil {
		t.Fatalf("sensors %v did not start: %v (status %+v)", names, err, st)
	}
	h.stop = stop
	t.Cleanup(stop)
	for _, s := range st {
		t.Logf("sensor %s: attached %v failed %v err %v", s.Sensor, s.Attached, s.Failed, s.Err)
		if s.Err != nil || len(s.Failed) != 0 {
			t.Errorf("sensor %s did not fully start: %+v", s.Sensor, s)
		}
		spec, _ := KernelSensorByName(s.Sensor)
		if len(s.Attached) != len(spec.Hooks) {
			t.Errorf("sensor %s attached %d programs, want %d", s.Sensor, len(s.Attached), len(spec.Hooks))
		}
	}
	return h
}

// wait polls until some event satisfies match, or fails after five seconds.
func (h *sensorHarness) wait(what string, match func(KernelEvent) bool) (KernelEvent, bool) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		for _, e := range h.events {
			if match(e) {
				h.mu.Unlock()
				return e, true
			}
		}
		n := len(h.events)
		h.mu.Unlock()
		if time.Now().After(deadline) {
			h.t.Errorf("no event for %s within 5s (%d event(s) seen in all)", what, n)
			return KernelEvent{}, false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (h *sensorHarness) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.events)
}

func TestKernelSensorsRefuseWhatTheyDoNotKnow(t *testing.T) {
	// No root needed: these fail before anything is loaded.
	if _, _, err := StartKernelSensors(context.Background(), t.TempDir(), []string{"bogus"}, func(string, KernelEvent) {}, nil); err == nil {
		t.Error("an unknown sensor was accepted")
	}
	if _, _, err := StartKernelSensors(context.Background(), t.TempDir(), nil, func(string, KernelEvent) {}, nil); err == nil {
		t.Error("no sensors was accepted")
	}
}

func TestKernelExecSensorOnALiveKernel(t *testing.T) {
	h := startHarness(t, "exec")
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	// The child's pid is known only after Start; Run has returned, so read it from ProcessState.
	pid := uint32(cmd.ProcessState.Pid())
	ev, ok := h.wait("exec of true", func(e KernelEvent) bool { return e.Type == kernelEvtExec && e.PID == pid })
	if !ok {
		return
	}
	if !strings.HasSuffix(ev.Path, "/true") && ev.Path != "true" {
		t.Errorf("exec path %q, want the program that was run (the fixed read of bprm->filename)", ev.Path)
	}
	if ev.Comm == "" || ev.PPID != uint32(os.Getpid()) || ev.CgroupID == 0 {
		t.Errorf("exec event %+v: want a comm, ppid %d and a cgroup id", ev, os.Getpid())
	}
	// The argument vector comes with it, for a program that has already ended.
	long := exec.Command("true", "one", "two three")
	if err := long.Run(); err != nil {
		t.Fatal(err)
	}
	pid = uint32(long.ProcessState.Pid())
	if ev, ok = h.wait("exec of true with arguments", func(e KernelEvent) bool { return e.Type == kernelEvtExec && e.PID == pid }); ok && ev.Args != "true one two three" {
		t.Errorf("exec arguments %q", ev.Args)
	}
}

// The file sensor on every CPU: a thread pinned to each CPU the test may run on opens its own path, and each open
// must be seen. This is the check for the syscalls tracepoint every-CPU handling; without it only CPU 0 reports.
func TestKernelFileSensorSeesEveryCPUOnALiveKernel(t *testing.T) {
	h := startHarness(t, "file")
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		t.Fatal(err)
	}
	var cpus []int
	for c := 0; c < 1024; c++ {
		if set.IsSet(c) {
			cpus = append(cpus, c)
		}
	}
	t.Logf("%d CPU(s) available to the test: %v", len(cpus), cpus)
	probe := func(cpu int) string { return fmt.Sprintf("/nonexistent-kavach-probe/cpu%d-pid%d", cpu, os.Getpid()) }
	for _, cpu := range cpus {
		cpu := cpu
		done := make(chan struct{})
		go func() {
			defer close(done)
			runtime.LockOSThread()
			var one unix.CPUSet
			one.Set(cpu)
			if err := unix.SchedSetaffinity(0, &one); err != nil {
				t.Errorf("pin to cpu %d: %v", cpu, err)
				return
			}
			_, _ = os.Open(probe(cpu)) // does not exist
			// The thread is left pinned and locked, so Go discards it when this goroutine ends.
		}()
		<-done
	}
	var missing []int
	for _, cpu := range cpus {
		want := probe(cpu)
		if _, ok := h.wait(fmt.Sprintf("open on cpu %d", cpu), func(e KernelEvent) bool {
			return e.Type == kernelEvtFile && e.PID == uint32(os.Getpid()) && e.Path == want
		}); !ok {
			missing = append(missing, cpu)
		}
	}
	if len(missing) > 0 {
		t.Errorf("opens made on CPU(s) %v were not seen: the syscall tracepoint did not run there", missing)
	}

	// After stop nothing more arrives: the hooks are detached and the extra per-CPU events are closed.
	h.stop()
	n := h.count()
	_, _ = os.Open(probe(-1))
	time.Sleep(300 * time.Millisecond)
	if h.count() != n {
		t.Error("an event arrived after the sensor was stopped")
	}
}

func TestKernelPrivSensorOnALiveKernel(t *testing.T) {
	h := startHarness(t, "priv")
	pid := uint32(os.Getpid())
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// setuid to the uid the process already has: changes nothing. (Raw call, so only this thread is involved.)
	_, _, _ = syscall.RawSyscall(syscall.SYS_SETUID, uintptr(os.Geteuid()), 0, 0)
	if fd, err := unix.MemfdCreate("kavach-probe", 0); err == nil {
		unix.Close(fd)
	}
	const noSuchPID = 0x3ffffff0
	_, _, _ = syscall.RawSyscall6(syscall.SYS_PTRACE, 16 /* PTRACE_ATTACH */, noSuchPID, 0, 0, 0, 0) // fails: no such process
	_, _, _ = syscall.RawSyscall(unix.SYS_INIT_MODULE, 0, 0, 0)                                      // no image: refused
	const noSuchBPFCmd = 9999
	_, _, _ = syscall.RawSyscall(unix.SYS_BPF, noSuchBPFCmd, 0, 0) // not a command: EINVAL

	h.wait("setuid", func(e KernelEvent) bool {
		return e.Type == kernelEvtPriv && e.PID == pid && e.Ret == uint32(os.Geteuid())
	})
	h.wait("memfd_create", func(e KernelEvent) bool { return e.Type == kernelEvtMemfd && e.PID == pid })
	h.wait("ptrace", func(e KernelEvent) bool {
		return e.Type == kernelEvtPtrace && e.PID == pid && e.Ret == 16 && e.PPID == noSuchPID
	})
	h.wait("init_module", func(e KernelEvent) bool { return e.Type == kernelEvtModule && e.PID == pid })
	h.wait("bpf", func(e KernelEvent) bool { return e.Type == kernelEvtBPF && e.PID == pid && e.Ret == noSuchBPFCmd })
}

func TestKernelNetSensorOnALiveKernel(t *testing.T) {
	h := startHarness(t, "net")
	pid := uint32(os.Getpid())
	// A refused (or unreachable) connect to loopback port 1: the hook is on entry to connect, so it fires either way.
	c, err := net.DialTimeout("tcp", "127.0.0.1:1", time.Second)
	if err == nil {
		c.Close()
	}
	ev, ok := h.wait("connect", func(e KernelEvent) bool { return e.Type == kernelEvtNet && e.PID == pid })
	if !ok {
		return
	}
	if ev.Protocol != 6 || ev.Comm == "" {
		t.Errorf("net event %+v: want protocol 6 (the program's best-effort label) and a comm", ev)
	}
	// daddr keeps network byte order, so 127.0.0.1 read as a little-endian u32 is 0x0100007f; dport is host order.
	if ev.DAddr != 0x0100007f || ev.DPort != 1 {
		t.Errorf("net event %+v: want the decoded destination 127.0.0.1:1 (daddr 0x0100007f, dport 1)", ev)
	}
}

// All four at once, then one attach failing must not take the others down: a missing object is reported for that
// sensor only.
func TestKernelSensorsTogetherAndOneMissing(t *testing.T) {
	obj := os.Getenv("KAVACH_BPF_TEST_OBJ")
	if obj == "" || os.Geteuid() != 0 {
		t.Skip("needs root and KAVACH_BPF_TEST_OBJ")
	}
	h := startHarness(t, "exec", "file", "priv", "net")
	_, _ = os.Open("/nonexistent-kavach-probe/all")
	h.wait("file open with all four attached", func(e KernelEvent) bool { return e.Type == kernelEvtFile && e.PID == uint32(os.Getpid()) })

	dir := t.TempDir() // holds only the net object
	data, err := os.ReadFile(obj + "/kavach_net.o")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/kavach_net.o", data, 0o600); err != nil {
		t.Fatal(err)
	}
	stop, st, err := StartKernelSensors(context.Background(), dir, []string{"file", "net"}, func(string, KernelEvent) {}, nil)
	if err != nil {
		t.Fatalf("net should have started alone: %v", err)
	}
	defer stop()
	for _, s := range st {
		switch s.Sensor {
		case "file":
			if s.Err == nil {
				t.Log("file started although its object is not in the directory: found on a default search path (bpf/, /usr/lib/kavach/bpf)")
			}
		case "net":
			if s.Err != nil {
				t.Errorf("net: %v", s.Err)
			}
		}
	}
}
