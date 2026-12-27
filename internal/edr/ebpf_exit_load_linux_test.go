// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && kavachbpf

package edr

import (
	"context"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// Runs only as root, in a build with -tags kavachbpf, with KAVACH_BPF_TEST_OBJ naming a directory that holds
// kavach_process.o. It loads the exit sensor into the running kernel and checks what it reports for processes it
// starts itself. Everything else in the package is tested without a kernel.
func TestKernelExitSensorOnALiveKernel(t *testing.T) {
	obj := os.Getenv("KAVACH_BPF_TEST_OBJ")
	if obj == "" || os.Geteuid() != 0 {
		t.Skip("needs root and KAVACH_BPF_TEST_OBJ")
	}
	var mu sync.Mutex
	var events []KernelEvent
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop, err := StartKernelExits(ctx, obj, true, func(ev KernelEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}, nil)
	if err != nil {
		t.Fatalf("sensor did not start: %v", err)
	}
	defer stop()

	run := func(name string, args ...string) int {
		cmd := exec.Command(name, args...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid := cmd.Process.Pid
		_ = cmd.Wait() // a non-zero exit or a kill is expected here
		return pid
	}
	pidExit3 := run("sh", "-c", "exit 3")
	pidKill := run("sh", "-c", "kill -9 $$")
	pidZero := run("true")
	pidThreads := run("python3", "-c", "import threading,time,os\nts=[threading.Thread(target=time.sleep,args=(0.5,)) for _ in range(4)]\n[t.start() for t in ts]\nos._exit(5)")

	// last returns the events for pid that say the process ended, waiting for them to arrive.
	last := func(pid int) (ended []KernelEvent, all []KernelEvent) {
		deadline := time.Now().Add(5 * time.Second)
		for {
			mu.Lock()
			ended, all = nil, nil
			for _, e := range events {
				if int(e.PID) == pid && e.Type == kernelEvtExit {
					all = append(all, e)
					if e.Last {
						ended = append(ended, e)
					}
				}
			}
			mu.Unlock()
			if len(ended) > 0 || time.Now().After(deadline) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	check := func(name string, pid int, wantCode *int, wantSignal int) {
		ended, all := last(pid)
		t.Logf("%s pid %d: %d exit record(s), %d marked last", name, pid, len(all), len(ended))
		if len(ended) != 1 {
			t.Errorf("%s: %d records say the process ended, want exactly 1 (all records: %+v)", name, len(ended), all)
			return
		}
		code, sig, _ := ExitStatus(ended[0].Ret)
		if sig != wantSignal || (wantCode == nil) != (code == nil) || (code != nil && *code != *wantCode) {
			t.Errorf("%s: raw %#x decodes to code %v signal %d, want code %v signal %d", name, ended[0].Ret, code, sig, wantCode, wantSignal)
		}
		if ended[0].Comm == "" || ended[0].TID == 0 {
			t.Errorf("%s: comm %q tid %d", name, ended[0].Comm, ended[0].TID)
		}
	}
	three, zero, five := 3, 0, 5
	check("exit 3", pidExit3, &three, 0)
	check("kill -9", pidKill, nil, 9)
	check("true", pidZero, &zero, 0)
	check("threads", pidThreads, &five, 0)
	if _, all := last(pidThreads); len(all) < 2 {
		t.Logf("note: the multi-threaded process produced only %d record(s), so the one-per-thread behaviour was not exercised", len(all))
	}
}

// Threads that end together on several CPUs (os._exit is exit_group, which ends them all at once) must still give
// exactly one record saying the process ended. Reading signal->live alone let two threads both see zero.
func TestKernelExitSensorMarksOneThreadLastUnderLoad(t *testing.T) {
	obj := os.Getenv("KAVACH_BPF_TEST_OBJ")
	if obj == "" || os.Geteuid() != 0 {
		t.Skip("needs root and KAVACH_BPF_TEST_OBJ")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3")
	}
	var mu sync.Mutex
	records, lasts := map[int]int{}, map[int]int{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop, err := StartKernelExits(ctx, obj, true, func(ev KernelEvent) {
		mu.Lock()
		defer mu.Unlock()
		records[int(ev.PID)]++
		if ev.Last {
			lasts[int(ev.PID)]++
		}
	}, nil)
	if err != nil {
		t.Fatalf("sensor did not start: %v", err)
	}
	defer stop()

	const procs, workers = 400, 8
	script := "import threading,time,os\nfor _ in range(16): threading.Thread(target=time.sleep,args=(5,)).start()\nos._exit(0)"
	pids := make(chan int, procs)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < procs/workers; i++ {
				cmd := exec.Command("python3", "-c", script)
				if err := cmd.Run(); err != nil {
					t.Error(err)
					return
				}
				pids <- cmd.Process.Pid
			}
		}()
	}
	wg.Wait()
	close(pids)
	time.Sleep(time.Second) // let the reader drain the ring buffer

	mu.Lock()
	defer mu.Unlock()
	n, none, twice := 0, 0, 0
	for pid := range pids {
		n++
		switch {
		case lasts[pid] == 0:
			none++
		case lasts[pid] > 1:
			twice++
			t.Logf("pid %d: %d of %d records marked last", pid, lasts[pid], records[pid])
		}
	}
	if n != procs || none != 0 || twice != 0 {
		t.Fatalf("%d processes: %d never reported as ended, %d reported more than once", n, none, twice)
	}
}
