// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

// The agent does four things at their own pace, so that none waits for another: it collects, it writes events to the
// queue, it sends the queue, and it heartbeats. A slow disk or server makes the batches bigger; it does not stop
// heartbeats or collection.

var heartbeatEvery = 30 * time.Second // a variable for tests

const (
	persistEvery = 200 * time.Millisecond // events gathered for one disk sync
	sendEvery    = 500 * time.Millisecond // events gathered for one request
	sendRetry    = 2 * time.Second        // after a failure
	// intakeMax is how many events can wait in memory while the queue cannot take them (full, or a disk error).
	// Past it the newest are discarded, counted and reported as sensor_loss.
	intakeMax       = 10000
	shutdownPersist = 5 * time.Second
)

// intake holds events that are not yet on disk.
type intake struct {
	mu      sync.Mutex
	events  []Event
	limit   int
	scanner *Scanner
	full    bool
}

func (in *intake) add(events ...Event) {
	if len(events) == 0 {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	take := max(0, min(len(events), in.limit-len(in.events)))
	in.events = append(in.events, events[:take]...)
	if lost := len(events) - take; lost > 0 {
		in.scanner.AddProcessLost(uint64(lost))
		if !in.full {
			log.Printf("agent: discarding process events: %d are waiting and the queue is not taking them; the number lost is reported as sensor_loss", len(in.events))
		}
		in.full = true
	} else {
		in.full = false
	}
}

func (in *intake) len() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.events)
}

// persist writes what is waiting when it is called; what arrives meanwhile is left for the next call, which makes a
// bigger batch of it. Only one goroutine may call it.
func (in *intake) persist(q Queue, deadline time.Time) error {
	in.add(in.scanner.DrainKernelExecs()...)
	for todo := in.len(); todo > 0; {
		in.mu.Lock()
		waiting := in.events[:len(in.events):len(in.events)] // add only appends, so this stays valid
		in.mu.Unlock()
		if !deadline.IsZero() && time.Now().After(deadline) {
			return nil
		}
		n, err := q.EnqueueBatch(waiting)
		if err != nil {
			return err
		}
		in.mu.Lock()
		in.events = in.events[n:]
		in.mu.Unlock()
		todo -= n
	}
	return nil
}

// errorKey is what makes two failures the same for logging. Connection errors name the local port, which differs on
// every attempt.
func errorKey(err error) string {
	if err == nil {
		return ""
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Op + ": " + op.Err.Error()
	}
	var u *url.Error
	if errors.As(err, &u) && u.Err != nil {
		return u.Err.Error()
	}
	return err.Error()
}

// changeLogger says a failure once per change, and once when it stops.
type changeLogger struct{ failed, recovered, last string }

func (l *changeLogger) report(err error) {
	key := errorKey(err)
	if key != "" && key != l.last {
		log.Printf("agent: %s: %v", l.failed, err)
	}
	if key == "" && l.last != "" {
		log.Printf("agent: %s", l.recovered)
	}
	l.last = key
}

func RunAgent(ctx context.Context, scanner *Scanner, endpoint, token string, interval time.Duration, q Queue) error {
	return RunAgentWithOptions(ctx, scanner, endpoint, token, interval, q, nil, "")
}

func RunAgentWithOptions(ctx context.Context, scanner *Scanner, endpoint, token string, interval time.Duration, q Queue, client *http.Client, fileRoot string) error {
	if interval < time.Second {
		return errors.New("interval must be >=1s")
	}
	if q.Limit < 1 {
		return errors.New("queue limit must be positive")
	}
	if err := os.MkdirAll(q.Dir, 0700); err != nil {
		return err
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	kernel, err := WatchEBPF(ctx)
	connector := false
	if err != nil || kernel == nil {
		kernel, err = WatchExec(ctx)
		if err != nil {
			kernel = nil
		}
		connector = kernel != nil
	} // eBPF pin → proc connector → polling
	var files *FileScanner
	if fileRoot != "" {
		files = NewFileScanner(fileRoot, scanner.Host)
		_, err := files.Scan(time.Now())
		if err != nil {
			return err
		}
	}
	in := &intake{limit: intakeMax, scanner: scanner}
	queueLog := changeLogger{failed: "cannot write events to the queue (held in memory and retried)", recovered: "writing events to the queue again"}
	var sigLog signalLogger
	collectSignals := func() {
		if _, err := scanner.CollectSignals(ctx, endpoint, token, client, time.Now()); ctx.Err() == nil {
			sigLog.report(err) // best effort: a failure here never stops the agent
		}
	}
	in.add(scanner.Scan(time.Now())...)
	// A queue that cannot be written at all stops the start; a full one is drained by the sender.
	if err := in.persist(q, time.Time{}); err != nil {
		if !errors.Is(err, errQueueFull) {
			return err
		}
		queueLog.report(err)
	}
	if ctx.Err() != nil {
		return nil
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	run := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f()
		}()
	}

	// A connector that subscribed may still deliver nothing (it is silent outside the host network namespace), so it
	// is reported only once it has delivered. Kernel sensors started by the caller keep their own report.
	ebpfSensors := ProbeSensor() == SensorEBPF && agentSensor.Load() != nil
	if !ebpfSensors {
		if connector || kernel == nil {
			SetAgentSensor(SensorProcPoll)
		} else {
			SetAgentSensor(SensorEBPF)
		}
	}
	if kernel != nil {
		run(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case pid, ok := <-kernel:
					if !ok {
						if connector && !ebpfSensors {
							SetAgentSensor(SensorProcPoll)
						}
						return
					}
					if connector && !ebpfSensors {
						SetAgentSensor(SensorProcConnector)
					}
					if e, found := scanner.ScanPID(pid, time.Now()); found {
						in.add(e)
					}
				}
			}
		})
	}
	run(func() { // the queue writer
		t := time.NewTicker(persistEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				if err := in.persist(q, time.Now().Add(shutdownPersist)); err != nil {
					log.Printf("agent: %d events not written to the queue are lost at exit: %v", in.len(), err)
				}
				return
			case <-t.C:
				queueLog.report(in.persist(q, time.Time{}))
			}
		}
	})
	run(func() { // the sender
		sender := newQueueSender(q, endpoint, token, client)
		sendLog := changeLogger{failed: "cannot send events (kept in the queue and retried)", recovered: "sending events again"}
		for {
			_, err := sender.flush(ctx)
			if ctx.Err() != nil {
				return
			}
			sendLog.report(err)
			wait := sendEvery
			if err != nil {
				wait = sendRetry
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	})
	run(func() {
		// Events can be accepted while heartbeats are refused (the admin token is
		// not a host credential), which leaves the fleet view showing no online
		// agent. Say so, once per change.
		var lastBeat string
		heartbeats := newHeartbeater(endpoint, token, scanner.Host, q.Dir, client)
		t := time.NewTicker(heartbeatEvery)
		defer t.Stop()
		for {
			if count, err := q.Pending(); err == nil {
				msg := ""
				err := heartbeats.send(ctx, string(ProbeSensor()), count+in.len())
				if err != nil && ctx.Err() == nil {
					msg = err.Error()
				}
				if key := errorKey(err); msg != "" && key != lastBeat {
					log.Printf("agent: heartbeat failed, this host will not show as online: %s (heartbeats need an enrolled per-host credential)", msg)
					lastBeat = key
				} else if msg == "" {
					lastBeat = ""
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	if scanner.selfTestEnabled() {
		tests := &selfTestRunner{endpoint: endpoint, token: token, host: scanner.Host, client: client, run: runSelfTestProbe}
		run(func() { tests.loop(ctx) })
	}
	// Host inventories (persistence/firewall/browser/sbom) — observation only.
	go RunHostCollectors(ctx, endpoint, token, scanner.Host, client)
	// Default FIM roots when -watch-files unset: observe /etc metadata.
	if fileRoot == "" && !inContainer() { // in a container /etc is the image's, not the node's
		if _, err := os.Stat("/etc"); err == nil {
			files = NewFileScanner("/etc", scanner.Host)
			_, _ = files.Scan(time.Now())
		}
	}

	collectSignals()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	fileTicker := time.NewTicker(3 * time.Second)
	defer fileTicker.Stop()
	retry := time.NewTicker(sendRetry)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			in.add(scanner.Scan(time.Now())...)
			collectSignals()
		case <-fileTicker.C:
			if files != nil {
				if events, err := files.Scan(time.Now()); err == nil {
					for _, e := range events {
						e.OS = eventOS(scanner.Root)
						if err := SendFileEvent(ctx, endpoint, token, e, client); err != nil { // file events need durable delivery; never drop silently
							_ = SpoolFileEvent(q.Dir+"-files", e)
						}
					}
				}
			}
		case <-retry.C:
			if files != nil {
				_ = FlushFileEvents(ctx, q.Dir+"-files", endpoint, token, client)
			}
		}
	}
}
