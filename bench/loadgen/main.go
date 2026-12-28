// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// loadgen makes a controlled number of kernel events at a chosen rate and prints what it actually made.
//
//	exec: runs -bin once per event with a unique argument, <marker>-<n>
//	file: opens <dir>/<marker>-<n>, which does not exist; the sensor records the attempt, nothing is written
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	kind := flag.String("kind", "exec", "exec or file")
	rate := flag.Int("rate", 100, "events a second asked for")
	dur := flag.Duration("for", 30*time.Second, "how long")
	marker := flag.String("marker", "kvbench", "unique text in every event")
	bin := flag.String("bin", "/bin/true", "program to run (exec)")
	dir := flag.String("dir", "", "directory of the opened paths (file)")
	flag.Parse()
	if *rate < 1 || (*kind != "exec" && *kind != "file") {
		log.Fatal("want -rate >= 1 and -kind exec or file")
	}

	total := int64(float64(*rate) * dur.Seconds())
	var next, done, failed atomic.Int64
	start := time.Now()
	deadline := start.Add(*dur)
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				n := next.Add(1) - 1
				if n >= total {
					return
				}
				// Event n is due at start + n/rate. A generator that cannot keep up stops at the deadline, and the
				// count it reports is what it made.
				due := start.Add(time.Duration(float64(n) / float64(*rate) * float64(time.Second)))
				time.Sleep(time.Until(due))
				if time.Now().After(deadline) {
					return
				}
				name := *marker + "-" + strconv.FormatInt(n, 10)
				if *kind == "file" {
					if f, err := os.Open(*dir + "/" + name); err == nil {
						f.Close()
					}
				} else if err := exec.Command(*bin, name).Run(); err != nil {
					failed.Add(1)
					continue
				}
				done.Add(1)
			}
		}()
	}
	wg.Wait()
	elapsed := max(time.Since(start), *dur).Seconds()
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"asked_rate": *rate, "made": done.Load(), "failed": failed.Load(), "seconds": elapsed,
		"achieved_rate": float64(done.Load()) / elapsed,
	})
}
