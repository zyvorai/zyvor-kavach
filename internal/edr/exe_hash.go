// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"sync"
	"time"
)

// Process identity and executable hashing for the process scanner. Observation only: the executable file is read
// to hash it, never changed, and nothing about the process is touched.

// exeHashMaxBytes is the largest executable that is hashed. A bigger one gets no hash, not a slow scan.
var exeHashMaxBytes int64 = 256 << 20

const exeHashCacheMax = 4096

// ProcessGUID names one process: a hash of host, pid and start time (the start time makes a reused pid a
// different process). It is unique within a boot, since the start time counts from boot.
func ProcessGUID(host string, pid int, start string) string {
	sum := sha256.Sum256([]byte(host + "\x00" + strconv.Itoa(pid) + "\x00" + start))
	return hex.EncodeToString(sum[:16])
}

type exeKey struct {
	path  string
	size  int64
	mtime time.Time
}

// exeHashes caches the hash of each executable by path, size and modification time, so a program that starts a
// thousand times is read once, and an upgraded file is read again.
type exeHashes struct {
	mu sync.Mutex
	m  map[exeKey]string
}

// hash returns the SHA-256 of the file at open (the /proc/<pid>/exe link, which reaches the running image even
// if the file was deleted or replaced), or "" if it cannot be read. label is the path text used in the cache key.
func (c *exeHashes) hash(open, label string) string {
	f, err := os.Open(open)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > exeHashMaxBytes {
		return ""
	}
	key := exeKey{label, fi.Size(), fi.ModTime()}
	c.mu.Lock()
	if h, ok := c.m[key]; ok {
		c.mu.Unlock()
		return h
	}
	c.mu.Unlock()
	h := sha256.New()
	// Read at most the cap, in case the file grew after the stat.
	if _, err := io.Copy(h, io.LimitReader(f, exeHashMaxBytes+1)); err != nil {
		return ""
	}
	out := hex.EncodeToString(h.Sum(nil))
	c.mu.Lock()
	if c.m == nil || len(c.m) >= exeHashCacheMax {
		c.m = map[exeKey]string{}
	}
	c.m[key] = out
	c.mu.Unlock()
	return out
}
