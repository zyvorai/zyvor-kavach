package edr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Queue is an on-disk, bounded, at-least-once outbox. Events are removed only on server ACK.
//
// A file is either one event (<nanos>-<id>.json, the only form older agents write and read) or a batch of events, one
// per line (<nanos>-<id>.n<count>.jsonl), so that a burst costs one disk sync rather than one per event. Limit counts
// events, not files. An agent rolled back to a version without batches leaves .jsonl files where they are; they are
// sent once a newer agent runs again.
type Queue struct {
	Dir   string
	Limit int
}

const (
	eventBatchMax     = 500       // events in one queue file and in one request
	eventBatchBytes   = 768 << 10 // their encoded size, so that a request stays under eventBatchBodyMax
	eventBatchBodyMax = 1 << 20
)

type eventBatchReply struct {
	Accepted int   `json:"accepted"`
	Findings int   `json:"findings"`
	Rejected []int `json:"rejected,omitempty"` // positions in the request of events the server will never take
}

// syncFile is File.Sync; tests replace it to model a slow disk.
var syncFile = (*os.File).Sync

var errQueueFull = errors.New("event queue full; refuse to drop events silently")

// queuedIn is how many events a queue file holds, 0 for anything that is not a queue file.
func queuedIn(name string) int {
	if strings.HasSuffix(name, ".json") {
		return 1
	}
	base, ok := strings.CutSuffix(name, ".jsonl")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(base[strings.LastIndex(base, ".n")+2:])
	if err != nil || n < 1 {
		return 0
	}
	return n
}

// files lists the queue files, oldest first, and counts their events.
func (q Queue) files() (names []string, events int, err error) {
	entries, err := os.ReadDir(q.Dir)
	if os.IsNotExist(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	for _, v := range entries {
		if n := queuedIn(v.Name()); n > 0 && !v.IsDir() {
			names = append(names, v.Name())
			events += n
		}
	}
	sort.Strings(names)
	return names, events, nil
}

func (q Queue) Enqueue(e Event) error {
	_, err := q.EnqueueBatch([]Event{e})
	return err
}

// EnqueueBatch writes events from the front of the slice to one file and returns how many it took: at most
// eventBatchMax, fewer if the queue is nearly full or they are large. They are on disk when it returns: the file is
// synced, renamed into place and the directory synced.
func (q Queue) EnqueueBatch(events []Event) (int, error) {
	if q.Limit < 1 {
		return 0, errors.New("queue limit must be positive")
	}
	if len(events) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(q.Dir, 0700); err != nil {
		return 0, err
	}
	_, held, err := q.files()
	if err != nil {
		return 0, err
	}
	room := min(q.Limit-held, eventBatchMax)
	if room <= 0 {
		return 0, errQueueFull
	}
	var buf []byte
	var first string
	n := 0
	for _, e := range events {
		if n == room {
			break
		}
		e.Command = MaskSecrets(e.Command)
		if e.ID == "" {
			e.ID = eventID(e)
		}
		b, err := json.Marshal(e)
		if err != nil {
			return 0, err
		}
		if n > 0 && len(buf)+len(b)+1 > eventBatchBytes {
			break
		}
		if n == 0 {
			first = e.ID[:min(16, len(e.ID))]
		} else {
			buf = append(buf, '\n')
		}
		buf = append(buf, b...)
		n++
	}
	name := fmt.Sprintf("%020d-%s.json", time.Now().UnixNano(), first)
	if n > 1 {
		name = fmt.Sprintf("%020d-%s.n%d.jsonl", time.Now().UnixNano(), first, n)
	}
	if err := q.writeFile(name, buf); err != nil {
		return 0, err
	}
	return n, nil
}

func (q Queue) writeFile(name string, b []byte) error {
	temp, err := os.CreateTemp(q.Dir, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err = temp.Chmod(0600); err != nil {
		temp.Close()
		return err
	}
	if _, err = temp.Write(b); err != nil {
		temp.Close()
		return err
	}
	if err = syncFile(temp); err != nil {
		temp.Close()
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	if err = os.Rename(temp.Name(), filepath.Join(q.Dir, name)); err != nil {
		return err
	}
	// Best effort: not every file system can sync a directory, and the file is in place either way.
	if dir, err := os.Open(q.Dir); err == nil {
		_ = syncFile(dir)
		dir.Close()
	}
	return nil
}

// Flush sends what is queued, oldest first, and returns how many events the server acknowledged.
func (q Queue) Flush(ctx context.Context, endpoint, token string, client *http.Client) (int, error) {
	return newQueueSender(q, endpoint, token, client).flush(ctx)
}

func (q Queue) Pending() (int, error) {
	_, n, err := q.files()
	return n, err
}

// queueSender delivers a queue. It remembers whether the server takes batches.
type queueSender struct {
	q               Queue
	endpoint, token string
	client          *http.Client
	singleUntil     time.Time      // the server had no batch route; ask again after this
	singleSent      map[string]int // events of a file already acknowledged one at a time
	lastSingle      time.Time
}

const (
	batchRouteRetry = 5 * time.Minute
	// singleSpacing paces one-at-a-time delivery under the server's default limit of 100 writes a second per
	// address, which heartbeats and the other signals share.
	singleSpacing = 12500 * time.Microsecond
)

func newQueueSender(q Queue, endpoint, token string, client *http.Client) *queueSender {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &queueSender{q: q, endpoint: endpoint, token: token, client: client, singleSent: map[string]int{}}
}

type queuedFile struct {
	name   string
	events []json.RawMessage
}

func (s *queueSender) read(name string) (queuedFile, error) {
	b, err := os.ReadFile(filepath.Join(s.q.Dir, name))
	if err != nil {
		return queuedFile{}, err
	}
	f := queuedFile{name: name}
	if !strings.HasSuffix(name, ".jsonl") {
		f.events = []json.RawMessage{b}
	} else {
		for _, line := range bytes.Split(b, []byte("\n")) {
			if len(line) > 0 {
				f.events = append(f.events, line)
			}
		}
	}
	for i := 0; i < len(f.events); i++ {
		f.events[i] = maskQueued(f.events[i])
		if !json.Valid(f.events[i]) {
			if err := s.setAside(f.events[i], "it is not valid JSON"); err != nil {
				return f, err
			}
			f.events = append(f.events[:i], f.events[i+1:]...)
			i--
		}
	}
	return f, nil
}

// maskQueued masks an event an older agent left in the queue, before it is sent or set aside. Its id is kept, so
// the server still recognises it. The file itself is not rewritten.
func maskQueued(raw json.RawMessage) json.RawMessage {
	var e Event
	if json.Unmarshal(raw, &e) != nil {
		return raw
	}
	m := maskEvent(e)
	if m.Command == e.Command {
		return raw
	}
	b, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return b
}

// setAside keeps an event that can never be delivered in a .rejected file, which is not sent or counted.
func (s *queueSender) setAside(event []byte, why string) error {
	name := fmt.Sprintf("%020d.rejected", time.Now().UnixNano())
	if err := s.q.writeFile(name, event); err != nil {
		return err
	}
	log.Printf("agent: an event cannot be delivered (%s); kept in %s", why, filepath.Join(s.q.Dir, name))
	return nil
}

func (s *queueSender) post(ctx context.Context, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", s.endpoint+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, reply, err
}

func (s *queueSender) flush(ctx context.Context) (int, error) {
	names, _, err := s.q.files()
	if err != nil {
		return 0, err
	}
	sent := 0
	for len(names) > 0 {
		// Whole files, up to one request's worth.
		var files []queuedFile
		var events []json.RawMessage
		size := 0
		for len(names) > 0 {
			n := queuedIn(names[0])
			if len(events) > 0 && len(events)+n > eventBatchMax {
				break
			}
			f, err := s.read(names[0])
			if err != nil {
				return sent, err
			}
			fsize := 0
			for _, e := range f.events {
				fsize += len(e) + 1
			}
			if len(events) > 0 && size+fsize > eventBatchBytes {
				break
			}
			names = names[1:]
			files, events, size = append(files, f), append(events, f.events...), size+fsize
		}
		if time.Now().Before(s.singleUntil) {
			n, err := s.sendSingly(ctx, files)
			sent += n
			if err != nil {
				return sent, err
			}
			continue
		}
		if len(events) > 0 {
			body, err := json.Marshal(events)
			if err != nil {
				return sent, err
			}
			code, reply, err := s.post(ctx, "/v1/events/batch", body)
			if err != nil {
				return sent, err
			}
			if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
				if s.singleUntil.IsZero() {
					log.Printf("agent: the server does not take batches of events (older than this agent); sending one at a time, which is slow")
				}
				s.singleUntil = time.Now().Add(batchRouteRetry)
				n, err := s.sendSingly(ctx, files)
				sent += n
				if err != nil {
					return sent, err
				}
				continue
			}
			if code != http.StatusOK {
				return sent, fmt.Errorf("ingest returned %d", code)
			}
			var r eventBatchReply
			if err := json.Unmarshal(reply, &r); err != nil {
				return sent, fmt.Errorf("unreadable ingest reply: %w", err)
			}
			for _, i := range r.Rejected {
				if i >= 0 && i < len(events) {
					if err := s.setAside(events[i], "the server refused it"); err != nil {
						return sent, err
					}
				}
			}
			sent += len(events) - len(r.Rejected)
		}
		for _, f := range files {
			if err := os.Remove(filepath.Join(s.q.Dir, f.name)); err != nil {
				return sent, err
			}
			delete(s.singleSent, f.name)
		}
	}
	return sent, nil
}

// sendSingly is delivery to a server without the batch route. A file is removed when all its events are
// acknowledged; how far it got is kept in memory, so a restart sends some again and the server ignores them.
func (s *queueSender) sendSingly(ctx context.Context, files []queuedFile) (int, error) {
	sent := 0
	for _, f := range files {
		for i := s.singleSent[f.name]; i < len(f.events); i++ {
			select {
			case <-ctx.Done():
				return sent, ctx.Err()
			case <-time.After(time.Until(s.lastSingle.Add(singleSpacing))):
			}
			s.lastSingle = time.Now()
			code, _, err := s.post(ctx, "/v1/events", f.events[i])
			if err != nil {
				return sent, err
			}
			if code != http.StatusOK {
				return sent, fmt.Errorf("ingest returned %d", code)
			}
			s.singleSent[f.name] = i + 1
			sent++
		}
		if err := os.Remove(filepath.Join(s.q.Dir, f.name)); err != nil {
			return sent, err
		}
		delete(s.singleSent, f.name)
	}
	return sent, nil
}

func SendHeartbeat(ctx context.Context, endpoint, token, host, sensor string, queued int, client *http.Client) error {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	body, err := json.Marshal(map[string]any{"host": host, "sensor": sensor, "queued": queued})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint+"/v1/agents/heartbeat", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusUnauthorized {
		return errHeartbeatUnauthorized
	}
	if resp.StatusCode != 204 {
		return fmt.Errorf("heartbeat returned %d", resp.StatusCode)
	}
	return nil
}
