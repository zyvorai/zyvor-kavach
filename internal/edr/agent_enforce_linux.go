// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build linux && kavachbpf

package edr

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

const (
	enforceObject = "kavach_agent_lsm.o"
	enfPinRoot    = "/sys/fs/bpf/kavach"
	enfPinDir     = enfPinRoot + "/agent-enforce"
	enfRefresh    = 2 * time.Second
	enfKeepStale  = 4096

	markAgent  = 1
	markDaemon = 2

	fsIocGetVersion = 0x80087601 // FS_IOC_GETVERSION on 64-bit
)

// enfPrograms are the programs the object must hold, and no others. All attach or none does: a partial set would
// leave a way through that nobody was told about.
var enfPrograms = []string{"kavach_file_open", "kavach_inode_create", "kavach_inode_mknod", "kavach_inode_symlink",
	"kavach_inode_unlink", "kavach_inode_rmdir", "kavach_inode_rename", "kavach_inode_link", "kavach_path_truncate",
	"kavach_path_chmod", "kavach_path_chown", "kavach_task_alloc", "kavach_bprm_check", "kavach_task_kill",
	"kavach_ptrace", "kavach_bpf"}

type enfMark struct{ Flags, Root uint32 }

// enfHomes lists the home directories to protect; a variable for tests.
var enfHomes = func() []string { return userHomes("/etc/passwd", "/home") }

// bpfLSMActive says whether the running kernel calls BPF LSM programs. They attach without error when it does not,
// and are then never run, so this is checked and not inferred from a successful attach.
func bpfLSMActive(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("cannot tell whether this kernel has BPF LSM active (%w; in a container, mount securityfs)", err)
	}
	if !slices.Contains(strings.Split(strings.TrimSpace(string(b)), ","), "bpf") {
		return fmt.Errorf("this kernel does not have BPF LSM active (%s does not list bpf): build it with CONFIG_BPF_LSM=y and add bpf to the lsm= kernel command line, then reboot", file)
	}
	return nil
}

// AgentEnforcer holds the loaded programs and keeps their maps in step with the policy and the filesystem.
type AgentEnforcer struct {
	opts    AgentEnforceOptions
	scanner *Scanner

	mu      sync.Mutex
	coll    *ebpf.Collection
	links   []link.Link
	pinned  string // the directory the links are pinned in, or ""
	policy  agenthook.Policy
	mode    uint32
	homes   []string
	roots   map[string]bool // project directories
	files   map[enfNode]enfFileRule
	names   map[enfName]uint32
	mounts  map[uint32]string // device -> where it is mounted
	lastErr string

	rd     *ringbuf.Reader
	quit   chan struct{}
	wg     sync.WaitGroup
	closed bool
}

// StartAgentEnforcer loads and attaches the enforcement. It refuses nothing until the policy says
// "kernel": "block". An error means nothing is enforced and says why; the caller carries on without it.
//
// When the policy has "kernel_persist": true the programs stay in place if this process ends, until
// DetachAgentEnforcer or a removal of the pin directory. Otherwise they end with the process.
func StartAgentEnforcer(ctx context.Context, scanner *Scanner, opts AgentEnforceOptions) (*AgentEnforcer, error) {
	if opts.PolicyFile == "" {
		opts.PolicyFile = agenthook.DefaultPolicyFile
	}
	if opts.Log == "" {
		opts.Log = DefaultEnforceLog
	}
	if err := bpfLSMActive("/sys/kernel/security/lsm"); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise the locked-memory limit: %w", err)
	}
	object := ""
	for _, d := range []string{opts.ObjDir, os.Getenv("KAVACH_BPF_OBJ"), "bpf", "/usr/lib/kavach/bpf", "/usr/local/share/kavach/bpf"} {
		if d != "" && fileExists(filepath.Join(d, enforceObject)) {
			object = filepath.Join(d, enforceObject)
			break
		}
	}
	if object == "" {
		return nil, fmt.Errorf("%s not found (build it with scripts/build-bpf.sh)", enforceObject)
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", object, err)
	}
	for name, p := range spec.Programs {
		if !slices.Contains(enfPrograms, name) || !strings.HasPrefix(p.SectionName, "lsm/") {
			return nil, fmt.Errorf("%s: program %q in section %q is not one the enforcer expects", object, name, p.SectionName)
		}
	}
	e := &AgentEnforcer{opts: opts, scanner: scanner, roots: map[string]bool{}, files: map[enfNode]enfFileRule{},
		names: map[enfName]uint32{}, quit: make(chan struct{})}

	// Sessions marked by an instance that left its enforcement pinned stay marked.
	var replace map[string]*ebpf.Map
	if m, err := ebpf.LoadPinnedMap(enfPinDir+"/marks", nil); err == nil {
		if ms := spec.Maps["agent_marks"]; ms != nil && ms.Compatible(m) == nil {
			replace = map[string]*ebpf.Map{"agent_marks": m}
		}
		defer m.Close()
	}
	e.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: replace})
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", object, err)
	}
	fail := func(err error) (*AgentEnforcer, error) {
		e.release()
		return nil, err
	}
	for _, name := range enfPrograms {
		if e.coll.Programs[name] == nil {
			return fail(fmt.Errorf("%s has no program %s", object, name))
		}
	}
	for _, name := range enforcedAgentNames() {
		var key [enfNameLen]byte
		copy(key[:], name)
		if err := e.coll.Maps["agent_names"].Put(key, uint8(1)); err != nil {
			return fail(err)
		}
	}
	for _, p := range []string{"/usr/bin/sudo", "/usr/bin/su", "/usr/sbin/unix_chkpwd", "/usr/bin/unix_chkpwd", "/bin/su", "/sbin/unix_chkpwd"} {
		if st, ok := (osEnfFS{}).Stat(p); ok {
			if err := e.coll.Maps["shadow_readers"].Put(st.Node, uint8(1)); err != nil {
				return fail(err)
			}
		}
	}
	// The maps are filled before anything is attached, so there is no moment with the programs in place and the
	// files unknown.
	e.refresh()
	for _, name := range enfPrograms {
		l, err := link.AttachLSM(link.LSMOptions{Program: e.coll.Programs[name]})
		if err != nil {
			return fail(fmt.Errorf("attach %s: %w", name, err))
		}
		e.links = append(e.links, l)
	}
	if err := e.mark(os.Getpid(), "", markDaemon, 0); err != nil {
		return fail(fmt.Errorf("mark the host agent: %w", err))
	}
	e.rd, err = ringbuf.NewReader(e.coll.Maps["events"])
	if err != nil {
		return fail(fmt.Errorf("open the events ring buffer: %w", err))
	}
	e.mu.Lock()
	e.pin()
	e.mu.Unlock()

	e.wg.Add(3)
	go func() { defer e.wg.Done(); e.read() }()
	go func() {
		defer e.wg.Done()
		watchLost(e.coll.Maps["lost_events"], e.quit, func(n uint64) { scanner.AddKernelLost("enforce", n) })
	}()
	go func() {
		defer e.wg.Done()
		t := time.NewTicker(enfRefresh)
		defer t.Stop()
		for {
			select {
			case <-e.quit:
				return
			case <-t.C:
				e.refresh()
				e.mu.Lock()
				e.pin()
				e.mu.Unlock()
			}
		}
	}()
	go func() {
		select {
		case <-ctx.Done():
			e.Close()
		case <-e.quit:
		}
	}()
	scanner.setEnforcer(e)
	return e, nil
}

// Mode is what the programs do now: "off", "audit" or "block".
func (e *AgentEnforcer) Mode() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return []string{"off", "audit", "block"}[e.mode]
}

// Persists says whether the enforcement stays when this process ends.
func (e *AgentEnforcer) Persists() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pinned != ""
}

// Close stops reading. The programs are detached unless they are pinned.
func (e *AgentEnforcer) Close() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	e.mu.Unlock()
	e.scanner.setEnforcer(nil)
	close(e.quit)
	e.rd.Close()
	e.wg.Wait()
	e.release()
}

func (e *AgentEnforcer) release() {
	for _, l := range e.links {
		l.Close()
	}
	e.links = nil
	if e.coll != nil {
		e.coll.Close()
	}
}

// pin brings the pins in line with the policy. The caller holds e.mu.
func (e *AgentEnforcer) pin() {
	want := e.policy.KernelPersist && e.mode != 0
	if e.closed || (want && e.pinned != "") {
		return
	}
	if !want {
		// Also what an earlier instance left.
		if err := os.RemoveAll(enfPinDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			e.complain("remove the pinned enforcement: " + err.Error())
			return
		}
		e.pinned = ""
		return
	}
	dir := fmt.Sprintf("%s/links-%d-%d", enfPinDir, os.Getpid(), time.Now().UnixNano())
	old, _ := filepath.Glob(enfPinDir + "/links-*")
	err := os.MkdirAll(dir, 0700)
	for i := 0; err == nil && i < len(e.links); i++ {
		err = e.links[i].Pin(dir + "/" + enfPrograms[i])
	}
	if err == nil {
		_ = os.Remove(enfPinDir + "/marks")
		err = e.coll.Maps["agent_marks"].Pin(enfPinDir + "/marks")
	}
	if err != nil {
		for _, l := range e.links {
			_ = l.Unpin()
		}
		_ = os.Remove(dir)
		e.complain("cannot keep the enforcement after exit, it ends with this process: " + err.Error())
		return
	}
	e.pinned = dir
	for _, o := range old { // only now, so that there is no gap between one instance and the next
		_ = os.RemoveAll(o)
	}
	log.Printf("agent: kernel enforcement is pinned under %s and stays if this process ends; kavach -agent-enforce-detach removes it", enfPinDir)
}

// DetachAgentEnforcer removes an enforcement that was left pinned. The programs go with their last pin, once no
// running host agent holds them.
func DetachAgentEnforcer() (found bool, err error) {
	if _, err := os.Stat(enfPinDir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return true, os.RemoveAll(enfPinDir)
}

func (e *AgentEnforcer) complain(msg string) {
	if msg != e.lastErr {
		e.lastErr = msg
		log.Printf("agent: kernel enforcement: %s", msg)
	}
}

// refresh reads the policy and the filesystem again and updates the maps.
func (e *AgentEnforcer) refresh() {
	policy, perr := agenthook.LoadPolicy(e.opts.PolicyFile)
	mode := map[string]uint32{agenthook.ModeAudit: 1, agenthook.ModeBlock: 2}[policy.Kernel]

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return
	}
	if perr != nil {
		e.complain("the policy cannot be used, so nothing is refused: " + perr.Error())
	}
	changed := !reflect.DeepEqual(policy, e.policy)
	e.policy = policy
	if homes := enfHomes(); len(homes) > 0 {
		e.homes = homes
	}
	e.mounts = mountPoints()
	var projects []string
	for p := range e.roots {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			projects = append(projects, p)
		} else {
			delete(e.roots, p)
		}
	}
	own := []string{e.opts.Log}
	if exe, err := os.Executable(); err == nil {
		own = append(own, exe)
	}
	own = append(own, enfPinRoot)
	set := buildGuardSet(osEnfFS{}, guardInput{policy: policy, policyFile: e.opts.PolicyFile, homes: e.homes,
		projects: projects, system: "/", own: own})

	// New and changed entries first, then the stale ones: a file is not unprotected in between.
	var failed error
	note := func(err error) {
		if err != nil && failed == nil {
			failed = err
		}
	}
	for k, v := range set.Names {
		if e.names[k] != v || changed {
			note(e.coll.Maps["guard_names"].Put(k, v))
		}
		e.names[k] = v
	}
	for k := range e.names {
		if _, ok := set.Names[k]; !ok {
			note(ignoreMissing(e.coll.Maps["guard_names"].Delete(k)))
			delete(e.names, k)
		}
	}
	for k, v := range set.Files {
		if e.files[k] != v || changed {
			note(e.coll.Maps["guard_files"].Put(k, v))
		}
		e.files[k] = v
	}
	full := len(e.files)-len(set.Files) > enfKeepStale
	for k, v := range e.files {
		// A protected file that was moved aside stays protected: the inode's generation tells it from a later file
		// that got the same number. Without one, after a policy change, or when too many have piled up (a file that
		// is rewritten often leaves one each time), the entry goes.
		if _, ok := set.Files[k]; !ok && (changed || full || v.Generation == 0) {
			note(ignoreMissing(e.coll.Maps["guard_files"].Delete(k)))
			delete(e.files, k)
		}
	}
	for k := range set.Roots {
		note(e.coll.Maps["guard_roots"].Put(k, uint8(1)))
	}
	if mode != e.mode || changed {
		if err := e.coll.Maps["enforce_cfg"].Put(uint32(0), mode); err != nil {
			note(err)
		} else {
			if mode != e.mode {
				log.Printf("agent: kernel enforcement is now %s", []string{"off", "audit (records only)", "block"}[mode])
			}
			e.mode = mode
		}
	}
	if failed != nil {
		e.complain("some protected files are not in the kernel's list: " + failed.Error())
	}
}

func ignoreMissing(err error) error {
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// mark puts a process into a session. start, when not empty, must still be the process's start time: the pid could
// have been reused since it was looked at.
func (e *AgentEnforcer) mark(pid int, start string, flags uint32, root int) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if start != "" {
		p, err := readProcess("/proc", pid)
		if err != nil || p.Start != start {
			return errors.New("the process is gone")
		}
	}
	return e.coll.Maps["agent_marks"].Put(int32(fd), enfMark{Flags: flags, Root: uint32(root)})
}

// member marks a process the session tracker found, and remembers the session's project.
func (e *AgentEnforcer) member(pid int, start string, root int, project string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || pid == os.Getpid() {
		return
	}
	_ = e.mark(pid, start, markAgent, root) // a process that already ended has nothing left to mark
	if project != "" && project != "/" && !e.roots[project] && len(e.roots) < 1000 {
		for d := project; d != "/" && d != "."; d = filepath.Dir(d) {
			if _, err := os.Stat(filepath.Join(d, ".git")); err == nil || d == project {
				e.roots[d] = true
				if st, ok := (osEnfFS{}).Stat(d); ok {
					_ = e.coll.Maps["guard_roots"].Put(st.Node, uint8(1))
				}
			}
		}
	}
}

type enfLogLine struct {
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Rule    string    `json:"rule"`
	Outcome string    `json:"outcome"`
	Action  string    `json:"action"`
	Path    string    `json:"path,omitempty"`
	PID     uint32    `json:"pid"`
	UID     uint32    `json:"uid"`
	Program string    `json:"program"`
}

func (e *AgentEnforcer) read() {
	seen := map[string]time.Time{}
	for {
		rec, err := e.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("agent: kernel enforcement read: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		r, err := decodeEnfRecord(rec.RawSample)
		if err != nil {
			continue
		}
		target := r.path()
		e.mu.Lock()
		if at := e.mounts[r.Node.Dev]; at != "" && at != "/" && strings.HasPrefix(target, "/") {
			target = filepath.Join(at, target)
		}
		e.mu.Unlock()
		now := time.Now()
		e.scanner.ingestEnforcement(r, target, now)
		key := fmt.Sprint(r.PID, r.Op, r.Denied, target)
		if at, ok := seen[key]; ok && now.Sub(at) < time.Minute {
			continue
		}
		if len(seen) > 10000 {
			clear(seen)
		}
		seen[key] = now
		if err := appendJSONLine(e.opts.Log, enfLogLine{Time: now.UTC(), Source: "kernel", Rule: r.rule(), Outcome: r.outcome(),
			Action: enfOpNames[r.Op], Path: target, PID: r.PID, UID: r.UID, Program: r.Comm}); err != nil {
			e.mu.Lock()
			e.complain("cannot write " + e.opts.Log + ": " + err.Error())
			e.mu.Unlock()
		}
	}
}

func appendJSONLine(file string, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND|unix.O_NOFOLLOW, 0640)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// userHomes are the home directories of the people and of root: from the password file, and whatever is in /home
// (accounts from a directory service are not in the file).
func userHomes(passwd, homeRoot string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = filepath.Clean(d)
		if d == "/" || d == "/nonexistent" || seen[d] || len(out) >= 256 {
			return
		}
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			seen[d] = true
			out = append(out, d)
		}
	}
	if f, err := os.Open(passwd); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			p := strings.Split(sc.Text(), ":")
			if len(p) < 7 || !filepath.IsAbs(p[5]) {
				continue
			}
			uid, err := strconv.Atoi(p[2])
			if err == nil && (uid == 0 || (uid >= 1000 && uid != 65534) || strings.HasPrefix(p[5], homeRoot+"/")) {
				add(p[5])
			}
		}
	}
	if es, err := os.ReadDir(homeRoot); err == nil {
		for _, d := range es {
			add(filepath.Join(homeRoot, d.Name()))
		}
	}
	return out
}

// mountPoints says where each filesystem's own root is mounted, by the device number the kernel uses.
func mountPoints() map[uint32]string {
	out := map[uint32]string{}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 5 || p[3] != "/" {
			continue
		}
		if dev, ok := kernelDev(p[2]); ok && (out[dev] == "" || len(p[4]) < len(out[dev])) {
			out[dev] = p[4]
		}
	}
	return out
}

// kernelDev turns "major:minor" into the kernel's own device number.
func kernelDev(s string) (uint32, bool) {
	a, b, ok := strings.Cut(s, ":")
	major, err1 := strconv.ParseUint(a, 10, 12)
	minor, err2 := strconv.ParseUint(b, 10, 20)
	if !ok || err1 != nil || err2 != nil {
		return 0, false
	}
	return uint32(major<<20 | minor), true
}

// osEnfFS is the real filesystem. The device of a file is taken from the mount table and not from stat, which on
// some filesystems (btrfs subvolumes) gives a number the kernel program does not see.
type osEnfFS struct{}

func (osEnfFS) stat(path string, flags int) (enfStat, bool) {
	var sx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, flags|unix.AT_NO_AUTOMOUNT, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &sx); err != nil {
		return enfStat{}, false
	}
	dev := uint32(sx.Dev_major)<<20 | uint32(sx.Dev_minor)
	if sx.Mask&unix.STATX_MNT_ID != 0 {
		if d, ok := mountDev(sx.Mnt_id); ok {
			dev = d
		}
	}
	st := enfStat{Node: enfNode{Ino: sx.Ino, Dev: dev}, Dir: sx.Mode&unix.S_IFMT == unix.S_IFDIR, UID: sx.Uid}
	if t := sx.Mode & unix.S_IFMT; (t == unix.S_IFREG || t == unix.S_IFDIR) && flags&unix.AT_SYMLINK_NOFOLLOW == 0 {
		if fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0); err == nil {
			if g, err := unix.IoctlGetUint32(fd, fsIocGetVersion); err == nil {
				st.Generation = g
			}
			unix.Close(fd)
		}
	}
	return st, true
}

var mountDevs struct {
	sync.Mutex
	at   time.Time
	byID map[uint64]uint32
}

func mountDev(id uint64) (uint32, bool) {
	mountDevs.Lock()
	defer mountDevs.Unlock()
	if d, ok := mountDevs.byID[id]; ok && time.Since(mountDevs.at) < enfRefresh {
		return d, true
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	mountDevs.byID, mountDevs.at = map[uint64]uint32{}, time.Now()
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadString('\n')
		if p := strings.Fields(line); len(p) > 2 {
			if n, nerr := strconv.ParseUint(p[0], 10, 64); nerr == nil {
				if dev, ok := kernelDev(p[2]); ok {
					mountDevs.byID[n] = dev
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return 0, false
			}
			break
		}
	}
	d, ok := mountDevs.byID[id]
	return d, ok
}

func (f osEnfFS) Stat(p string) (enfStat, bool)  { return f.stat(p, 0) }
func (f osEnfFS) Lstat(p string) (enfStat, bool) { return f.stat(p, unix.AT_SYMLINK_NOFOLLOW) }

func (osEnfFS) Resolve(p string) (string, bool) {
	r, err := filepath.EvalSymlinks(p)
	return r, err == nil
}

func (osEnfFS) List(dir string) []string {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}
