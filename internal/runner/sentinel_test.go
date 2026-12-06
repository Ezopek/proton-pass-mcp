//go:build linux

package runner

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The synthetic stand-in executable of the process tests: a copy of the test binary named
// "sentinel" that acts on $PROTON_PASS_SESSION_DIR/scenario.json. It is not the backend and knows
// nothing of it. Without a scenario it prints "VAL:<item-id>" and, for --version, a fixed line.

const sentinelName = "sentinel"

func isSentinel() bool { return filepath.Base(os.Args[0]) == sentinelName }

func sessionDir() string { return os.Getenv("PROTON_PASS_SESSION_DIR") }

type childSpec struct {
	Kind     string  `json:"kind"` // hold | closed | setsid
	Pidfile  string  `json:"pidfile"`
	Lifetime float64 `json:"lifetime"`
}

type scenarioDoc struct {
	Stdout        string      `json:"stdout"`
	Stderr        string      `json:"stderr"`
	VersionStdout *string     `json:"version_stdout"`
	Exit          int         `json:"exit"`
	Signal        int         `json:"signal"`
	Sleep         float64     `json:"sleep"`
	Record        string      `json:"record"`
	StdinMode     string      `json:"stdin_mode"`
	Children      []childSpec `json:"children"`
	Flood         *struct {
		Stream string `json:"stream"`
		Bytes  int    `json:"bytes"`
	} `json:"flood"`
}

func b64(s string) []byte {
	if s == "" {
		return nil
	}
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}

func writeAll(f *os.File, b []byte) {
	for len(b) > 0 {
		n, err := f.Write(b)
		if err != nil {
			os.Exit(141)
		}
		b = b[n:]
	}
}

func writeAtomic(name string, v any) {
	data, _ := json.Marshal(v)
	tmp := filepath.Join(sessionDir(), name+".tmp")
	_ = os.WriteFile(tmp, data, 0o600)
	_ = os.Rename(tmp, filepath.Join(sessionDir(), name))
}

func sentinelMain() int {
	if len(os.Args) > 1 && os.Args[1] == "--hold" { // a background child: hold its inherited pipes
		return holdMain()
	}
	var sc *scenarioDoc
	if data, err := os.ReadFile(filepath.Join(sessionDir(), "scenario.json")); err == nil {
		sc = &scenarioDoc{}
		if json.Unmarshal(data, sc) != nil {
			return 70
		}
	}
	args := os.Args[1:]
	if sc == nil && len(args) == 1 && args[0] == "--version" {
		writeAll(os.Stdout, []byte("Proton Pass CLI 1.2.3 (abcdef0)\n"))
		return 0
	}
	if sc == nil {
		item := ""
		for _, a := range args {
			if v, ok := strings.CutPrefix(a, "--item-id="); ok {
				item = v
			}
		}
		time.Sleep(50 * time.Millisecond)
		writeAll(os.Stdout, []byte("VAL:"+item+"\n"))
		return 0
	}
	stdout, stderr := b64(sc.Stdout), b64(sc.Stderr)
	if len(args) == 1 && args[0] == "--version" && sc.VersionStdout != nil {
		stdout = b64(*sc.VersionStdout)
	}
	stdinInfo := map[string]any{}
	switch sc.StdinMode {
	case "all":
		data, _ := io.ReadAll(os.Stdin)
		sum := sha256.Sum256(data)
		stdinInfo = map[string]any{"stdin_len": len(data), "stdin_sha256": hex.EncodeToString(sum[:])}
	case "close":
		os.Stdin.Close()
	}
	if sc.Record != "" {
		writeRecord(sc.Record, stdinInfo)
	}
	for _, ch := range sc.Children {
		spawnChild(ch)
	}
	waitFor(sc.Children)
	if sc.Sleep > 0 {
		time.Sleep(time.Duration(sc.Sleep * float64(time.Second)))
	}
	writeAll(os.Stdout, stdout)
	writeAll(os.Stderr, stderr)
	if f := sc.Flood; f != nil {
		chunk := make([]byte, 65536)
		for i := range chunk {
			chunk[i] = 'x'
		}
		streams := []*os.File{os.Stdout}
		switch f.Stream {
		case "err":
			streams = []*os.File{os.Stderr}
		case "both":
			streams = []*os.File{os.Stdout, os.Stderr}
		}
		for _, s := range streams {
			for left := f.Bytes; left > 0; {
				n := min(left, len(chunk))
				writeAll(s, chunk[:n])
				left -= n
			}
		}
	}
	if sc.Signal != 0 {
		_ = syscall.Kill(os.Getpid(), syscall.Signal(sc.Signal))
		time.Sleep(5 * time.Second)
	}
	return sc.Exit
}

func writeRecord(name string, extra map[string]any) {
	buf := make([]byte, 16)
	n, err := os.Stdin.Read(buf)
	stdin := hex.EncodeToString(buf[:max(n, 0)])
	if err != nil && n == 0 && err != io.EOF {
		stdin = hex.EncodeToString([]byte("error"))
	}
	env := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	var fds []int
	var fdLinks []string
	for fd := 3; fd < 64; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil {
			continue
		}
		// the Go runtime's own epoll and event descriptors, and the cgroup file it reads for GOMAXPROCS, are not inherited ones
		if link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); err == nil && !strings.HasPrefix(link, "anon_inode:") && !strings.HasPrefix(link, "/sys/fs/cgroup/") {
			fds = append(fds, fd)
			fdLinks = append(fdLinks, link)
		}
	}
	cwd, _ := os.Getwd()
	pgid, _ := syscall.Getpgid(0)
	sid, _ := unix.Getsid(0)
	rec := map[string]any{"argv": os.Args, "env": env, "pid": os.Getpid(), "pgid": pgid, "sid": sid, "cwd": cwd,
		"stdin": stdin, "fds": fds, "fd_links": fdLinks}
	for k, v := range extra {
		rec[k] = v
	}
	writeAtomic(name, rec)
}

// spawnChild starts a background copy of the sentinel in the same group ("hold" keeps the inherited
// pipes, "closed" does not) or in its own session ("setsid", the escapee).
func spawnChild(spec childSpec) {
	cmd := exec.Command(os.Args[0], "--hold", spec.Kind, spec.Pidfile, fmt.Sprint(spec.Lifetime))
	cmd.Env = os.Environ()
	if spec.Kind == "hold" {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	} else if spec.Kind == "setsid" {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	_ = cmd.Start()
}

func holdMain() int {
	spec := childSpec{Kind: os.Args[2], Pidfile: os.Args[3]}
	fmt.Sscan(os.Args[4], &spec.Lifetime)
	if spec.Lifetime == 0 {
		spec.Lifetime = 120
	}
	pgid, _ := syscall.Getpgid(0)
	sid, _ := unix.Getsid(0)
	writeAtomic(spec.Pidfile, map[string]int{"pid": os.Getpid(), "pgid": pgid, "sid": sid})
	time.Sleep(time.Duration(spec.Lifetime * float64(time.Second)))
	return 0
}

func waitFor(children []childSpec) {
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		all := true
		for _, ch := range children {
			if _, err := os.Stat(filepath.Join(sessionDir(), ch.Pidfile)); err != nil {
				all = false
			}
		}
		if all {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
