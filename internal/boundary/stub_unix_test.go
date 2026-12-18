//go:build linux || darwin

package boundary

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The synthetic stand-in for the backend: a copy of the test binary named "community-stub". It is not
// the backend and knows nothing of it. It is scripted by verb from $XDG_CONFIG_HOME/state.json:
// {"<verb>": {"stdout_b64": ..., "exit": 0, "ignore_stdin": false, "sleep": 0}} for the verbs vaults,
// list, get, create, update, trash, trash-list, trash-restore and version. It appends one record per
// call to $XDG_CONFIG_HOME/record.jsonl (argv without the program, the sorted environment names, the
// HOME and XDG_CONFIG_HOME values and the exact stdin bytes as hex) and reads stdin only when argv
// names a --secret-file=NAME=-, unless the scenario says ignore_stdin. When the file "want_ran" exists in
// the session directory it also writes "ran.json" there. It never touches the network.

const stubName = "community-stub"

func isStub() bool { return filepath.Base(os.Args[0]) == stubName }

type scenario struct {
	Stdout      string  `json:"stdout_b64"`
	Exit        int     `json:"exit"`
	IgnoreStdin bool    `json:"ignore_stdin"`
	Sleep       float64 `json:"sleep"`
	Flood       int     `json:"flood"`
}

func stubMain() int {
	config := os.Getenv("XDG_CONFIG_HOME")
	if _, err := os.Stat(filepath.Join(config, "want_ran")); err == nil {
		_ = os.WriteFile(filepath.Join(config, "ran.json"), []byte("{}"), 0o600)
	}
	args := os.Args[1:]
	verb := "?"
	switch {
	case len(args) == 1 && args[0] == "--version":
		verb = "version"
	case len(args) > 2 && args[1] == "vaults" && args[2] == "list":
		verb = "vaults"
	case len(args) > 2 && args[1] == "items":
		verb = args[2]
	case len(args) > 2 && args[1] == "trash":
		verb = "trash-" + args[2]
	}
	state := map[string]scenario{}
	if data, err := os.ReadFile(filepath.Join(config, "state.json")); err == nil {
		if json.Unmarshal(data, &state) != nil {
			return 70
		}
	}
	sc := state[verb]
	var stdin []byte
	if slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--secret-file=") }) && !sc.IgnoreStdin {
		stdin, _ = io.ReadAll(os.Stdin)
	}
	if verb != "version" {
		names := []string{}
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			names = append(names, k)
		}
		slices.Sort(names)
		rec, _ := json.Marshal(map[string]any{"argv": args, "env_names": names, "home": os.Getenv("HOME"), "xdg": config,
			"stdin_hex": hexOf(stdin), "verb": verb})
		f, err := os.OpenFile(filepath.Join(config, "record.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return 71
		}
		_, _ = f.Write(append(rec, '\n'))
		f.Close()
	}
	if sc.Sleep > 0 {
		time.Sleep(time.Duration(sc.Sleep * float64(time.Second)))
	}
	if verb == "version" && sc.Stdout == "" && sc.Flood == 0 {
		_, _ = os.Stdout.WriteString("Proton Pass CLI 1.2.3 (abcdef0)\n")
	} else {
		out, _ := base64.StdEncoding.DecodeString(sc.Stdout)
		_, _ = os.Stdout.Write(out)
	}
	if sc.Flood > 0 {
		_, _ = os.Stdout.Write([]byte(strings.Repeat("x", sc.Flood)))
	}
	return sc.Exit
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}
