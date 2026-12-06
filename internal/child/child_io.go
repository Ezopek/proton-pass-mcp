package child

import (
	"io"
	"os"
	"strings"
)

const chunk = 65536

// feed writes data to the child's stdin in chunks and closes it: a child that closed its end has
// all it will read, and the failed write ends the feed.
func feed(w *os.File, data []byte) {
	defer w.Close()
	for len(data) > 0 {
		n := min(len(data), chunk)
		written, err := w.Write(data[:n])
		data = data[written:]
		if err != nil {
			return
		}
	}
}

// drain reads one pipe to its end, whatever the sink keeps.
func drain(f *os.File, sink Sink) {
	buf := make([]byte, chunk)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			sink.Feed(append([]byte(nil), buf[:n]...))
		}
		if err != nil || (n == 0 && err == io.EOF) {
			return
		}
	}
}

// environment is the inherited environment with the one variable of the spec put in place of any
// inherited variable of that name.
func environment(spec Spec) []string {
	inherited := os.Environ()
	if spec.EnvName == "" {
		return inherited
	}
	env := make([]string, 0, len(inherited)+1)
	for _, kv := range inherited {
		if !strings.HasPrefix(kv, spec.EnvName+"=") {
			env = append(env, kv)
		}
	}
	return append(env, spec.EnvName+"="+spec.EnvValue)
}
