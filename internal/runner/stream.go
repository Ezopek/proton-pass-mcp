package runner

import (
	"io"
	"sync"
)

const chunk = 65536

// capture is the bytes read from one pipe, up to its limit and one byte more.
type capture struct {
	mu    sync.Mutex
	buf   []byte
	limit int
}

// snapshot is a copy of what was read so far.
func (c *capture) snapshot() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf...)
}

type eventKind int

const (
	evOutEOF eventKind = iota
	evErrEOF
	evLimit
	evExit
)

// readStream reads one pipe into its capture until EOF or one byte over the limit.
func readStream(f io.Reader, c *capture, eof eventKind, events chan<- eventKind) {
	tmp := make([]byte, chunk)
	for {
		c.mu.Lock()
		room := c.limit + 1 - len(c.buf)
		c.mu.Unlock()
		if room > chunk {
			room = chunk
		}
		n, err := f.Read(tmp[:room])
		c.mu.Lock()
		c.buf = append(c.buf, tmp[:n]...)
		over := len(c.buf) > c.limit
		c.mu.Unlock()
		if over {
			events <- evLimit
			return
		}
		if err != nil {
			events <- eof
			return
		}
	}
}
