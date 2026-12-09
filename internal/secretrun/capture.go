package secretrun

import (
	"bytes"
	"unicode/utf8"
)

// Mask replaces every exact occurrence of the secret in the output.
var Mask = []byte("[masked]")

// Capture is what one output stream of the command leaves: the text with every exact occurrence of
// the secret replaced by [masked], cut to the limit after the replacement. Feed takes the raw
// chunks as they come off the pipe; Finish ends the stream. A Capture is fed by one goroutine at a
// time and read after the stream has ended. Port of Capture in the Python server's secret_run.py.
type Capture struct {
	secret    []byte // empty means there is nothing to hide
	limit     int
	held      []byte // the last len(secret)-1 raw bytes: the start of a value whose rest has not arrived yet
	kept      []byte
	count     int
	truncated bool
}

// NewCapture hides secret in the output and keeps at most limit bytes of it.
func NewCapture(secret []byte, limit int) *Capture {
	return &Capture{secret: secret, limit: limit}
}

// Feed takes the next chunk of the stream.
func (c *Capture) Feed(chunk []byte) {
	if len(c.secret) == 0 {
		c.keep(chunk)
		return
	}
	data := append(append([]byte(nil), c.held...), chunk...)
	var out []byte
	pos := 0
	for {
		at := bytes.Index(data[pos:], c.secret)
		if at < 0 {
			break
		}
		at += pos
		out = append(append(out, data[pos:at]...), Mask...)
		c.count++
		pos = at + len(c.secret)
	}
	cut := max(pos, len(data)-len(c.secret)+1)
	out = append(out, data[pos:cut]...)
	c.held = data[cut:]
	c.keep(out)
}

// Finish ends the stream: the held start of a value that never completed is output as it is.
func (c *Capture) Finish() {
	held := c.held
	c.held = nil
	c.keep(held)
}

func (c *Capture) keep(data []byte) {
	room := max(c.limit-len(c.kept), 0)
	if len(data) > room {
		c.truncated = true
		data = data[:room]
	}
	c.kept = append(c.kept, data...)
}

// Count is the number of exact occurrences of the secret that were replaced.
func (c *Capture) Count() int { return c.count }

// Truncated reports whether anything was cut to keep to the limit.
func (c *Capture) Truncated() bool { return c.truncated }

// Text is the kept output as text: bytes that are not UTF-8 become U+FFFD as Python's
// decode("utf-8", "replace") makes them (one per maximal invalid subpart).
func (c *Capture) Text() string { return decodeReplace(c.kept) }

// decodeReplace decodes UTF-8 and replaces each maximal subpart of an ill-formed sequence with one
// U+FFFD, the way Python does (Unicode 15, section 3.9, "best practice").
func decodeReplace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	out := make([]byte, 0, len(b)+8)
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r != utf8.RuneError || size > 1 {
			out = append(out, b[:size]...)
			b = b[size:]
			continue
		}
		out = utf8.AppendRune(out, utf8.RuneError)
		b = b[invalidPrefix(b):]
	}
	return string(out)
}

// invalidPrefix is the length of the maximal subpart of an ill-formed sequence at the start of b:
// the lead byte and the continuation bytes that could still have made it well-formed.
func invalidPrefix(b []byte) int {
	lo, hi := byte(0x80), byte(0xBF)
	need := 0
	switch lead := b[0]; {
	case lead >= 0xC2 && lead <= 0xDF:
		need = 1
	case lead >= 0xE0 && lead <= 0xEF:
		need = 2
		if lead == 0xE0 {
			lo = 0xA0
		} else if lead == 0xED {
			hi = 0x9F
		}
	case lead >= 0xF0 && lead <= 0xF4:
		need = 3
		if lead == 0xF0 {
			lo = 0x90
		} else if lead == 0xF4 {
			hi = 0x8F
		}
	default:
		return 1 // a stray continuation byte, C0, C1 or F5..FF
	}
	n := 1
	for ; n <= need && n < len(b); n++ {
		if b[n] < lo || b[n] > hi {
			break
		}
		lo, hi = 0x80, 0xBF // only the first continuation byte has a narrower range
	}
	return n
}
