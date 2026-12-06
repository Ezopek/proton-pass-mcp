// Package strictjson parses one JSON document the way this server's inputs need it:
// an object with a repeated key, a NaN or Infinity constant, invalid UTF-8, a lone
// surrogate escape, trailing data or excessive nesting is an error, never a value
// that "wins" silently. Objects keep the order of their keys.
package strictjson

import (
	"bytes"
	"errors"
	"unicode/utf8"
)

// MaxDepth is the deepest nesting of arrays and objects Parse accepts.
const MaxDepth = 256

// ErrSyntax is the only error Parse returns. It carries no part of the input.
var ErrSyntax = errors.New("strictjson: invalid JSON")

// Number is a JSON number kept as its literal text.
type Number string

// IsInt reports whether the literal is an integer (no fraction, no exponent).
func (n Number) IsInt() bool {
	for _, c := range []byte(n) {
		if c == '.' || c == 'e' || c == 'E' {
			return false
		}
	}
	return true
}

// Object is a JSON object: its keys in document order, and the values by key.
type Object struct {
	Keys   []string
	Values map[string]any
}

// Parse returns nil, string, bool, Number, []any or *Object.
func Parse(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, ErrSyntax
	}
	p := parser{data: data}
	p.skipSpace()
	value, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.data) {
		return nil, ErrSyntax
	}
	return value, nil
}

type parser struct {
	data []byte
	pos  int
}

func (p *parser) skipSpace() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) literal(word string, value any) (any, error) {
	if !bytes.HasPrefix(p.data[p.pos:], []byte(word)) {
		return nil, ErrSyntax
	}
	p.pos += len(word)
	return value, nil
}

func (p *parser) value(depth int) (any, error) {
	if p.pos >= len(p.data) {
		return nil, ErrSyntax
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object(depth + 1)
	case c == '[':
		return p.array(depth + 1)
	case c == '"':
		return p.str()
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	case c == 'n':
		return p.literal("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	}
	return nil, ErrSyntax // including NaN, Infinity and -Infinity
}

func (p *parser) object(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, ErrSyntax
	}
	p.pos++ // {
	obj := &Object{Values: map[string]any{}}
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, ErrSyntax
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := obj.Values[key]; dup {
			return nil, ErrSyntax
		}
		p.skipSpace()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, ErrSyntax
		}
		p.pos++
		p.skipSpace()
		value, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		obj.Keys = append(obj.Keys, key)
		obj.Values[key] = value
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, ErrSyntax
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return obj, nil
		default:
			return nil, ErrSyntax
		}
	}
}

func (p *parser) array(depth int) (any, error) {
	if depth > MaxDepth {
		return nil, ErrSyntax
	}
	p.pos++ // [
	list := []any{}
	p.skipSpace()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return list, nil
	}
	for {
		p.skipSpace()
		value, err := p.value(depth)
		if err != nil {
			return nil, err
		}
		list = append(list, value)
		p.skipSpace()
		if p.pos >= len(p.data) {
			return nil, ErrSyntax
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return list, nil
		default:
			return nil, ErrSyntax
		}
	}
}

func (p *parser) number() (any, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
	}
	digits := func() int {
		n := 0
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
			n++
		}
		return n
	}
	if p.pos < len(p.data) && p.data[p.pos] == '0' {
		p.pos++
	} else if digits() == 0 {
		return nil, ErrSyntax
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if digits() == 0 {
			return nil, ErrSyntax
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if digits() == 0 {
			return nil, ErrSyntax
		}
	}
	return Number(p.data[start:p.pos]), nil
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	return r, true
}

func (p *parser) str() (string, error) {
	p.pos++ // opening quote
	var out []byte
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out), nil
		case c < 0x20:
			return "", ErrSyntax
		case c != '\\':
			out = append(out, c)
			p.pos++
			continue
		}
		p.pos++
		if p.pos >= len(p.data) {
			return "", ErrSyntax
		}
		esc := p.data[p.pos]
		p.pos++
		switch esc {
		case '"', '\\', '/':
			out = append(out, esc)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := hex4(p.data[p.pos:])
			if !ok {
				return "", ErrSyntax
			}
			p.pos += 4
			switch {
			case r >= 0xDC00 && r <= 0xDFFF:
				return "", ErrSyntax // a lone low surrogate
			case r >= 0xD800 && r <= 0xDBFF:
				if p.pos+1 >= len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
					return "", ErrSyntax // a lone high surrogate
				}
				low, ok := hex4(p.data[p.pos+2:])
				if !ok || low < 0xDC00 || low > 0xDFFF {
					return "", ErrSyntax
				}
				p.pos += 6
				r = 0x10000 + (r-0xD800)<<10 + (low - 0xDC00)
			}
			out = utf8.AppendRune(out, r)
		default:
			return "", ErrSyntax
		}
	}
	return "", ErrSyntax
}

// EscapeNonASCII rewrites every non-ASCII character of an encoded JSON document as a
// \uXXXX escape (a surrogate pair above U+FFFF), so that the text is pure ASCII. Non-ASCII
// can only occur inside strings, where the escape means the same character.
func EscapeNonASCII(encoded []byte) []byte {
	ascii := true
	for _, b := range encoded {
		if b >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return encoded
	}
	out := make([]byte, 0, len(encoded)+16)
	for i := 0; i < len(encoded); {
		if encoded[i] < 0x80 {
			out = append(out, encoded[i])
			i++
			continue
		}
		r, size := utf8.DecodeRune(encoded[i:])
		i += size
		if r >= 0x10000 {
			r -= 0x10000
			out = appendU(out, 0xD800+(r>>10))
			out = appendU(out, 0xDC00+(r&0x3FF))
			continue
		}
		out = appendU(out, r)
	}
	return out
}

func appendU(out []byte, r rune) []byte {
	const digits = "0123456789abcdef"
	return append(out, '\\', 'u', digits[r>>12&0xF], digits[r>>8&0xF], digits[r>>4&0xF], digits[r&0xF])
}
