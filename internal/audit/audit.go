// Package audit appends one JSON line per tool call to the audit log: fixed words and opaque
// ids, never a value. A line that cannot be written is an error the caller must fail closed on.
package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

// Record is one audit line: the keys of the line and their values (nil is written as null).
type Record map[string]any

// Time formats an instant the way the log and the receipts show it.
func Time(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// Encode renders the line: compact, keys sorted, ASCII only, ending in a newline.
func Encode(r Record) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(map[string]any(r)); err != nil { // Encode sorts map keys and ends the line
		return nil, err
	}
	return strictjson.EscapeNonASCII(buf.Bytes()), nil
}

// Append writes the line for r to the file at path, creating the file (mode 0600) and its
// directory (mode 0700) when missing. The file is never reached through a symbolic link and
// must be a regular file.
func Append(path string, r Record) error {
	line, err := Encode(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := openAppend(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("audit log")
	}
	n, err := f.Write(line)
	if err != nil || n != len(line) {
		return errors.New("audit log")
	}
	return nil
}
