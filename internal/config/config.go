// Package config reads the operator's configuration file into an immutable snapshot. The
// file is read again for every call and never written by this program; a defect of any
// kind is a Error and carries no part of the file.
package config

import (
	"io"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

// Schema is the value of the file's "schema" key.
const Schema = "protonpass-tools.config/v1"

// MaxBytes is the largest configuration file that is read.
const MaxBytes = 1024 * 1024

// SessionTypes are the accepted values of session.type.
var SessionTypes = []string{"user", "pat", "agent"}

// Selectors are the field selectors a vault's read list may hold.
var Selectors = []string{"login.username", "login.email", "login.password", "login.totp", "note.body"}

// Error is the one error Load returns for an unusable file.
type Error struct{ What string }

func (e *Error) Error() string { return "configuration unusable: " + e.What }

func fail(what string) error { return &Error{What: what} }

// Session names the backend's session directory and executable.
type Session struct {
	Directory  string
	Type       string
	Executable string
}

// Vault is the permission set of one vault, by the key the operator chose.
type Vault struct {
	Key     string
	VaultID string
	ShareID string
	Search  bool
	Titles  bool
	Read    []string
	// Independent standing permissions, all off by default; none implies another.
	Create       bool
	Update       bool
	Trash        bool
	Fill         bool
	FillOTP      bool
	FillFormless bool
	FillWWW      bool
}

// Snapshot is one validated reading of the file. Vaults are in file order.
type Snapshot struct {
	Session Session
	Vaults  []Vault
}

// Vault returns the vault with this key.
func (s Snapshot) Vault(key string) (Vault, bool) {
	for _, v := range s.Vaults {
		if v.Key == key {
			return v, true
		}
	}
	return Vault{}, false
}

// Load reads and validates the file at locator, which must be an absolute, normalized path.
func Load(locator string) (Snapshot, error) {
	if !absNormalized(locator) {
		return Snapshot{}, fail("locator")
	}
	data, err := readRegular(locator, MaxBytes)
	if err != nil {
		return Snapshot{}, err
	}
	return Parse(data)
}

// Parse validates the text of a configuration file.
func Parse(data []byte) (Snapshot, error) {
	if len(data) > MaxBytes {
		return Snapshot{}, fail("file size")
	}
	doc, err := strictjson.Parse(data)
	if err != nil {
		return Snapshot{}, fail("unreadable or invalid")
	}
	return build(doc)
}

func readRegular(path string, max int64) ([]byte, error) {
	f, err := openNonBlocking(path)
	if err != nil {
		return nil, fail("unreadable or invalid")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fail("unreadable or invalid")
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, fail("file")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fail("unreadable or invalid")
	}
	if int64(len(data)) > max {
		return nil, fail("file size")
	}
	return data, nil
}

func absNormalized(p string) bool {
	return p != "" && !strings.ContainsRune(p, 0) && filepath.IsAbs(p) && filepath.Clean(p) == p
}

func asObject(v any) (*strictjson.Object, bool) {
	o, ok := v.(*strictjson.Object)
	return o, ok
}

func hasKeys(o *strictjson.Object, required, optional []string) bool {
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
		if _, ok := o.Values[k]; !ok {
			return false
		}
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for _, k := range o.Keys {
		if !allowed[k] {
			return false
		}
	}
	return true
}

func build(doc any) (Snapshot, error) {
	top, ok := asObject(doc)
	if !ok || !hasKeys(top, []string{"schema", "session", "vaults"}, nil) || top.Values["schema"] != Schema {
		return Snapshot{}, fail("top level")
	}
	session, err := buildSession(top.Values["session"])
	if err != nil {
		return Snapshot{}, err
	}
	rawVaults, ok := asObject(top.Values["vaults"])
	if !ok || len(rawVaults.Keys) < 1 || len(rawVaults.Keys) > 64 {
		return Snapshot{}, fail("vaults")
	}
	snap := Snapshot{Session: session}
	vaultIDs, shareIDs := map[string]bool{}, map[string]bool{}
	for _, key := range rawVaults.Keys {
		if !validKey(key) {
			return Snapshot{}, fail("vault key")
		}
		v, err := buildVault(key, rawVaults.Values[key])
		if err != nil {
			return Snapshot{}, err
		}
		vaultIDs[v.VaultID], shareIDs[v.ShareID] = true, true
		snap.Vaults = append(snap.Vaults, v)
	}
	if len(vaultIDs) != len(snap.Vaults) || len(shareIDs) != len(snap.Vaults) {
		return Snapshot{}, fail("not one-to-one")
	}
	return snap, nil
}

func buildSession(raw any) (Session, error) {
	o, ok := asObject(raw)
	if !ok || len(o.Keys) != 3 || !hasKeys(o, []string{"directory", "type", "executable"}, nil) {
		return Session{}, fail("session")
	}
	dir, ok1 := o.Values["directory"].(string)
	exe, ok2 := o.Values["executable"].(string)
	if !ok1 || !ok2 || !absNormalized(dir) || !absNormalized(exe) {
		return Session{}, fail("session path")
	}
	typ, ok := o.Values["type"].(string)
	if !ok || !contains(SessionTypes, typ) {
		return Session{}, fail("session type")
	}
	return Session{Directory: dir, Type: typ, Executable: exe}, nil
}

var flagNames = []string{"search", "titles", "create", "update", "trash", "fill", "fill_otp", "fill_formless", "fill_www"}

func buildVault(key string, raw any) (Vault, error) {
	o, ok := asObject(raw)
	if !ok || !hasKeys(o, []string{"vault_id", "share_id"}, append([]string{"read"}, flagNames...)) {
		return Vault{}, fail("vault entry")
	}
	vaultID, ok1 := o.Values["vault_id"].(string)
	shareID, ok2 := o.Values["share_id"].(string)
	if !ok1 || !ok2 || !opaqueID(vaultID) || !opaqueID(shareID) {
		return Vault{}, fail("vault ids")
	}
	flags := map[string]bool{}
	for _, name := range flagNames {
		value, present := o.Values[name]
		if !present {
			continue
		}
		b, ok := value.(bool)
		if !ok {
			return Vault{}, fail("flag")
		}
		flags[name] = b
	}
	read := []string{}
	if value, present := o.Values["read"]; present {
		list, ok := value.([]any)
		if !ok {
			return Vault{}, fail("selector")
		}
		seen := map[string]bool{}
		for _, item := range list {
			s, ok := item.(string)
			if !ok || !contains(Selectors, s) {
				return Vault{}, fail("selector")
			}
			if seen[s] {
				return Vault{}, fail("read")
			}
			seen[s] = true
			read = append(read, s)
		}
	}
	return Vault{Key: key, VaultID: vaultID, ShareID: shareID, Search: flags["search"], Titles: flags["titles"], Read: read,
		Create: flags["create"], Update: flags["update"], Trash: flags["trash"], Fill: flags["fill"], FillOTP: flags["fill_otp"],
		FillFormless: flags["fill_formless"], FillWWW: flags["fill_www"]}, nil
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// validKey reports whether key fully matches [a-z0-9][a-z0-9_-]{0,63}.
func validKey(key string) bool {
	if len(key) < 1 || len(key) > 64 {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// opaqueID reports whether s is a non-empty id of at most 512 bytes without control, format
// or line/paragraph separator characters.
func opaqueID(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return false
		}
	}
	return true
}
