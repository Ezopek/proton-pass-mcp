package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// absPath builds an absolute, normalized path that is valid on the running system.
func absPath(parts ...string) string {
	root := string(filepath.Separator)
	if vol := filepath.VolumeName(os.TempDir()); vol != "" {
		root = vol + root
	}
	return filepath.Join(append([]string{root}, parts...)...)
}

type obj = map[string]any

func vault(over obj) obj {
	base := obj{"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": false, "read": []any{"login.password"}}
	for k, v := range over {
		base[k] = v
	}
	return base
}

func session() obj {
	return obj{"directory": absPath("syn", "d1"), "type": "user", "executable": absPath("syn", "bin", "pass-cli")}
}

func cfg(over obj) obj {
	base := obj{"schema": Schema, "session": session(), "vaults": obj{"work": vault(nil)}}
	for k, v := range over {
		base[k] = v
	}
	return base
}

func raw(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func isConfigError(err error) bool {
	var ce *Error
	return errors.As(err, &ce)
}

// disabledThenRecovers: the defect is an Error for the read, and the next read of a valid file proceeds.
func disabledThenRecovers(t *testing.T, defective []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	write(t, path, raw(t, cfg(nil)))
	if _, err := Load(path); err != nil {
		t.Fatalf("control: %v", err)
	}
	write(t, path, defective)
	if _, err := Load(path); !isConfigError(err) {
		t.Fatalf("defect %q: error %v", defective, err)
	}
	write(t, path, raw(t, cfg(nil))) // no latch, no last-good fallback
	if _, err := Load(path); err != nil {
		t.Fatalf("recovery: %v", err)
	}
}

func TestH1FileMissing(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent.json")); !isConfigError(err) {
		t.Fatal(err)
	}
}

func TestH1PathIsADirectory(t *testing.T) {
	if _, err := Load(t.TempDir()); !isConfigError(err) {
		t.Fatal(err)
	}
}

func TestH1MalformedJSONVariants(t *testing.T) {
	good := string(raw(t, cfg(nil)))
	cases := map[string]string{
		"garbage":       "not json",
		"empty":         "",
		"truncated":     `{"schema": "` + Schema + `", `,
		"trailing data": good + " {}",
		"invalid utf-8": "{\"schema\": \"\xff\"}",
		"bom":           "\xef\xbb\xbf" + good,
		"nan":           `{"schema": "` + Schema + `", "x": NaN}`,
		"infinity":      `{"schema": "` + Schema + `", "x": Infinity}`,
		"array":         "[]",
		"string":        `"x"`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) { disabledThenRecovers(t, []byte(doc)) })
	}
}

func TestH1DuplicateKeysAtEveryLevel(t *testing.T) {
	good := string(raw(t, cfg(nil)))
	cases := map[string]string{
		"top":         good[:len(good)-1] + `, "schema": "` + Schema + `"}`,
		"session":     strings.Replace(good, `"type":"user"`, `"type":"user","type":"pat"`, 1),
		"vaults":      strings.Replace(good, `"vaults":{`, `"vaults":{"work":{},`, 1),
		"vault entry": strings.Replace(good, `"search":true`, `"search":true,"search":false`, 1),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if doc == good {
				t.Fatal("the case did not change the document")
			}
			var naive any
			if err := json.Unmarshal([]byte(doc), &naive); err != nil {
				t.Fatalf("a naive parser would reject it too: %v", err) // each case is JSON the standard decoder accepts
			}
			disabledThenRecovers(t, []byte(doc))
		})
	}
}

func TestH1SchemaAndUnknownKeys(t *testing.T) {
	without := func(key string) obj {
		c := cfg(nil)
		delete(c, key)
		return c
	}
	sess := session()
	sess["x"] = 1
	cases := map[string]any{
		"wrong schema":             cfg(obj{"schema": "protonpass-tools.config/v2"}),
		"schema not str":           cfg(obj{"schema": 1}),
		"unknown top key":          cfg(obj{"extra": obj{}}),
		"missing session":          without("session"),
		"missing vaults":           without("vaults"),
		"missing schema":           without("schema"),
		"unknown vault key delete": cfg(obj{"vaults": obj{"work": vault(obj{"delete": true})}}),
		"unknown vault key export": cfg(obj{"vaults": obj{"work": vault(obj{"export": true})}}),
		"unknown vault key note":   cfg(obj{"vaults": obj{"work": vault(obj{"note": []any{"note.body"}})}}),
		"unknown session key":      cfg(obj{"session": sess}),
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) { disabledThenRecovers(t, raw(t, c)) })
	}
}

func TestH1UnknownOrFutureSelectors(t *testing.T) {
	for _, selector := range []string{"note.text", "note", "NOTE.BODY", "note.body ", "login.totp ", "login.url", "login", "",
		"LOGIN.PASSWORD", "login.password "} {
		t.Run(selector, func(t *testing.T) {
			disabledThenRecovers(t, raw(t, cfg(obj{"vaults": obj{"work": vault(obj{"read": []any{selector}})}})))
		})
	}
}

func TestH1SessionDefects(t *testing.T) {
	with := func(over obj) obj {
		s := session()
		for k, v := range over {
			s[k] = v
		}
		return s
	}
	missing := session()
	delete(missing, "directory")
	d1 := absPath("syn", "d1")
	cases := map[string]obj{
		"relative directory":       with(obj{"directory": "syn/d1"}),
		"unnormalized directory":   with(obj{"directory": absPath("syn") + string(filepath.Separator) + ".." + string(filepath.Separator) + "syn" + string(filepath.Separator) + "d1"}),
		"trailing slash directory": with(obj{"directory": d1 + string(filepath.Separator)}),
		"double slash directory":   with(obj{"directory": absPath("syn") + string(filepath.Separator) + string(filepath.Separator) + "d1"}),
		"nul directory":            with(obj{"directory": absPath("syn", "d") + "\x001"}),
		"relative executable":      with(obj{"executable": "pass-cli"}),
		"unnormalized executable":  with(obj{"executable": absPath("syn") + string(filepath.Separator) + "." + string(filepath.Separator) + "bin" + string(filepath.Separator) + "pass-cli"}),
		"unknown type":             with(obj{"type": "root"}),
		"type not str":             with(obj{"type": 1}),
		"missing directory":        missing,
		"directory not str":        with(obj{"directory": 5}),
		"empty executable":         with(obj{"executable": ""}),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) { disabledThenRecovers(t, raw(t, cfg(obj{"session": s}))) })
	}
	for _, typ := range SessionTypes {
		snap, err := Parse(raw(t, cfg(obj{"session": with(obj{"type": typ})})))
		if err != nil || snap.Session.Type != typ {
			t.Errorf("type %s: %v", typ, err)
		}
	}
}

func TestH1VaultMapDefects(t *testing.T) {
	many := obj{}
	for i := 0; i < 65; i++ {
		many["v"+strings.Repeat("x", 0)+itoa(i)] = vault(obj{"vault_id": "V" + itoa(i), "share_id": "S" + itoa(i)})
	}
	drop := func(key string) obj {
		v := vault(nil)
		delete(v, key)
		return v
	}
	cases := map[string]any{
		"no vaults":                   obj{},
		"65 vaults":                   many,
		"vaults not object":           []any{},
		"uppercase key":               obj{"Work": vault(nil)},
		"leading dash key":            obj{"-work": vault(nil)},
		"leading underscore key":      obj{"_work": vault(nil)},
		"space key":                   obj{"my work": vault(nil)},
		"unicode key":                 obj{"wörk": vault(nil)},
		"65 char key":                 obj{strings.Repeat("a", 65): vault(nil)},
		"empty key":                   obj{"": vault(nil)},
		"trailing newline key":        obj{"work\n": vault(nil)},
		"duplicate vault_id":          obj{"a": vault(nil), "b": vault(obj{"share_id": "S-2"})},
		"duplicate share_id":          obj{"a": vault(nil), "b": vault(obj{"vault_id": "V-2"})},
		"missing vault_id":            obj{"a": drop("vault_id")},
		"missing share_id":            obj{"a": drop("share_id")},
		"empty vault_id":              obj{"a": vault(obj{"vault_id": ""})},
		"empty share_id":              obj{"a": vault(obj{"share_id": ""})},
		"vault_id not str":            obj{"a": vault(obj{"vault_id": 1})},
		"vault_id too long":           obj{"a": vault(obj{"vault_id": strings.Repeat("x", 513)})},
		"vault_id multibyte too long": obj{"a": vault(obj{"vault_id": strings.Repeat("é", 257)})},
		"vault_id control char":       obj{"a": vault(obj{"vault_id": "V\n1"})},
		"vault_id format char":        obj{"a": vault(obj{"vault_id": "V​1"})},
		"search not bool":             obj{"a": vault(obj{"search": "yes"})},
		"search int":                  obj{"a": vault(obj{"search": 1})},
		"titles null":                 obj{"a": vault(obj{"titles": nil})},
		"read not list":               obj{"a": vault(obj{"read": "login.password"})},
		"read duplicate":              obj{"a": vault(obj{"read": []any{"login.password", "login.password"}})},
		"read non-str":                obj{"a": vault(obj{"read": []any{1}})},
		"read list element":           obj{"a": vault(obj{"read": []any{[]any{}}})},
		"read object element":         obj{"a": vault(obj{"read": []any{obj{}}})},
		"read null element":           obj{"a": vault(obj{"read": []any{nil}})},
		"read bool element":           obj{"a": vault(obj{"read": []any{true}})},
		"entry not object":            obj{"a": []any{}},
	}
	for name, vaults := range cases {
		t.Run(name, func(t *testing.T) { disabledThenRecovers(t, raw(t, cfg(obj{"vaults": vaults}))) })
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestH1BoundaryValuesThatAreValid(t *testing.T) {
	edge := obj{
		"k" + strings.Repeat("x", 63): vault(obj{"vault_id": strings.Repeat("x", 512), "share_id": strings.Repeat("é", 256)}),
		"0-_9":                        vault(obj{"vault_id": "V-last", "share_id": "S-last", "read": []any{}, "search": false, "titles": true}),
	}
	for i := 0; i < 62; i++ {
		edge["v"+itoa(i)] = vault(obj{"vault_id": "V" + itoa(i), "share_id": "S" + itoa(i)})
	}
	if len(edge) != 64 {
		t.Fatal(len(edge))
	}
	snap, err := Parse(raw(t, cfg(obj{"vaults": edge})))
	if err != nil || len(snap.Vaults) != 64 {
		t.Fatalf("%v %d", err, len(snap.Vaults))
	}
}

func TestH1DefaultsForOmittedSearchTitlesRead(t *testing.T) {
	snap, err := Parse(raw(t, cfg(obj{"vaults": obj{"w": obj{"vault_id": "V", "share_id": "S"}}})))
	if err != nil {
		t.Fatal(err)
	}
	want := Vault{Key: "w", VaultID: "V", ShareID: "S", Read: []string{}}
	if !reflect.DeepEqual(snap.Vaults, []Vault{want}) {
		t.Fatalf("%#v", snap.Vaults)
	}
}

func TestH1WriteFlagsDefaultOffAndMustBeBooleans(t *testing.T) {
	snap, err := Parse(raw(t, cfg(obj{"vaults": obj{"w": obj{"vault_id": "V", "share_id": "S", "create": true}}})))
	if err != nil {
		t.Fatal(err)
	}
	v := snap.Vaults[0]
	if !v.Create || v.Update || v.Trash || v.Search || v.Titles || len(v.Read) != 0 { // create adds no read, search or title permission
		t.Fatalf("%#v", v)
	}
	for _, flags := range []obj{{"create": "yes"}, {"update": 1}, {"create": nil}, {"update": []any{true}}, {"delete": true}, {"export": true}} {
		entry := obj{"vault_id": "V", "share_id": "S"}
		for k, val := range flags {
			entry[k] = val
		}
		if _, err := Parse(raw(t, cfg(obj{"vaults": obj{"w": entry}}))); !isConfigError(err) {
			t.Errorf("%v: %v", flags, err)
		}
	}
}

func TestH1FillFlagsAreRead(t *testing.T) {
	entry := obj{"vault_id": "V", "share_id": "S", "fill": true, "fill_otp": true, "fill_formless": true, "fill_www": true, "trash": true, "update": true}
	snap, err := Parse(raw(t, cfg(obj{"vaults": obj{"w": entry}})))
	if err != nil {
		t.Fatal(err)
	}
	v := snap.Vaults[0]
	if !(v.Fill && v.FillOTP && v.FillFormless && v.FillWWW && v.Trash && v.Update) || v.Create {
		t.Fatalf("%#v", v)
	}
}

func TestH1OversizeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	good := raw(t, cfg(nil))
	write(t, path, append(append([]byte{}, good...), []byte(strings.Repeat(" ", MaxBytes+1))...))
	if _, err := Load(path); !isConfigError(err) {
		t.Fatal(err)
	}
	write(t, path, append(append([]byte{}, good...), []byte(strings.Repeat(" ", 1000))...)) // whitespace within the limit is fine
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestH1UnusableLocators(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	write(t, path, raw(t, cfg(nil)))
	sep := string(filepath.Separator)
	cases := map[string]string{
		"empty":          "",
		"relative":       "config.json",
		"dot relative":   "." + sep + "config.json",
		"unnormalized":   filepath.Dir(path) + sep + "x" + sep + ".." + sep + "config.json",
		"trailing slash": path + sep,
		"nul":            path + "\x00",
	}
	for name, locator := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(locator); !isConfigError(err) {
				t.Fatalf("%q: %v", locator, err)
			}
		})
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestH1NoLastGoodFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	write(t, path, raw(t, cfg(nil)))
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	write(t, path, []byte("{"))
	for i := 0; i < 3; i++ {
		if _, err := Load(path); !isConfigError(err) {
			t.Fatal(err)
		}
	}
}

func TestSnapshotsAreIndependentPerLoadAndKeepFileOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	write(t, path, []byte(`{"schema":"`+Schema+`","session":`+string(raw(t, session()))+`,"vaults":{"zeta":`+
		string(raw(t, vault(obj{"vault_id": "V-z", "share_id": "S-z"})))+`,"alpha":`+string(raw(t, vault(nil)))+`}}`))
	a, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if a.Vaults[0].Key != "zeta" || a.Vaults[1].Key != "alpha" {
		t.Fatalf("order %v", a.Vaults)
	}
	write(t, path, raw(t, cfg(obj{"vaults": obj{"other": vault(obj{"vault_id": "V-9", "share_id": "S-9"})}})))
	b, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Vaults) != 2 || len(b.Vaults) != 1 || b.Vaults[0].Key != "other" {
		t.Fatal("the first snapshot changed or the second is wrong")
	}
	if _, ok := a.Vault("alpha"); !ok {
		t.Fatal("lookup")
	}
	if _, ok := a.Vault("other"); ok {
		t.Fatal("lookup of a vault from another reading")
	}
}

func TestErrorCarriesNoFileContent(t *testing.T) {
	_, err := Parse([]byte(`{"schema":"SENTINEL-SECRET"}`))
	if !isConfigError(err) || strings.Contains(err.Error(), "SENTINEL") {
		t.Fatal(err)
	}
}
