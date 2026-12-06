package strictjson

import (
	"strings"
	"testing"
)

func TestParseRejects(t *testing.T) {
	bad := map[string]string{
		"duplicate top":       `{"a":1,"a":2}`,
		"duplicate nested":    `{"a":{"b":1,"b":2}}`,
		"duplicate in array":  `[{"a":1,"a":1}]`,
		"duplicate escaped":   `{"a":1,"a":2}`,
		"NaN":                 `{"a":NaN}`,
		"Infinity":            `{"a":Infinity}`,
		"negative Infinity":   `{"a":-Infinity}`,
		"trailing data":       `{} {}`,
		"trailing comma":      `{"a":1,}`,
		"empty":               ``,
		"garbage":             `not json`,
		"truncated":           `{"a":`,
		"bom":                 "\xef\xbb\xbf{}",
		"invalid utf-8":       "{\"a\":\"\xff\"}",
		"lone high surrogate": `{"a":"\ud800"}`,
		"lone low surrogate":  `{"a":"\udc00"}`,
		"control character":   "{\"a\":\"\x01\"}",
		"bad escape":          `{"a":"\x"}`,
		"leading zero":        `[01]`,
		"bare minus":          `[-]`,
		"bare dot":            `[1.]`,
		"too deep":            strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1),
	}
	for name, doc := range bad {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted %q", name, doc)
		}
	}
}

func TestParseAccepts(t *testing.T) {
	good := []string{`{}`, `[]`, `"x"`, `1`, `-1.5e+3`, `null`, ` {"a" : [1, 2, {"b": true}] , "c": "😀"} `,
		strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth)}
	for _, doc := range good {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("rejected %q: %v", doc, err)
		}
	}
}

func TestObjectKeepsKeyOrderAndValues(t *testing.T) {
	v, err := Parse([]byte(`{"b":1,"a":"xé😀","c":[null,false]}`))
	if err != nil {
		t.Fatal(err)
	}
	obj := v.(*Object)
	if strings.Join(obj.Keys, ",") != "b,a,c" {
		t.Fatalf("keys %v", obj.Keys)
	}
	if obj.Values["a"] != "xé\U0001F600" || obj.Values["b"] != Number("1") {
		t.Fatalf("values %#v", obj.Values)
	}
}

func TestNumberIsInt(t *testing.T) {
	for lit, want := range map[string]bool{"1": true, "-7": true, "1.0": false, "1e2": false, "1E2": false} {
		if got := Number(lit).IsInt(); got != want {
			t.Errorf("%s: %v", lit, got)
		}
	}
}

func TestEscapeNonASCII(t *testing.T) {
	got := string(EscapeNonASCII([]byte("{\"a\":\"z\u00f3\u0142w \U0001F600\"}")))
	if got != `{"a":"z\u00f3\u0142w \ud83d\ude00"}` {
		t.Fatalf("%q", got)
	}
	if string(EscapeNonASCII([]byte(`{"a":1}`))) != `{"a":1}` {
		t.Fatal("ASCII changed")
	}
}
