package core

import (
	"strings"
	"testing"
)

func TestURLOrigin(t *testing.T) {
	good := map[string]string{
		"https://Example.COM/login?x=1#y": "https://example.com", "https://example.com:443/": "https://example.com",
		"http://example.com:80": "http://example.com", "http://example.com:8080/a": "http://example.com:8080",
		"HTTP://A.example.com": "http://a.example.com", "https://[::1]:3000/": "https://[::1]:3000",
	}
	for value, want := range good {
		if got, ok := URLOrigin(value); !ok || got != want {
			t.Errorf("URLOrigin(%q) = %q, %v; want %q", value, got, ok, want)
		}
	}
	for _, value := range []string{"example.com", "example.com:8443/x", "ftp://example.com", "null", "", "https://", "https:///a.com",
		"never:https://example.com", "regex:https://example.com", "pattern:https://example.com", "starts-with:https://example.com",
		"exact-host:https://example.com", "exact-url:https://example.com/a", "rule-9:https://example.com", "https://u@example.invalid",
		"https://example.com\\@evil.example"} {
		if got, ok := URLOrigin(value); ok {
			t.Errorf("URLOrigin(%q) = %q; want no origin", value, got)
		}
	}
}

func TestURLOriginLimitsAreInclusiveAndALaterSchemeMarkerIsData(t *testing.T) {
	pad := strings.Repeat("x", 2048-len("https://a.example/"))
	if got, ok := URLOrigin("https://a.example/" + pad); !ok || got != "https://a.example" {
		t.Errorf("exactly 2048 characters: %q %v", got, ok)
	}
	if _, ok := URLOrigin("https://a.example/" + pad + "x"); ok {
		t.Error("2049 characters must not be an origin")
	}
	if got, ok := URLOrigin("https://a.example:65535"); !ok || got != "https://a.example:65535" {
		t.Errorf("port 65535: %q %v", got, ok)
	}
	if _, ok := URLOrigin("https://a.example:65536"); ok {
		t.Error("port 65536")
	}
	if got, _ := URLOrigin("https://a.example/?next=http://b.example"); got != "https://a.example" {
		t.Errorf("later scheme marker: %q", got)
	}
	if _, ok := URLOrigin("https://a.example/café"); ok {
		t.Error("the whole value must be ASCII, not only its host")
	}
}

func TestNoSubdomainAndNoWWWGuessing(t *testing.T) {
	bare, _ := URLOrigin("https://example.com")
	for _, other := range []string{"https://www.example.com", "https://a.example.com"} {
		if got, _ := URLOrigin(other); got == bare {
			t.Errorf("%s must differ from the bare host", other)
		}
	}
}

func TestWWWTwinSwapsOneLabelAndKeepsSchemeAndPort(t *testing.T) {
	for origin, twin := range map[string]string{
		"https://a.example": "https://www.a.example", "https://www.a.example": "https://a.example",
		"http://a.example:8080": "http://www.a.example:8080", "http://www.a.example:8080": "http://a.example:8080",
		"https://www.www.a.example": "https://www.a.example", "https://a.b.example": "https://www.a.b.example",
		"https://www.a.b.example": "https://a.b.example", "http://localhost:18732": "http://www.localhost:18732",
		"http://www.localhost": "http://localhost", "https://www2.a.example": "https://www.www2.a.example",
		"https://m.a.example": "https://www.m.a.example",
	} {
		if got, ok := WWWTwin(origin); !ok || got != twin {
			t.Errorf("WWWTwin(%q) = %q, %v; want %q", origin, got, ok, twin)
		}
	}
	if got, _ := WWWTwin("https://a.example"); got == "http://www.a.example" {
		t.Error("the scheme is not twinned")
	}
	if got, _ := WWWTwin("https://a.example:8443"); got == "https://www.a.example" {
		t.Error("the port is not twinned")
	}
}

func TestAnIPHostHasNoTwinNorOneThatBecomesAnIP(t *testing.T) {
	for _, origin := range []string{"http://127.0.0.1:18731", "https://10.0.0.1", "https://[::1]:3000", "http://www.10.0.0.1"} {
		if got, ok := WWWTwin(origin); ok {
			t.Errorf("WWWTwin(%q) = %q; want none", origin, got)
		}
	}
}
