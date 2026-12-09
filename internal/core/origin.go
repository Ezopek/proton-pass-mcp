package core

import (
	"regexp"
	"strconv"
	"strings"
)

// Origins of the browser login fill. Port of the `url_origin` and `www_twin` functions of the Python server's core.py.

var (
	originAuthority = regexp.MustCompile(`^(?P<host>[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(?::(?P<port>[1-9][0-9]{0,4}))?$`)
	ipv4            = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){3}$`)
	defaultPorts    = map[string]string{"http": "80", "https": "443"}
)

// URLOrigin is the canonical origin `scheme://host[:port]` of a login URL, and false when the value does not name exactly one.
//
// Only a plain address with an explicit `http` or `https` scheme counts: a URL rule (`never:`, `regex:`, ...) and an address without a
// scheme are skipped. The host is ASCII, lower case, without a trailing dot, userinfo, backslash, percent escape or whitespace; the port
// is canonical and dropped when it is the scheme's default; the path, query and fragment are ignored. There is no subdomain, `www` or
// Unicode-host guessing, and no URL library: a value this parser does not understand is not an origin.
func URLOrigin(value string) (string, bool) {
	if len(value) > 2048 {
		return "", false
	}
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return "", false
		}
	}
	scheme, rest, found := strings.Cut(value, "://")
	scheme = strings.ToLower(scheme)
	if _, ok := defaultPorts[scheme]; !found || !ok {
		return "", false
	}
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	m := originAuthority.FindStringSubmatch(strings.ToLower(rest))
	if m == nil {
		return "", false
	}
	host, port := m[1], m[2]
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n > 65535 {
			return "", false
		}
		if port == defaultPorts[scheme] {
			port = ""
		}
	}
	if port != "" {
		port = ":" + port
	}
	return scheme + "://" + host + port, true
}

// WWWTwin is the one other origin `fill` may use when no login has exactly `origin`: the same scheme and port with `www.` taken off the
// host, or put in front of it. `origin` is canonical (URLOrigin). Only one `www` label, at any level; an IP host, or one that becomes an IP
// once `www.` is taken off, has none. There is no public-suffix list and no other prefix.
func WWWTwin(origin string) (string, bool) {
	scheme, authority, _ := strings.Cut(origin, "://")
	host, port, hasPort := strings.Cut(authority, ":")
	if strings.HasPrefix(host, "[") {
		return "", false
	}
	twin := ""
	if strings.HasPrefix(host, "www.") {
		twin = host[4:]
	}
	if twin == "" {
		twin = "www." + host
	}
	if ipv4.MatchString(host) || ipv4.MatchString(twin) {
		return "", false
	}
	if hasPort {
		return scheme + "://" + twin + ":" + port, true
	}
	return scheme + "://" + twin, true
}
