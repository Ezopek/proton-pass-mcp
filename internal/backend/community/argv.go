package community

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const (
	// FrameHeader starts every secret-frames/1 stream.
	FrameHeader = "secret-frames/1\n"
	// MaxFrameBytes is the most the CLI reads from the frames channel.
	MaxFrameBytes = 1 << 20
	// FramesFlag is the argv token that names the frames channel.
	FramesFlag = "--secret-frames=-"

	mailboxBytes = 320
	nameBytes    = 4096
)

// frameFields is the frame set of the pinned release.
var frameFields = map[string]bool{"email": true, "note": true, "password": true, "username": true}

// ErrFrame is a refusal that names the field, never its value.
type ErrFrame struct{ Msg string }

func (e *ErrFrame) Error() string { return e.Msg }

// EncodeFrames returns the exact stdin bytes of --secret-frames=- for the given fields, refusing
// what the CLI would refuse: no field, an unknown name, text that is not valid UTF-8, an empty
// value, or more than MaxFrameBytes.
func EncodeFrames(fields map[string]string) ([]byte, error) {
	if len(fields) == 0 {
		return nil, &ErrFrame{"no field to send"}
	}
	names := make([]string, 0, len(fields))
	for n := range fields {
		names = append(names, n)
	}
	sort.Strings(names)
	out := []byte(FrameHeader)
	for _, name := range names {
		value := fields[name]
		if !frameFields[name] {
			return nil, &ErrFrame{"a frame is email, note, password or username"}
		}
		if !utf8.ValidString(value) {
			return nil, &ErrFrame{fmt.Sprintf("field %s is not valid UTF-8", name)}
		}
		if value == "" {
			return nil, &ErrFrame{fmt.Sprintf("field %s is empty, which the CLI reads as leave it as it is", name)}
		}
		out = append(out, fmt.Sprintf("%s:%d\n%s\n", name, len(value), value)...)
	}
	if len(out) > MaxFrameBytes {
		return nil, &ErrFrame{"the frames are too long"}
	}
	return out, nil
}

func isRefChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '=' || c == '-'
}

// isRef: URL-safe base64 as Proton issues it, 1 to 128 characters, no slash, space or control character.
func isRef(v string) bool {
	if len(v) == 0 || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !isRefChar(v[i]) {
			return false
		}
	}
	return true
}

func isPair(v string) bool {
	share, item, ok := strings.Cut(v, "/")
	return ok && isRef(share) && isRef(item)
}

func isPrefix(v string) bool {
	if len(v) == 0 || len(v) > 40 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// argvText: one non-empty token of valid UTF-8 within limit bytes with no control, surrogate or
// line/paragraph separator character.
func argvText(v string, limit int) bool {
	if v == "" || !utf8.ValidString(v) || len(v) > limit {
		return false
	}
	for _, r := range v {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return false
		}
	}
	return true
}

func option(token, name string, accept func(string) bool) bool {
	prefix := "--" + name + "="
	return strings.HasPrefix(token, prefix) && accept(token[len(prefix):])
}

func isMailbox(v string) bool {
	if !argvText(v, mailboxBytes) || strings.HasPrefix(v, "-") {
		return false
	}
	return !strings.ContainsFunc(v, unicode.IsSpace)
}

func isContactEmail(v string) bool {
	if !isMailbox(v) || len(v) < 3 {
		return false
	}
	return strings.Contains(v[1:len(v)-1], "@")
}

func nameOK(v string) bool { return argvText(v, nameBytes) }

func eq(a []string, b ...string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] { // #nosec G602 -- the lengths are equal, checked above
			return false
		}
	}
	return true
}

func hasPrefix(a []string, p ...string) bool { return len(a) >= len(p) && eq(a[:len(p)], p...) }

func createShape(rest []string) bool {
	if len(rest) < 4 || !option(rest[0], "type", func(v string) bool { return v == "login" || v == "note" }) {
		return false
	}
	if !option(rest[1], "vault", isRef) || !option(rest[2], "name", nameOK) {
		return false
	}
	tail := rest[3:]
	if len(tail) > 0 && tail[0] == FramesFlag {
		tail = tail[1:]
	}
	return eq(tail, "--output=json")
}

func aliasCreateShape(rest []string) bool {
	return len(rest) == 5 && option(rest[0], "vault", isRef) && option(rest[1], "prefix", isPrefix) &&
		option(rest[2], "mailbox", isMailbox) && option(rest[3], "name", nameOK) && rest[4] == "--output=json"
}

func aliasContactsShape(tail []string) bool {
	if len(tail) > 0 && tail[0] == "list" {
		return len(tail) == 5 && eq(tail[1:4], "--limit=0", "--output=json", "--") && isPair(tail[4])
	}
	return len(tail) == 5 && tail[0] == "create" && eq(tail[1:3], "--output=json", "--") && isPair(tail[3]) && isContactEmail(tail[4])
}

// onePair: `--output=json -- SHARE/ITEM`.
func onePair(tail []string) bool {
	return len(tail) == 3 && tail[0] == "--output=json" && tail[1] == "--" && isPair(tail[2])
}

// ArgvAllowed is true only for this adapter's shapes; every value is one safe single token (a pair
// after `--`).
func ArgvAllowed(argv []string, executable string) bool {
	if len(argv) < 4 || argv[0] != executable {
		return false
	}
	rest := argv[1:]
	if eq(rest, "pass", "vaults", "list", "--output=json") {
		return true
	}
	if hasPrefix(rest, "pass", "trash") {
		verb, tail := rest[2], rest[3:]
		if verb == "list" {
			return len(tail) == 2 && option(tail[0], "vault", isRef) && tail[1] == "--output=json"
		}
		return verb == "restore" && onePair(tail)
	}
	if hasPrefix(rest, "pass", "settings", "mailboxes") {
		return eq(rest[3:], "list", "--limit=0", "--output=json")
	}
	if hasPrefix(rest, "pass", "aliases") {
		verb, tail := rest[2], rest[3:]
		switch verb {
		case "create":
			return aliasCreateShape(tail)
		case "contacts":
			return aliasContactsShape(tail)
		}
		return (verb == "enable" || verb == "disable") && onePair(tail)
	}
	if !hasPrefix(rest, "pass", "items") {
		return false
	}
	verb, tail := rest[2], rest[3:]
	switch verb {
	case "list":
		return len(tail) == 3 && option(tail[0], "vault", isRef) && tail[1] == "--limit=0" && tail[2] == "--output=json"
	case "get", "totp", "trash":
		return onePair(tail)
	case "update":
		return len(tail) == 4 && (tail[0] == FramesFlag || option(tail[0], "mailbox", isMailbox)) && tail[1] == "--output=json" &&
			tail[2] == "--" && isPair(tail[3])
	case "create":
		return createShape(tail)
	}
	return false
}

var errNotAdmissible = errors.New("not an admissible argv")

func built(argv []string, executable string) ([]string, error) {
	if !ArgvAllowed(argv, executable) {
		return nil, errNotAdmissible
	}
	return argv, nil
}

func pair(share, item string) string { return share + "/" + item }

// BuildVaultsArgv is `vaults list`.
func BuildVaultsArgv(exe string) ([]string, error) {
	return built([]string{exe, "pass", "vaults", "list", "--output=json"}, exe)
}

// BuildListArgv is `items list --vault=SHARE`.
func BuildListArgv(exe, share string) ([]string, error) {
	return built([]string{exe, "pass", "items", "list", "--vault=" + share, "--limit=0", "--output=json"}, exe)
}

// BuildGetArgv is `items get` of one item.
func BuildGetArgv(exe, share, item string) ([]string, error) {
	return built([]string{exe, "pass", "items", "get", "--output=json", "--", pair(share, item)}, exe)
}

// BuildTOTPArgv is `items totp` of one item.
func BuildTOTPArgv(exe, share, item string) ([]string, error) {
	return built([]string{exe, "pass", "items", "totp", "--output=json", "--", pair(share, item)}, exe)
}

// BuildTrashArgv is `items trash` of one item.
func BuildTrashArgv(exe, share, item string) ([]string, error) {
	return built([]string{exe, "pass", "items", "trash", "--output=json", "--", pair(share, item)}, exe)
}

// BuildTrashListArgv is `trash list --vault=SHARE`.
func BuildTrashListArgv(exe, share string) ([]string, error) {
	return built([]string{exe, "pass", "trash", "list", "--vault=" + share, "--output=json"}, exe)
}

// BuildRestoreArgv is `trash restore` of one item.
func BuildRestoreArgv(exe, share, item string) ([]string, error) {
	return built([]string{exe, "pass", "trash", "restore", "--output=json", "--", pair(share, item)}, exe)
}

// BuildMailboxesArgv is `settings mailboxes list`.
func BuildMailboxesArgv(exe string) ([]string, error) {
	return built([]string{exe, "pass", "settings", "mailboxes", "list", "--limit=0", "--output=json"}, exe)
}

// BuildAliasCreateArgv is `aliases create`.
func BuildAliasCreateArgv(exe, share, prefix, mailbox, title string) ([]string, error) {
	return built([]string{exe, "pass", "aliases", "create", "--vault=" + share, "--prefix=" + prefix, "--mailbox=" + mailbox,
		"--name=" + title, "--output=json"}, exe)
}

// BuildAliasToggleArgv is `aliases enable|disable` of one item.
func BuildAliasToggleArgv(exe string, enabled bool, share, item string) ([]string, error) {
	verb := "disable"
	if enabled {
		verb = "enable"
	}
	return built([]string{exe, "pass", "aliases", verb, "--output=json", "--", pair(share, item)}, exe)
}

// BuildContactsArgv is `aliases contacts list` of one alias.
func BuildContactsArgv(exe, share, item string) ([]string, error) {
	return built([]string{exe, "pass", "aliases", "contacts", "list", "--limit=0", "--output=json", "--", pair(share, item)}, exe)
}

// BuildContactCreateArgv is `aliases contacts create` of one alias.
func BuildContactCreateArgv(exe, share, item, email string) ([]string, error) {
	return built([]string{exe, "pass", "aliases", "contacts", "create", "--output=json", "--", pair(share, item), email}, exe)
}

// BuildMailboxSetArgv is `items update --mailbox=ADDRESS` of one alias.
func BuildMailboxSetArgv(exe, share, item, mailbox string) ([]string, error) {
	return built([]string{exe, "pass", "items", "update", "--mailbox=" + mailbox, "--output=json", "--", pair(share, item)}, exe)
}

// BuildUpdateArgv is `items update --secret-frames=-` of one item.
func BuildUpdateArgv(exe, share, item string) ([]string, error) {
	return built([]string{exe, "pass", "items", "update", FramesFlag, "--output=json", "--", pair(share, item)}, exe)
}

// BuildCreateArgv is `items create`; the title is the one create value that travels as an argv token.
func BuildCreateArgv(exe, kind, share, title string, frames bool) ([]string, error) {
	argv := []string{exe, "pass", "items", "create", "--type=" + kind, "--vault=" + share, "--name=" + title}
	if frames {
		argv = append(argv, FramesFlag)
	}
	return built(append(argv, "--output=json"), exe)
}

// Profile answers what the runner asks before it spawns: the admissible argv, stdin and environment
// of this CLI.
type Profile struct{}

// ArgvAllowed reports whether argv is one of this adapter's shapes.
func (Profile) ArgvAllowed(argv []string, executable string) bool {
	return ArgvAllowed(argv, executable)
}

// StdinFits reports whether the spec's stdin is admissible: non-empty and within MaxFrameBytes for a
// shape that names the frames flag, empty for every other.
func (Profile) StdinFits(spec contract.ProcessSpec, executable string) bool {
	for _, a := range spec.Argv {
		if a == FramesFlag {
			return len(spec.Stdin) > 0 && len(spec.Stdin) <= MaxFrameBytes
		}
	}
	return len(spec.Stdin) == 0
}

// Environment is the whole environment of the child: the variables that name the private session
// directory, where the CLI keeps its saved session (see platformEnvironment), and fixed constants.
// PROTON_NO_INPUT never prompts; PROTON_NO_LOG makes it write no diagnostic file;
// PROTON_NO_UPDATE_CHECK suppresses its look for a new release.
func (Profile) Environment(sessionDirectory string) map[string]string {
	env := platformEnvironment(sessionDirectory)
	env["PROTON_NO_INPUT"], env["PROTON_NO_LOG"], env["PROTON_NO_UPDATE_CHECK"], env["PROTON_LOG_LEVEL"] = "1", "1", "1", "error"
	return env
}

// PROFILE is the profile of the community CLI.
var PROFILE = Profile{}
