// Package secretrun is the decision code of run_with_secret: the tool that runs the model's command
// with one secret field, without the value reaching the model. Port of the Python server's secret_run.py.
//
// It has no process, environment or file access of its own. The process boundary is the child.Func
// the caller passes in (child.Run in the server, a fake in the offline tests); this package decides
// what may be asked, what is delivered, what comes back and under which code.
//
// Order of a call (each step ends the call with a refusal that carries no value):
//
//  1. ParseRequest: the shape of the arguments (non-empty argv, the env variable name, the read
//     selector, the time limit). Nothing has been read from the vault yet.
//  2. The core's own selected read (read.login or read.note): it checks the vault's read list for
//     the field before the backend is asked for anything, fetches the item and picks the field.
//  3. The process boundary: the command runs as argv without a shell, the value on its stdin (the
//     exact bytes, then end of input) or in the one named environment variable. Everything it
//     prints goes through a Capture.
//  4. Capture: every exact occurrence of the value becomes [masked] first, only then is the text
//     cut to the output limit, so a value that straddles the limit, or two reads of the pipe,
//     cannot get past the mask. Masking hides only the exact value: a command that prints it
//     transformed (reversed, encoded) is not caught.
package secretrun

import (
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Ezopek/proton-pass-mcp/internal/audit"
	"github.com/Ezopek/proton-pass-mcp/internal/child"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

// Operation is the name the receipt carries.
const Operation = "run_with_secret"

const noteField = "note.body"

// Selectors are the fields a command can be given, in the order the schema lists them.
var Selectors = []string{"login.username", "login.email", "login.password", "login.totp", noteField}

// The receipts of this tool that the core has no triple for.
var (
	timeoutTriple     = core.Triple{"unknown", "timeout", "contact_operator"}    // the command was started and not seen to finish: its effect is unknown, never retried
	notFoundTriple    = core.Triple{"not_found", "none", "correct_request"}      // the core could not resolve the item (or it has no such field): nothing to deliver
	spawnFailedTriple = core.Triple{"failed", "spawn_failed", "correct_request"} // nothing was started (no such program, unusable directory)
	upstreamTriple    = core.Triple{"unavailable", "upstream_unavailable", "contact_operator"}
	fieldMissing      = core.Triple{"unavailable", "field_missing", "correct_request"}
)

// Reader is the core's selected read: one field of one item, after the vault's read list, the exact
// binding and the pinned backend have been checked. operation is "read.login" or "read.note"; the
// receipt carries the value as a string under "value" when its outcome is "ok".
type Reader interface {
	ReadSelected(operation string, args map[string]any) core.Receipt
}

// Env is what a call needs from its surroundings.
type Env struct {
	Reader Reader
	Spawn  child.Func
	Limits contract.Limits
	Now    func() time.Time // default time.Now
}

// Request is a checked request. Env and Cwd are empty when the caller gave none.
type Request struct {
	Vault, ItemID, Field string
	Command              []string
	Env, Cwd             string
	Timeout              time.Duration
	timeoutS             float64
}

var keys = map[string]bool{"vault": true, "item_id": true, "field": true, "command": true, "env": true, "cwd": true, "timeout_s": true}

func plain(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok && !strings.ContainsRune(s, 0)
}

func isEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '_' || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isSelector(s string) bool {
	for _, x := range Selectors {
		if x == s {
			return true
		}
	}
	return false
}

// ParseRequest is the checked request, or nil when the arguments are not acceptable. It reads
// nothing from any vault.
func ParseRequest(arguments *strictjson.Object, limits contract.Limits) *Request {
	if arguments == nil {
		return nil
	}
	for _, name := range []string{"vault", "item_id", "field", "command"} {
		if _, ok := arguments.Values[name]; !ok {
			return nil
		}
	}
	for name := range arguments.Values {
		if !keys[name] {
			return nil
		}
	}
	var r Request
	var ok bool
	if r.Vault, ok = plain(arguments.Values["vault"]); !ok {
		return nil
	}
	if r.ItemID, ok = plain(arguments.Values["item_id"]); !ok {
		return nil
	}
	if r.Field, ok = plain(arguments.Values["field"]); !ok || !isSelector(r.Field) {
		return nil
	}
	parts, ok := arguments.Values["command"].([]any)
	if !ok || len(parts) == 0 {
		return nil
	}
	for _, p := range parts {
		s, ok := plain(p)
		if !ok {
			return nil
		}
		r.Command = append(r.Command, s)
	}
	if r.Command[0] == "" {
		return nil // a non-empty argv whose first word names a program
	}
	if v, present := arguments.Values["env"]; present {
		if r.Env, ok = plain(v); !ok || !isEnvName(r.Env) {
			return nil
		}
	}
	if v, present := arguments.Values["cwd"]; present {
		if r.Cwd, ok = plain(v); !ok || r.Cwd == "" {
			return nil
		}
	}
	r.timeoutS = limits.CommandTimeout.Seconds()
	var timeoutText strictjson.Number
	if v, present := arguments.Values["timeout_s"]; present {
		if timeoutText, ok = v.(strictjson.Number); !ok {
			return nil
		}
		f, err := strconv.ParseFloat(string(timeoutText), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || !(f > 0 && f <= limits.CommandMaxTimeout.Seconds()) {
			return nil // not a finite number above zero up to the maximum (an out-of-range literal errors)
		}
		r.timeoutS = f
	}
	r.Timeout = time.Duration(r.timeoutS * float64(time.Second))
	if sizeOf(arguments, timeoutText) > limits.RequestBytes {
		return nil
	}
	return &r
}

// sizeOf is the length of the arguments as Python's json.dumps(ensure_ascii=False, separators=(",", ":"))
// writes them in UTF-8: the request limit is counted on that text. The arguments have been checked,
// so every value is a string, a list of strings or the one number.
func sizeOf(arguments *strictjson.Object, timeout strictjson.Number) int {
	n := 2 + max(len(arguments.Values)-1, 0) // braces and commas
	for name, v := range arguments.Values {
		n += jsonLen(name) + 1
		switch v := v.(type) {
		case string:
			n += jsonLen(v)
		case []any:
			n += 2 + max(len(v)-1, 0)
			for _, p := range v {
				n += jsonLen(p.(string))
			}
		default: // the time limit
			n += len(pyNumber(timeout))
		}
	}
	return n
}

func jsonLen(s string) int {
	n := 2
	for _, r := range s {
		switch {
		case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\t' || r == '\b' || r == '\f':
			n += 2
		case r < 0x20:
			n += 6
		default:
			n += utf8.RuneLen(r)
		}
	}
	return n
}

// pyNumber is how Python writes the number it parsed from the literal: an int as its digits, a float as repr.
func pyNumber(n strictjson.Number) string {
	if n.IsInt() {
		if s := string(n); s == "-0" {
			return "0"
		}
		return string(n)
	}
	f, _ := strconv.ParseFloat(string(n), 64)
	e := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX
	mant, exp, _ := strings.Cut(e, "e")
	sign := ""
	if strings.HasPrefix(mant, "-") {
		sign, mant = "-", mant[1:]
	}
	digits := strings.Replace(mant, ".", "", 1)
	x, _ := strconv.Atoi(exp)
	decpt := x + 1
	switch {
	case decpt > 16 || decpt <= -4:
		out := digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		sgn := "+"
		if x < 0 {
			sgn, x = "-", -x
		}
		return sign + out + "e" + sgn + leftPad(strconv.Itoa(x))
	case decpt <= 0:
		return sign + "0." + strings.Repeat("0", -decpt) + digits
	case decpt >= len(digits):
		return sign + digits + strings.Repeat("0", decpt-len(digits)) + ".0"
	default:
		return sign + digits[:decpt] + "." + digits[decpt:]
	}
}

func leftPad(s string) string {
	if len(s) < 2 {
		return "0" + s
	}
	return s
}

func receipt(env Env, t core.Triple, extra core.Receipt) core.Receipt {
	now := env.Now
	if now == nil {
		now = time.Now
	}
	r := core.Receipt{"schema": "v1", "operation": Operation, "outcome": t[0], "code": t[1], "next_action": t[2],
		"observed_at": audit.Time(now())}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

func readOperation(field string) (string, map[string]any) {
	if field == noteField {
		return "read.note", map[string]any{}
	}
	return "read.login", map[string]any{"field": field} // login.totp: the core returns the current code
}

// Run is one call of the tool: the receipt for the model. The process boundary starts the command
// at most once and never retries. A failure of the core or of the boundary that is not an answer
// panics, as the Python code raises; the server turns that into its fixed internal-failure receipt.
func Run(env Env, arguments *strictjson.Object) core.Receipt {
	request := ParseRequest(arguments, env.Limits)
	if request == nil {
		return receipt(env, core.InvalidRequest, nil)
	}
	operation, extra := readOperation(request.Field)
	args := map[string]any{"vault": request.Vault, "item_id": request.ItemID}
	for k, v := range extra {
		args[k] = v
	}
	read := env.Reader.ReadSelected(operation, args)
	if read["outcome"].(string) != "ok" {
		refusal := core.Triple{read["outcome"].(string), read["code"].(string), read["next_action"].(string)} // the core's own refusal, without anything else it carries
		if refusal == fieldMissing {
			refusal = notFoundTriple
		}
		return receipt(env, refusal, nil)
	}
	value, isText := read["value"].(string)
	if !isText || !utf8.ValidString(value) {
		return receipt(env, upstreamTriple, nil)
	}
	if request.Env != "" && strings.ContainsRune(value, 0) {
		return receipt(env, core.InvalidRequest, nil) // an environment variable cannot hold NUL: the value goes on stdin instead
	}
	secret := []byte(value)
	out, err := NewCapture(secret, env.Limits.CommandOutputBytes), NewCapture(secret, env.Limits.CommandOutputBytes)
	spec := child.Spec{Argv: request.Command, Dir: request.Cwd, Timeout: request.Timeout, Out: out, Err: err}
	if request.Env == "" {
		spec.Stdin = secret
	} else {
		spec.EnvName, spec.EnvValue = request.Env, value
	}
	result := env.Spawn(spec)
	out.Finish()
	err.Finish()
	return conclude(env, result, out, err)
}

// conclude is the receipt for a command that was (or was not) run: result is what the process
// boundary reports (exited, spawn_failed, anything else counts as a timeout); out and err are the
// finished captures.
func conclude(env Env, result child.Result, out, err *Capture) core.Receipt {
	var triple core.Triple
	var exit any
	switch result.Termination {
	case child.Exited:
		triple = core.OK
		if result.ExitCode != nil {
			exit = *result.ExitCode
		}
	case child.SpawnFailed:
		triple = spawnFailedTriple
	default:
		triple = timeoutTriple
	}
	return receipt(env, triple, core.Receipt{"exit_code": exit, "stdout": out.Text(), "stderr": err.Text(),
		"masked_count": out.Count() + err.Count(), "truncated": out.Truncated() || err.Truncated()})
}

// AuditFields are the extra keys of the audit line of this tool: the program the model asked for
// (argv[0], never an argument) and the selector, each only when it has the shape of a name.
func AuditFields(arguments *strictjson.Object) map[string]any {
	var argv0, field any
	if arguments != nil {
		if command, ok := arguments.Values["command"].([]any); ok && len(command) > 0 {
			if first, ok := command[0].(string); ok && loggedProgram(first) {
				argv0 = first
			}
		}
		if f, ok := arguments.Values["field"].(string); ok && isSelector(f) {
			field = f
		}
	}
	return map[string]any{"argv0": argv0, "field": field}
}

// loggedProgram: 1 to 256 characters, none of them a control character.
func loggedProgram(s string) bool {
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
		n++
	}
	return n >= 1 && n <= 256
}
