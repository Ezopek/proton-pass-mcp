package core

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

// Modes, projections and selectors of the tools this package serves.
var (
	discoverModes = []string{"enumerate", "item_id_exact", "title_exact", "title_contains"}
	projections   = []string{"id_type", "id_type_title"}
)

const (
	maxQueryWords = 8 // title_contains: at most this many whitespace-separated words
	noteSelector  = "note.body"
	totpSelector  = "login.totp"
	trashList     = "trash.list"
	oneMiB        = 1 << 20
	// maxWriteValueBytes is the longest field value a create or update accepts. The backend stores a value of 36,864 bytes but not one of
	// 40,960, and answers the second with an uncertain write; a longer value is refused here, before any backend starts.
	maxWriteValueBytes = 32 * 1024
)

var loginWriteSelectors = []string{"login.username", "login.email", "login.password"}

// refusal is a refusal carrying its receipt triple: pre-dispatch, or a call-ending failure.
type refusal struct {
	triple Triple
	limit  bool   // a limit was reached
	reason string // a fixed word naming WHICH limit (discover only)
}

func (r *refusal) Error() string { return r.triple[1] }

func refuse(t Triple) error { return &refusal{triple: t} }

func refuseLimit(t Triple, reason string) error {
	return &refusal{triple: t, limit: true, reason: reason}
}

// request is the parsed shape of one call. Only the fields of its operation are set.
type request struct {
	names      []string
	mode       string
	states     []string
	typeFilter *string
	projection string
	query      string
	words      []string
	limit      int
	vault      string
	itemID     string
	itemTitle  *string
	field      string
	title      *string
	fields     map[string]string
	// the alias operations: the mailbox a new alias is to forward to (nil: the default one), the prefix the model named
	// (nil: a generated one) and the one address of a contact create or a mailbox change
	mailbox *string
	prefix  *string
	address string

	// fill
	origin                                  string
	wantUsername, wantPassword, wantOTP     bool
	formless                                bool
	selectedOrigin                          string // the origin whose logins were chosen: the page's, or its www twin
	otpGranted, formlessGranted, wwwGranted bool   // what the vault's permissions had to grant from the selection on
}

func hasControl(s string, categories ...*unicode.RangeTable) bool {
	for _, r := range s {
		for _, t := range categories {
			if unicode.Is(t, r) {
				return true
			}
		}
	}
	return false
}

// idControl are the categories no id, title or query may contain.
func idControl(s string) bool { return hasControl(s, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }

// reasonControl are the categories no reason may contain. Surrogates (Cs) cannot occur in a Go string.
func reasonControl(s string) bool { return idControl(s) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func closedDict(args map[string]any, allowed, required []string) error {
	for k := range args {
		if !contains(allowed, k) {
			return refuse(InvalidRequest)
		}
	}
	for _, k := range required {
		if _, ok := args[k]; !ok {
			return refuse(InvalidRequest)
		}
	}
	return nil
}

// text is a string that is strict UTF-8 within the byte bounds.
func text(v any, max, min int) (string, error) {
	s, ok := v.(string)
	if !ok || !utf8.ValidString(s) || len(s) < min || len(s) > max {
		return "", refuse(InvalidRequest)
	}
	return s, nil
}

// asInt is a JSON integer: an int, or a number literal without fraction or exponent. A bool or a float is not one.
func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), n >= math.MinInt && n <= math.MaxInt
	case strictjson.Number:
		if !n.IsInt() {
			return 0, false
		}
		i, err := strconv.Atoi(string(n))
		return i, err == nil // a literal too large to be a limit is invalid wherever it is range-checked
	}
	return 0, false
}

func stringList(v any, allowed []string, maxItems int) ([]string, error) {
	list, ok := v.([]any)
	if !ok || len(list) == 0 || (maxItems > 0 && len(list) > maxItems) {
		return nil, refuse(InvalidRequest)
	}
	items := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, e := range list {
		s, err := text(e, oneMiB, 0)
		if err != nil {
			return nil, err
		}
		if seen[s] || (allowed != nil && !contains(allowed, s)) {
			return nil, refuse(InvalidRequest)
		}
		seen[s] = true
		items = append(items, s)
	}
	return items, nil
}

// checkRequestSize measures the request the way Python's json.dumps(..., ensure_ascii=False, separators=(",", ":")) writes it.
func checkRequestSize(args map[string]any, max int) error {
	n, ok := jsonSize(args)
	if !ok || n > max {
		return refuse(InvalidRequest)
	}
	return nil
}

func stringSize(s string) int {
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

func jsonSize(v any) (int, bool) {
	switch x := v.(type) {
	case nil:
		return 4, true
	case bool:
		if x {
			return 4, true
		}
		return 5, true
	case string:
		return stringSize(x), true
	case int:
		return len(strconv.Itoa(x)), true
	case int64:
		return len(strconv.FormatInt(x, 10)), true
	case float64:
		return len(strconv.FormatFloat(x, 'g', -1, 64)), true
	case strictjson.Number:
		if x.IsInt() {
			if i, err := strconv.ParseInt(string(x), 10, 64); err == nil {
				return len(strconv.FormatInt(i, 10)), true
			}
		}
		return len(x), true
	case []string:
		list := make([]any, len(x))
		for i, s := range x {
			list[i] = s
		}
		return jsonSize(list)
	case []any:
		n := 2
		for i, e := range x {
			m, ok := jsonSize(e)
			if !ok {
				return 0, false
			}
			n += m
			if i > 0 {
				n++
			}
		}
		return n, true
	case map[string]any:
		n, first := 2, true
		for k, e := range x {
			m, ok := jsonSize(e)
			if !ok {
				return 0, false
			}
			n += stringSize(k) + 1 + m
			if !first {
				n++
			}
			first = false
		}
		return n, true
	}
	return 0, false
}

// checkReason validates a present reason and discards it.
func checkReason(args map[string]any, limits contract.Limits) error {
	v, ok := args["reason"]
	if !ok {
		return nil
	}
	reason, _ := v.(string) // parse has already required a string
	if reason == "" || len(reason) > limits.ReasonBytes || reasonControl(reason) {
		return refuse(InvalidReason)
	}
	return nil
}

func optionalReason(args map[string]any) error {
	if v, ok := args["reason"]; ok {
		_, err := text(v, oneMiB, 0)
		return err
	}
	return nil
}

func parseStatus(args map[string]any, _ contract.Limits) (*request, error) {
	if len(args) != 0 {
		return nil, refuse(InvalidRequest)
	}
	return &request{}, nil
}

func parseDiscover(args map[string]any, limits contract.Limits) (*request, error) {
	if err := closedDict(args, []string{"mode", "vaults", "states", "type_filter", "projection", "query", "limit", "reason"},
		[]string{"mode", "vaults", "projection", "limit"}); err != nil {
		return nil, err
	}
	if err := checkRequestSize(args, limits.RequestBytes); err != nil {
		return nil, err
	}
	r := &request{}
	mode, ok := args["mode"].(string)
	if !ok || !contains(discoverModes, mode) {
		return nil, refuse(InvalidRequest)
	}
	r.mode = mode
	names, err := stringList(args["vaults"], nil, limits.Vaults)
	if err != nil {
		return nil, err
	}
	r.names = names
	r.states = []string{"active"}
	if v, present := args["states"]; present {
		wanted, err := stringList(v, contract.States, 0)
		if err != nil {
			return nil, err
		}
		r.states = nil
		for _, s := range contract.States {
			if contains(wanted, s) {
				r.states = append(r.states, s)
			}
		}
	}
	if v, present := args["type_filter"]; present {
		tf, ok := v.(string)
		if !ok || !contains(contract.ItemTypes, tf) {
			return nil, refuse(InvalidRequest)
		}
		r.typeFilter = &tf
	}
	if p, ok := args["projection"].(string); !ok || !contains(projections, p) {
		return nil, refuse(InvalidRequest)
	} else {
		r.projection = p
	}
	limit, ok := asInt(args["limit"])
	if !ok || limit < 1 || limit > limits.ResultLimit {
		return nil, refuse(InvalidRequest)
	}
	r.limit = limit
	_, hasQuery := args["query"]
	switch {
	case mode == "enumerate":
		if hasQuery {
			return nil, refuse(InvalidRequest)
		}
	case !hasQuery:
		return nil, refuse(InvalidRequest)
	case mode == "item_id_exact":
		q, err := text(args["query"], limits.OpaqueIDBytes, 1)
		if err != nil {
			return nil, err
		}
		if len(names) != 1 || idControl(q) {
			return nil, refuse(InvalidRequest)
		}
		r.query = q
	case mode == "title_contains":
		q, err := text(args["query"], limits.TitleQueryBytes, 1)
		if err != nil {
			return nil, err
		}
		r.query, r.words = q, pyFields(FoldTitle(q)) // every word must occur in the title, in any order
		if idControl(q) || len(r.words) < 1 || len(r.words) > maxQueryWords {
			return nil, refuse(InvalidRequest)
		}
	default:
		q, err := text(args["query"], limits.TitleQueryBytes, 1)
		if err != nil {
			return nil, err
		}
		r.query = q
	}
	return r, optionalReason(args)
}

// readTitle is the entry's exact name (item_title): non-empty, bounded like a title query, no control character.
func readTitle(args map[string]any, limits contract.Limits) (*string, error) {
	title, err := text(args["item_title"], limits.TitleQueryBytes, 1)
	if err != nil {
		return nil, err
	}
	if idControl(title) {
		return nil, refuse(InvalidRequest)
	}
	return &title, nil
}

func itemIDArg(args map[string]any, limits contract.Limits) (string, error) {
	id, err := text(args["item_id"], limits.OpaqueIDBytes, 1)
	if err != nil {
		return "", err
	}
	if idControl(id) {
		return "", refuse(InvalidRequest)
	}
	return id, nil
}

// parseRead is read.login (note false) and read.note (note true). titled (the model's tool call): item_title is required.
// Not titled (run_with_secret, the process-local selected read): item_title does not exist.
func parseRead(note, titled bool) func(map[string]any, contract.Limits) (*request, error) {
	return func(args map[string]any, limits contract.Limits) (*request, error) {
		allowed, required := []string{"vault", "item_id", "reason"}, []string{"vault", "item_id"}
		if !note {
			allowed, required = append(allowed, "field"), append(required, "field")
		}
		if titled {
			allowed, required = append(allowed, "item_title"), append(required, "item_title")
		}
		if err := closedDict(args, allowed, required); err != nil {
			return nil, err
		}
		if err := checkRequestSize(args, limits.RequestBytes); err != nil {
			return nil, err
		}
		vault, err := text(args["vault"], oneMiB, 0)
		if err != nil {
			return nil, err
		}
		itemID, err := itemIDArg(args, limits)
		if err != nil {
			return nil, err
		}
		r := &request{names: []string{vault}, vault: vault, itemID: itemID, field: noteSelector}
		if !note {
			field, ok := args["field"].(string)
			if !ok || !loginSelectors[field] {
				return nil, refuse(InvalidRequest)
			}
			r.field = field
		}
		if titled {
			if r.itemTitle, err = readTitle(args, limits); err != nil {
				return nil, err
			}
		}
		return r, optionalReason(args)
	}
}

func writeFields(v any, allowed []string, limits contract.Limits, nonempty bool) (map[string]string, error) {
	m, ok := v.(map[string]any)
	if !ok || (nonempty && len(m) == 0) {
		return nil, refuse(InvalidRequest)
	}
	out := make(map[string]string, len(m))
	for k := range m {
		if !contains(allowed, k) {
			return nil, refuse(InvalidRequest)
		}
	}
	for k, e := range m {
		s, err := text(e, maxWriteValueBytes, 0)
		if err != nil {
			return nil, err
		}
		out[k] = s
	}
	return out, nil
}

// parseWrite is create.* (vault, title, fields) and update.* (vault, item_id, a non-empty fields); both take an optional reason.
func parseWrite(creating, login bool) func(map[string]any, contract.Limits) (*request, error) {
	allowed := []string{noteSelector}
	if login {
		allowed = loginWriteSelectors
	}
	own := "item_id"
	if creating {
		own = "title"
	}
	return func(args map[string]any, limits contract.Limits) (*request, error) {
		if err := closedDict(args, []string{"vault", own, "fields", "reason"}, []string{"vault", own, "fields"}); err != nil {
			return nil, err
		}
		if err := checkRequestSize(args, limits.WriteRequestBytes); err != nil {
			return nil, err
		}
		vault, err := text(args["vault"], oneMiB, 0)
		if err != nil {
			return nil, err
		}
		r := &request{names: []string{vault}, vault: vault}
		if creating {
			title, err := text(args["title"], limits.WriteRequestBytes, 1)
			if err != nil {
				return nil, err
			}
			if idControl(title) {
				return nil, refuse(InvalidRequest)
			}
			r.title = &title
		} else if r.itemID, err = itemIDArg(args, limits); err != nil {
			return nil, err
		}
		if r.fields, err = writeFields(args["fields"], allowed, limits, !creating); err != nil {
			return nil, err
		}
		return r, optionalReason(args)
	}
}

// parseTrash is trash.item and trash.restore: one vault and one item_id (and an optional reason).
func parseTrash(args map[string]any, limits contract.Limits) (*request, error) {
	if err := closedDict(args, []string{"vault", "item_id", "reason"}, []string{"vault", "item_id"}); err != nil {
		return nil, err
	}
	if err := checkRequestSize(args, limits.RequestBytes); err != nil {
		return nil, err
	}
	vault, err := text(args["vault"], oneMiB, 0)
	if err != nil {
		return nil, err
	}
	itemID, err := itemIDArg(args, limits)
	if err != nil {
		return nil, err
	}
	return &request{names: []string{vault}, vault: vault, itemID: itemID}, optionalReason(args)
}

// parseTrashList is trash.list: one vault (and an optional reason).
func parseTrashList(args map[string]any, limits contract.Limits) (*request, error) {
	if err := closedDict(args, []string{"vault", "reason"}, []string{"vault"}); err != nil {
		return nil, err
	}
	if err := checkRequestSize(args, limits.RequestBytes); err != nil {
		return nil, err
	}
	vault, err := text(args["vault"], oneMiB, 0)
	if err != nil {
		return nil, err
	}
	return &request{names: []string{vault}, vault: vault}, optionalReason(args)
}

var prefixRE = regexp.MustCompile(`^[a-z0-9._-]{1,40}$`) // what a prefix the model names itself may be

// parseAliasCreate is alias.create: vault and title (the entry's name: the rules of a login's title), optionally mailbox (an address,
// compared exactly with the account's verified mailboxes later) and prefix (the part before the @, else nothing is asked of the
// backend). No domain, note or second mailbox exists to name.
func parseAliasCreate(args map[string]any, limits contract.Limits) (*request, error) {
	if err := closedDict(args, []string{"vault", "title", "mailbox", "prefix", "reason"}, []string{"vault", "title"}); err != nil {
		return nil, err
	}
	if err := checkRequestSize(args, limits.WriteRequestBytes); err != nil {
		return nil, err
	}
	vault, err := text(args["vault"], oneMiB, 0)
	if err != nil {
		return nil, err
	}
	title, err := text(args["title"], limits.WriteRequestBytes, 1)
	if err != nil {
		return nil, err
	}
	r := &request{names: []string{vault}, vault: vault, title: &title}
	if v, ok := args["mailbox"]; ok {
		mailbox, err := text(v, limits.TitleQueryBytes, 1)
		if err != nil {
			return nil, err
		}
		r.mailbox = &mailbox
	}
	if idControl(title) || (r.mailbox != nil && idControl(*r.mailbox)) {
		return nil, refuse(InvalidRequest)
	}
	if v, ok := args["prefix"]; ok {
		prefix, isStr := v.(string)
		if !isStr || !prefixRE.MatchString(prefix) {
			return nil, refuse(InvalidRequest)
		}
		r.prefix = &prefix
	}
	return r, optionalReason(args)
}

// parseAliasAddress is alias.contact_create (key email, the correspondent's address: one token without white space, not
// starting with -, with an @ inside) and alias.set_mailbox (key mailbox, compared exactly with the account's verified mailboxes
// later): the alias's vault and item_id and that one address (and an optional reason).
func parseAliasAddress(key string) parser {
	return func(args map[string]any, limits contract.Limits) (*request, error) {
		if err := closedDict(args, []string{"vault", "item_id", key, "reason"}, []string{"vault", "item_id", key}); err != nil {
			return nil, err
		}
		if err := checkRequestSize(args, limits.RequestBytes); err != nil {
			return nil, err
		}
		vault, err := text(args["vault"], oneMiB, 0)
		if err != nil {
			return nil, err
		}
		itemID, err := text(args["item_id"], limits.OpaqueIDBytes, 1)
		if err != nil {
			return nil, err
		}
		address, err := text(args[key], limits.TitleQueryBytes, 1)
		if err != nil {
			return nil, err
		}
		if idControl(itemID) || idControl(address) {
			return nil, refuse(InvalidRequest)
		}
		if key == "email" {
			inner := []rune(address)
			if len(inner) >= 2 {
				inner = inner[1 : len(inner)-1]
			} else {
				inner = nil
			}
			if strings.IndexFunc(address, unicode.IsSpace) >= 0 || strings.HasPrefix(address, "-") || !strings.ContainsRune(string(inner), '@') {
				return nil, refuse(InvalidRequest)
			}
		}
		return &request{names: []string{vault}, vault: vault, itemID: itemID, address: address}, optionalReason(args)
	}
}

type parser func(map[string]any, contract.Limits) (*request, error)

var parsers = map[string]parser{
	"status": parseStatus, "discover": parseDiscover,
	"read.login": parseRead(false, true), "read.note": parseRead(true, true),
	"create.login": parseWrite(true, true), "create.note": parseWrite(true, false),
	"update.login": parseWrite(false, true), "update.note": parseWrite(false, false),
	"trash.item": parseTrash, "trash.restore": parseTrash, trashList: parseTrashList,
	"alias.create": parseAliasCreate, "alias.list": parseTrashList, "alias.mailboxes": parseTrashList,
	"alias.disable": parseTrash, "alias.enable": parseTrash, "alias.contact_list": parseTrash,
	"alias.contact_create": parseAliasAddress("email"), "alias.set_mailbox": parseAliasAddress("mailbox"),
	"fill": parseFill,
}

// untitledParsers are the reads whose call no one approves by entry name.
var untitledParsers = map[string]parser{
	"read.login": parseRead(false, false), "read.note": parseRead(true, false),
}

// parseFill is fill: built by the host-boundary handler, never taken from the model. origin is the page's real top-level origin in
// the form URLOrigin returns; username, password and otp say which fields the page has; vault and item_id (both optional) are the
// model's choice of candidate; item_id and item_title (the entry's exact name) come together or not at all.
func parseFill(args map[string]any, limits contract.Limits) (*request, error) {
	if err := closedDict(args, []string{"origin", "vault", "item_id", "item_title", "username", "password", "otp", "formless"},
		[]string{"origin", "username", "password", "otp"}); err != nil {
		return nil, err
	}
	if err := checkRequestSize(args, limits.RequestBytes); err != nil {
		return nil, err
	}
	origin, err := text(args["origin"], 2048, 1)
	if err != nil {
		return nil, err
	}
	var wants [3]bool
	for i, name := range []string{"username", "password", "otp"} {
		b, ok := args[name].(bool)
		if !ok {
			return nil, refuse(InvalidRequest)
		}
		wants[i] = b
	}
	formless := false
	if v, ok := args["formless"]; ok {
		if formless, ok = v.(bool); !ok {
			return nil, refuse(InvalidRequest)
		}
	}
	if canon, ok := URLOrigin(origin); !ok || canon != origin || !(wants[0] || wants[1] || wants[2]) {
		return nil, refuse(InvalidRequest)
	}
	r := &request{origin: origin, wantUsername: wants[0], wantPassword: wants[1], wantOTP: wants[2], formless: formless}
	if v, ok := args["vault"]; ok {
		vault, err := text(v, oneMiB, 0)
		if err != nil {
			return nil, err
		}
		r.vault, r.names = vault, []string{vault}
	}
	_, hasID := args["item_id"]
	_, hasTitle := args["item_title"]
	if hasID != hasTitle {
		return nil, refuse(InvalidRequest)
	}
	if hasID {
		if r.itemID, err = itemIDArg(args, limits); err != nil {
			return nil, err
		}
		if r.itemTitle, err = readTitle(args, limits); err != nil {
			return nil, err
		}
	}
	return r, nil
}
