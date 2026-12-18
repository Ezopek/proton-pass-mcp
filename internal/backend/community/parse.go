package community

import (
	"bytes"
	"errors"
	"strconv"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

// The parse errors. None carries any part of the output.
var (
	// ErrMalformed: the CLI output did not match the strict expected shape.
	ErrMalformed = errors.New("malformed output")
	// ErrForeign: the returned item is not the requested one (a Malformed variant of its own).
	ErrForeign = errors.New("foreign item")
	// ErrWrongType: a well-formed item of another type than the operation needs.
	ErrWrongType = errors.New("wrong item type")
	// errWrongState: a trash or restore target that is not in the state the operation needs.
	errWrongState = errors.New("wrong item state")
)

type obj = *strictjson.Object

// check fails the parse when cond is false. Parsers run under guard, which turns the panic into
// ErrMalformed; any other panic is not swallowed.
func check(cond bool) {
	if !cond {
		panic(parseFail{ErrMalformed})
	}
}

type parseFail struct{ err error }

func guard(err *error) {
	if r := recover(); r != nil {
		pf, ok := r.(parseFail)
		if !ok {
			panic(r)
		}
		*err = pf.err
	}
}

const maxIntDigits = 4300 // as Python's integer-text limit: a longer number is malformed

func walkNoFloats(v any) {
	switch t := v.(type) {
	case strictjson.Number:
		check(t.IsInt() && len(t) <= maxIntDigits)
	case []any:
		for _, e := range t {
			walkNoFloats(e)
		}
	case *strictjson.Object:
		for _, e := range t.Values {
			walkNoFloats(e)
		}
	}
}

// loadJSON reads one strict JSON object: exactly one object ending in a single line feed, no
// duplicate key, no NaN or Infinity, no floating-point number anywhere.
func loadJSON(stdout []byte) obj {
	if !bytes.HasPrefix(stdout, []byte("{")) || !bytes.HasSuffix(stdout, []byte("}\n")) {
		panic(parseFail{ErrMalformed})
	}
	v, err := strictjson.Parse(stdout)
	check(err == nil)
	o, ok := v.(*strictjson.Object)
	check(ok)
	walkNoFloats(o)
	return o
}

func asStr(v any) (string, bool) { s, ok := v.(string); return s, ok }
func isStr(v any) bool           { _, ok := v.(string); return ok }
func isBool(v any) bool          { _, ok := v.(bool); return ok }
func isInt(v any) bool           { n, ok := v.(strictjson.Number); return ok && n.IsInt() }
func isList(v any) bool          { _, ok := v.([]any); return ok }
func isDict(v any) bool          { _, ok := v.(*strictjson.Object); return ok }

// intVal reads an integer; a number outside int64 is malformed (Python accepts it; this fails closed).
func intVal(v any) int64 {
	n, ok := v.(strictjson.Number)
	check(ok && n.IsInt())
	i, err := strconv.ParseInt(string(n), 10, 64)
	check(err == nil)
	return i
}

// smallInt reads an integer that fits an int; a larger one is malformed.
func smallInt(v any) int {
	n, ok := v.(strictjson.Number)
	check(ok && n.IsInt())
	i, err := strconv.ParseInt(string(n), 10, strconv.IntSize)
	check(err == nil)
	return int(i)
}

// isOne reports whether v is the integer 1, without failing on a number outside int64.
func isOne(v any) bool {
	n, ok := v.(strictjson.Number)
	return ok && n.IsInt() && string(n) == "1"
}

func get(o obj, k string) (any, bool) { v, ok := o.Values[k]; return v, ok }

func has(o obj, k string) bool { _, ok := o.Values[k]; return ok }

// getOr is dict.get(k, def).
func getOr(o obj, k string, def any) any {
	if v, ok := o.Values[k]; ok {
		return v
	}
	return def
}

func strOr(o obj, k string) string { // dict.get(k, "") that must be text
	s, ok := asStr(getOr(o, k, ""))
	check(ok)
	return s
}

// within: required is a subset of the keys, and the keys a subset of required plus optional.
func within(o obj, required []string, optional ...[]string) {
	allowed := map[string]bool{}
	for _, r := range required {
		check(has(o, r))
		allowed[r] = true
	}
	for _, group := range optional {
		for _, k := range group {
			allowed[k] = true
		}
	}
	for k := range o.Values {
		check(allowed[k])
	}
}

func refText(v any) bool {
	s, ok := asStr(v)
	return ok && len(s) > 0 && len(s) <= 512
}

var envelopeExtra = []string{"count", "total", "page", "page_size", "has_more", "limited", "skipped"}

func envelope(stdout []byte, key string) (obj, []any) {
	doc := loadJSON(stdout)
	check(has(doc, key))
	within(doc, []string{key}, envelopeExtra)
	rows, ok := doc.Values[key].([]any)
	check(ok)
	for _, n := range []string{"count", "total", "page", "page_size", "skipped"} {
		if v, ok := get(doc, n); ok {
			check(isInt(v))
		}
	}
	for _, n := range []string{"has_more", "limited"} {
		if v, ok := get(doc, n); ok {
			check(isBool(v))
		}
	}
	if v, ok := get(doc, "count"); ok {
		check(intVal(v) == int64(len(rows)))
	}
	return doc, rows
}

func rowObj(v any) obj {
	o, ok := v.(*strictjson.Object)
	check(ok)
	return o
}

func truthy(doc obj, k string) bool { // `doc.get(k)` as a condition: absent, null, false, 0 are false
	v, ok := get(doc, k)
	if !ok || v == nil {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	case strictjson.Number:
		return intVal(t) != 0
	}
	return true
}

func totalIs(doc obj, n int) bool {
	v, ok := get(doc, "total")
	return !ok || intVal(v) == int64(n)
}

// --- vaults -------------------------------------------------------------------------------------

var (
	vaultRequired = []string{"id", "vault_id", "name", "owner", "shared", "members", "hidden"}
	vaultOptional = []string{"description", "address_id", "icon", "color"}
)

// ParseVaultBinding is true when `vaults list` holds exactly one vault with the requested share id
// and it has the requested vault id.
func ParseVaultBinding(stdout []byte, req *contract.PortRequest) (bound bool, err error) {
	defer guard(&err)
	_, rows := envelope(stdout, "vaults")
	var mine []obj
	for _, r := range rows {
		row := rowObj(r)
		within(row, vaultRequired, vaultOptional)
		for _, n := range []string{"id", "vault_id", "name"} {
			check(isStr(row.Values[n]))
		}
		for _, n := range []string{"owner", "shared", "hidden"} {
			check(isBool(row.Values[n]))
		}
		check(isInt(row.Values["members"]))
		for _, n := range vaultOptional {
			if v, ok := get(row, n); ok {
				check(isStr(v))
			}
		}
		if row.Values["id"] == req.ShareID {
			mine = append(mine, row)
		}
	}
	return len(mine) == 1 && req.VaultID != nil && mine[0].Values["vault_id"] == *req.VaultID, nil
}

// --- listings -----------------------------------------------------------------------------------

var (
	rowRequired = []string{"id", "share_id", "item_id", "revision", "state", "type"}
	rowOptional = []string{"create_time", "modify_time", "last_use_time", "name", "username", "email", "urls", "folder_id", "folder",
		"shares", "access", "alias", "alias_status", "risk", "reuse_group", "excluded"}
	itemOptional = append(append([]string{}, rowOptional...), "note", "password", "totp", "holder", "number", "expiry", "cvv", "pin",
		"ssid", "public_key", "private_key", "identity", "alias_mailboxes", "alias_display_name", "alias_note", "alias_activity",
		"fields", "passkeys", "attachments", "skipped")
	states = map[int64]string{1: "Active", 2: "Trashed"}
	types  = map[string]string{"login": "login", "note": "note", "alias": "alias", "credit-card": "credit_card", "identity": "identity",
		"ssh-key": "ssh_key", "wifi": "wifi", "custom": "custom"}
)

const (
	activeState  = 1
	trashedState = 2
)

func stateOf(v any, c *contract.Contract) string {
	check(isInt(v))
	name, ok := states[intVal(v)]
	check(ok)
	mapped, ok := c.StateMap[name]
	check(ok)
	return mapped
}

func row(r any, req *contract.PortRequest, c *contract.Contract, rich bool) contract.SummaryRecord {
	row := rowObj(r)
	within(row, rowRequired, rowOptional)
	check(refText(row.Values["share_id"]) && refText(row.Values["item_id"]) && isInt(row.Values["revision"]))
	checkPairID(row)
	state := stateOf(row.Values["state"], c)
	typeName, ok := asStr(row.Values["type"])
	check(ok)
	itemType, ok := types[typeName]
	check(ok)
	name := strOr(row, "name")
	rec := contract.SummaryRecord{ID: row.Values["item_id"].(string), ShareID: row.Values["share_id"].(string), State: state,
		ItemType: itemType, Title: name}
	if req.VaultID != nil {
		rec.VaultID = *req.VaultID
	}
	if rich { // the fill listing: the revision and the URL rules are the snapshot a later `items get` must still match
		rev := smallInt(row.Values["revision"])
		rec.Revision = &rev
		rec.URLs = urlList(row)
	}
	if typeName == "alias" { // text or nil, never judged here
		for _, n := range []string{"alias", "alias_status"} {
			var p *string
			if s, ok := asStr(row.Values[n]); ok {
				p = &s
			}
			if n == "alias" {
				rec.Alias = p
			} else {
				rec.AliasStatus = p
			}
		}
	}
	return rec
}

// checkPairID: the item's `id` is its share id and item id joined by a slash, as the backend prints it.
func checkPairID(o obj) {
	id, ok := asStr(o.Values["id"])
	check(ok && id == o.Values["share_id"].(string)+"/"+o.Values["item_id"].(string))
}

func urlList(o obj) []string {
	v := getOr(o, "urls", nil)
	if v == nil {
		return []string{}
	}
	list, ok := v.([]any)
	check(ok)
	out := make([]string, 0, len(list))
	for _, u := range list {
		s, ok := asStr(u)
		check(ok)
		out = append(out, s)
	}
	return out
}

// ParseItemList returns the records and whether the producer's answer was the vault's whole active
// listing as far as its own output can show. One invalid row makes the whole batch malformed.
// Complete is false when the producer marks the answer partial (has_more, limited, a non-zero
// skipped count) or when the envelope's total disagrees with the rows that arrived. An answer with
// no rows and none of those marks is a complete empty listing.
func ParseItemList(stdout []byte, req *contract.PortRequest, c *contract.Contract, rich bool) (records []contract.SummaryRecord, complete bool, err error) {
	defer guard(&err)
	doc, rows := envelope(stdout, "items")
	records = make([]contract.SummaryRecord, 0, len(rows))
	for _, r := range rows {
		records = append(records, row(r, req, c, rich))
	}
	complete = !truthy(doc, "has_more") && !truthy(doc, "limited") && !truthy(doc, "skipped") && totalIs(doc, len(records))
	return records, complete, nil
}

// ParseTrashList is ParseItemList plus: every row must be in the trashed state.
func ParseTrashList(stdout []byte, req *contract.PortRequest, c *contract.Contract) (records []contract.SummaryRecord, complete bool, err error) {
	records, complete, err = ParseItemList(stdout, req, c, false)
	if err != nil {
		return nil, false, err
	}
	for _, r := range records {
		if r.State != "trashed" {
			return nil, false, ErrMalformed
		}
	}
	return records, complete, nil
}

// --- one item -----------------------------------------------------------------------------------

func parseItem(stdout []byte, req *contract.PortRequest) obj {
	doc := loadJSON(stdout)
	within(doc, rowRequired, itemOptional)
	check(refText(doc.Values["share_id"]) && refText(doc.Values["item_id"]) && isStr(doc.Values["type"]) && isInt(doc.Values["state"]))
	checkPairID(doc)
	for _, n := range []string{"password", "note"} {
		if v, ok := get(doc, n); ok {
			check(isStr(v))
		}
	}
	for _, n := range []string{"urls", "fields", "passkeys", "attachments", "alias_mailboxes"} {
		if v := getOr(doc, n, nil); v != nil {
			check(isList(v))
		}
	}
	if v := getOr(doc, "identity", nil); v != nil {
		check(isDict(v))
	}
	check(isInt(getOr(doc, "skipped", strictjson.Number("0"))))
	if req.ItemID == nil || doc.Values["share_id"] != req.ShareID || doc.Values["item_id"] != *req.ItemID {
		panic(parseFail{ErrForeign})
	}
	return doc
}

// ParseItem is the selected item's JSON object: schema (ErrMalformed), then identity (ErrForeign).
// The type is judged by the caller. It returns the type, the numeric state and nothing secret.
func ParseItem(stdout []byte, req *contract.PortRequest) (itemType string, state int, err error) {
	defer guard(&err)
	doc := parseItem(stdout, req)
	return doc.Values["type"].(string), smallInt(doc.Values["state"]), nil
}

// AliasItem is what a decision about an alias needs from its one `items get`.
type AliasItem = contract.AliasItem

func optText(v any) *string {
	if v == nil {
		return nil
	}
	s, ok := asStr(v)
	check(ok)
	return &s
}

// ParseAliasItem reads the type, state and alias facts of one alias, and nothing else.
func ParseAliasItem(stdout []byte, req *contract.PortRequest, c *contract.Contract) (out AliasItem, err error) {
	defer guard(&err)
	doc := parseItem(stdout, req)
	out.State = stateOf(doc.Values["state"], c)
	out.Type = doc.Values["type"].(string)
	out.Alias = optText(getOr(doc, "alias", nil))
	out.AliasStatus = optText(getOr(doc, "alias_status", nil))
	if boxes := getOr(doc, "alias_mailboxes", nil); boxes != nil {
		out.HasMailboxes = true
		out.AliasMailboxes = []string{}
		for _, b := range boxes.([]any) {
			s, ok := asStr(b)
			check(ok)
			out.AliasMailboxes = append(out.AliasMailboxes, s)
		}
	}
	return out, nil
}

// FillItem is the login a fill uses: the snapshot facts, the login texts and a bare has_totp.
type FillItem struct {
	State    string
	Revision int
	URLs     []string
	Name     string
	Username string
	Email    string
	Password string
	HasTOTP  bool // a stored seed, in the login or in a totp custom field; the seed itself is never copied
}

// ParseFillItem reads the login a fill uses.
func ParseFillItem(stdout []byte, req *contract.PortRequest, c *contract.Contract) (out FillItem, err error) {
	defer guard(&err)
	doc := parseItem(stdout, req)
	if doc.Values["type"] != "login" {
		panic(parseFail{ErrWrongType})
	}
	check(isInt(doc.Values["revision"]))
	out.State = stateOf(doc.Values["state"], c)
	out.Revision = smallInt(doc.Values["revision"])
	out.URLs = urlList(doc)
	out.Name = strOr(doc, "name")
	out.Username, out.Email, out.Password = strOr(doc, "username"), strOr(doc, "email"), strOr(doc, "password")
	seeds := []any{getOr(doc, "totp", nil)}
	if fields, ok := getOr(doc, "fields", nil).([]any); ok {
		for _, f := range fields {
			if fo, ok := f.(*strictjson.Object); ok && getOr(fo, "type", nil) == "totp" {
				seeds = append(seeds, getOr(fo, "value", nil))
			}
		}
	}
	for _, s := range seeds {
		if str, ok := asStr(s); ok && str != "" {
			out.HasTOTP = true
		}
	}
	return out, nil
}

// ParseItemValue returns only key of the one selected item of type kind (an absent key is the CLI's
// omitted empty string). A key that is not text is malformed, never another field's value.
func ParseItemValue(stdout []byte, req *contract.PortRequest, kind, key string) (value string, err error) {
	defer guard(&err)
	doc := parseItem(stdout, req)
	if doc.Values["type"] != kind {
		panic(parseFail{ErrWrongType})
	}
	return strOr(doc, key), nil
}

// --- mailboxes, contacts ----------------------------------------------------------------------------

// Mailbox is one mailbox of the account, in the CLI's order.
type Mailbox = contract.Mailbox

func complete(doc obj, n int) bool {
	return !truthy(doc, "has_more") && !truthy(doc, "limited") && !truthy(doc, "skipped") && totalIs(doc, n)
}

// ParseMailboxes reads `settings mailboxes list --limit=0`. A partial answer proves neither which
// mailbox is the default nor that an address is unique, so it is malformed.
func ParseMailboxes(stdout []byte) (out []Mailbox, err error) {
	defer guard(&err)
	doc, rows := envelope(stdout, "mailboxes")
	check(complete(doc, len(rows)))
	for _, r := range rows {
		row := rowObj(r)
		within(row, []string{"id", "email", "default", "verified"}, []string{"pending", "aliases"})
		check(isInt(row.Values["id"]) && refText(row.Values["email"]))
		check(isBool(row.Values["default"]) && isBool(row.Values["verified"]))
		if v, ok := get(row, "pending"); ok {
			check(isStr(v))
		}
		if v, ok := get(row, "aliases"); ok {
			check(isInt(v))
		}
		out = append(out, Mailbox{Email: row.Values["email"].(string), Default: row.Values["default"].(bool), Verified: row.Values["verified"].(bool)})
	}
	return out, nil
}

// Contact is one contact of an alias.
type Contact = contract.Contact

var contactCounts = []string{"forwarded", "replied", "blocked_in", "created"}

// ParseContacts reads `aliases contacts list --limit=0`. A partial answer is malformed.
func ParseContacts(stdout []byte) (out []Contact, err error) {
	defer guard(&err)
	doc, rows := envelope(stdout, "contacts")
	check(complete(doc, len(rows)))
	for _, r := range rows {
		row := rowObj(r)
		within(row, []string{"id", "email", "reverse_alias"}, []string{"name", "blocked"}, contactCounts)
		check(isInt(row.Values["id"]) && refText(row.Values["email"]) && refText(row.Values["reverse_alias"]))
		for _, n := range contactCounts {
			if v, ok := get(row, n); ok {
				check(isInt(v))
			}
		}
		if v, ok := get(row, "name"); ok {
			check(isStr(v))
		}
		c := Contact{ID: strconv.FormatInt(intVal(row.Values["id"]), 10), Email: row.Values["email"].(string),
			ReverseAlias: row.Values["reverse_alias"].(string)}
		if v, ok := get(row, "blocked"); ok {
			check(isBool(v))
			b := v.(bool)
			c.Blocked = &b
		}
		out = append(out, c)
	}
	return out, nil
}

// --- the TOTP code ------------------------------------------------------------------------------------

// TOTP is the current two-factor code and the seconds it has left.
type TOTP struct {
	Code      string
	ExpiresIn int
}

// ParseTOTP reads `items totp --output=json`. The code is digits only.
func ParseTOTP(stdout []byte) (out TOTP, err error) {
	defer guard(&err)
	doc := loadJSON(stdout)
	within(doc, []string{"code", "expires_in_seconds"}, []string{"skipped"})
	code, ok := asStr(doc.Values["code"])
	check(ok && len(code) >= 4 && len(code) <= 12)
	for i := 0; i < len(code); i++ {
		check(code[i] >= '0' && code[i] <= '9')
	}
	check(isInt(doc.Values["expires_in_seconds"]))
	secs := intVal(doc.Values["expires_in_seconds"])
	check(secs >= 0 && secs <= 86400)
	return TOTP{code, int(secs)}, nil
}

// --- the result objects of a write ------------------------------------------------------------------------

var (
	mutationKeys      = []string{"action", "count", "dry_run", "kind", "ids", "name", "type", "skipped"}
	aliasCreatedExtra = []string{"alias"}
)

// Mutation proof states.
const (
	MutationID            = "id"
	MutationNone          = "none"
	MutationContradiction = "contradiction"
)

func mutationDoc(stdout []byte, extra ...string) (obj, bool) {
	var doc obj
	var err error
	func() {
		defer guard(&err)
		doc = loadJSON(stdout)
	}()
	if err != nil {
		return nil, false
	}
	allowed := append(append([]string{}, mutationKeys...), extra...)
	ok := true
	for _, k := range []string{"action", "count", "dry_run", "ids"} {
		ok = ok && has(doc, k)
	}
	for k := range doc.Values {
		in := false
		for _, a := range allowed {
			in = in || a == k
		}
		ok = ok && in
	}
	return doc, ok
}

// ParseMutation reads the result object of a create or update. The producer prints it only after the
// service call returned, so exit 0 with exactly this object naming the requested share (and, for an
// update, the requested item) is what proves the write. MutationNone: the output is not that object;
// MutationContradiction: it is, but disagrees with the request. itemID "" means any item (a create).
func ParseMutation(stdout []byte, action, shareID, itemID string, extra ...string) (state, item string) {
	doc, ok := mutationDoc(stdout, extra...)
	if !ok {
		return MutationNone, ""
	}
	ids, isL := doc.Values["ids"].([]any)
	act, isA := asStr(doc.Values["action"])
	if !isL || !isA || !isInt(doc.Values["count"]) || !isBool(doc.Values["dry_run"]) {
		return MutationNone, ""
	}
	for _, i := range ids {
		if !isStr(i) {
			return MutationNone, ""
		}
	}
	if act != action || !isOne(doc.Values["count"]) || doc.Values["dry_run"].(bool) || len(ids) != 1 {
		return MutationContradiction, ""
	}
	share, it, found := cutSlash(ids[0].(string))
	if !found || share != shareID || !isRef(it) || (itemID != "" && it != itemID) {
		return MutationContradiction, ""
	}
	return MutationID, it
}

func cutSlash(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// ParseAliasCreated reads the result of `aliases create`: a create result that also carries the
// address as `alias`, text longer than the prefix this server asked for and starting with it.
func ParseAliasCreated(stdout []byte, shareID, prefix string) (state, item, address string) {
	state, item = ParseMutation(stdout, "created", shareID, "", aliasCreatedExtra...)
	if state != MutationID {
		return state, "", ""
	}
	doc, _ := mutationDoc(stdout, aliasCreatedExtra...)
	addr, ok := asStr(getOr(doc, "alias", nil))
	if !ok || !refText(addr) {
		return MutationNone, "", ""
	}
	if len(addr) <= len(prefix) || addr[:len(prefix)] != prefix {
		return MutationContradiction, "", ""
	}
	return MutationID, item, addr
}

// ParseContactCreated returns the id of the contact `aliases contacts create` made, or "" when its
// output does not prove it.
func ParseContactCreated(stdout []byte, email string) string {
	doc, ok := mutationDoc(stdout)
	if !ok {
		return ""
	}
	if !has(doc, "kind") {
		return ""
	}
	ids, ok := doc.Values["ids"].([]any)
	if !ok {
		return ""
	}
	if doc.Values["action"] != "created" || !isOne(doc.Values["count"]) || doc.Values["dry_run"] != false ||
		doc.Values["kind"] != "contact" || len(ids) != 1 {
		return ""
	}
	id, ok := asStr(ids[0])
	if !ok || !isRef(id) || getOr(doc, "name", email) != email {
		return ""
	}
	return id
}

// HasTOTPSeed reports whether the login carries a TOTP seed (the seed itself is never copied).
func (i FillItem) HasTOTPSeed() bool { return i.HasTOTP }

// FillFacts are the facts of the login, for the core.
func (i FillItem) FillFacts() contract.FillFacts {
	return contract.FillFacts{State: i.State, Revision: i.Revision, URLs: i.URLs, Name: i.Name, Username: i.Username, Email: i.Email,
		Password: i.Password, HasTOTP: i.HasTOTP}
}

// CodeAndExpiry is the code and the seconds it has left.
func (t TOTP) CodeAndExpiry() (string, int) { return t.Code, t.ExpiresIn }
