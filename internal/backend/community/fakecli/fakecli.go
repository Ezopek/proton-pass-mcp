// Package fakecli is a test double of the community proton-cli (`proton pass ...`) as a
// contract.ProcessRunner, for the adapter's and the core's tests. It follows the source reading of
// the pinned upstream release: the JSON envelopes of `vaults list` and `items list`, the item object of
// `items get`, the result object of a write, the reader of `--secret-file NAME=-` (one field may read
// stdin, one trailing line break is dropped, a blank value is refused) and the refusal of a password
// for an item that has none. It is not the real binary; it proves what the adapter sends
// and accepts, not what a real backend prints against an account.
package fakecli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Doc is one item as the CLI's JSON shows it.
type Doc = map[string]any

// Ref is a (share id, item id) key.
type Ref = [2]string

const (
	maxBytes       = 1 << 20
	exitedOK       = contract.Exited
	listKeysString = "id share_id item_id revision state type create_time modify_time name username email urls alias alias_status"
)

// AliasSuffix and ReverseSuffix are what the fake makes of an address: an alias gets prefix+AliasSuffix, a contact's reverse
// address a made-up local part and ReverseSuffix.
const (
	AliasSuffix   = ".word123@alias.example.invalid"
	ReverseSuffix = "@reverse.example.invalid"
)

var listKeys = strings.Fields(listKeysString)

// SecretFields are the names upstream sets as a field of the item; any other `--secret-file` name makes a custom hidden field.
var SecretFields = []string{"cvv", "email", "note", "number", "password", "pin", "private-key", "totp-uri", "username"}

// ReadSecret is the reader of upstream's `--secret-file NAME=-`: one trailing line feed is dropped, then one carriage return, and a value that is
// only white space (Go's strings.TrimSpace) is refused. ok is false when it is refused.
func ReadSecret(stdin []byte) (value string, ok bool) {
	v, ended := strings.CutSuffix(string(stdin), "\n")
	if ended {
		v = strings.TrimSuffix(v, "\r")
	}
	return v, strings.TrimSpace(v) != "" && len(stdin) <= maxBytes
}

// SecretFiles are the NAME=FILE values of the `--secret-file=NAME=FILE` options of an argv.
func SecretFiles(argv []string) []string {
	var out []string
	for _, a := range argv {
		if name, ok := strings.CutPrefix(a, "--secret-file="); ok {
			out = append(out, name)
		}
	}
	return out
}

func dump(obj any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(obj); err != nil { // sorted keys, a trailing newline
		panic(err)
	}
	return buf.Bytes()
}

func merge(doc Doc, over map[string]any) Doc {
	for k, v := range over {
		doc[k] = v
	}
	return doc
}

// SeedLogin is a login item.
func SeedLogin(share, item string, over map[string]any) Doc {
	return merge(Doc{
		"id": share + "/" + item, "share_id": share, "item_id": item, "revision": 3, "state": 1, "type": "login", "create_time": 1, "modify_time": 2,
		"name": "Synthetic login", "username": "user@example.invalid", "email": "mail@example.invalid",
		"urls": []any{"https://one.example.invalid", "https://two.example.invalid"}, "note": "login note\n  kept\n",
		"password": "old-password", "totp": "otpauth://totp/Synthetic:me?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic&digits=8",
		"identity": nil, "alias_mailboxes": nil,
		"fields": []any{
			map[string]any{"name": "password", "value": "custom-colliding-password", "type": "hidden"},
			map[string]any{"name": "password", "value": "second-colliding", "type": "text"},
			map[string]any{"name": "note", "value": "custom note field", "type": "text"},
			map[string]any{"name": "totp", "value": "otpauth://totp/Extra?secret=KRSXG5CTMVRXEZLU", "type": "totp"}},
		"passkeys":    []any{map[string]any{"key_id": "pk-1", "domain": "example.invalid", "username": "pk-user"}},
		"attachments": []any{map[string]any{"id": "att-1", "name": "file.txt"}},
	}, over)
}

// SeedNote is a note item.
func SeedNote(share, item string, over map[string]any) Doc {
	return merge(Doc{"id": share + "/" + item, "share_id": share, "item_id": item, "revision": 1, "state": 1, "type": "note", "name": "Synthetic note",
		"note": " note body\n", "urls": nil, "identity": nil, "alias_mailboxes": nil, "fields": nil, "passkeys": nil, "attachments": nil}, over)
}

// SeedAlias is an alias item as `items get` shows it.
func SeedAlias(share, item, address, status string, mailboxes []string, over map[string]any) Doc {
	boxes := make([]any, len(mailboxes))
	for i, m := range mailboxes {
		boxes[i] = m
	}
	return merge(Doc{"id": share + "/" + item, "share_id": share, "item_id": item, "revision": 1, "state": 1, "type": "alias", "name": "Synthetic alias",
		"urls": nil, "identity": nil, "fields": nil, "passkeys": nil, "attachments": nil, "alias": address, "alias_status": status,
		"alias_mailboxes": boxes}, over)
}

// Call is one recorded process.
type Call struct {
	Argv  []string
	Stdin []byte
}

// Fake records every call and answers like the CLI. Faults[verb] answers that verb once instead of acting.
type Fake struct {
	Exe         string
	Vaults      []map[string]any
	Items       map[Ref]Doc
	Calls       []Call
	SessionDirs []string
	Faults      map[string]contract.ProcessOutcome
	SignedOut   bool // every `pass` command answers as the CLI does with no saved session: NotSignedIn

	Created          int
	TrashListExtra   map[string]any
	ListExtra        map[string]any // merged into the `items list` envelope (skipped, has_more, limited, total ...)
	PermanentDeletes []Ref          // any `items delete` or `trash empty` that reached the fake: the adapter must never send one
	// UnreadableShares models a vault whose keys or items the producer cannot read: no rows, exit 0, `skipped` counted.
	UnreadableShares map[string]bool
	TOTPAnswer       map[string]any
	OnCall           func(verb string) // run before each answer: a test changes the world between two steps
	Mailboxes        []map[string]any
	MailboxExtra     map[string]any
	Contacts         map[Ref][]map[string]any
	ContactsPaid     bool // false models a free plan: `aliases contacts create` is refused
	ContactsHidden   bool // true: a create answers as made but the contact never shows in the list
	ContactsExtra    map[string]any
	// AliasOptionsMailboxes are the mailboxes `aliases create` picks from; nil: the same as Mailboxes.
	AliasOptionsMailboxes []map[string]any
}

// New returns an empty fake for the executable path.
func New(exe string) *Fake {
	return &Fake{Exe: exe, Items: map[Ref]Doc{}, Faults: map[string]contract.ProcessOutcome{}, UnreadableShares: map[string]bool{},
		TOTPAnswer: map[string]any{"code": "246810", "expires_in_seconds": 20}, Contacts: map[Ref][]map[string]any{},
		ContactsPaid: true}
}

// AddVault adds a vault.
func (f *Fake) AddVault(share, vault string) {
	f.Vaults = append(f.Vaults, map[string]any{"id": share, "vault_id": vault, "name": "Synthetic vault", "owner": true,
		"shared": false, "members": 1, "hidden": false})
}

// AddMailbox adds a mailbox.
func (f *Fake) AddMailbox(email string, def, verified bool) {
	f.Mailboxes = append(f.Mailboxes, map[string]any{"id": len(f.Mailboxes) + 1, "email": email, "default": def, "verified": verified, "aliases": 0})
}

// AddItem stores a doc and returns it (the same map: a test may change it).
func (f *Fake) AddItem(doc Doc) Doc {
	f.Items[Ref{doc["share_id"].(string), doc["item_id"].(string)}] = doc
	return doc
}

// Verb is the name of the CLI verb an argv asks for.
func Verb(argv []string) string {
	at := func(i int) string {
		if i < len(argv) {
			return argv[i]
		}
		return ""
	}
	switch {
	case at(2) == "vaults" && at(3) == "list":
		return "vaults"
	case at(2) == "settings" && at(3) == "mailboxes":
		return "mailboxes"
	case at(2) == "aliases" && len(argv) > 3:
		if argv[3] == "contacts" && len(argv) > 4 {
			return "aliases-contacts-" + argv[4]
		}
		return "aliases-" + argv[3]
	case at(2) == "trash" && len(argv) > 3:
		return "trash-" + argv[3]
	case at(2) == "items":
		return at(3)
	}
	return "?"
}

// Verbs are the verbs of the recorded calls, in order.
func (f *Fake) Verbs() []string {
	out := []string{}
	for _, c := range f.Calls {
		out = append(out, Verb(c.Argv))
	}
	return out
}

// Writes are the recorded calls that write (or would delete).
func (f *Fake) Writes() []Call {
	writes := map[string]bool{"create": true, "update": true, "trash": true, "trash-restore": true, "delete": true, "trash-empty": true,
		"aliases-create": true, "aliases-enable": true, "aliases-disable": true, "aliases-contacts-create": true}
	out := []Call{}
	for _, c := range f.Calls {
		if writes[Verb(c.Argv)] {
			out = append(out, c)
		}
	}
	return out
}

// Run implements contract.ProcessRunner.
func (f *Fake) Run(spec contract.ProcessSpec) contract.ProcessOutcome {
	argv := spec.Argv
	f.Calls = append(f.Calls, Call{argv, append([]byte(nil), spec.Stdin...)})
	f.SessionDirs = append(f.SessionDirs, spec.SessionDirectory)
	verb := Verb(argv)
	if f.OnCall != nil {
		f.OnCall(verb)
	}
	if fault, ok := f.Faults[verb]; ok {
		delete(f.Faults, verb)
		return fault
	}
	if argv[0] != f.Exe || len(argv) < 2 || argv[1] != "pass" {
		return fail(2, "usage")
	}
	if f.SignedOut {
		return NotSignedIn()
	}
	switch verb {
	case "vaults":
		return ok(Doc{"vaults": f.Vaults, "count": len(f.Vaults)})
	case "list":
		return f.list(argv, 1, f.ListExtra)
	case "trash-list":
		return f.list(argv, 2, f.TrashListExtra)
	case "get":
		doc := f.Items[pairOf(argv)]
		if doc == nil {
			return fail(1, "not found")
		}
		return ok(shown(doc))
	case "totp":
		return f.totp(argv)
	case "create":
		return f.create(argv, spec.Stdin)
	case "update":
		return f.update(argv, spec.Stdin)
	case "mailboxes":
		return ok(extend(Doc{"mailboxes": f.Mailboxes, "count": len(f.Mailboxes)}, f.MailboxExtra))
	case "aliases-create":
		return f.aliasCreate(argv)
	case "aliases-enable", "aliases-disable":
		return f.aliasToggle(argv, verb == "aliases-enable")
	case "aliases-contacts-list":
		return f.contactsList(argv)
	case "aliases-contacts-create":
		return f.contactsCreate(argv)
	case "trash":
		return f.trash(argv)
	case "trash-restore":
		return f.restore(argv)
	case "trash-empty":
		f.PermanentDeletes = append(f.PermanentDeletes, Ref{"*", "*"})
		return fail(2, "usage")
	case "delete":
		f.PermanentDeletes = append(f.PermanentDeletes, pairOf(argv))
		return fail(2, "usage")
	}
	return fail(2, "usage")
}

func ok(obj Doc) contract.ProcessOutcome {
	zero := 0
	return contract.ProcessOutcome{Termination: exitedOK, ExitCode: &zero, Stdout: dump(obj), Contained: true, StdinWritten: true}
}

// NotSignedIn is the answer of the pinned release to any `pass` command with no saved session: exit 2, stdout empty, and these
// two stderr lines (recorded in docs/COMMUNITY-BACKEND.md).
func NotSignedIn() contract.ProcessOutcome {
	return fail(2, "Error: You are not signed in.\nTry:   proton account login\n")
}

func fail(code int, msg string) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: exitedOK, ExitCode: &code, Stderr: []byte(msg), Contained: true, StdinWritten: true}
}

func extend(doc Doc, extra map[string]any) Doc { return merge(doc, extra) }

func option(argv []string, name string) (string, bool) {
	prefix := "--" + name + "="
	for _, a := range argv {
		if strings.HasPrefix(a, prefix) {
			return a[len(prefix):], true
		}
	}
	return "", false
}

func has(argv []string, v string) bool {
	for _, a := range argv {
		if a == v {
			return true
		}
	}
	return false
}

func pairOf(argv []string) Ref {
	for i, a := range argv {
		if a == "--" && i+1 < len(argv) {
			share, item, _ := strings.Cut(argv[i+1], "/")
			return Ref{share, item}
		}
	}
	return Ref{}
}

// withID sets the `id` upstream prints for an item: its share id and item id joined by a slash.
func withID(out Doc) Doc {
	share, _ := out["share_id"].(string)
	item, _ := out["item_id"].(string)
	out["id"] = share + "/" + item
	return out
}

func shown(doc Doc) Doc {
	out := Doc{}
	for k, v := range doc {
		if !strings.HasPrefix(k, "_") {
			out[k] = v
		}
	}
	withID(out)
	for _, k := range []string{"password", "note", "totp"} { // omitempty
		if out[k] == "" {
			delete(out, k)
		}
	}
	return out
}

func (f *Fake) knownVaults(wanted string) []map[string]any {
	var out []map[string]any
	for _, v := range f.Vaults {
		if wanted == v["id"] || wanted == v["name"] {
			out = append(out, v)
		}
	}
	return out
}

func (f *Fake) list(argv []string, state int, extra map[string]any) contract.ProcessOutcome {
	wanted, has := option(argv, "vault")
	known := f.knownVaults(wanted)
	if state == 2 && (!has || len(known) == 0 || contains(argv, "--all")) {
		return fail(1, "refused")
	}
	refs := make([]Ref, 0, len(f.Items))
	for r := range f.Items {
		refs = append(refs, r)
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i][0] != refs[j][0] {
			return refs[i][0] < refs[j][0]
		}
		return refs[i][1] < refs[j][1]
	})
	rows := []any{}
	for _, r := range refs {
		doc := f.Items[r]
		inKnown := false
		for _, v := range known {
			inKnown = inKnown || v["id"] == r[0]
		}
		if !inKnown || doc["state"] != state || f.UnreadableShares[r[0]] {
			continue
		}
		row := Doc{}
		for _, k := range listKeys {
			if v, ok := doc[k]; ok {
				row[k] = v
			}
		}
		rows = append(rows, withID(row))
	}
	env := Doc{"items": rows, "count": len(rows), "total": len(rows)}
	skipped := 0
	for _, v := range known {
		if f.UnreadableShares[v["id"].(string)] {
			skipped++
		}
	}
	if skipped > 0 {
		env["skipped"] = skipped
	}
	return ok(extend(env, extra))
}

func contains(a []string, v string) bool { return has(a, v) }

func (f *Fake) totp(argv []string) contract.ProcessOutcome {
	doc := f.Items[pairOf(argv)]
	seeds := []any{}
	if doc != nil {
		seeds = append(seeds, doc["totp"])
		if fields, ok := doc["fields"].([]any); ok {
			for _, fl := range fields {
				if m, ok := fl.(map[string]any); ok && m["type"] == "totp" {
					seeds = append(seeds, m["value"])
				}
			}
		}
	}
	for _, s := range seeds {
		if s != nil && s != "" {
			return ok(extend(Doc{}, f.TOTPAnswer))
		}
	}
	return fail(1, "no two-factor secret")
}

// secrets reads the `--secret-file NAME=-` options like upstream: at most one may read stdin, and its value is the stdin without
// one trailing line break. Without such an option stdin must be empty. ok is false when upstream would refuse.
func (f *Fake) secrets(argv []string, stdin []byte) (map[string]string, bool) {
	files := SecretFiles(argv)
	if len(files) == 0 {
		return map[string]string{}, len(stdin) == 0
	}
	out := map[string]string{}
	reads := 0
	for _, pair := range files {
		name, path, found := strings.Cut(pair, "=")
		if !found || name == "" || path != "-" {
			return nil, false
		}
		if reads++; reads > 1 {
			return nil, false
		}
		v, good := ReadSecret(stdin)
		if !good || !utf8.ValidString(v) {
			return nil, false
		}
		out[name] = v
	}
	return out, true
}

// custom is every secret name upstream does not know as a field: it makes a hidden custom field, so a test that finds one has found a
// name the adapter must never send.
func custom(secrets map[string]string) []string {
	var out []string
	for n := range secrets {
		known := false
		for _, k := range SecretFields {
			known = known || k == n
		}
		if !known {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// addCustom records the custom hidden fields of secrets on doc.
func addCustom(doc Doc, secrets map[string]string) {
	for _, n := range custom(secrets) {
		fields, _ := doc["fields"].([]any)
		doc["fields"] = append(fields, map[string]any{"name": n, "value": secrets[n], "type": "hidden"})
	}
}

func (f *Fake) collision(argv []string, secrets map[string]string) bool {
	for _, n := range []string{"username", "email", "note"} {
		if _, in := secrets[n]; in {
			if v, set := option(argv, n); set && v != "" {
				return true
			}
		}
	}
	return false
}

func (f *Fake) create(argv []string, stdin []byte) contract.ProcessOutcome {
	secrets, good := f.secrets(argv, stdin)
	kind, _ := option(argv, "type")
	share, _ := option(argv, "vault")
	shareKnown := false
	for _, v := range f.Vaults {
		shareKnown = shareKnown || v["id"] == share
	}
	if !good || (kind != "login" && kind != "note") || !shareKnown {
		return fail(1, "refused")
	}
	_, hasPW := secrets["password"]
	_, hasUser := secrets["username"]
	_, hasMail := secrets["email"]
	if kind == "note" && hasPW {
		return fail(1, "A note item has no password, so --secret-file cannot set one.")
	}
	if kind == "note" && (hasUser || hasMail) || f.collision(argv, secrets) {
		return fail(1, "refused")
	}
	f.Created++
	item := fmt.Sprintf("C-%d", f.Created)
	name, _ := option(argv, "name")
	var urls any
	if kind == "login" {
		urls = []any{}
	}
	doc := Doc{"id": share + "/" + item, "share_id": share, "item_id": item, "revision": 1, "state": 1, "type": kind, "name": name, "urls": urls,
		"identity": nil, "alias_mailboxes": nil, "fields": []any{}, "passkeys": []any{}, "attachments": []any{}, "note": secrets["note"],
		"password": secrets["password"]}
	for _, flag := range []string{"username", "email"} {
		if v, in := secrets[flag]; in {
			doc[flag] = v
		} else if v, set := option(argv, flag); set {
			doc[flag] = v
		}
	}
	addCustom(doc, secrets)
	f.AddItem(doc)
	return ok(Doc{"action": "created", "count": 1, "dry_run": false, "ids": []any{share + "/" + item}, "kind": "item", "name": name, "type": kind})
}

func (f *Fake) update(argv []string, stdin []byte) contract.ProcessOutcome {
	if _, set := option(argv, "mailbox"); set {
		return f.mailboxSet(argv)
	}
	secrets, good := f.secrets(argv, stdin)
	pair := pairOf(argv)
	doc := f.Items[pair]
	if !good || doc == nil || len(secrets) == 0 {
		return fail(1, "refused")
	}
	for _, n := range []string{"password", "username", "email"} {
		if _, in := secrets[n]; in && doc["type"] != "login" {
			return fail(1, fmt.Sprintf("A %s item has no such field to change, so nothing was written.", doc["type"]))
		}
	}
	if f.collision(argv, secrets) {
		return fail(1, "refused")
	}
	for n, v := range secrets {
		known := false
		for _, k := range SecretFields {
			known = known || k == n
		}
		if known {
			doc[n] = v
		}
	}
	addCustom(doc, secrets)
	doc["revision"] = doc["revision"].(int) + 1
	return ok(Doc{"action": "updated", "count": 1, "dry_run": false, "ids": []any{pair[0] + "/" + pair[1]}, "kind": "item", "name": ""})
}

func (f *Fake) offered() []map[string]any {
	if f.AliasOptionsMailboxes == nil {
		return f.Mailboxes
	}
	return f.AliasOptionsMailboxes
}

func (f *Fake) pick(wanted string) map[string]any {
	if wanted == "" {
		return nil
	}
	for _, b := range f.offered() {
		if e := b["email"].(string); e == wanted || strings.Contains(e, wanted) {
			return b
		}
	}
	return nil
}

func (f *Fake) mailboxSet(argv []string) contract.ProcessOutcome {
	pair := pairOf(argv)
	doc := f.Items[pair]
	wanted, _ := option(argv, "mailbox")
	picked := f.pick(wanted)
	if doc == nil || doc["type"] != "alias" || picked == nil || len(argv) != 8 {
		return fail(1, "refused")
	}
	doc["alias_mailboxes"] = []any{picked["email"]}
	doc["revision"] = doc["revision"].(int) + 1
	return ok(Doc{"action": "updated", "count": 1, "dry_run": false, "ids": []any{pair[0] + "/" + pair[1]}, "kind": "item"})
}

func (f *Fake) aliasCreate(argv []string) contract.ProcessOutcome {
	share, _ := option(argv, "vault")
	prefix, _ := option(argv, "prefix")
	mailbox, _ := option(argv, "mailbox")
	name, _ := option(argv, "name")
	picked := f.pick(mailbox)
	known := map[string]bool{"--vault=" + share: true, "--prefix=" + prefix: true, "--mailbox=" + mailbox: true, "--name=" + name: true,
		"--output=json": true}
	shareKnown := false
	for _, v := range f.Vaults {
		shareKnown = shareKnown || v["id"] == share
	}
	good := len(argv) == 9
	for _, a := range argv[4:] {
		good = good && known[a]
	}
	if prefix == "" || !shareKnown || picked == nil || !good {
		return fail(1, "refused")
	}
	f.Created++
	item := fmt.Sprintf("A-%d", f.Created)
	address := prefix + AliasSuffix
	f.AddItem(SeedAlias(share, item, address, "enabled", []string{picked["email"].(string)}, map[string]any{"name": name}))
	return ok(Doc{"action": "created", "alias": address, "count": 1, "dry_run": false, "ids": []any{share + "/" + item}, "kind": "alias", "name": name})
}

func (f *Fake) contactsList(argv []string) contract.ProcessOutcome {
	pair := pairOf(argv)
	doc := f.Items[pair]
	if doc == nil || doc["type"] != "alias" || !has(argv, "--limit=0") {
		return fail(1, "not an alias")
	}
	rows := f.Contacts[pair]
	list := make([]any, len(rows))
	for i, r := range rows {
		list[i] = r
	}
	return ok(extend(Doc{"contacts": list, "count": len(list), "total": len(list)}, f.ContactsExtra))
}

func (f *Fake) contactsCreate(argv []string) contract.ProcessOutcome {
	pair := pairOf(argv)
	doc := f.Items[pair]
	email := ""
	for i, a := range argv {
		if a == "--" && i+2 < len(argv) {
			email = argv[i+2]
		}
	}
	if doc == nil || doc["type"] != "alias" || email == "" || !f.ContactsPaid {
		return fail(1, "not an alias or not a paid plan")
	}
	number := 1
	for _, rows := range f.Contacts {
		number += len(rows)
	}
	if !f.ContactsHidden {
		f.Contacts[pair] = append(f.Contacts[pair], map[string]any{"id": number, "email": email,
			"reverse_alias": fmt.Sprintf("rev%d%s", number, ReverseSuffix), "blocked": false, "forwarded": 0, "replied": 0,
			"blocked_in": 0, "created": 1700000000})
	}
	return ok(Doc{"action": "created", "count": 1, "dry_run": false, "ids": []any{strconv.Itoa(number)}, "kind": "contact", "name": email})
}

func (f *Fake) aliasToggle(argv []string, enable bool) contract.ProcessOutcome {
	pair := pairOf(argv)
	doc := f.Items[pair]
	if doc == nil || doc["type"] != "alias" {
		return fail(1, "not an alias")
	}
	status, action := "disabled", "disabled"
	if enable {
		status, action = "enabled", "enabled"
	}
	doc["alias_status"] = status
	doc["revision"] = doc["revision"].(int) + 1
	return ok(Doc{"action": action, "count": 1, "dry_run": false, "ids": []any{pair[0] + "/" + pair[1]}, "kind": "alias", "name": doc["name"]})
}

func (f *Fake) trash(argv []string) contract.ProcessOutcome {
	pair := pairOf(argv)
	doc := f.Items[pair]
	if doc == nil || has(argv, "--yes") || has(argv, "--all") {
		return fail(1, "refused")
	}
	doc["state"] = 2
	doc["revision"] = doc["revision"].(int) + 1
	return ok(Doc{"action": "trashed", "count": 1, "dry_run": false, "ids": []any{pair[0] + "/" + pair[1]}, "kind": "item"})
}

func (f *Fake) restore(argv []string) contract.ProcessOutcome {
	pair := pairOf(argv)
	doc := f.Items[pair]
	if doc == nil || doc["state"] != 2 || has(argv, "--yes") || has(argv, "--all") {
		return fail(1, "refused")
	}
	doc["state"] = 1
	doc["revision"] = doc["revision"].(int) + 1
	return ok(Doc{"action": "restored", "count": 1, "dry_run": false, "ids": []any{pair[0] + "/" + pair[1]}, "kind": "item"})
}
