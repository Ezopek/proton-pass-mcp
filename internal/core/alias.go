package core

import (
	"crypto/rand"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// MailboxNotUnique: the address a mailbox was asked for is part of another mailbox's address.
var MailboxNotUnique = Triple{"denied", "mailbox_not_unique", "contact_operator"}

const (
	prefixAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789" // the characters of a prefix this server makes up ...
	prefixLength   = 10                                     // ... and how many
)

// newPrefix is a prefix of prefixLength characters of prefixAlphabet, each drawn separately from the operating system's source
// of randomness. A failing source fails the call (a panic, answered as the fixed failure receipt) and never weakens the prefix.
func newPrefix() string {
	out := make([]byte, prefixLength)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(prefixAlphabet))))
		if err != nil {
			panic("no randomness")
		}
		out[i] = prefixAlphabet[n.Int64()]
	}
	return string(out)
}

// aliasSteps is what the steps of one alias call share: they run under one concurrency slot and one deadline, and the
// configuration is re-read before each of them (precheck).
type aliasSteps struct {
	operation string
	req       *request
	k         *contract.Contract
	session   config.Session
	vault     config.Vault
	deadline  time.Duration
	bound     binding
}

// alias runs the eight alias operations. No write is ever retried. alias.create: the account's mailboxes, the choice of one, the
// create, then an `items get` of the new item that must show what was asked for. alias.disable / alias.enable: an `items get` of
// the item (it must be an active alias), then the write unless the alias is already in the state asked for. alias.list: the
// vault's active aliases. alias.mailboxes: the account's mailboxes. alias.contact_create: an `items get` of the item (an active
// alias), the create, then the alias's contacts, which must show the new one (the create does not print the reverse address).
// alias.contact_list: an `items get` of the item, then its contacts. alias.set_mailbox: an `items get`, the mailboxes, the choice
// of one, the update unless the alias already forwards to exactly that one, then an `items get` that must show it.
func (c *Core) alias(operation string, req *request, snap config.Snapshot, k *contract.Contract, st *callState) (Receipt, error) {
	v, _ := snap.Vault(req.vault)
	s := &aliasSteps{operation: operation, req: req, k: k, session: snap.Session, vault: v, deadline: st.t0 + c.opts.Limits.WallClock,
		bound: boundOf(snap.Session)}
	release, err := c.acquire(snap.Session.Directory, s.deadline)
	if err != nil {
		return nil, err
	}
	defer release()
	switch operation {
	case "alias.create":
		return c.aliasCreate(s)
	case "alias.contact_create":
		return c.aliasContactCreate(s)
	case "alias.contact_list":
		return c.aliasContactList(s)
	case "alias.set_mailbox":
		return c.aliasSetMailbox(s)
	case "alias.disable", "alias.enable":
		return c.aliasToggle(s)
	case "alias.list":
		return c.aliasList(s)
	}
	boxes, err := c.aliasMailboxes(s)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(boxes))
	for _, b := range boxes {
		out = append(out, map[string]any{"email": b.Email, "default": b.Default, "verified": b.Verified})
	}
	return c.receipt(operation, OK, Receipt{"vault": req.vault, "mailboxes": out}), nil
}

func (c *Core) aliasRequest(s *aliasSteps, role string, itemID *string, stdoutBudget int, title *string, fields map[string]string) (*contract.PortRequest, error) {
	remaining, err := c.precheck(s.operation, s.req, s.req.vault, s.vault, s.bound, s.k, s.deadline)
	if err != nil {
		return nil, err
	}
	selector, vaultID := s.operation, s.vault.VaultID
	return &contract.PortRequest{Contract: s.k, Role: role, Executable: s.session.Executable, SessionDirectory: s.session.Directory,
		ShareID: s.vault.ShareID, ItemID: itemID, SelectorID: &selector, StdoutBudget: stdoutBudget, StderrBudget: c.opts.Limits.StderrBytes,
		Remaining: remaining, VaultID: &vaultID, Title: title, Fields: fields}, nil
}

// aliasRead is one read step (the mailboxes, one item): its value, or a refusal that changed nothing.
func (c *Core) aliasRead(s *aliasSteps, role string, itemID *string, stdoutBudget int) (any, error) {
	pr, err := c.aliasRequest(s, role, itemID, stdoutBudget, nil, nil)
	if err != nil {
		return nil, err
	}
	res := c.execute(*pr)
	late := s.deadline-c.opts.Mono() <= 0 // read before anything in the payload is trusted
	if !sane(res) {
		return nil, refuse(UpstreamUnavailable)
	}
	if triple := readTriple(res, pr, s.k, late, -1); triple != OK {
		return nil, refuse(triple)
	}
	return res.Value, nil
}

func (c *Core) aliasMailboxes(s *aliasSteps) ([]contract.Mailbox, error) {
	v, err := c.aliasRead(s, "mailboxes", nil, c.opts.Limits.MetadataStdoutBytes)
	if err != nil {
		return nil, err
	}
	boxes, ok := v.([]contract.Mailbox)
	if !ok {
		return nil, refuse(SchemaMismatch)
	}
	return boxes, nil
}

func (c *Core) aliasItem(s *aliasSteps, itemID string) (contract.AliasItem, error) {
	v, err := c.aliasRead(s, "alias_get", &itemID, c.opts.Limits.ItemStdoutBytes)
	if err != nil {
		return contract.AliasItem{}, err
	}
	item, ok := v.(contract.AliasItem)
	if !ok {
		return contract.AliasItem{}, refuse(SchemaMismatch)
	}
	return item, nil
}

// aliasContacts reads the alias's contacts.
func (c *Core) aliasContacts(s *aliasSteps, itemID string) ([]contract.Contact, error) {
	v, err := c.aliasRead(s, "contacts", &itemID, c.opts.Limits.MetadataStdoutBytes)
	if err != nil {
		return nil, err
	}
	rows, ok := v.([]contract.Contact)
	if !ok {
		return nil, refuse(SchemaMismatch)
	}
	return rows, nil
}

// requireAlias: the item a toggle is about must be an ACTIVE alias (anything else, a login or an alias in the trash, is refused
// before the write, as for a trash) and its status must be one of the two the backend has.
func requireAlias(item contract.AliasItem) error {
	if item.Type != "alias" || item.State != "active" {
		return refuse(FieldMissing)
	}
	if item.AliasStatus == nil || (*item.AliasStatus != "enabled" && *item.AliasStatus != "disabled") {
		return refuse(SchemaMismatch)
	}
	return nil
}

// forwardsOnlyTo reports whether the alias forwards to exactly the one mailbox.
func forwardsOnlyTo(item contract.AliasItem, mailbox string) bool {
	return item.HasMailboxes && len(item.AliasMailboxes) == 1 && item.AliasMailboxes[0] == mailbox
}

// chooseMailbox is the one address the alias is to forward to, from the account's mailboxes, or a refusal before anything is
// written. wanted must be byte for byte the address of a verified mailbox; with none given it is the one mailbox marked default,
// which must be verified (the backend's own default is only "the first it offers"). The backend then picks a mailbox by "equal to
// or containing" the text it is given, so an address that another mailbox's address contains is refused: mailbox_not_unique.
// Every listed mailbox counts for that, verified or not.
func chooseMailbox(boxes []contract.Mailbox, wanted *string) (string, error) {
	var matches []contract.Mailbox
	for _, b := range boxes {
		if (wanted == nil && b.Default) || (wanted != nil && b.Email == *wanted) {
			matches = append(matches, b)
		}
	}
	if len(matches) == 0 || (wanted == nil && len(matches) > 1) {
		return "", refuse(InvalidRequest)
	}
	for _, b := range matches {
		if !b.Verified {
			return "", refuse(InvalidRequest)
		}
	}
	email := matches[0].Email
	n := 0
	for _, b := range boxes {
		if strings.Contains(b.Email, email) {
			n++
		}
	}
	if n != 1 {
		return "", refuse(MailboxNotUnique)
	}
	return email, nil
}

func (c *Core) aliasCreate(s *aliasSteps) (Receipt, error) {
	req := s.req
	boxes, err := c.aliasMailboxes(s)
	if err != nil {
		return nil, err
	}
	mailbox, err := chooseMailbox(boxes, req.mailbox)
	if err != nil {
		return nil, err
	}
	prefix := newPrefix()
	if req.prefix != nil {
		prefix = *req.prefix
	}
	pr, err := c.aliasRequest(s, "alias_create", nil, c.opts.Limits.ItemStdoutBytes, req.title, map[string]string{"prefix": prefix, "mailbox": mailbox})
	if err != nil {
		return nil, err
	}
	res, triple, change := c.dispatchWrite(pr, s.k)
	if triple != OK {
		return c.receipt(s.operation, triple, Receipt{"change": change}), nil
	}
	known := Receipt{}
	if res.ItemID != nil && opaqueID(*res.ItemID) {
		known = Receipt{"item_id": *res.ItemID, "vault": req.vault}
	}
	created, _ := res.Value.(contract.AliasCreated)
	if len(known) > 0 && created.Address != "" {
		// the new item as the backend now holds it must be the alias that was asked for (the write itself is not repeated)
		if item, err := c.aliasItem(s, *res.ItemID); err == nil && createdAsAsked(item, created.Address, mailbox) {
			known["change"], known["address"], known["mailbox"], known["enabled"] = "made", created.Address, mailbox, true
			return c.receipt(s.operation, OK, known), nil
		}
	}
	// the write was started: any later failure leaves it unproved, never "nothing changed"
	known["change"] = "unknown"
	return c.receipt(s.operation, UncertainWrite, known), nil
}

// createdAsAsked is the control read after a create: an alias, at the address the create printed, forwarding to exactly the one
// mailbox chosen, and enabled.
func createdAsAsked(item contract.AliasItem, address, mailbox string) bool {
	return item.Type == "alias" && item.Alias != nil && *item.Alias == address && forwardsOnlyTo(item, mailbox) &&
		item.AliasStatus != nil && *item.AliasStatus == "enabled"
}

func (c *Core) aliasToggle(s *aliasSteps) (Receipt, error) {
	req := s.req
	enable := s.operation == "alias.enable"
	item, err := c.aliasItem(s, req.itemID)
	if err != nil {
		return nil, err
	}
	if err := requireAlias(item); err != nil {
		return nil, err
	}
	known := Receipt{"item_id": req.itemID, "vault": req.vault, "enabled": enable}
	want, role := "disabled", "alias_disable"
	if enable {
		want, role = "enabled", "alias_enable"
	}
	if *item.AliasStatus == want {
		return c.receipt(s.operation, OK, known), nil // already so: nothing is written (Call says change none), safe to call again
	}
	pr, err := c.aliasRequest(s, role, &req.itemID, c.opts.Limits.ItemStdoutBytes, nil, nil)
	if err != nil {
		return nil, err
	}
	_, triple, change := c.dispatchWrite(pr, s.k)
	extra := Receipt{"change": change}
	if triple == OK {
		for k, v := range known {
			extra[k] = v
		}
	}
	return c.receipt(s.operation, triple, extra), nil
}

func (c *Core) aliasContactCreate(s *aliasSteps) (Receipt, error) {
	req := s.req
	item, err := c.aliasItem(s, req.itemID)
	if err != nil {
		return nil, err
	}
	if err := requireAlias(item); err != nil {
		return nil, err
	}
	pr, err := c.aliasRequest(s, "contact_create", &req.itemID, c.opts.Limits.ItemStdoutBytes, nil, map[string]string{"email": req.address})
	if err != nil {
		return nil, err
	}
	res, triple, change := c.dispatchWrite(pr, s.k)
	known := Receipt{"item_id": req.itemID, "vault": req.vault}
	if triple != OK {
		return c.receipt(s.operation, triple, Receipt{"change": change}), nil
	}
	// the reverse address is read only from the contacts the backend now holds: the one with the id the create printed and the
	// address asked for (the write itself is not repeated, and no match or two matches prove nothing)
	if created, ok := res.Value.(contract.ContactCreated); ok {
		if rows, err := c.aliasContacts(s, req.itemID); err == nil {
			var found []contract.Contact
			for _, r := range rows {
				if r.ID == created.ContactID {
					found = append(found, r)
				}
			}
			if len(found) == 1 && casefold(found[0].Email) == casefold(req.address) {
				known["change"], known["email"], known["reverse_address"] = "made", found[0].Email, found[0].ReverseAlias
				return c.receipt(s.operation, OK, known), nil
			}
		}
	}
	known["change"] = "unknown"
	return c.receipt(s.operation, UncertainWrite, known), nil
}

func (c *Core) aliasContactList(s *aliasSteps) (Receipt, error) {
	req := s.req
	item, err := c.aliasItem(s, req.itemID)
	if err != nil {
		return nil, err
	}
	if err := requireAlias(item); err != nil {
		return nil, err
	}
	rows, err := c.aliasContacts(s, req.itemID)
	if err != nil {
		return nil, err
	}
	contacts := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		m := map[string]any{"email": r.Email, "reverse_address": r.ReverseAlias}
		if r.Blocked != nil {
			m["blocked"] = *r.Blocked
		}
		contacts = append(contacts, m)
	}
	return c.receipt(s.operation, OK, Receipt{"vault": req.vault, "item_id": req.itemID, "contacts": contacts}), nil
}

func (c *Core) aliasSetMailbox(s *aliasSteps) (Receipt, error) {
	req := s.req
	item, err := c.aliasItem(s, req.itemID)
	if err != nil {
		return nil, err
	}
	if err := requireAlias(item); err != nil {
		return nil, err
	}
	boxes, err := c.aliasMailboxes(s)
	if err != nil {
		return nil, err
	}
	mailbox, err := chooseMailbox(boxes, &req.address)
	if err != nil {
		return nil, err
	}
	known := Receipt{"item_id": req.itemID, "vault": req.vault}
	if forwardsOnlyTo(item, mailbox) {
		known["mailbox"] = mailbox
		return c.receipt(s.operation, OK, known), nil // already so: nothing is written (Call says change none)
	}
	pr, err := c.aliasRequest(s, "mailbox_set", &req.itemID, c.opts.Limits.ItemStdoutBytes, nil, map[string]string{"mailbox": mailbox})
	if err != nil {
		return nil, err
	}
	_, triple, change := c.dispatchWrite(pr, s.k)
	if triple != OK {
		return c.receipt(s.operation, triple, Receipt{"change": change}), nil
	}
	// the write itself is not repeated
	if after, err := c.aliasItem(s, req.itemID); err == nil && after.Type == "alias" && forwardsOnlyTo(after, mailbox) {
		known["change"], known["mailbox"] = "made", mailbox
		return c.receipt(s.operation, OK, known), nil
	}
	known["change"] = "unknown"
	return c.receipt(s.operation, UncertainWrite, known), nil
}

// aliasList is the aliases of ONE vault (active ones: the backend's listing leaves the trash out), as search finds them: complete
// is the listing's own, and the answer is cut at the result limit and then says so. A row that is not an alias is not part of the
// answer.
func (c *Core) aliasList(s *aliasSteps) (Receipt, error) {
	limits := c.opts.Limits
	pr, err := c.aliasRequest(s, "discovery", nil, limits.MetadataStdoutBytes, nil, nil)
	if err != nil {
		return nil, err
	}
	res := c.execute(*pr)
	late := s.deadline-c.opts.Mono() <= 0
	if !sane(res) {
		return nil, refuse(UpstreamUnavailable)
	}
	vd := c.judge(res, pr, s.k, s.vault, 0, true, []string{"active"}, late)
	if !vd.ok {
		return nil, vd.err()
	}
	var rows []contract.SummaryRecord
	for _, r := range vd.records {
		if r.ItemType == "alias" {
			rows = append(rows, r)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	for _, r := range rows {
		fits := r.Alias != nil && *r.Alias != "" && r.AliasStatus != nil && (*r.AliasStatus == "enabled" || *r.AliasStatus == "disabled") &&
			r.State == "active"
		if !fits {
			return nil, refuse(SchemaMismatch) // no address, a status that is neither enabled nor disabled, or a row of the trash
		}
	}
	cut := len(rows) > limits.ResultLimit
	complete := !vd.unknown && !cut
	triple := OK
	switch {
	case complete:
	case cut:
		triple = ResourceIncomplete
	default:
		triple = CoverageUnknown
	}
	if cut {
		rows = rows[:limits.ResultLimit]
	}
	items := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		items = append(items, map[string]any{"id": r.ID, "title": r.Title, "address": *r.Alias, "enabled": *r.AliasStatus == "enabled", "state": r.State})
	}
	return c.receipt(s.operation, triple, Receipt{"vault": s.req.vault, "items": items, "complete": complete}), nil
}
