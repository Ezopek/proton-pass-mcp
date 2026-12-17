package core

import (
	"time"
	"unicode/utf8"

	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const (
	defaultMinOTPValidity = 4 * time.Second
	otpPeriodSlack        = 500 * time.Millisecond // the wait for the next code ends this long after the backend's `expires` (it rounds up)
	otpDeadlineMargin     = 10 * time.Second       // the wait happens only when this much of the deadline is left after it (two backend reads)
)

// seedProbe is the value of the totp_get role: whether the login carries a TOTP seed (never the seed).
type seedProbe interface{ HasTOTPSeed() bool }

// codeValue is the value of the totp_code role: the current code and the seconds it has left.
type codeValue interface{ CodeAndExpiry() (string, int) }

func (c *Core) minOTPValidity() time.Duration {
	if c.opts.MinOTPValiditySeconds <= 0 {
		return defaultMinOTPValidity
	}
	return time.Duration(c.opts.MinOTPValiditySeconds) * time.Second
}

// step runs one backend read of a multi-step operation (the item of a TOTP, the code).
func (c *Core) step(role string, k *contract.Contract, s config.Session, v config.Vault, itemID string, stdoutBudget int,
	remaining, deadline time.Duration, selector string) (*contract.PortRequest, *contract.PortResult, bool, error) {
	var item *string
	if itemID != "" {
		item = &itemID
	}
	vaultID := v.VaultID
	pr := contract.PortRequest{Contract: k, Role: role, Executable: s.Executable, SessionDirectory: s.Directory, ShareID: v.ShareID,
		ItemID: item, SelectorID: &selector, StdoutBudget: stdoutBudget, StderrBudget: c.opts.Limits.StderrBytes, Remaining: remaining, VaultID: &vaultID}
	res := c.execute(pr)
	late := deadline-c.opts.Mono() <= 0 // read before anything in the payload is trusted
	if !sane(res) {
		return nil, nil, false, refuse(UpstreamUnavailable)
	}
	return &pr, res, late, nil
}

// read is read.login and read.note: one selected value, never more than the one the request names.
func (c *Core) read(operation string, req *request, snap config.Snapshot, k *contract.Contract, st *callState) (Receipt, error) {
	limits := c.opts.Limits
	deadline := st.t0 + limits.WallClock
	v, _ := snap.Vault(req.vault)
	note := operation == "read.note"
	b := boundOf(snap.Session)
	if req.itemTitle != nil && !v.Titles {
		return nil, refuse(PermissionDenied) // a vault that does not show titles cannot be read by one: nothing is compared
	}
	release, err := c.acquire(snap.Session.Directory, deadline)
	if err != nil {
		return nil, err
	}
	defer release()
	remaining, err := c.precheck(operation, req, req.vault, v, b, k, deadline)
	if err != nil {
		return nil, err
	}
	if req.itemTitle != nil {
		if err := c.checkTitle(req, snap.Session, v, k, remaining, deadline); err != nil {
			return nil, err
		}
		if remaining, err = c.precheck(operation, req, req.vault, v, b, k, deadline); err != nil {
			return nil, err
		}
	}
	if req.field == totpSelector {
		code, err := c.totpCode(req, snap.Session, v, b, k, deadline)
		if err != nil {
			return nil, err
		}
		return c.receipt(operation, OK, Receipt{"value": code}), nil
	}
	role := "read"
	if note {
		role = "note"
	}
	// both reads are the one selected item's JSON (login-collision fix)
	pr, res, late, err := c.step(role, k, snap.Session, v, req.itemID, limits.ItemStdoutBytes, remaining, deadline, req.field)
	if err != nil {
		return nil, err
	}
	// selected value cap in UTF-8 bytes: a note up to 64 KiB, a login up to 64 KiB - 1 (unchanged from the field framing's LF)
	valueCap := limits.ValueStdoutBytes - 1
	if note {
		valueCap = limits.ValueStdoutBytes
	}
	if triple := readTriple(res, pr, k, late, valueCap); triple != OK {
		return nil, refuse(triple)
	}
	return c.receipt(operation, OK, Receipt{"value": res.Value}), nil
}

// totpCode is the current code of login.totp (read.login, so also run_with_secret), never the seed. The item is read first: an
// item that is no login or carries no seed is no_totp before the code is asked for. A code with fewer than the minimum validity
// left is dropped and, once and only if the deadline allows, the next period's code is read; otherwise otp_expiring.
func (c *Core) totpCode(req *request, s config.Session, v config.Vault, b binding, k *contract.Contract, deadline time.Duration) (string, error) {
	limits := c.opts.Limits
	remaining, err := c.precheck("read.login", req, req.vault, v, b, k, deadline)
	if err != nil {
		return "", err
	}
	pr, res, late, err := c.step("totp_get", k, s, v, req.itemID, limits.ItemStdoutBytes, remaining, deadline, totpSelector)
	if err != nil {
		return "", err
	}
	if res.Completion == contract.Unresolved {
		return "", refuse(NoTOTP) // a well-formed item that is no login
	}
	if triple := readTriple(res, pr, k, late, -1); triple != OK {
		return "", refuse(triple)
	}
	if probe, ok := res.Value.(seedProbe); !ok || !probe.HasTOTPSeed() {
		return "", refuse(NoTOTP)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if remaining, err = c.precheck("read.login", req, req.vault, v, b, k, deadline); err != nil {
			return "", err
		}
		pr, res, late, err = c.step("totp_code", k, s, v, req.itemID, limits.ValueStdoutBytes, remaining, deadline, totpSelector)
		if err != nil {
			return "", err
		}
		if triple := readTriple(res, pr, k, late, -1); triple != OK {
			return "", refuse(triple)
		}
		fetchedAt := c.opts.Mono()
		cv, ok := res.Value.(codeValue)
		if !ok {
			return "", refuse(SchemaMismatch)
		}
		code, seconds := cv.CodeAndExpiry()
		expires := time.Duration(seconds) * time.Second
		now := c.opts.Mono()
		if expires-(now-fetchedAt) >= c.minOTPValidity() {
			return code, nil
		}
		pause := fetchedAt + expires + otpPeriodSlack - now
		if pause < 0 {
			pause = 0
		}
		if attempt > 0 || deadline-now <= pause+otpDeadlineMargin {
			return "", refuse(OTPExpiring)
		}
		c.opts.Sleep(pause)
	}
	return "", refuse(OTPExpiring)
}

// checkTitle runs before any value is read: the named item must be an active item of the vault whose real title equals
// item_title exactly and that no other active item of the vault carries. One metadata listing, no secret. A listing that cannot
// prove its coverage proves no uniqueness: coverage_unknown.
func (c *Core) checkTitle(req *request, s config.Session, v config.Vault, k *contract.Contract, remaining, deadline time.Duration) error {
	limits := c.opts.Limits
	vaultID := v.VaultID
	pr := contract.PortRequest{Contract: k, Role: "discovery", Executable: s.Executable, SessionDirectory: s.Directory, ShareID: v.ShareID,
		StdoutBudget: limits.MetadataStdoutBytes, StderrBudget: limits.StderrBytes, Remaining: remaining, VaultID: &vaultID}
	res := c.execute(pr)
	late := deadline-c.opts.Mono() <= 0 // read before anything in the payload is trusted
	if !sane(res) {
		return refuse(UpstreamUnavailable)
	}
	vd := c.judge(res, &pr, k, v, 0, true, []string{"active"}, late)
	if !vd.ok {
		return vd.err()
	}
	if vd.unknown {
		return refuse(CoverageUnknown)
	}
	return requireTitle(vd.records, req.itemID, *req.itemTitle)
}

// requireTitle is the title rule over one vault's records: the item is active and listed (else field_missing, as for a read of
// an item that is not there), its title equals title exactly, with no normalisation, trimming or case folding (title_mismatch),
// and no other active item has the same title (title_not_unique).
func requireTitle(records []contract.SummaryRecord, itemID, title string) error {
	var chosen *contract.SummaryRecord
	for i := range records {
		if records[i].State == "active" && records[i].ID == itemID {
			chosen = &records[i]
			break
		}
	}
	if chosen == nil {
		return refuse(FieldMissing)
	}
	if chosen.Title != title {
		return refuse(TitleMismatch)
	}
	for _, r := range records {
		if r.State == "active" && r.ID != itemID && r.Title == title {
			return refuse(TitleNotUnique)
		}
	}
	return nil
}

// readTriple maps one read port result to a receipt triple (design section 8). A value exists only on OK.
//
// Every read is the stdout of the one selected item's JSON, drawn from the request's item budget; only the selected value is
// capped (valueCap UTF-8 bytes). A valueCap of -1 (the TOTP steps, whose result is not a string) leaves only the accounting of
// the process itself.
func readTriple(res *contract.PortResult, pr *contract.PortRequest, k *contract.Contract, late bool, valueCap int) Triple {
	termination := res.Termination
	framed := -1 // the value's strict UTF-8 byte length; -1 when absent or not representable
	if s, ok := res.Value.(string); ok && utf8.ValidString(s) {
		framed = len(s)
	}
	valueOver := valueCap >= 0 && framed >= 0 && framed > valueCap
	over := res.ConsumedStdout > pr.StdoutBudget || res.ConsumedStderr > pr.StderrBudget || valueOver
	if termination == contract.Exited && (over || late) {
		termination = contract.Timeout // a payload past the deadline is not accepted
		if over {
			termination = contract.Limit
		}
	}
	// qualified only if the accounting fits the framing: the value was extracted from a JSON document that spells it as a string
	// literal, so at least its UTF-8 bytes plus the two quotes were consumed (escapes only lengthen a literal)
	accounted := valueCap < 0 || (framed >= 0 && res.ConsumedStdout >= framed+2)
	success := termination == contract.Exited && res.Completion == contract.QualifiedSuccess && accounted
	if !res.Contained && !success && !(termination == contract.Exited && sessionError(res, k)) {
		return UpstreamUnavailable // a lost process stands only for a fully validated read
	}
	if termination == contract.Limit || termination == contract.Timeout {
		return ResourceUnavailable
	}
	if termination != contract.Exited {
		return UpstreamUnavailable
	}
	switch res.Completion {
	case contract.QualifiedSuccess:
		if success {
			return OK
		}
		return SchemaMismatch
	case contract.Malformed:
		return SchemaMismatch
	case contract.Unresolved:
		return FieldMissing // a well-formed item of another type than the read's (Note for a note, Login for a login)
	case contract.ScopeMismatch:
		return ScopeFailure // the returned item is not the requested one
	case contract.QualifiedError:
		switch errorCategory(res, k) {
		case "session":
			return SessionUnavailable
		case "permission":
			return PermissionDenied
		case "item_not_resolved":
			return FieldMissing
		}
	}
	return UpstreamUnavailable
}
