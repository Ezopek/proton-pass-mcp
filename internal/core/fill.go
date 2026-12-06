package core

import (
	"sort"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// originsOf are the origins of a login's URLs; a URL that names no origin (a rule, no scheme) is skipped.
func originsOf(urls []string) map[string]bool {
	out := map[string]bool{}
	for _, u := range urls {
		if o, ok := URLOrigin(u); ok {
			out[o] = true
		}
	}
	return out
}

type fillMatch struct {
	key    string
	vault  config.Vault
	record contract.SummaryRecord
	origin map[string]bool
}

// fill chooses the login for req.origin and hands its secrets to the host-boundary handler, in this one call.
//
//  1. Candidates (metadata only): one active listing per vault whose `fill` is on (or the one named); a candidate is a login whose URLs
//     give exactly the page's origin. None: no_matching_login. Several: ambiguous with the candidates (a title only for a vault with
//     `titles`); the model then names one (item_id and the exact item_title). A named item must be among the candidates, and before
//     anything else is read its title is checked: its vault must have `titles` (else permission_denied), the title must equal the
//     listed one exactly (title_mismatch) and no other candidate in a vault with `titles` may carry it (title_not_unique).
//  2. The secret comes from ONE `items get` of the chosen item, used only if it still matches the listing: not trashed, the same
//     revision, the origin still among its URLs. The configuration is re-read before every backend step and once more before anything
//     is returned. Any difference is a refusal with no value and no retry.
//  3. A page whose fields sit in no <form> needs `fill_formless` (form_not_submittable before `items get`). A page with a code field
//     needs `fill_otp` (permission_denied before `items get`) and an item with a seed, and every field the page has needs a value in
//     the item (field_missing): nothing is returned for a form that could not be filled in full. The TOTP code is read between two
//     `items get` of the same snapshot; a code with fewer than the minimum validity left is dropped and, at most once and only if the
//     deadline allows, the next period's code is read; otherwise otp_expiring.
//
// The returned receipt holds `credentials` (secret, for the caller's process only).
func (c *Core) fill(req *request, snap config.Snapshot, k *contract.Contract, st *callState) (Receipt, error) {
	limits := c.opts.Limits
	deadline := st.t0 + limits.WallClock
	session := snap.Session
	b := boundOf(session)
	release, err := c.acquire(session.Directory, deadline)
	if err != nil {
		return nil, err
	}
	defer release()
	var listed []fillMatch
	for _, key := range req.names {
		v, _ := snap.Vault(key)
		remaining, err := c.precheck("fill", req, key, v, b, k, deadline)
		if err != nil {
			return nil, err
		}
		pr, res, late, err := c.step("fill_list", k, session, v, "", limits.MetadataStdoutBytes, remaining, deadline, "fill")
		if err != nil {
			return nil, err
		}
		vd := c.judge(res, pr, k, v, 0, true, []string{"active"}, late)
		if !vd.ok {
			return nil, vd.err()
		}
		if vd.unknown {
			return nil, refuse(CoverageUnknown) // a partial listing proves neither absence nor uniqueness: no selection from it
		}
		for _, r := range vd.records {
			if r.ItemType == "login" && r.State == "active" {
				listed = append(listed, fillMatch{key, v, r, originsOf(r.URLs)})
			}
		}
	}
	// Tier 1: exact origin, every vault. Only if it is empty, tier 2: the www / bare-host twin, in vaults with `fill_www` only.
	// The tiers never mix, and every later step stays within the tier in use.
	twin, hasTwin := WWWTwin(req.origin)
	var candidates []fillMatch
	for _, m := range listed {
		if m.origin[req.origin] {
			candidates = append(candidates, m)
		}
	}
	req.selectedOrigin = req.origin
	if len(candidates) == 0 && hasTwin {
		for _, m := range listed {
			if m.vault.FillWWW && m.origin[twin] {
				candidates = append(candidates, m)
			}
		}
		req.selectedOrigin = twin
		if len(candidates) == 0 {
			for _, m := range listed {
				if m.origin[twin] { // a twin exists only in vaults without `fill_www`
					return c.receipt("fill", NoMatchingLogin, Receipt{"near_origin": twin}), nil
				}
			}
		}
	}
	extra := Receipt{}
	if req.selectedOrigin != req.origin {
		extra["matched_origin"] = req.selectedOrigin
	}
	var matches []fillMatch
	for _, m := range candidates {
		if req.itemID == "" || m.record.ID == req.itemID {
			matches = append(matches, m)
		}
	}
	if len(matches) == 0 {
		return nil, refuse(NoMatchingLogin)
	}
	if len(matches) > 1 {
		sort.SliceStable(matches, func(i, j int) bool {
			if matches[i].key != matches[j].key {
				return matches[i].key < matches[j].key
			}
			return matches[i].record.ID < matches[j].record.ID
		})
		if len(matches) > limits.ResultLimit {
			matches = matches[:limits.ResultLimit]
		}
		listing := []map[string]any{}
		for _, m := range matches {
			entry := map[string]any{"vault": m.key, "item_id": m.record.ID}
			if m.vault.Titles {
				entry["title"] = m.record.Title
			}
			listing = append(listing, entry)
		}
		extra["candidates"] = listing
		return c.receipt("fill", Ambiguous, extra), nil
	}
	chosen := matches[0]
	key, v, record := chosen.key, chosen.vault, chosen.record
	if req.itemTitle != nil {
		if !v.Titles {
			return nil, refuse(PermissionDenied) // a vault that does not show titles cannot be chosen by one: nothing is compared
		}
		if record.Title != *req.itemTitle { // exact: no normalisation, trimming or case folding
			return nil, refuse(TitleMismatch)
		}
		for _, other := range candidates {
			if !(other.key == chosen.key && other.record.ID == chosen.record.ID) && other.vault.Titles && other.record.Title == record.Title {
				return nil, refuse(TitleNotUnique) // candidates of a vault without `titles` are not counted: their titles stay unknown
			}
		}
	}
	useOTP := req.wantOTP && v.FillOTP && k.Operations["fill.otp"]
	if req.wantOTP && !useOTP {
		return nil, refuse(PermissionDenied) // a code field this vault may not type: refused before any secret is read, nothing is typed
	}
	if req.formless && !v.FillFormless {
		return nil, refuse(FormNotSubmittable) // a page without a <form> in a vault that may not fill one: before any secret is read
	}
	req.otpGranted = useOTP                           // from here every re-read of the configuration must still grant `fill_otp`
	req.formlessGranted = req.formless                // ... and `fill_formless`
	req.wwwGranted = req.selectedOrigin != req.origin // ... and `fill_www` when the login was chosen by the twin origin
	item, err := c.fillItem(&record, req, key, v, b, k, session, deadline)
	if err != nil {
		return nil, err
	}
	credentials := map[string]any{}
	if req.wantUsername {
		if item.Username != "" {
			credentials["username"] = item.Username
		} else if item.Email != "" {
			credentials["username"] = item.Email
		}
	}
	if req.wantPassword && item.Password != "" {
		credentials["password"] = item.Password
	}
	_, haveUser := credentials["username"]
	_, havePass := credentials["password"]
	if (req.wantUsername && !haveUser) || (req.wantPassword && !havePass) || (useOTP && !item.HasTOTP) {
		return nil, refuse(FieldMissing) // the page has a field this item has no value for: nothing is typed, no form is half filled
	}
	if useOTP {
		code, err := c.fillCode(&record, req, key, v, b, k, session, deadline)
		if err != nil {
			return nil, err
		}
		credentials["otp"] = code
	}
	if _, err := c.precheck("fill", req, key, v, b, k, deadline); err != nil { // nothing bound changed while the secrets were read
		return nil, err
	}
	extra["credentials"], extra["vault"], extra["item_id"] = credentials, key, record.ID
	return c.receipt("fill", OK, extra), nil
}

// fillCode reads the code between two reads of the same snapshot; see fill.
func (c *Core) fillCode(record *contract.SummaryRecord, req *request, key string, v config.Vault, b binding, k *contract.Contract,
	session config.Session, deadline time.Duration) (string, error) {
	limits := c.opts.Limits
	for attempt := 0; attempt < 2; attempt++ {
		remaining, err := c.precheck("fill", req, key, v, b, k, deadline)
		if err != nil {
			return "", err
		}
		pr, res, late, err := c.step("fill_totp", k, session, v, record.ID, limits.ValueStdoutBytes, remaining, deadline, "fill")
		if err != nil {
			return "", err
		}
		if triple := readTriple(res, pr, k, late, -1); triple != OK {
			if triple == ResourceUnavailable {
				return "", refuseLimit(triple, "")
			}
			return "", refuse(triple)
		}
		fetchedAt := c.opts.Mono()
		cv, ok := res.Value.(codeValue)
		if !ok {
			return "", refuse(SchemaMismatch)
		}
		code, seconds := cv.CodeAndExpiry()
		expires := time.Duration(seconds) * time.Second
		if _, err := c.fillItem(record, req, key, v, b, k, session, deadline); err != nil { // the same snapshot again after the code was read
			return "", err
		}
		now := c.opts.Mono()
		if expires-(now-fetchedAt) >= c.minOTPValidity() {
			return code, nil
		}
		// too short to type: the code is dropped; wait once for the next period (the backend's `expires`, not a fixed period) when the
		// deadline covers the sleep and two more backend reads, else refuse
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

// fillItem is one `items get` of the chosen item, accepted only while it still is the listed one.
func (c *Core) fillItem(record *contract.SummaryRecord, req *request, key string, v config.Vault, b binding, k *contract.Contract,
	session config.Session, deadline time.Duration) (contract.FillFacts, error) {
	remaining, err := c.precheck("fill", req, key, v, b, k, deadline)
	if err != nil {
		return contract.FillFacts{}, err
	}
	pr, res, late, err := c.step("fill_get", k, session, v, record.ID, c.opts.Limits.ItemStdoutBytes, remaining, deadline, "fill")
	if err != nil {
		return contract.FillFacts{}, err
	}
	if triple := readTriple(res, pr, k, late, -1); triple != OK {
		if triple == ResourceUnavailable {
			return contract.FillFacts{}, refuseLimit(triple, "")
		}
		return contract.FillFacts{}, refuse(triple)
	}
	provider, ok := res.Value.(interface{ FillFacts() contract.FillFacts })
	if !ok {
		return contract.FillFacts{}, refuse(SnapshotChanged)
	}
	item := provider.FillFacts()
	if item.State != "active" || record.Revision == nil || item.Revision != *record.Revision || !originsOf(item.URLs)[req.selectedOrigin] ||
		(req.itemTitle != nil && item.Name != record.Title) { // a rename that kept the revision
		return contract.FillFacts{}, refuse(SnapshotChanged)
	}
	return item, nil
}
