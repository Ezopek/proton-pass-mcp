package core

import (
	"sort"
	"strings"

	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// verdict is the classification of one listing's port result.
type verdict struct {
	ok      bool
	refusal *refusal
	retain  bool // a limit hit: what was acquired so far stays part of the answer
	records []contract.SummaryRecord
	unknown bool
	scanned int
}

func fail(t Triple) *verdict { return &verdict{refusal: &refusal{triple: t}} }

func failLimit(t Triple, retain bool, reason string) *verdict {
	return &verdict{refusal: &refusal{triple: t, limit: true, reason: reason}, retain: retain}
}

func (v *verdict) err() error { return v.refusal }

// errorCategory is the category of the contract's error class the result names, "other" when none.
func errorCategory(res *contract.PortResult, k *contract.Contract) string {
	if res.ErrorClass != nil {
		for _, ec := range k.ErrorClasses {
			if ec.ClassID == *res.ErrorClass {
				return ec.Category
			}
		}
	}
	return "other"
}

// sessionError is a qualified error of the contract's session category: the process exited and said it is not signed in, so
// nothing was read or written and there is nothing the lost process could still carry.
func sessionError(res *contract.PortResult, k *contract.Contract) bool {
	return res.Completion == contract.QualifiedError && errorCategory(res, k) == "session"
}

// judge classifies one listing's port result (design section 7, per-vault classification).
func (c *Core) judge(res *contract.PortResult, pr *contract.PortRequest, k *contract.Contract, v config.Vault, scanned int, isLast bool, states []string, late bool) *verdict {
	termination := res.Termination
	if termination == contract.Exited && (res.ConsumedStdout > pr.StdoutBudget || res.ConsumedStderr > pr.StderrBudget) {
		termination = contract.Limit
	} else if termination == contract.Exited && late {
		termination = contract.Timeout // a payload past the deadline is never accepted; earlier vaults stay retained
	}
	var out *verdict
	switch {
	case termination == contract.Limit || termination == contract.Timeout:
		reason := "timeout"
		if termination == contract.Limit {
			reason = "output_limit"
		}
		out = failLimit(ResourceIncomplete, true, reason)
	case termination != contract.Exited:
		out = fail(UpstreamUnavailable)
	case res.Completion == contract.QualifiedSuccess:
		out = c.validateBatch(res, k, v, scanned, states)
	case res.Completion == contract.Malformed:
		out = fail(SchemaMismatch)
	case res.Completion == contract.QualifiedError:
		switch errorCategory(res, k) {
		case "session":
			out = fail(SessionUnavailable)
		case "permission":
			out = fail(PermissionDenied)
		default:
			out = fail(UpstreamUnavailable)
		}
	default:
		out = fail(UpstreamUnavailable)
	}
	if !res.Contained && !(out.ok && isLast) && !(termination == contract.Exited && sessionError(res, k)) {
		return fail(UpstreamUnavailable) // a lost process stands only as the last, fully validated vault
	}
	return out
}

func sameRecord(a, b contract.SummaryRecord) bool {
	eqInt := func(x, y *int) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	eqStr := func(x, y *string) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	if a.ID != b.ID || a.ShareID != b.ShareID || a.VaultID != b.VaultID || a.State != b.State || a.ItemType != b.ItemType ||
		a.Title != b.Title || !eqInt(a.Revision, b.Revision) || !eqStr(a.Alias, b.Alias) || !eqStr(a.AliasStatus, b.AliasStatus) ||
		len(a.URLs) != len(b.URLs) {
		return false
	}
	for i := range a.URLs {
		if a.URLs[i] != b.URLs[i] {
			return false
		}
	}
	return true
}

func (c *Core) validateBatch(res *contract.PortResult, k *contract.Contract, v config.Vault, scanned int, states []string) *verdict {
	for _, r := range res.Records {
		if r.VaultID != v.VaultID || r.ShareID != v.ShareID {
			return fail(ScopeFailure)
		}
	}
	var unique []contract.SummaryRecord
	index := map[string]int{}
	for _, r := range res.Records {
		if i, seen := index[r.ID]; seen {
			if !sameRecord(unique[i], r) {
				return fail(SchemaMismatch) // conflicting duplicate
			}
			continue
		}
		index[r.ID] = len(unique)
		unique = append(unique, r)
	}
	if scanned+len(res.Records) > c.opts.Limits.ScannedRecords {
		return failLimit(ResourceIncomplete, true, "records_limit")
	}
	unknown := !res.ListingComplete || !k.RestrictionsProved
	for _, s := range states {
		unknown = unknown || !k.CoveredStates[s]
	}
	return &verdict{ok: true, records: unique, unknown: unknown, scanned: len(res.Records)}
}

// discover is the search tool: one listing per requested vault, then the matches.
func (c *Core) discover(req *request, snap config.Snapshot, k *contract.Contract, st *callState) (Receipt, error) {
	deadline := st.t0 + c.opts.Limits.WallClock
	release, err := c.acquire(snap.Session.Directory, deadline)
	if err != nil {
		return nil, err
	}
	defer release()
	limits := c.opts.Limits
	b := boundOf(snap.Session)
	type retained struct {
		key     string
		vault   config.Vault
		records []contract.SummaryRecord
	}
	var kept []retained
	unknown := false
	scanned, outLeft, errLeft := 0, limits.MetadataStdoutBytes, limits.StderrBytes
	var failure *verdict
	for index, key := range req.names {
		v, _ := snap.Vault(key)
		remaining, err := c.precheck("discover", req, key, v, b, k, deadline)
		if err != nil {
			return nil, err
		}
		if outLeft <= 0 {
			failure = failLimit(ResourceIncomplete, true, "output_limit")
			break
		}
		vaultID := v.VaultID
		pr := contract.PortRequest{Contract: k, Role: "discovery", Executable: snap.Session.Executable, SessionDirectory: snap.Session.Directory,
			ShareID: v.ShareID, VaultID: &vaultID, StdoutBudget: outLeft, StderrBudget: errLeft, Remaining: remaining}
		st.cov.contractID = strp(k.ID) // a dispatch is now attempted
		res := c.execute(pr)
		late := deadline-c.opts.Mono() <= 0 // read before anything in the payload is trusted
		if !sane(res) {
			failure = fail(UpstreamUnavailable)
			break
		}
		vd := c.judge(res, &pr, k, v, scanned, index == len(req.names)-1, req.states, late)
		if !vd.ok {
			failure = vd
			break
		}
		outLeft -= res.ConsumedStdout
		errLeft -= res.ConsumedStderr
		scanned += vd.scanned
		unknown = unknown || vd.unknown
		kept = append(kept, retained{key, v, vd.records})
	}
	// conclude
	if failure != nil && !failure.retain {
		return nil, failure.err() // discard everything
	}
	if req.mode == "title_exact" || req.mode == "title_contains" {
		// A listed item with NO title is an item this title query cannot judge: it might be the one asked for. The answer is then
		// never complete, so never `not_found`; what was seen is still returned. A record whose KNOWN type the request's type
		// filter excludes cannot be the answer whatever its title is, so it does not count.
	scan:
		for _, r := range kept {
			for _, rec := range r.records {
				if rec.Title == "" && contains(req.states, rec.State) && (req.typeFilter == nil || rec.ItemType == *req.typeFilter) {
					unknown = true
					break scan
				}
			}
		}
	}
	type row struct {
		key [3]string
		dto map[string]any
	}
	var rows []row
	for _, r := range kept {
		for _, rec := range r.records {
			if !contains(req.states, rec.State) || (req.typeFilter != nil && rec.ItemType != *req.typeFilter) {
				continue
			}
			if req.mode == "item_id_exact" && rec.ID != req.query || req.mode == "title_exact" && rec.Title != req.query {
				continue
			}
			if req.mode == "title_contains" { // the title only: never an email, url, note or any other field
				folded := FoldTitle(rec.Title)
				all := true
				for _, w := range req.words {
					all = all && strings.Contains(folded, w)
				}
				if !all {
					continue
				}
			}
			dto := map[string]any{"vault": r.key, "id": rec.ID, "type": rec.ItemType}
			if req.projection == "id_type_title" {
				dto["title"] = rec.Title
			}
			rows = append(rows, row{[3]string{r.vault.VaultID, r.vault.ShareID, rec.ID}, dto})
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		for n := range rows[i].key {
			if rows[i].key[n] != rows[j].key[n] {
				return rows[i].key[n] < rows[j].key[n]
			}
		}
		return false
	})
	matches := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		matches = append(matches, r.dto)
	}
	limitReached := failure != nil || len(matches) > req.limit
	if len(matches) > req.limit {
		matches = matches[:req.limit]
	}
	var triple Triple
	complete := false
	switch {
	case limitReached:
		triple = ResourceIncomplete
	case unknown:
		// A validated positive exact ITEM ID in the one requested vault is observed existence, whatever is known about coverage:
		// conflicting duplicates, foreign identity and unknown states were refused earlier. Absence, title and enumeration
		// results stay unknown, and coverage is never reported complete here.
		switch {
		case req.mode == "item_id_exact" && len(matches) == 1:
			triple = Found
		case req.mode == "title_exact" && len(matches) >= 2:
			triple = Ambiguous // two observed distinct identities are ambiguity whatever else is unknown (hidden items only add)
		case req.mode == "title_exact" && len(matches) == 1:
			triple = CoverageOneTitle // observed and usable, but a title carries no uniqueness guarantee: still incomplete
		default:
			triple = CoverageUnknown
		}
	default:
		complete = true
		// a list-valued request (enumerate, title_contains) is `found` for any number of matches; only an exact request that
		// names one identity can be ambiguous
		listing := req.mode == "enumerate" || req.mode == "title_contains"
		switch {
		case len(matches) == 0:
			triple = NotFound
		case listing || len(matches) == 1:
			triple = Found
		default:
			triple = Ambiguous
		}
	}
	reason := ""
	if limitReached { // a listing limit that cut the acquisition (it stopped the scan, whatever the matches), else too many matches
		reason = "matches_over_limit"
		if failure != nil {
			reason = failure.refusal.reason
		}
	}
	return c.decorate(c.receipt("discover", triple, nil), st, limitReached, matches, complete, reason), nil
}
