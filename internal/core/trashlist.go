package core

import (
	"sort"

	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// trashList is the trash of ONE configured vault: id, type and title of each trashed item, nothing else. A read (no change), one
// process. Completeness is the listing's own: the adapter's flag is false for a partial answer (has_more, limited, skipped, a
// total that differs), exactly as for the item listing; an empty answer with none of those marks is complete: an empty trash. The
// answer is cut at the discovery result limit and then says so; every refusal discards the rows.
func (c *Core) trashList(req *request, snap config.Snapshot, k *contract.Contract, st *callState) (Receipt, error) {
	limits := c.opts.Limits
	deadline := st.t0 + limits.WallClock
	v, _ := snap.Vault(req.vault)
	release, err := c.acquire(snap.Session.Directory, deadline)
	if err != nil {
		return nil, err
	}
	defer release()
	remaining, err := c.precheck(trashList, req, req.vault, v, boundOf(snap.Session), k, deadline)
	if err != nil {
		return nil, err
	}
	selector := trashList
	vaultID := v.VaultID
	pr := contract.PortRequest{Contract: k, Role: "trash_list", Executable: snap.Session.Executable, SessionDirectory: snap.Session.Directory,
		ShareID: v.ShareID, SelectorID: &selector, StdoutBudget: limits.MetadataStdoutBytes, StderrBudget: limits.StderrBytes,
		Remaining: remaining, VaultID: &vaultID}
	res := c.execute(pr)
	late := deadline-c.opts.Mono() <= 0 // read before anything in the payload is trusted
	if !sane(res) {
		return nil, refuse(UpstreamUnavailable)
	}
	vd := c.judge(res, &pr, k, v, 0, true, []string{"trashed"}, late)
	if !vd.ok {
		return nil, vd.err()
	}
	for _, r := range vd.records {
		if r.State != "trashed" {
			return nil, refuse(SchemaMismatch) // a row that is not in the trash is not an answer to this question
		}
	}
	rows := append([]contract.SummaryRecord(nil), vd.records...)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	cut := len(rows) > limits.ResultLimit
	complete := res.ListingComplete && !cut
	triple := CoverageUnknown
	switch {
	case complete:
		triple = OK
	case cut:
		triple = ResourceIncomplete
	}
	if cut {
		rows = rows[:limits.ResultLimit]
	}
	items := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		items = append(items, map[string]any{"id": r.ID, "type": r.ItemType, "title": r.Title})
	}
	return c.receipt(trashList, triple, Receipt{"vault": req.vault, "items": items, "complete": complete}), nil
}
