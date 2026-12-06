package core

import (
	"strings"
	"unicode/utf8"

	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// opaqueID reports whether s can be named in a receipt: non-empty, at most 512 bytes, strict UTF-8, no control character.
func opaqueID(s string) bool {
	return s != "" && len(s) <= 512 && utf8.ValidString(s) && !idControl(s)
}

// write is create, update, trash and restore: one write-capable spawn per call, never retried and never read back. The content
// (title, field values) reaches the BACKEND only through the in-memory port request; how a backend then hands it to its CLI is the
// backend's, not the core's. The core never logs or returns content; the receipt carries the outcome, change and, for a create,
// the new item id when the upstream output named one inside the binding share.
func (c *Core) write(operation string, req *request, snap config.Snapshot, k *contract.Contract, _ *callState) (Receipt, error) {
	limits := c.opts.Limits
	deadline := c.opts.Mono() + limits.WallClock
	v, _ := snap.Vault(req.vault)
	creating := strings.HasPrefix(operation, "create.")
	role := "update"
	switch {
	case creating:
		role = "create"
	case operation == "trash.item":
		role = "trash"
	case operation == "trash.restore":
		role = "restore"
	}
	release, err := c.acquire(snap.Session.Directory, deadline)
	if err != nil {
		return nil, err
	}
	defer release()
	remaining, err := c.precheck(operation, req, req.vault, v, boundOf(snap.Session), k, deadline)
	if err != nil {
		return nil, err
	}
	var itemID *string
	if req.itemID != "" {
		itemID = &req.itemID
	}
	vaultID := v.VaultID
	pr := contract.PortRequest{Contract: k, Role: role, Executable: snap.Session.Executable, SessionDirectory: snap.Session.Directory,
		ShareID: v.ShareID, ItemID: itemID, SelectorID: &operation, StdoutBudget: limits.ItemStdoutBytes, StderrBudget: limits.StderrBytes,
		Remaining: remaining, VaultID: &vaultID, Title: req.title, Fields: req.fields}
	res, triple, change := c.dispatchWrite(&pr, k)
	extra := Receipt{"change": change}
	if triple == OK && creating && res.ItemID != nil && opaqueID(*res.ItemID) {
		// the id is what the CLI printed (syntax-checked); the vault is the one the create was REQUESTED for. The CLI proved neither
		// the share nor the vault of that id, so the binding is labelled as the request's, not as provider-proved.
		extra["item_id"], extra["vault"], extra["binding"] = *res.ItemID, req.vault, "requested"
	}
	return c.receipt(operation, triple, extra), nil
}

// dispatchWrite is the one write-capable port call. From here the port has been called. Only a valid result that says dispatch
// == not_started proves nothing changed; a panic, a non-result or an unknown dispatch may follow a write that was already
// started, so each is unproved.
func (c *Core) dispatchWrite(pr *contract.PortRequest, k *contract.Contract) (res *contract.PortResult, triple Triple, change string) {
	res = c.execute(*pr)
	if !sane(res) || (res.Dispatch != contract.Started && res.Dispatch != contract.NotStarted) {
		return nil, UncertainWrite, "unknown"
	}
	triple, change = writeTriple(res, pr, k)
	return res, triple, change
}

// writeTriple is (triple, change). An outcome is proved only by the write process itself exiting within its limits.
func writeTriple(res *contract.PortResult, pr *contract.PortRequest, k *contract.Contract) (Triple, string) {
	if res.Dispatch == contract.NotStarted {
		return UpstreamUnavailable, "none"
	}
	over := res.ConsumedStdout > pr.StdoutBudget || res.ConsumedStderr > pr.StderrBudget
	if res.Termination == contract.Exited && !over {
		switch res.Completion {
		case contract.QualifiedSuccess:
			return OK, "made"
		case contract.QualifiedError:
			if res.ErrorClass != nil {
				for _, ec := range k.ErrorClasses {
					if ec.ClassID == *res.ErrorClass && ec.ProvesNoChange {
						switch ec.Category {
						case "permission":
							return PermissionDenied, "none"
						case "session":
							return SessionUnavailable, "none"
						}
						return FailedRejected, "none"
					}
				}
			}
		}
	}
	return UncertainWrite, "unknown"
}
