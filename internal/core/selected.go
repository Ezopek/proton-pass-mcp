package core

// ReadSelected is the selected read that run_with_secret asks for: one field of one item through
// the same checks as read.login and read.note (the configuration read again, the vault's read list,
// the exact binding, the pinned backend), without the entry-title rule, which is for the model's own
// reads. operation is "read.login" or "read.note". Port of the title_check=False call of
// protonpass_tools/core.py.
//
// Until the stage that ports the reads (G3), every read answers the fixed "capability disabled"
// receipt, as Call does.
func (c *Core) ReadSelected(operation string, args map[string]any) Receipt {
	return c.Call(operation, args)
}
