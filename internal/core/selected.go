package core

// ReadSelected is the selected read that run_with_secret asks for: one field of one item through
// the same checks as read.login and read.note (the configuration read again, the vault's read list,
// the exact binding, the pinned backend), without the entry-title rule, which is for the model's own
// reads. operation is "read.login" or "read.note". Port of the title_check=False call of
// the Python server's core.py.
func (c *Core) ReadSelected(operation string, args map[string]any) Receipt {
	return c.CallWith(operation, args, CallOptions{Untitled: true})
}
