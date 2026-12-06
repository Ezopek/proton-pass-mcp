# proton-pass-mcp
Stdio MCP server for Proton Pass over proton-cli: search, use secrets in processes without exposing them, browser login fill, create, update and trash, email aliases

## Status

This repository is being ported from Python to Go, with native Windows support. Until the port is released:

- the Python server (`server.py`) is the one in use; it runs on Linux;
- the Go server (`cmd/proton-pass-mcp`) is being built tool by tool and is checked against the Python one on a shared corpus; so far only `status` works, and every other tool answers `capability_disabled`. Release archives for
  Linux (`tar.gz`) and Windows (`zip`) are built by `scripts/release.sh` and published as drafts only. Each holds the server, the pinned
  backend as `backend/proton` (`backend/proton.exe` on Windows), `LICENSE`, `README.md` and `THIRD_PARTY_NOTICES`, and `SHA256SUMS` covers both
  archives. Install a Linux archive as described in [docs/linux.md](https://github.com/Ezopek/proton-pass-mcp/blob/main/docs/linux.md);
- the Go server is not yet accepted against a live account, and Windows is not yet checked end to end (`run_with_secret` included), so
  there is no published release.

## Layout

- `protonpass_tools/` - the host-independent core: operations and policy (`core.py`), the capability contracts, the process adapters for the
  community `proton-cli` fork release and the official `pass-cli` (reference only), the process runner, and the browser login fill
  (`browser_fill.py`), which takes its CDP handle from the caller, and the CDP client behind it (`cdp.py`). It imports only the standard
  library and itself.
- `server.py` - the stdio MCP server over the core (see Server below); `examples/` - the example configuration.
- `tests/` and `process_tests/` - offline suites over fake CLIs and synthetic data. `docs/COMMUNITY-BACKEND.md` records the adopted backend.
- `acceptance/` - the synthetic login site on loopback, the synthetic fixtures (`acceptance/fixtures/`) and the scripted parts of the acceptance
  procedure in `docs/ACCEPTANCE.md` (stage 1: `login`; stage 2: `search`, `run_with_secret` and the reads; stage 3: the management tools;
  stage 4: the email alias tools), which is run by hand against a
  dedicated test account (`examples/config.acceptance.example.json` is its configuration). The offline suites test the tooling only.

## Windows

The Go port runs natively on Windows (`windows/amd64`) as well as on Linux (`linux/amd64`); `docs/windows.md` is the install guide. Windows
has one limit for now: `run_with_secret` is not available on Windows yet (it answers `unavailable` and starts nothing). The Python server
runs only on Linux. Windows access control (the session directory, the backend file and their parent directories) is checked by the code,
see `docs/windows.md`.

## Server

`server.py` is the stdio MCP server (JSON-RPC 2.0, one message per line, standard library only: no SDK, nothing to install from a
network). It offers twenty-one tools. Only `read_login` and `read_note` return a secret value; the seven management tools and the eight alias tools (below) change the vault and return receipts only (the three alias listings return addresses, which are personal data and not secrets).

- `status`: which vaults it can use and which permissions are on for each, and whether the backend is ready, as the core reports it.
- `login(origin, item_id?, item_title?)`: fills and submits the sign-in page (a login form, or, with `fill_formless`, fields that sit in no form) of an already open browser tab with the saved credential. The model gets only
  a fixed result code (`ok`, `ambiguous`, `ambiguous_tab`, `browser_required`, `no_matching_login`, `no_fields`, `form_not_submittable`,
  `origin_changed`, `title_mismatch`, `title_not_unique`, `commit_unknown`, `cleanup_unverified`, `scope_denied`, ... as in `protonpass_tools/browser_fill.py` and the core).
  `origin` is exactly `scheme://host[:port]` (no path). `ok` means the form was filled and submitted, not that the user is signed in: check the resulting page and call `login` again when the site shows a next step (for example username, then password, then code). `no_matching_login` can mean that the saved URL's origin differs from the sign-in page's origin; the tools cannot set URLs, so the user has to add the exact origin to the item in Proton Pass. The item is the only one in a vault with `fill` on whose URL has exactly that
  origin; several give `ambiguous` with their ids and a second call names one with `item_id` and `item_title` (the candidate's title, copied
  exactly; each is required with the other, else `invalid_request`), so the client's permission prompt shows the entry's name and not only
  its id. Titles are listed only for a vault with `titles` on; with it off the candidates are ids only and such an item cannot be chosen
  by id: `permission_denied`, so turn `titles` on for the vault used for logins if the model should choose. The title is compared exactly
  (no case folding, trimming or normalisation) before any secret is read: another title is `title_mismatch`, and a title that another
  candidate in a vault with `titles` on also has is `title_not_unique` (rename one entry). The title is not written to the audit log.
  The tab is the only open page whose main document has that origin; several give `ambiguous_tab` (close the extra tabs; the tool asks the
  model to close its own tab after the work), none gives `browser_required`. A form whose `action` has another origin than the page is
  refused as `origin_changed` and nothing is written.
  **The `www` twin (`fill_www`).** Off by default. In a vault with `fill` and `fill_www` on, when no login in any vault with `fill` has exactly the page's
  origin, a login saved for its twin is used: the same scheme and port, with `www.` taken off the host or put in front of it (`https://example.com`
  and `https://www.example.com`; one `www` label only, never `www2.` or `m.`; an IP address has no twin). The exact origin always wins, and
  the two never mix: `ambiguous`, `item_id` and `item_title` work within the one that is in use. A result that used the twin carries
  `matched_origin` (also on `ambiguous`, and in the audit log). With the flag off, `no_matching_login` carries `near_origin` when a vault with `fill` has
  a login for the twin: tell the user to add the page's origin to that item or to turn on `fill_www`. Everything on the page side stays exact:
  the tab, the inspection, a page that moves away, and the form's `action` (a form on `www.` that posts to the bare host, or the reverse, is still
  `origin_changed`).
  **Pages without a form.** When none of the fields has a form, the vault's `fill_formless` decides: off, the answer is `form_not_submittable` before
  any secret is read; on, the values are typed and the page is submitted by clicking the one sign-in button around the last field (a button with
  `type=submit`, else one with a sign-in word such as `sign in`, `continue`, `next`, `verify`; never one with `google`, `register`, `forgot`, `show`,
  `delete` and the like; English words only), or, when there is none or several, by a trusted Enter on the last field. The exact origin is still
  required, no field may gain a form while it is typed (`origin_changed`), fields partly in a form stay `form_not_submittable`, and search fields are
  never taken. **Accepted residual risk:** there is no `action` to check, so where the values go is decided by the page's own scripts, as for
  a person typing the password; a page whose script sends them to another origin is filled. A page with a code field needs `fill_otp` as well as `fill`. A code with less than the minimum validity left (default 4 s, configurable with `--min-otp-validity`, see [Minimum TOTP validity](#minimum-totp-validity)) is not typed: the tool waits once for the next code in the same call, only when the call's deadline leaves room for the wait and two more backend reads, and reads it with the same checks; if that one is too short as well, the answer is `otp_expiring` and nothing is typed. The code field is the one that declares `autocomplete=one-time-code`, or the one short
  numeric field, or the one field whose `name` or `id` names a code (`otp`, `totp`, `2fa`, `mfa`, ... or the weaker `code`, `token`, `pin`; never a
  backup, recovery, SMS or e-mail one; `maxlength` absent or 4 to 10), or a row of 6 or 8 single-character boxes (typed only when the box count is
  the code's length). A password-type field with such a strong name is the code, never the account's password. Two candidates mean no code field.
  On a step with a username field and no password or code field, the username is the one field with `type=email` or an `autocomplete` of `username`
  or `email`; when there is none, it is the one visible text or email field with a whole token `user`, `username`, `login`, `email` or `identifier`
  in its `name` or `id` (`user_name` and `loginEmail` count, `superuser` does not), with or without a `<form>`. A search field (`type=search`, inside
  `role=search` or `<search>`, or a `search`, `query` or `q` token in the name or id) and a field with a code word in its name are never taken; two candidates mean no field.
- `search(vaults, projection, limit, query?, mode?, type_filter?, states?)`: finds items by metadata only: id and type of each match, and the
  title only for a vault with `titles` on (a title projection or a title match on another vault is `scope_denied`). It needs `search` on every
  vault named. Without `query` it lists; with `query` it matches the words in the title (`mode` can also be `title_exact` or `item_id_exact`).
  The result carries `coverage`: when `coverage.complete` is `false` (outcome `incomplete`) the list may be missing items, so an empty
  `matches` is never a "no match". Only `not_found` with `coverage.complete: true` means the item is not there.
- `read_login(vault, item_id, item_title, field)` and `read_note(vault, item_id, item_title)`: return the secret value (`login.username`,
  `login.email`, `login.password`, `login.totp` (the current one-time code, see `login.totp` below) or the note body) **to the model**; use them only when the value itself is needed. The vault's `read` list
  must hold the field (`note.body` for a note), else `scope_denied` and the backend is not asked for anything. `item_title` is the entry's
  exact title, copied from a `search` result (projection `id_type_title`), so the client's permission prompt shows the entry's name and not only
  its id; a call without it, or with an empty or over-long one or one with control characters, is `invalid_request`. The vault needs `titles` on
  as well as the `read` selector (not `search`): with `titles` off every title is refused the same way, `permission_denied`, and nothing is
  compared. The title is compared exactly (no case folding, trimming or normalisation) with the item's real title before the value is read:
  another title is `title_mismatch`, and a title that another active item of the vault also has is `title_not_unique` (rename one entry). The
  check lists the vault's metadata once (no secret), so a backend whose listing cannot prove it is complete answers `coverage_unknown`. The
  title is not written to the audit log. To use a secret in a process without showing it to the model, use `run_with_secret`, which takes no
  title: no one approves it by entry name.
- `run_with_secret(vault, item_id, field, command, env?, cwd?, timeout_s?)`: runs `command` (an argv array, **no shell**, no allowlist) with one
  secret field (`login.username`, `login.email`, `login.password`, `login.totp` or `note.body`, which the vault's `read` list must hold) without the value
  reaching the model. The value goes to the command's **stdin** by default: exactly the field's bytes, no newline added, then end of input (a
  program that wants a file can read `/dev/stdin`; there are no temporary files). With `env` (a name matching `[A-Z_][A-Z0-9_]*`) the value is
  in that one variable instead, the rest of the environment is inherited, and stdin is empty; a value with a NUL byte cannot be put in a
  variable (`invalid_request`). The command runs in a session and process group of its own, with a time limit (`timeout_s`, default 30 s, at
  most 300 s) and an output limit (64 KiB of each of stdout and stderr). When the command has exited, and when the time is up, the whole group
  is killed (a background process does not keep the value); a timeout is `outcome: unknown`, `code: timeout`, and the command is never run
  again. The result is `outcome`, `code`, `exit_code` (a negative number is a signal), `stdout`, `stderr`, `masked_count` and `truncated`: every
  exact occurrence of the value in stdout and stderr is replaced by `[masked]` **before** the output is cut to the limit, so a value that
  straddles the limit or two reads cannot get past the mask. **Masking hides only the exact value**: a command that prints it transformed
  (encoded, reversed, split) or stores it (a log, a file) defeats it, so a command must never print, transform or store a secret. **The value must also never reach a command line (argv)**, for example through `sh -c '... $VAR ...'` in `env` mode: other local processes can read argv and masking does not cover it; prefer stdin. A command
  that ran is `ok` whatever its exit code; one that could not be started is `failed` / `spawn_failed`. Refusals are the core's: `scope_denied`,
  `invalid_request` (the arguments are checked, and the empty argv and a bad variable name refused, before any secret is read) and
  `not_found` (the item does not resolve under that vault, or has no such field); any other failure of the read keeps the core's own outcome
  and code (for example `unavailable` / `upstream_unavailable`); for `login.totp` also `unavailable` / `no_totp` (the item is no login or has no TOTP seed) and `unavailable` / `otp_expiring` (see above), with nothing started. The audit line holds the tool, vault, item id, `argv[0]`, `field` (the selector's name), outcome and code, never a value. The process boundary is
  `protonpass_tools/child.py`; the decision code (arguments, masking, result codes) is `protonpass_tools/secret_run.py`.

- **`login.totp`: the current one-time code.** A `read` selector like the others, **off unless the vault's `read` list names it**, for
  `run_with_secret` and `read_login`. The value is the code of the login's TOTP seed at the moment of the call (the seed in the login, or the
  first non-empty custom field of type `totp`), computed by the backend: the seed and the `otpauth://` URI never leave the server. `read_login`
  returns it to the model like any other value (with the client's `ask` prompt and `item_title`); `run_with_secret` gives it to the command.
  - *Validity.* A code with less than the minimum validity left (default 4 s, `--min-otp-validity`, see below) is dropped; the server waits once
    for the next code, and if that one is too short as well, or the call's time limit leaves no room for the wait, the answer is `unavailable` /
    `otp_expiring` and no command starts. The same rule as `login`. A script must send the code at once.
  - *No seed.* An item that is not a login or carries no TOTP seed answers `unavailable` / `no_totp` / `correct_request`, and no command starts
    (the item is read first, so this is not a backend error).
  - *Scripts: two calls.* `run_with_secret` gives one field per call. A script that needs the password and the code first sends the password in
    one call and keeps the service's session handle (a flow id, a cookie file), then gets the code in a second call and sends it at once. Whether
    a service accepts that depends on the service (it must keep the sign-in step open between the two requests).
  - *The second factor.* **A vault whose `read` list holds both `login.password` and `login.totp` no longer protects its logins with the second
    factor against the agent**: a model that was led astray can fetch both. Turn `login.totp` on knowingly, in a vault whose logins you accept
    that for; the permission is per vault, not per item, so keep the logins whose second factor must stay out of reach in a vault without it.
    `field` in the audit line shows each use of the code.
  - *Masking.* The code is masked like any value, but it is short: the same digits inside a longer number in the output (a timestamp, an id)
    are replaced by `[masked]` too, which garbles that output. A code printed in another form (spaced, encoded) is not caught.
- Management tools: `create_login(vault, title, fields)`, `create_note(vault, title, fields)`, `update_login(vault, item_id, fields)`,
  `update_note(vault, item_id, fields)`, `trash_item(vault, item_id)`, `trash_list(vault)` and `trash_restore(vault, item_id)`. Each is one core
  operation (`create.login`, `create.note`, `update.login`, `update.note`, `trash.item`, `trash.list`, `trash.restore`) and takes an optional
  `reason`. `fields` maps `login.username`, `login.email`, `login.password` (a login) or `note.body` (a note) to text; a create may have empty `fields` (a title
  alone), an update must name at least one field.
  - **Permissions** (per vault, in the configuration file, read on every call, **off by default**): `create` for the two creates, `update` for the
    two updates, `trash` for `trash_item` and `trash_restore`. `trash_list` needs `trash` and `titles` (it shows titles). Each flag is independent: none
    needs `search`, `read` or another flag. A vault without the permission is refused with `scope_denied` before the backend is started.
  - **The values you give are seen by the model.** The values in `fields` are tool arguments, so the model sees them: there is no way to give a
    value the model cannot see (use the Proton Pass app for that). They go to the backend only on its standard input, as `secret-frames` (never in
    its arguments, its environment or a file), and appear in no result and no audit line. The **title** of a create is the entry's name, not a secret;
    with the community backend it is the `--name=` argument of the backend process, so other local processes can read it (on Linux without `hidepid` on `/proc`, the default, the argv of any process is readable by every local user). The title is not
    written to the audit log.
  - **An update changes only the fields it names.** One frame per named field is sent and nothing for the others, so they keep their values. The
    title cannot be changed. (That the real backend then keeps the other fields is not shown offline; it is a live check of its own.)
  - **The trash is recoverable.** `trash_item` moves one item to the vault's trash and `trash_restore` brings it back; `trash_list` returns `id`,
    `type` and `title` of each trashed item and `complete` (false: the list may be missing items). Both act on exactly one `SHARE/ITEM`
    reference: the backend is never given a vault filter, a bare item id with a vault, `--all` or a limit (the backend would trash every
    item of a vault for a bare id with a vault filter). There is no tool to delete for good, to empty the trash or to create a vault.
  - **Result.** A receipt: `outcome`, `code`, `next_action` and, for a write, `change` (`made`, `none` or `unknown`), and for a create the new `item_id` and
    `vault` when the backend named it. Codes: `none` (done), `scope_denied`, `invalid_request` (bad arguments, an empty `fields` of an update),
    `permission_denied`, `session_unavailable`, `upstream_unavailable` (nothing was started or the backend could not run),
    `upstream_rejected` (outcome `failed`: the backend refused and nothing changed), `invalid_reason` (a `reason` that is not text), `unknown_operation`, `commit_unknown` (outcome `uncertain_write`: the write may or may not have
    happened; look with `search` before trying again, nothing is retried), `capability_disabled`, `resource_limit`, `audit_unavailable`.
    The audit line holds tool, vault, item id (for a create, the new id), outcome and code: never a value or a title.
    If that line cannot be written the answer is `audit_unavailable`, and for a write it still carries `change` (and, for a create, `item_id` and `vault`),
    because the write has already happened. An empty value cannot be written by an update (the backend's frame format has no empty value): it is refused.

- Alias tools: `create_alias(vault, title, mailbox?, prefix?)`, `list_aliases(vault)`, `list_mailboxes(vault)`, `disable_alias(vault, item_id)`,
  `enable_alias(vault, item_id)`, `create_alias_contact(vault, item_id, email)`, `list_alias_contacts(vault, item_id)` and
  `set_alias_mailbox(vault, item_id, mailbox)`. Each is one core operation (`alias.create`, `alias.list`, `alias.mailboxes`, `alias.disable`, `alias.enable`,
  `alias.contact_create`, `alias.contact_list`, `alias.set_mailbox`) and takes an optional `reason`. An alias is an address that forwards mail to one of the user's own mailboxes, so a website gets the alias and not the real address.
  - **Permissions** (per vault, read on every call, off by default; there is no flag of their own): `create` for `create_alias` and `create_alias_contact`, `update`
    for `disable_alias`, `enable_alias` and `set_alias_mailbox`, `titles` for `list_aliases`, `list_mailboxes` and `list_alias_contacts`. A vault without the flag is refused with `scope_denied` before the backend is asked.
    Because the tools need no flag of their own, a vault that already has `create`, `update` or `titles` on gets them when the server is updated; turn the
    tools off on the client side if that is not wanted.
  - **`create_alias`** takes the entry's `title` (the name of the entry, for example the website; with the community backend it is an argument of the backend
    process, as for `create_login`), an optional `mailbox` and an optional `prefix`. Without `prefix` the server makes up 10 characters of `a-z0-9` with the
    `secrets` module; a `prefix` the model gives must be 1 to 40 characters of `[a-z0-9._-]` or the call is `invalid_request` and nothing is written. The domain
    is the one Proton offers first (there is no domain argument). The mailbox is chosen before anything is written: the server lists the account's mailboxes;
    a named `mailbox` must be, character for character and with the case, the address of a **verified** mailbox of that list; without one the mailbox marked
    default is used and must be verified (both else `invalid_request`, `change: none`). The backend would pick a mailbox whose address equals or *contains*
    the text it is given, so an address that another listed mailbox's address contains is refused with `mailbox_not_unique` (outcome `denied`,
    `contact_operator`, `change: none`) even when the other mailbox is not verified. After the write an `items get` of the new item must show an alias,
    the address the backend printed, exactly the one chosen mailbox and the status `enabled`. The result is `item_id`, `vault`, `address`, `mailbox` and
    `enabled: true`. Anything else (a result or a control read that does not fit, or any error after the write started) is `uncertain_write` /
    `commit_unknown` with `change: unknown` and the `item_id` when it is known; nothing is retried, so call `list_aliases` before trying again (a second
    create makes a second alias, and Proton limits how many there can be). The server cannot delete an alias for good.
  - **`disable_alias` and `enable_alias`** first read the item: it must be an alias that is not in the trash (a login, or an alias in the trash, is
    `field_missing`, nothing is written) and its status must be `enabled` or `disabled` (else `schema_mismatch`). An alias that is already in the state asked for
    is not written again: `ok`, `change: none`, so calling again is safe, also after `commit_unknown`. **An alias in the trash keeps forwarding mail**; only
    disabling stops it, which is what the descriptions of `disable_alias` and `trash_item` say (`trash_item` itself is unchanged). To stop the mail of an alias in
    the trash: `trash_restore`, then `disable_alias`.
  - **`list_aliases`** returns `items` (`id`, `title`, `address`, `enabled`, `state`) of the vault's aliases that are not in the trash, and `complete`
    (the same rule as `search`: false when the listing may be partial, with outcome `incomplete`). **`list_mailboxes`** returns `mailboxes` (`email`,
    `default`, `verified`) of the account; the mailboxes belong to the account, `vault` only names the permission and the audit line. A mailbox list that
    is partial is `schema_mismatch`.
  - **Contacts.** A contact is a second address that stands for one correspondent: mail sent to it reaches them as though the alias had written it, so a
    reply does not show the user's real address. **Contacts need a paid Proton plan**; on a plan without them the backend refuses the create and the result is
    `uncertain_write` like any failed write (the server does not tell the two apart). `create_alias_contact` takes the alias's `item_id` and the
    correspondent's `email` (one word without white space, not starting with `-`, with an `@` inside; otherwise `invalid_request` and nothing is asked of
    the backend). The item is read first and must be an alias that is not in the trash (`field_missing`, nothing written). The backend does not print the
    reverse address of the new contact (only to its error stream), so after the write the server lists the alias's contacts and returns `reverse_address`
    only from the one row that has the id the create printed and the address asked for (the case of the address does not matter). No such row, two rows, a
    partial listing or any other failure is `uncertain_write` / `commit_unknown`, `change: unknown`; nothing is retried, so call `list_alias_contacts`
    before trying again. The result is `item_id`, `vault`, `email` and `reverse_address`. `list_alias_contacts` reads the item the same way and returns
    `contacts`: for each its `email`, its `reverse_address` and, when the backend says it, `blocked`; nothing else of a contact (not its name) is returned.
    A partial listing is `schema_mismatch`. Blocking, allowing and deleting a contact have no tool.
  - **`set_alias_mailbox`** takes the alias's `item_id` and the `mailbox` it is to forward to, afterwards exactly that one and no other (the backend's
    `items update --mailbox=` replaces the alias's mailboxes). The mailbox is chosen as for `create_alias`, with the same rules and the same refusals
    (listed exactly, verified, `mailbox_not_unique`; here the mailbox is required), and an item that is not an alias outside the trash is refused before
    that. An alias that already forwards to exactly that one mailbox is left as it is: `ok`, `change: none`. After the write an `items get` must show
    `alias_mailboxes` equal to that one mailbox, else `uncertain_write`, `change: unknown`. The result is `item_id`, `vault` and `mailbox`.
  - **What the model sees and what is logged.** The model sees alias addresses, mailbox addresses, contact addresses, reverse addresses and entry titles:
    personal data, not secrets. The audit line keeps its fields (`tool`, `vault`, `item_id`, `outcome`, `code`, `time`); no address, prefix, mailbox, contact
    or title is written to it, and `item_id` is the new id for a `create_alias` whose id is known.

**Browser.** `login` talks to the browser's DevTools endpoint with its own standard-library client. This is not an official Anthropic or Proton
integration. Approval of each `login` is the MCP client's permission prompt on that tool, configured on the client side; the server has no
approval code of its own. Claude in Chrome has its own sign-in rules; they are not changed by this server. There are two ways to connect.

*Route B (main): your normal Chrome and its remote-debugging switch (Chrome 144 or newer).*

1. In Chrome open `chrome://inspect/#remote-debugging` and turn the switch on.
2. Start `login`. Chrome shows an "Allow" prompt for the connection; click "Allow" only for a connection you started yourself.
3. Turn the switch off when you are done.

**Warning:** while the switch is on, any local process that asks can reach your normal profile, with its sign-ins and cookies. Chrome's
"Allow" prompt is the only barrier. Click "Allow" only for a connection you started, and turn the switch off after work.

Lookup order, with no option given: the `DevToolsActivePort` file in the default Chrome Stable user-data directory
(`~/.config/google-chrome` on Linux, `~/Library/Application Support/Google/Chrome` on macOS, `%LOCALAPPDATA%\Google\Chrome\User Data` on
Windows), then `127.0.0.1:9222`. `--cdp-endpoint HOST:PORT` names the endpoint and turns the lookup off. `--browser-user-data-dir DIR` points the
lookup at another user-data directory (Edge, Brave, Chrome Beta or Canary, Chromium); it cannot be combined with `--cdp-endpoint`. Checked on
2026-12-04 with Windows Chrome 144+ and the server in WSL: Chrome asks "Allow" on every connection, the switch stays on after a Chrome restart,
and `login` attaches to the tab Claude in Chrome drives. Native Linux Chrome is still unchecked.

*Windows.* The Go server runs natively on Windows (`windows/amd64`; see `docs/windows.md`), where the default lookup reads
`%LOCALAPPDATA%\Google\Chrome\User Data`. The Python server runs only on Linux, so with it a Windows user runs it in WSL; the default lookup
does not find Windows Chrome there, and in switch mode Chrome's port on `127.0.0.1:9222` does not answer the fallback. Pass the Windows Chrome
user-data directory as WSL sees it:

```sh
--browser-user-data-dir "/mnt/c/Users/<Windows user>/AppData/Local/Google/Chrome/User Data"
```

WSL networking must also reach Windows loopback. `networkingMode=mirrored` (in `.wslconfig`) is the checked setup; the default NAT mode was not
tried and is not claimed to work.

*Route A (fallback): a dedicated browser.* Start a separate browser with one command, for example

```sh
google-chrome --remote-debugging-port=9222 --user-data-dir=/path/to/separate-profile
```

The profile directory must not be your normal one, and the page to sign in on must be open in it. With the default lookup, `login` falls back to
`127.0.0.1:9222` when no `DevToolsActivePort` file is found; `--cdp-endpoint 127.0.0.1:9222` names it directly. In both routes the endpoint gives
full control of the browser, so keep it on a loopback or otherwise private address.

**Install.** Copy `server.py` and the `protonpass_tools/` directory side by side into one directory, for example
`~/.local/share/proton-pass-mcp/`, and register this command with your MCP client (the system Python, isolated mode):

```sh
/usr/bin/python3 -B -I ~/.local/share/proton-pass-mcp/server.py
```

Optional arguments: `--config FILE`, `--audit-log FILE`, `--cdp-endpoint HOST:PORT`, `--browser-user-data-dir DIR` and
`--min-otp-validity SECONDS` (the defaults below and above).

<a id="minimum-totp-validity"></a>**Minimum TOTP validity.** `--min-otp-validity SECONDS` sets how much of its period a TOTP code must still have when `login` types it or when `login.totp` is read (`run_with_secret`, `read_login`).
Default `4`; a whole number from `4` to `20`. A code with less left is dropped; `login` then waits once for the next code and, if that one is
also too short, refuses with `otp_expiring`. A larger value gives the page more time to accept the code but makes the wait more likely. The
lower bound is the browser write budget (3 s) plus one second: the write must finish inside the validity that was checked, so a smaller
value could hand over a code that expires while it is being typed. The upper bound keeps the wait for the next code within one 30 s period.
A value outside the range, or one that is not a whole number, stops the server at start with an error message.

**Configuration.** One JSON file, by default `~/.config/proton-pass-mcp/config.json` (create it mode 0600 in a 0700 directory). It uses
the core's schema; see `examples/config.example.json`. It names the backend binary (`session.executable`, the pinned `proton-cli` fork
release), the backend session (`session.directory`) and, per vault, the permissions `search`, `titles`, `read`, `create`, `update`,
`trash`, `fill`, `fill_otp`, `fill_formless` and `fill_www`. Every permission is off unless the file turns it on; `fill_otp`, `fill_formless` and `fill_www` take effect only together with `fill`, and `status` reports each as an operation (`fill.otp`, `fill.formless`, `fill.www`) of the vault.
The alias tools use `create`, `update` and `titles`; there is no key of their own, and any other key still refuses the whole file.
Paths are absolute (no `~`). The file is read again on every call, so a change applies to the next call without a restart; the server
never writes it. A missing or invalid file fails closed: every call answers `unavailable` with the code `capability_disabled`.

**Audit log.** Every `tools/call` appends one JSON line to `~/.local/state/proton-pass-mcp/audit.jsonl` (created 0600, its directory
0700): `tool`, `vault`, `item_id`, `outcome`, `code` and `time` (UTC), and for `run_with_secret` and `read_login` also `field` (the selector's name, `null` when it is none of the known ones; `run_with_secret` adds `argv0`). Values never appear; `vault` and `item_id` are `null` for
`status` and, for `login`, unless the call filled a form (then they name the login used). For `search` and the reads, `vault` is the vault key
(several keys, comma separated, for a search over several vaults) and `item_id` is the item asked for; text that does not look like a key or an id is logged as `null`. A call whose line cannot be written is answered `unavailable` with the code `audit_unavailable`.

## Tests

```sh
/usr/bin/python3 -B -I -m unittest discover -s tests -t . -v      # unit suite, stdlib only
/usr/bin/python3 -B -I scripts/test_offline.py --quiet 30         # the same suite in a bwrap sandbox (CI)
/usr/bin/python3 -B -I scripts/test_runner.py --quiet 30          # the process suite in a bwrap sandbox (CI), incl. the CDP client on loopback
```
