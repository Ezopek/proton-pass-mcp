# Tools

The server offers twenty-one tools over stdio (MCP, JSON-RPC 2.0, one message per line). Only `read_login` and `read_note` return a secret value; the seven management tools and the eight alias tools (below) change the vault and return receipts only (`create_alias`, `create_alias_contact` and the three alias listings also return addresses, which are personal data and not secrets). Every permission named here is set per vault in the configuration file, see [configuration.md](configuration.md).

- `status`: which vaults it can use and which permissions are on for each, as the configuration sets them; it re-reads the configuration and runs the backend runner's pre-start checks without starting the backend (the session directory's owner and permissions, on Windows its DACL and the backend directory in it, the backend file and its pinned hash). When one fails `status` answers `unavailable` with the code that names it (below) instead of `ok`, so `ok` shows that those checks pass, not that the backend is signed in or reachable.
- `login(origin, item_id?, item_title?)`: fills and submits the sign-in page (a login form, or, with `fill_formless`, fields that sit in no form) of an already open browser tab with the saved credential. The model gets only
  a fixed result code (`ok`, `ambiguous`, `ambiguous_tab`, `browser_required`, `no_matching_login`, `no_fields`, `form_not_submittable`,
  `origin_changed`, `title_mismatch`, `title_not_unique`, `commit_unknown`, `cleanup_unverified`, `scope_denied`, ... as in `internal/fill` and `internal/core`).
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
  **How the form is submitted.** After the values are typed, the form's only submit button is clicked (a `button` of type `submit`, or with no type,
  or an `input` of type `submit` or `image`, also one bound with `form=`; a control whose id, name, class, label, title, value or text contains, as a whole word, one of a fixed English list of exclusion words
  such as `resend`, `cancel` or `google` is not counted; the list is English only, while
  the count of submit buttons works whatever the language of the page; no sign-in word is needed), because some pages react to the click alone. A button that is not yet enabled is waited for up
  to 1 s. With none or several such buttons, or when the button's `formaction` goes to another origin, the form is submitted with `requestSubmit()`.
  Either way, a native submission that the page did not cancel is stopped when it goes to another origin (`origin_changed`) or is a GET that would
  put the password or the code into the URL (`form_not_submittable`). These two can therefore come **after** the values were typed: the password
  and code fields were then cleared, and the native submission was cancelled. The page's own scripts may already have sent requests of their own, which
  the tool does not see. `ok` still means filled and submitted, not signed in; `submitted` says only that the
  click or `requestSubmit()` was done.
  **`cleanup_unverified`.** After the values were typed, `login` checks the page once more: it waits for the document to be left, clears every password
  and code field and reads them back. That check keeps going through a slow browser call (a page that is busy right after a sign-in) for at most 30 s
  of real time, calls included, and `ok` needs a completed read-back of a ready document (one that is no longer being parsed) that found no password or code in it. The wait
  for the page to leave the old document is 10 s; a new document that is still loading after that is read again until it is ready or the 30 s end. If the
  time runs out first, or a call of the check fails, the answer is `cleanup_unverified` with `contact_operator`. It means that the form **may have
  been submitted and the sign-in may have worked**: look at the page before anything else, and do not call `login` again until you have. Nothing is
  typed or submitted a second time by the check, and a second `login` would type the values again.
  **The `www` twin (`fill_www`).** Off by default. In a vault with `fill` and `fill_www` on, when no login in any vault with `fill` has exactly the page's
  origin, a login saved for its twin is used: the same scheme and port, with `www.` taken off the host or put in front of it (`https://example.com`
  and `https://www.example.com`; one `www` label only, never `www2.` or `m.`; an IP address has no twin). The exact origin always wins, and
  the two never mix: `ambiguous`, `item_id` and `item_title` work within the one that is in use. A result that used the twin carries
  `matched_origin` (also on `ambiguous`, and in the audit log). With the flag off, `no_matching_login` carries `near_origin` when a vault with `fill` has
  a login for the twin: tell the user to add the page's origin to that item or to turn on `fill_www`. Everything on the page side stays exact:
  the tab, the inspection, a page that moves away, and the form's `action` (a form on `www.` that posts to the bare host, or the reverse, is still
  `origin_changed`).
  **A code step over the old sign-in form.** When the fields found are in several forms (or partly in none), `login` looks once more without the
  fields that the page itself puts behind a dialog: a field that is `inert` or `aria-hidden="true"` (or under such an ancestor, a shadow host
  included), outside an open modal (`<dialog>` shown with `showModal()`, or `aria-modal="true"`), or covered: its centre is in the window and the
  topmost element there is neither the field nor its label. A field whose centre is outside the window is not excluded. The second result is used
  only when it contains the code field and all its fields are in one form of the page's origin, or in no form; otherwise the answer stays
  `form_not_submittable`. Two forms with no mark and no cover are still refused before any secret is read. Nothing is typed into the old fields.
  **Pages without a form.** When none of the fields has a form, the vault's `fill_formless` decides: off, the answer is `form_not_submittable` before
  any secret is read; on, the values are typed and the page is submitted by clicking the one sign-in button around the last field (a button with
  `type=submit`, else one with a sign-in word such as `sign in`, `continue`, `next`, `verify`; never one with `google`, `register`, `forgot`, `show`,
  `delete` and the like; English words only), or, when there is none or several, by a trusted Enter on the last field. The exact origin is still
  required, no field may gain a form while it is typed (`origin_changed`), fields partly in a form stay `form_not_submittable`, and search fields are
  never taken. **Accepted residual risk:** there is no `action` to check, so where the values go is decided by the page's own scripts, as for
  a person typing the password; a page whose script sends them to another origin is filled. A page with a code field needs `fill_otp` as well as `fill`. A code with less than the minimum validity left (default 4 s, configurable with `--min-otp-validity`, see [Minimum TOTP validity](configuration.md#minimum-totp-validity)) is not typed: the tool waits once for the next code in the same call, only when the call's deadline leaves room for the wait and two more backend reads, and reads it with the same checks; if that one is too short as well, the answer is `otp_expiring` and nothing is typed. The code field is the one that declares `autocomplete=one-time-code`, or the one short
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
  `internal/child`; the decision code (arguments, masking, result codes) is `internal/secretrun`.

- **`login.totp`: the current one-time code.** A `read` selector like the others, **off unless the vault's `read` list names it**, for
  `run_with_secret` and `read_login`. The value is the code of the login's TOTP seed at the moment of the call (the seed in the login, or the
  first non-empty custom field of type `totp`), computed by the backend: the seed and the `otpauth://` URI never leave the server. `read_login`
  returns it to the model like any other value (with the client's `ask` prompt and `item_title`); `run_with_secret` gives it to the command.
  - *Validity.* A code with less than the minimum validity left (default 4 s, `--min-otp-validity`, see [Minimum TOTP validity](configuration.md#minimum-totp-validity)) is dropped; the server waits once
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
    value the model cannot see (use the Proton Pass app for that). They go to the backend only on its standard input, one value per backend call as `--secret-file FIELD=-` (never in
    its arguments, its environment or a file), and appear in no result and no audit line. A value longer than 32 KiB (32,768 bytes) is refused the same way (the backend cannot store a much longer one and would answer `commit_unknown`). A value that is only white space, or that ends in a lone carriage return, is refused before the backend starts as `invalid_request` with `change` `none` (the backend would refuse the first and drop the second); the receipt names neither the field nor the value. The **title** of a create is the entry's name, not a secret;
    with the community backend it is the `--name=` argument of the backend process, so other local processes can read it (on Linux without `hidepid` on `/proc`, the default, the argv of any process is readable by every local user). The title is not
    written to the audit log.
  - **An update changes only the fields it names.** One backend call per named field is made (in the order `password`, `username`, `email`) and nothing is sent for the others, so they keep their values. A create with several values is a create with the first one and an update of the new item for each other one, so a write of several values is **not atomic**: if a call fails, the receipt says `change` `partial` (or `unknown`), `fields` (each field `written`, `not_written` or `uncertain`) and, when the item exists, its `item_id`. The
    title cannot be changed. (That the real backend then keeps the other fields is not shown offline; it is a live check of its own.)
  - **The trash is recoverable.** `trash_item` moves one item to the vault's trash and `trash_restore` brings it back; `trash_list` returns `id`,
    `type` and `title` of each trashed item and `complete` (false: the list may be missing items). Both act on exactly one `SHARE/ITEM`
    reference: the backend is never given a vault filter, a bare item id with a vault, `--all` or a limit (the backend would trash every
    item of a vault for a bare id with a vault filter). There is no tool to delete for good, to empty the trash or to create a vault.
  - **Result.** A receipt: `outcome`, `code`, `next_action` and, for a write, `change` (`made`, `none`, `unknown` or `partial`), and for a create the new `item_id` and
    `vault` when the backend named it. Codes: `none` (done), `scope_denied`, `invalid_request` (bad arguments, an empty `fields` of an update, a value longer than 32 KiB, a value that is only white space or ends in a lone carriage return),
    `permission_denied`, `session_unavailable` (the backend is not signed in or its session ended: run `proton-pass-mcp login`), `upstream_unavailable` (nothing was started or the backend could not run),
    `session_directory_refused` (the session directory is not private: wrong owner, mode other than `0700`, on Windows a DACL that gives another principal access, a grant inherited from a parent folder included, or a loose backend directory in it; `next_action` is `fix_permissions`),
    `executable_refused` (the backend file is missing, a link, writable by others or otherwise unusable; `fix_permissions`),
    `executable_hash_mismatch` (the backend file is not the pinned build; `reinstall_backend`),
    `upstream_rejected` (outcome `failed`: the backend refused and nothing changed), `invalid_reason` (a `reason` that is not text), `unknown_operation`, `commit_unknown` (outcome `uncertain_write`: the write may or may not have
    happened; look with `search` before trying again, nothing is retried), `capability_disabled`, `resource_limit`, `audit_unavailable`.
    The audit line holds tool, vault, item id (for a create, the new id), outcome and code: never a value or a title.
    If that line cannot be written the answer is `audit_unavailable`, and for a write it still carries `change` (and, for a create, `item_id` and `vault`),
    because the write has already happened. An empty value cannot be written by an update (the backend refuses a blank value): it is refused.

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
    `crypto/rand` package; a `prefix` the model gives must be 1 to 40 characters of `[a-z0-9._-]` or the call is `invalid_request` and nothing is written. The domain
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
    `uncertain_write` like any failed write (the server does not tell the two apart). **Only the Proton account that created an alias can list or create its contacts, also when the alias sits in a vault the signed-in account may edit** (Proton's own clients ignore the refusal for the same reason). For an alias that another account created, `list_alias_contacts` is refused: it answers `upstream_unavailable`, and when `list_aliases` works for the same alias that usually means this case and not an outage, so the caller should not report an outage or retry. `create_alias_contact` was not tried on such an alias, so its result there is not stated; when the alias may belong to another account, call `list_alias_contacts` first and, if that is refused, do not create the contact. What to do instead: the owner creates the contact in the Proton Pass app, or the signed-in account creates its own alias with `create_alias`. `create_alias_contact` takes the alias's `item_id` and the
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
