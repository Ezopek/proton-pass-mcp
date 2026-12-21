# Community proton-cli backend (pinned release v5.10.1, contract v3)

The adopted backend, behind the same Core, permissions and receipts. Three kinds of evidence are kept apart in this document: the
**source reading** of the release and the **offline tests** (fake CLIs; these describe what the code is built to do), the account-free
checks of the released binary (2026-12-17, "Observed checks"), and the **live observations** against the dedicated Proton
development account ("Live observations": 2026-11-16 for the earlier fork release v5.1.0-ezop.3, 2026-11-29 and 2026-12-17 for the earlier fork releases v5.6.0-ezop.1 and v5.6.0-ezop.2; the run for this release, v5.10.1, is the acceptance run sheet of the pull request that pinned it, and is not recorded here until it is run). Statements marked "source" below were written before the live runs and were not all rewritten;
the live sections say which of them a run confirmed, and for which release. The MCP server (see the [README](../README.md)) uses this backend and no other. The community CLI is used because the official `pass-cli` (2.5.1 to 2.8.1) accepts new values for item updates only in argv, which would put secrets on the command line; every permission stays off until the configuration file turns it on.
The server has twenty-one tools (see [tools.md](tools.md)): the Core's operations below are what they run, one to one, except `run_with_secret` (a read followed by a command) and `login` (the browser fill, which uses the three `fill` steps).
The live observations below were made on a dedicated Proton development account with synthetic data, never on a personal account.

## What it drives

The community `proton pass ...` CLI, upstream release **`v5.10.1`** of roman-16/proton-cli (tag commit
`0636a884a7e92cfc85e053ec6c9560349414b83d`, built with go1.27.5 and `golang.org/x/net` v0.65.0), on the four locked platforms. Until `v0.2.1` the server ran
a fork of it (`Ezopek/proton-cli`, `v5.6.0-ezop.2`); the fork is no longer used, and the sections below that describe it are history. The release is identified
by `backend.lock.json` (repository, tag, and per platform the archive and executable SHA-256) and by one code constant, `live.CommunityPin`: the SHA-256 of the
executable of linux/amd64, `ec514b6b7c21a914c6aac585732d619cd0b51796a79fb76283d67a948254c49b` (equal to the lock's value, and to the line `proton-cli_linux_amd64` of
the release's `checksums.txt`). Provenance of the pin: the four archive and four executable hashes were checked on 2026-12-21 against upstream's
`checksums.txt` (the three `tar.gz` archives, the `zip` and the raw executables of linux and darwin and the Windows `.exe` listed there) and against the archives downloaded into new empty directories
(the executables extracted from them have the hashes of the lock; the Windows archive also holds a launcher, `proton-cli.exe`, which the lock never names). Upstream's
signature of `checksums.txt` (`checksums.txt.sig`) is **not** checked, by the operator's decision (2026-12-18): the hashes in the lock, reviewed in the pull request that
pinned them, are the main protection, and a hash that does not match makes the server refuse to run the file. The pin is NOT the digest of the `.tar.gz` archive (`8f99873cc97515a0edbe05bb619b91f985e6a39123a89315df8ef4795dbe88d8`).

## Enabling

The server always builds its core for this backend: the server calls `live.BuildCore` with the setting `live.CommunityBackend`, which is `community-proton-cli-v5.10.1`. There is no server option or configuration key that selects another
backend or that names the binary by a hash. The configuration file (`--config`, default `~/.config/proton-pass-mcp/config.json`) names the
executable in `session.executable`; a missing or invalid file fails closed (`capability_disabled`) and every permission is off until the file
turns it on. Every call checks the
configured executable against `live.CommunityPin` and refuses to run one whose SHA-256 differs; the digest is recomputed whenever the file's
metadata key (device, inode, size, mtime_ns, ctime_ns) changes and is otherwise reused from a cache, so an edit that preserves that metadata is not re-hashed. The configuration file, per-vault `search` / `titles` / `read` / `create` / `update` / `trash` flags and their
defaults (`trash` is off by default and independent of the others; it enables `trash.item` and `trash.restore`, and with `titles` also `trash.list`) are as described in the README; the session directory is the CLI's private config directory (mode 0700), where the
operator has already logged in (the server never logs in; the CLI writes its own run log there, see limits).

## What it does

- Every operation first lists the vaults and requires the configured (vault id, share id) pair to exist exactly (`vaults list`).
- discover: `items list --vault=SHARE --limit=0` of that share (the whole collection in one answer). Modes: `enumerate`, `item_id_exact`,
  `title_exact` and **`title_contains`** (case-, accent- and width-insensitive; every whitespace-separated word of the query, 1 to 8, must
  occur in the title; titles only, never email, URL, note or password; needs the vault's `titles` permission whatever the projection).
  The 100-result `limit` applies to MATCHES after filtering; a vault of any size (up to the 10 000-record scan ceiling) is searched and a
  true truncation is reported as `incomplete/resource_limit`.
  **Coverage (contract v3, SOURCE-read of the tagged release, never observed against an account):** the listing code returns active items
  only (trashed items are dropped before printing), so `covered_states` is `{active}` and `restrictions_proved` is true for this
  contract. `coverage.complete` is true, and `not_found` / unique `found` are real, only when the
  answer is NOT marked partial: no `has_more`, no `limited`, no non-zero `skipped`, and a `total` equal to the rows. **An answer with no rows and
  none of those marks is a complete empty listing** (the earlier contract v2, for the unpinned scratch build, called every empty answer unknown; that is history). Reason
  it is safe with this pinned producer (`service/pass/items.go` `itemsFull`, tag `a63b31d`; re-read for v5.10.1 in "Contract review of v5.10.1" below): a vault whose share keys or
  item pages cannot be read is no longer left out silently; it is counted in `skipped` (kind vault, which hides), and `skipped` is omitted from the
  envelope only when zero. So an unreadable vault is a non-zero `skipped`, hence `incomplete/coverage_unknown` with the rows seen still shown.
  A malformed envelope is refused (`schema_mismatch`), and a row of another share is a scope failure (`scope_denied`), empty or not.
  A title mode (`title_exact`, `title_contains`) is also never complete when a listed active row that the request's `type_filter` does not exclude has no name (a row whose known type the filter excludes cannot be the answer and does not count; the producer prints `name`
  with `omitempty` and leaves it empty when metadata is missing, so such an item's title is unknown): `coverage_unknown`, matches still shown.
  A requested `trashed` state is unknown (those items are not listed). Each configured vault is listed by its own call.
- **Why a discovery answer is `resource_limit` (live follow-up).** `coverage.limit_reason` is present exactly when `coverage.limit_reached` is true and
  names the limit in one fixed word: `matches_over_limit` (more matches than the request's `limit`, at most 100), `output_limit` (the listing exceeded
  the stdout/stderr budget), `records_limit` (the 10 000-record scan ceiling), `timeout` (the wall clock), `busy` (the instance's concurrency allowance).
  Before this word four causes produced the identical receipt. The first live run's `enumerate` (limit 100) was `incomplete/resource_limit` while a
  `title_contains` over the same listing was complete: the output budget, record ceiling and timeout apply to the LISTING, so they would have hit the
  search too; "more than 100 active entries" is the cause consistent with that, but the receipt kept no match count or reason, so it is probable, not
  proven (a slow cold FIRST call cannot be excluded). Enumerating a vault larger than 100 entries is truncated by design and says so; title search is
  unaffected.
- read login password, username or email / read note: the selected item's `items get` JSON, share and item identity, then type, then only the requested
  key (`password`, `username`, `email` or `note`; an omitted key is the CLI's empty string, a value that is not text is malformed). A custom field named like a builtin is never consulted. Values are returned exactly (no trimming).
- create login / note: `items create`; ONLY the title is an argv token (`--name=`); the password, note text, **username and email** go
  **only on stdin** (private-transport change: a username or email can itself be an API secret), as `--secret-file=FIELD=-` with the value
  and one line feed, **at most one value per backend call**. The backend lets one `--secret-file` read stdin, so a create with several values is
  `items create` with the first value and then one `items update <item>` per other value, in the fixed order `password`, `username`, `email`
  (a note is one call with `--type=note --secret-file=note=-`; a create with no value is one call with none). A create takes no other field.
  The field names are a fixed list (`password`, `username`, `email`, `note`), because the backend turns any other name into a custom hidden
  field; `ArgvAllowed` of the profile admits no other name and a test per name shows it. The adapter has no argv shape for `--username` / `--email`.
- update login / note: vault check, then an `items get` of the target (identity and type must fit), then one `items update --secret-file=FIELD=-`
  per field named, in the same fixed order: any non-empty subset of `login.password`, `login.username`, `login.email` for a login, or `note.body`
  for a note. Everything else on the item is left to the CLI's update, which edits only the named fields.
- **Value rules**, applied before any backend process starts (the internal error names the field, never the value; the receipt is `invalid_request`, `change` `none`): a value that is only white space
  (the backend's own rule, Go's `strings.TrimSpace`; an empty value of an update included) is refused, and so is a value that ends in a lone carriage
  return (the backend drops one `\r` together with the line feed that ends stdin, so the value would be stored without it), a value that is not valid UTF-8 and one longer than 1 MiB - 1 byte
  (the value and its line feed fill the runner's 1 MiB stdin limit). The MCP tools refuse a value over 32 KiB earlier, as `invalid_request`. A value that ends in `\r\n` or `\n` is sent whole: the backend removes only the last line feed. An empty
  value of a create is "not given" and is not sent.
- **A write of several values is not atomic** (the operator's decision, 2026-12-18). The sequence runs inside the one 60 s budget of the call. If a call
  fails, times out or is not proved, nothing is retried and nothing after it is sent; the receipt reports each field as `written`, `not_written` or
  `uncertain` (a field whose own call was proved not to have changed anything, or never started, is `not_written`; a call that started and was not proved is
  `uncertain`), `change` `partial` when anything is known to be written (for a create, the item itself counts) and the `item_id` when the item exists. No value is in
  the receipt or the audit line. A failure of the first call keeps the outcome that call proved (for example `session_unavailable`) and still lists the fields.
- trash.item (the user-facing "delete"): vault check, an `items get` of the target (its identity must match and it must be ACTIVE), then
  `items trash --output=json -- SHARE/ITEM` for that ONE item. Per the producer source `items trash` is `ui.Trashed` (cost OutOfSight: no
  question for a hand-typed reference, so no `--yes`) and calls `ItemTrash` (POST `/item/trash`), i.e. the item moves to Proton Pass's
  trash and stays recoverable there (`trash.restore` below brings it back). **Permanent deletion is not offered**: `items delete` is
  `ui.Deleted` (cost Forever, always asks, needs `--yes`, which would also bypass the user's configured confirmation policy), it
  has no argv shape in the adapter and no operation in the Core. Enabled per vault by its own standing setting `trash` (default off; it
  implies and needs no read, search, create or update setting, and none of them implies it). Only the producer's own result object
  (action `trashed`, count 1, not a dry run, `ids` exactly the requested pair) proves the move; anything else after the trash process
  started is `uncertain_write`, never retried. A configured CLI confirmation policy that asks would make the unattended run exit non-zero,
  which is reported as `uncertain_write` as well (a refusal is not distinguishable from a failure without error classes).
- trash.list (the `trash` AND `titles` settings of the vault, nothing else): vault check, then `trash list --vault=SHARE --output=json`
  (`--vault` is listed in the released binary's `trash list` help, observed below; the fake CLI models the answer as the `items list`
  envelope and row shape with rows in state Trashed - the answer itself was never observed). Parsed with the item listing's strict rules, plus: a row in a state
  other than Trashed makes the whole answer malformed (`schema_mismatch`); a row of another share is a scope failure (`scope_denied`), as for
  the item listing, and no rows are shown. The answer is `vault`, `items` (each exactly `id`, `type`, `title`,
  sorted by id, at most 100) and `complete`; no secret value, url, username or email is parsed into it. `complete` is the listing's own flag and
  follows the same rule as the item listing (contract v3): a partial envelope (`has_more`, `limited`, non-zero `skipped`, a
  `total` that differs from the rows) is `incomplete/coverage_unknown` (the rows seen are still returned), an empty answer with none of those marks
  is a complete empty trash (an unreadable vault is a non-zero `skipped`, source-read for `trash list` as for `items list`, unproved live), and more than 100 rows is `incomplete/resource_limit` with the first 100. A failing process, a timeout or an
  oversized answer returns no rows. A read: no `change` field. Refused with no process started if either setting is missing.
- trash.restore (the `trash` setting): vault check, an `items get` of the target (identity must match and it must be TRASHED), then
  `trash restore --output=json -- SHARE/ITEM` for that ONE item (no `--all`, `--yes` or second ref can be expressed). Only the producer's own result
  object (action `restored`, count 1, not a dry run, `ids` exactly the requested pair) proves it; anything else after the restore process started
  is `uncertain_write`, never retried; any earlier failure (vault, wrong identity, item not in the trash) is `change: none`. Needs no read,
  search or titles setting. `trash empty`, `items delete` and every other
  trash verb have no argv shape in the adapter.
- A write whose start was never reached (any earlier step failed, did not fit, or nothing was spawned) is `change: none`. A started
  write that does not end in a proved exit 0 within its limits, or whose exit 0 left part of its value unwritten, is `uncertain_write`.
  No retry, ever.

- read `login.totp` (the vault's `read` list; source reading, not observed live): the current code of a login, never its seed. Two steps with the
  parsers of the fill steps, each preceded by the vault check: `totp_get` (`items get`, reduced to a bare `has_totp`; an item that is no login or has
  no seed is `no_totp` before the next step) and `totp_code` (`items totp`, the code and its seconds left). The Core drops a code with less than the
  minimum validity left and reads the next one once, as `fill` does. The plain `read` role refuses this selector, so the seed key of `items get` is
  never a value.
- fill (the `fill` setting; with `fill_otp` also the code; source reading of the tag, not observed live): three read-only steps for the browser
  login fill, each preceded by the vault check. `fill_list` is `items list --vault=SHARE --limit=0` with the rows' `revision` and `urls`
  kept (a row whose `urls` are not text makes the batch malformed). `fill_get` is `items get --output=json -- SHARE/ITEM` reduced to state,
  revision, URL rules, username, email, password and a bare `has_totp` (a seed in `totp` or in a custom field of type `totp`, as the CLI itself
  looks); the seed is never copied. `fill_totp` is `items totp --output=json -- SHARE/ITEM` (the same reference form as `get`; the CLI reads the
  item itself, takes `totp` or the first non-empty custom field of type `totp`, and prints the object `{"code", "expires_in_seconds"}`, to which
  the JSON encoder adds `skipped` only when non-zero); the adapter accepts exactly those keys and a code of 4 to 12 digits. `items totp`
  carries no revision, so the Core brackets it with a second `items get` that must match the listing. The URL rules in `urls` are printed
  with their rule word in front unless they are the default rule; the Core keeps only default-rule addresses with an explicit `http` or `https`
  scheme (`core.url_origin`). The contract identity is unchanged (as for the trash operations).

- alias.create, alias.list, alias.mailboxes, alias.disable, alias.enable, alias.contact_create, alias.contact_list, alias.set_mailbox (the vault's `create`,
  `titles`, `titles`, `update`, `update`, `create`, `titles`, `update` flags; no flag of their own; source reading of the tag, not observed live). Each is a sequence of the steps below under one concurrency slot, and each step is preceded by the
  vault check and a new reading of the configuration. The server relies on exactly these commands and fields:

  | Step | Argv (values only as `--option=value`) | What is read from the answer |
  |---|---|---|
  | `mailboxes` | `pass settings mailboxes list --limit=0 --output=json` | `mailboxes[]` with `id` (int), `email`, `default`, `verified` (bool), optionally `pending`, `aliases`; `count` equal to the rows; any `has_more`, `limited`, `skipped` or a `total` that differs makes the answer malformed. Only `email`, `default` and `verified` are kept. |
  | `alias_create` | `pass aliases create --vault=SHARE --prefix=PREFIX --mailbox=EMAIL --name=TITLE --output=json` | The producer's result object: `action` `created`, `count` 1, `dry_run` false, one `SHARE/ITEM` in `ids` of the requested share, and `alias` (the full address) at the top level, longer than and starting with the prefix that was sent. |
  | `alias_get` | the existing `items get --output=json -- SHARE/ITEM` | `type`, `state`, `alias`, `alias_status` (`enabled` or `disabled`) and `alias_mailboxes` (a list of mailbox addresses); the rest of the item is not copied. |
  | `alias_enable` / `alias_disable` | `pass aliases enable\|disable --output=json -- SHARE/ITEM` | `action` `enabled` or `disabled`, `count` 1, `dry_run` false, `ids` the requested pair. |
  | `contacts` | `pass aliases contacts list --limit=0 --output=json -- SHARE/ITEM` | `contacts[]` with `id` (int), `email`, `reverse_alias`, optionally `blocked` (bool), `name` and the counters `forwarded`, `replied`, `blocked_in`, `created` (ints); `count` equal to the rows; any `has_more`, `limited`, `skipped` or a `total` that differs makes the answer malformed. Only the id, the two addresses and `blocked` are kept (the name never). |
  | `contact_create` | `pass aliases contacts create --output=json -- SHARE/ITEM EMAIL` | The producer's result object (`kit.Create`): `action` `created`, `count` 1, `dry_run` false, `kind` `contact`, `ids` one entry, the new contact's number (not a `SHARE/ITEM` pair), and `name` the address that was asked for. The reverse address is **not** in it: the command prints it on its error stream only (`internal/cli/pass/aliascontacts.go`), which the server never reads. |
  | `mailbox_set` | `pass items update --mailbox=EMAIL --output=json -- SHARE/ITEM` | The producer's result object for an update (`kit.Mutate`, as for the value update): `action` `updated`, `count` 1, `dry_run` false, `ids` the requested pair. `--mailbox` replaces the alias's mailboxes (`internal/cli/pass/items.go`, `AliasEdit`); this shape carries no value and no other field. |
  | `alias.list` | the existing `items list --vault=SHARE --limit=0 --output=json` | Rows of type `alias` with `alias` and `alias_status`. The row parser keeps both values as printed for alias rows and never judges them (`search` shares it); `list_aliases` refuses a row without an address or with another status word (`schema_mismatch`). |

  `aliases create` has no shape for `--suffix`, `--note` or a second `--mailbox`: the domain is the first suffix Proton offers, and the address is the prefix
  plus that suffix. The prefix is 1 to 40 characters of `[a-z0-9._-]`, chosen by the server (10 characters of `a-z0-9`) or given by the model. The mailbox
  `--mailbox=` is always present and is an address taken from the answer of `settings mailboxes list` (no white space, not starting with `-`). The backend
  picks a mailbox by "equal to or containing" the text it is given (`service/pass/alias.go`, `pickMailbox`), from the list of `alias/options`, which is not the
  list of `settings mailboxes list`; the server therefore refuses an address that another listed mailbox contains (`mailbox_not_unique`) and checks the new
  alias with an `items get` (the one mailbox it was asked for, `enabled`, the printed address) before it says `ok`. `aliases list`, a contact's block, allow and
  delete, the other `settings` verbs and every deletion have no argv shape. `trash_item` works on an alias as on any item and does **not** stop its mail.
  Enabling and disabling are the producer's `ui.Enabled` and `ui.Disabled` (cost Ordinary: no question for a typed reference).

  The contact email is the one positional token after `--` (there is no `--email=` flag; `--name` is never sent), one token without white space, not starting
  with `-`, with an `@` inside, at most 320 bytes. A contact is made by `POST .../alias/ITEM/contact`; the server therefore lists the contacts after the write
  and returns the reverse address only from the row with the id the create printed and the address asked for (`uncertain_write` when there is none or more
  than one). Contacts need a paid Proton plan (`tests/live/pass_aliases_test.go` of the tag); on a plan without them the create fails and the result is
  `uncertain_write`, as for every failed write (the contract's one error class is the no-session answer, below). The mailbox change picks the mailbox the same way `aliases create`
  does (`pickMailbox`, from the alias's own available list: the first that equals or contains the text), so the server applies the same exact, verified,
  `mailbox_not_unique` choice before it writes, and reads the alias again afterwards: `alias_mailboxes` must be exactly the one mailbox. The value update
  (`--secret-file=FIELD=-`) and `--mailbox=` are separate shapes; the two are never combined.

  **What to check on a backend update** (the shapes are tied to the pinned release): run `aliases create`, `settings mailboxes list`, `aliases
  enable|disable`, `aliases contacts create|list` and `items update --mailbox` on a dedicated test account and compare with the table above: that `--limit=0` still lists every mailbox and no `has_more` / `skipped` key
  appears for a complete list; that the `mailboxes` rows still have `email`, `default` and `verified`; that the create result still carries `alias` at the top level
  next to `ids`, and that `items get` still prints `alias`, `alias_status` and `alias_mailboxes` as a list of addresses; that `pickMailbox` still takes the first
  equal-or-containing address (if it ever matches by id or by exact text only, `mailbox_not_unique` can go); and that `aliases contacts list` still keys its rows under `contacts` with `id`, `email`, `reverse_alias`, and that `contacts create` still prints
  the contact's number as the one entry of `ids` with `kind` `contact` (a paid-plan test account is needed); that `items update --mailbox=EMAIL` alone is
  accepted for an alias and replaces its mailboxes; that the suffix Proton offers first is a domain of
  the user's choosing (if the account has a custom or premium domain, it may be that one). Until that is done the tools report `schema_mismatch` or
  `upstream_unavailable` rather than guess.

## Limits and exposures (do not skip)

- The TITLE travels in argv (`--name=`, readable by other local processes: on Linux without `hidepid` on `/proc`, the default, every local user sees it in `ps`; the backend takes a name only as a flag and it is what search shows).
  Password, note, username and email do not: `--secret-file NAME=-` reads a value from stdin (`internal/cli/kit/secrets.go`, `internal/app/secretfile.go` of the tag), and for
  `username`, `email` and `note` it sets the item's own field, refuses a value that `--username` / `--email` / `--note` also carries, refuses a field the kind does not have, and
  keeps every byte but one trailing line feed (and the carriage return before it). All of this is a source reading of the release; the flag and the two refusals that
  need no account (a second `-`, a missing session) are observed below.
- Logging (producer source, not run): the CLI's diagnostic file records the command path, the NAMES of the flags set (never their
  values) and error text; the runner sets `PROTON_NO_LOG` (config.go: any value; app.openLog then opens no file) and
  `PROTON_NO_UPDATE_CHECK`. That the built binary honors them is source-read only. Stdout and stderr are bounded and never returned.
- A write is reported as made only when the process exits 0 AND prints the producer's own result object (`action`, `count` 1,
  `dry_run` false, `ids` = one `share/item` naming the requested share, and for an update the requested item). The producer prints
  that object only after the service call returned. Exit 0 without it, or with a different one, is an uncertain write.
- An explicitly empty create value is the same item as an omitted one (a new item's password, note, username and email are empty by
  default) and is not sent; an update never sends an empty value (the Core denies it).
- Preservation of login notes, TOTP, custom and colliding fields, URLs, passkeys, attachment references and unknown protobuf data is a
  property of the CLI's update code, evidenced by upstream's own Go tests of the release (not rerun here). These tests use a fake CLI that models
  it; they prove what the adapter sends and accepts, not what a real update preserves.
- The JSON shapes of `vaults list`, `items list`, `items get` and the create/update result are a source reading of the release.
  The binary may differ; the parsers are closed and fail closed.
- Discovery completeness is a source reading (see above), trashed items are invisible to it, and `vault_id` is verified by `vaults list` per
  call (an extra process). Not proved: that a built binary behaves as its source reads; a hidden-item rule outside the listing code;
  pagination drift while a vault is being paged. After a trash the item is simply absent from search; `trash.list` and `trash.restore` are the Core's way back (`trash_list` and `trash_restore` are the server's tools for them) (their `trash list --vault` and `trash restore` shapes are modelled from Ezopek/proton-cli#25 and the `items trash` shape, not observed).
- `contained` is always False for the real runner, so refusals other than a validated success surface as
  `upstream_unavailable`, with one exception: the backend's "not signed in" answer (exit 2, `Error: You are not signed in.`) is
  `session_unavailable` on every tool.
- Not shown (updated 2026-11-16): the live run above showed a real create, read, update, trash and restore. Still not shown: consent-policy prompts of the CLI, non-ASCII ids, session renewal, or any other CLI build.

## Contract review of v5.10.1 (written in the pin pull request, 2026-12-21)

What was compared: the source of upstream tag `v5.10.1` (commit `0636a884a7e92cfc85e053ec6c9560349414b83d`), its `CHANGELOG.md` for `5.9.0`, `5.10.0` and `5.10.1`, and the
binary of the tag (next section), against what this server relies on and against the review of v5.8.1 below, which still holds for everything not named here.
Source reading, not an account: the live run of this release is the acceptance run sheet. Line numbers are those of the tag.

- **Release and hashes.** `checksums.txt` of the release lists the archives `proton-cli_5.10.1_{darwin_amd64,darwin_arm64,linux_amd64}.tar.gz`,
  `proton-cli_5.10.1_windows_amd64.zip` and the raw executables; the lock's eight hashes equal it and the downloaded archives (each in its own new, empty directory; the executables extracted from the archives have the hashes of the lock).
  Upstream's signature of `checksums.txt` is not checked (see "What it drives").
- **Listing completeness, JSON shapes, flags.** The changelog of `5.9.0` to `5.10.1` names no change to the shapes of `vaults list`, `items list`, `items get`, `trash list`, `settings mailboxes list`, `aliases` or
  the write results (`action`, `count`, `dry_run`, `kind`, `ids`, `name`, `type`, `alias`), and none to `--limit`, `--vault` or the listing envelope; the parsers and the completeness rule of "Coverage (contract v3)" are unchanged.
  `items create --help` and `items update --help` of the binary list the same flags as for v5.8.1.
- **`--secret-file`.** Unchanged: `NAME=FILE`, `-` is stdin, one trailing line feed dropped, a blank value refused, at most one field reading stdin (the binary refuses two `=-` with exit 1). The server only ever passes `--secret-file=NAME=-`
  (`internal/backend/community/argv.go`, `SecretFlag`), never a path.
- **Sign-in.** No change in the changelog. `account login`/`account logout` are read again through `--help` (below); `account logout` has one new refusal, item 3.

The five upstream changes, each checked against the source at the tag:

1. **Exit `9` instead of `5` (breaking): does not change the server, covered by a test.** `errs.ExitUnconfirmed = 9` (`internal/errs/errs.go:41`), returned by `proton.unconfirmed` (`internal/proton/errors.go:55`, applied at `internal/proton/client.go:386`) for a non-repeatable request whose network error was reached or whose HTTP status is 5xx. The server's one error class is exit `2` with the exact "not signed in" text (`live.CommunityContract`, `ErrorClasses`); every other exit code, `5` and `9` alike, is `failed` and the write is reported as uncertain, never as `change: none` and never as done, and is never retried (`internal/backend/community/adapter.go`, `ended`). Test: `internal/backend/community/exit9_test.go` runs exit `9` for create, update, trash, restore, alias create, alias enable and disable, contact create and the alias mailbox change, and asserts an uncertain result and exactly one write call.
2. **Confirmation policy also asks for `send`, `reply`, `forward` and every `create` (breaking): no server call can stop at a prompt.** The server sets `PROTON_NO_INPUT=1` (`internal/backend/community/argv.go`, `Environment`; `internal/ui/prompt.go:31`, `CanPrompt`), so a command that would ask is refused at once with exit 1 and a "needs confirmation" text (`internal/cli/kit/consent.go:82`, `internal/cli/kit/invoke.go:335`), before it writes; it never waits. The child's environment has no `PROTON_CONFIRM` (read at `internal/config/config.go:466`) and no `PROTON_CONFIG` (`internal/config/config.go:137`); a policy can only come from a file the operator wrote in the session directory, and then the result is an uncertain write, once (test: `TestARefusalToAskUnderAConfirmationPolicyIsAnUncertainCreateCalledOnce`). The server does not pass `--yes` and has no reason to.
3. **`items list --risk compromised` exit 5; sign-out refuses while another run indexes: neither touches the server.** The server never passes `--risk` (its parser only knows `risk` as a field name of a row, `internal/backend/community/parse.go`). The sign-out refusal is `Forget` in `internal/app/app.go:299` (exit 4, "Another run is indexing for this profile."); the server runs `account logout` only from `proton-pass-mcp logout`, which runs the backend on the operator's terminal (`internal/interactive`, `runBackend`), so the refusal is shown to the operator there and is no tool answer; the pass commands the server runs do not index (indexing is mail, drive and calendar, `internal/service/*/index.go`).
4. **Downloaded and exported files get the folder's default permissions: does not affect the server.** The change is `localfile.fresh` (`internal/localfile/mode_unix.go:25-46`, mode of a new file in that folder, 0o644 by default), used by downloads and exports (`internal/cli/pass/export.go`). The server never runs `pass export`, a download or any command that writes a file (`ArgvAllowed` in `internal/backend/community/argv.go` admits only the listed pass verbs), and `--secret-file` is only read from stdin (`=-`), never from a path.
5. **`drive sync`, `--upload-limit`/`--download-limit` (also config keys), `drive sync watch` fix: nothing new from the environment, isolation unchanged.** `drive sync` is Drive and not in the server's verb list. The limits are flags and config keys (`internal/config/config.go:343`, `resolveLimit`) and `internal/bandwidth` reads no environment variable; the only variables the tag reads for configuration are `PROTON_CONFIG`, `PROTON_PROFILE`, `PROTON_LOG_LEVEL`, `PROTON_CONFIRM`, `PROTON_API_URL` and `PROTON_VERIFIED`, none of which the server's child has (the environment is exactly the session variables and four constants, `TestTheChildEnvironmentIsTheSessionDirectoryAndFixedConstantsOnly`). A config file in the session directory could cap a transfer; a pass call moves no file, so it changes nothing.

What the upgrade adds that the server can use (the product rule of 2026-12-11): nothing in the 5.9.0 to 5.10.1 changelog is about Pass items, vaults, aliases or `--secret-file`. The exit `9` signal is useful but not used: the server's contract has one error class, and giving an uncertain write a separate outcome would change an output shape, so it is not built (see the pull request).

## Observed checks of the released binary v5.10.1 (2026-12-21, no account)

Binary: the executable of the archive `proton-cli_5.10.1_linux_amd64.tar.gz` of release `v5.10.1`, downloaded into a new empty directory and extracted into another; SHA-256
`ec514b6b7c21a914c6aac585732d619cd0b51796a79fb76283d67a948254c49b` = the lock = `checksums.txt` = `live.CommunityPin`. Run with an empty temporary `HOME` and `XDG_CONFIG_HOME`, `PROTON_NO_INPUT=1`,
`PROTON_NO_LOG=1`, `PROTON_NO_UPDATE_CHECK=1` and stdin from `/dev/null` or one synthetic line. Observed, with the binary's own words:

| Command | Observed |
|---|---|
| `go version -m` | `go1.27.5`; `golang.org/x/net v0.65.0`; module `github.com/roman-16/proton-cli v1.11.1-0.20261220163531-0636a884a7e9`; `-X github.com/roman-16/proton-cli/internal/cli.version=5.10.1` |
| `proton version` | `Version: 5.10.1`, `Go: go1.27.5`, `Platform: linux/amd64`, `Revision: 0636a884a7e9` (the version string is what `live.CommunityHost` carries) |
| `pass items create --help`, `pass items update --help` | list `--secret-file stringArray` ("Read a secret field from a file, as NAME=FILE; - is stdin (repeatable)"); `update` also lists `--mailbox stringArray` |
| `proton --help` | the global flags now include `--confirm` (env `PROTON_CONFIRM`), `--download-limit`, `--upload-limit`, `--no-input` (env `PROTON_NO_INPUT`) and `-y, --yes` |
| `pass items create --type=note --vault=S-1 --name=T --secret-file=note=- --output=json`, `pass items update --secret-file=password=- --output=json -- S-1/L-1` (one synthetic line on stdin) | the shapes parse; no session: exit 2, stdout empty, stderr `Error: You are not signed in.` / `Try:   proton account login` |
| `pass items update --secret-file=password=- --secret-file=username=- --output=json -- S-1/L-1` | exit 1: `--secret-file password=- and --secret-file username=- both read standard input, which can only be read once.` |
| `pass vaults list`, `pass items list --vault=S-1 --limit=0`, `pass trash list --vault=S-1`, `pass settings mailboxes list --limit=0` (each with `--output=json`) | no session: exit 2, stdout empty, the same two stderr lines (the contract's one error class matches exactly them) |
| `account logout --help` | "Sign out, ending the session at Proton and removing it from this machine"; `--local` keeps the session valid at Proton; `--all` |

`govulncheck -mode=binary` was not run for this review; the weekly check (below) runs it against the pinned binary and opens an issue on a finding.
They show nothing about any JSON the binary prints for an account.

## History: the review of the earlier pinned release v5.8.1

The two sections below are dated history of the release pinned until this one; they say nothing about `v5.10.1`.

## Contract review of v5.8.1 (written in the pin pull request, 2026-12-18)

What was compared: the source of upstream tag `v5.8.1` (commit `a63b31df0bb86b1fdac2ff036eb12911abc652d9`), its `CHANGELOG.md` from `5.7.0` on, and the
binary of the tag (next section), against what this server relies on. Source reading, not an account: the live run of this release is the acceptance run sheet.

- **Release and hashes.** `checksums.txt` of the release lists the archives `proton-cli_5.8.1_{darwin_amd64,darwin_arm64,linux_amd64}.tar.gz`,
  `proton-cli_5.8.1_windows_amd64.zip` and the raw executables; the lock's eight hashes equal it and the downloaded archives. Upstream's signature of
  `checksums.txt` is not checked (see "What it drives").
- **Sign-in.** `5.8.1` signs in through Proton's current `/auth/v4/*` requests (changelog, "Fixed"); the fork's last release (a rebuild of `5.6.0`) still used `/core/v4/auth/info` and
  `/core/v4/auth/2fa`, which Proton has marked deprecated (2026-12-04, no switch-off date). This is why the pin moves. `account login` and `account logout` are the
  commands of `internal/interactive` (see [backend.md](backend.md), "Pin-move checkpoint"); `login --help` and `logout --help` of the binary were read for this review (prompts, `--local`,
  CAPTCHA page printed, the Pass extra password asked by the first `pass` command and not by `login`); the live behaviour is in the run sheet.
- **JSON of the record references (changelog 5.7.0, breaking).** A vault's reference is `id` and no longer `share_id` (`vaults list`); an item has a new `id`, which is
  `SHARE/ITEM`, next to `share_id` and `item_id` (`items list`, `items get`; `internal/service/pass/items.go`, `addressed`); a passkey's `key_id` is `id` (inside `passkeys`, which the
  server does not read). The parsers follow this and stay strict: `id` is required, a vault row with `share_id` is refused, and an item whose `id` is not its own `share_id` + `/` + `item_id` is malformed.
  The envelope (`items`, `count`, `total`, optional `page`, `page_size`, `has_more`, `limited`, `skipped`), the mailbox, contact, `totp` and write-result objects
  (`action`, `count`, `dry_run`, `kind`, `ids`, `name`, `type`, `alias`) have the keys the parsers allow.
- **Listing completeness.** `items list` is `matchItems` over `ItemsList` = `itemsFull(withTrashed=false)`: active items only, and an unreadable vault or item is recorded
  (`skip.Record`) and counted in `skipped`, which the envelope omits when zero. With `--limit=0` there is no `page`, `page_size` or `has_more`, and `total` is the number of rows. The rule of
  "Coverage (contract v3)" holds unchanged. `5.8.0` makes a listing "too long to read whole" fail instead of answering short, which fails closed for the server.
- **`--limit`.** `5.8.0` refuses naming more references than `--limit` and prints `"limited": true` for a bulk verb stopped at `--limit`; every shape here names one reference or `--limit=0`.
- **`--vault`.** `5.7.0` makes a name no vault has exit 3 and a name two share exit 4; the server passes the share id, which names one vault.
- **Values.** `--secret-file NAME=FILE`, `-` is stdin, one trailing line feed (and the carriage return before it) is dropped, a blank value is refused, at most one field may read stdin,
  `note`, `username` and `email` set the item's own fields (`5.7.0`), and any name that is not one of `cvv`, `email`, `note`, `number`, `password`, `pin`, `private-key`, `totp-uri`,
  `username` makes a custom hidden field (`internal/cli/pass/items.go`, `secretFields`, `readSecrets`). `items create` and `items update REF` declare it with the same code. `--secret-frames` does not exist.
- **Update by reference.** `items update REF` takes one reference; the server sends `--` and the `SHARE/ITEM` pair, as for every other item verb.
- **Session.** The session directory is selected by the same environment as before (`internal/backend/community/env_*.go`); that a session written by the fork is read by `5.8.1`, and
  the other way round, is a live check in the run sheet.

## Observed checks of the released binary v5.8.1 (2026-12-18, no account)

Binary: the executable of the archive `proton-cli_5.8.1_linux_amd64.tar.gz` of release `v5.8.1`, downloaded into a new empty directory and extracted into another; SHA-256
`84f208e5c978e30bb2c39f1bd4d5a350615cedfd37f16bc466eb66c340c3c3aa` = the lock = `checksums.txt` = `live.CommunityPin`. Run with an empty temporary `HOME`, `PROTON_NO_INPUT=1`,
`PROTON_NO_LOG=1`, `PROTON_NO_UPDATE_CHECK=1` and stdin from `/dev/null` or one synthetic line. Observed, with the binary's own words:

| Command | Observed |
|---|---|
| `go version -m` | `go1.27.5`; `golang.org/x/net v0.65.0`; module `github.com/roman-16/proton-cli v1.11.1-0.20261214182003-a63b31df0bb8`; `-X github.com/roman-16/proton-cli/internal/cli.version=5.8.1`; the Windows executable links `github.com/ProtonMail/winhello` (in place of `github.com/go-ctap/winhello`) and `github.com/minio/selfupdate` |
| `proton version` | `Version: 5.8.1`, `Go: go1.27.5`, `Platform: linux/amd64`, `Revision: a63b31df0bb8` (the version string is what `live.CommunityHost` carries) |
| `pass items create --help`, `pass items update --help` | list `--secret-file stringArray` ("Read a secret field from a file, as NAME=FILE; - is stdin (repeatable)"); `update` also lists `--mailbox stringArray`; neither lists `--secret-frames` |
| `pass items create --type=note --vault=S-1 --name=T --secret-file=note=- --output=json`, `pass items update --secret-file=password=- --output=json -- S-1/L-1` (one synthetic line on stdin) | the shapes parse; no session: exit 2, stdout empty, stderr `Error: You are not signed in.` / `Try:   proton account login` |
| `pass items update --secret-file=password=- --secret-file=username=- --output=json -- S-1/L-1` | exit 1: `--secret-file password=- and --secret-file username=- both read standard input, which can only be read once.` (why one value per call) |
| `pass vaults list`, `pass items list --vault=S-1 --limit=0`, `pass trash list --vault=S-1`, `pass settings mailboxes list --limit=0` (each with `--output=json`) | no session: exit 2, stdout empty, the same two stderr lines (the contract's one error class matches exactly them) |
| `account login --help`, `account logout --help` | usage as read in the review above; `logout --local` removes the session from this machine only |

`govulncheck -mode=binary` was not run for this review; the weekly check (below) runs it against the pinned binary and opens an issue on a finding.
They show nothing about any JSON the binary prints for an account.

## Observed checks of the earlier fork release v5.6.0-ezop.2 (2026-12-17, no account; history)

The rows below describe the fork release that was pinned until `v0.2.1`; they are kept as history and say nothing about `v5.8.1`.

Binary: asset `proton-cli_linux_amd64` of release `v5.6.0-ezop.2`, downloaded from the fork release into a new empty directory;
SHA-256 `178f848cbefde5721798607d7431f22b7460c16884abe31db9536b8f9dc43746` = `checksums.txt` = the record = `live.CommunityPin`. The commands ran
without a session (the rows for `v5.6.0-ezop.1` below were taken with an empty temporary `HOME` and stdin from `/dev/null`). Observed, with the binary's own words:

| Command | Observed |
|---|---|
| `go version -m` | `go1.27.5`; `golang.org/x/net v0.65.0` (the same on all four executables); `-X github.com/roman-16/proton-cli/internal/cli.version=5.6.0-ezop.2` |
| `govulncheck -mode=binary` | No vulnerabilities found |
| `proton version` | `Version: 5.6.0-ezop.2`, `Go: go1.27.5`, `Platform: linux/amd64` (the version string is what `live.CommunityHost` carries) |
| `--help` of `pass vaults list`, `pass items list\|get\|totp\|trash\|create\|update`, `pass trash list\|restore`, `pass aliases list\|create\|enable\|disable`, `pass aliases contacts list\|create`, `pass settings mailboxes list` | print usage, exit 0 |
| `pass items create --help`, `pass items update --help` | list `--secret-frames string` ("Read the password, the note, the username and the email from standard input as length-prefixed frames, byte for byte; - is stdin"), exit 0 |
| `pass items update --help` | lists `--mailbox stringArray` ("Replace where mail to it arrives (alias, repeatable)") |
| `pass aliases create --help` | lists `--mailbox` and `--vault` |
| `pass trash list --help`, `pass items list --help`, `pass items trash --help`, `pass aliases list --help` | list `--vault string` ("Match only this vault, by name or ID") |
| `--help` of `vaults list`, `items list` (default 50), `trash list`, `aliases list`, `aliases contacts list`, `settings mailboxes list` | list `--limit int` |
| `pass vaults list`, `pass items list --vault=S-1 --limit=0`, `pass trash list --vault=S-1`, `pass aliases list`, `pass settings mailboxes list` (each with `--output=json`) | no session: exit 2, stdout empty, stderr `Error: You are not signed in.` / `Try:   proton account login` |

Of the rows above, the release `v5.6.0-ezop.2` was checked (2026-12-17) for `pass --help`, `pass aliases --help`, `mail --help` and the no-session
answer (`Error: You are not signed in. Try: proton account login`, exit 2); the other rows are the checks of `v5.6.0-ezop.1` (2026-11-29),
whose source is the same, and were not repeated.

These show that the flags the adapter binds exist in the release and that a missing session ends non-zero with an empty stdout (the
adapter treats that as `session_unavailable`: the contract's one error class matches exit 2 and exactly these two stderr lines; any other non-zero exit is `upstream_unavailable`, never an answer). They show nothing about any JSON the binary prints for an account.
They are recorded here, not as a test, because a test would need the binary on the machine that runs the suite. The same checks of the
earlier release `v5.1.0-ezop.3` (2026-11-16) gave the same results for the commands that release was checked with.

## Live observations (2026-11-16, dedicated development account, release v5.1.0-ezop.3)

This is the run that the acceptance round of v5.6.0-ezop.1 replays (see "Live observations of v5.6.0-ezop.1" below). Everything in this section describes the earlier release `v5.1.0-ezop.3` and is kept as history.

Evidence class: observed against the dedicated Proton development account, through the product, with the released binary. Not a source
reading, not an offline test. Account address, vault/share/item ids, session files and raw CLI output are deliberately not recorded here.

**Invocation.** The real entry (`build_core(config_path, backend)` of the Python server) with the backend value
`community-proton-cli-v5.1.0-ezop.3` (the call the Python server made then), the downloaded release asset (SHA-256 `5d1ed646...7366` = the pin of that release; the pin
check ran on every call and passed), its own configuration file, and a task-private `HOME`/`XDG_CONFIG_HOME` (mode 0700) as the session
directory. Run outside the offline guards (the live call needs the network). Nothing was installed or activated anywhere. At the end the
session was logged out and its directory removed; the fixtures below were left in the account.

**Backend-only (not through the product).** Everything in this paragraph used the released binary directly:
- Sign-in with `account login` (password on stdin). A first sign-in of the account stopped at Proton's **human verification (CAPTCHA)**; no
  agent can complete it, so a human solved it once and the login was repeated with the resulting token (`login: ok`). Expect this on any
  fresh session of a fresh account; it is not a product defect. No two-factor code, second password or Pass extra password was asked.
- Existing state before any write: **0 vaults, 0 items** (the sign-in created no default vault).
- Preparation: two vaults, `SYNTH-QUAL-A` and `SYNTH-QUAL-B`; in A the fixtures `Seed Login` (username, email, one URL, a login note,
  one custom field, a password) and `Seed Note`; in B `Other Vault Login`. All values synthetic. No vault was deleted.
- Readbacks (`items get`, `items list --limit=0`, `trash list --vault`) used as the independent check of each product effect.

**Through the product** (vault A permissions: search, titles, read `login.password` and `note.body`, create, update, trash; vault B: search,
titles, read `login.password` only):

| Step | Observed |
|---|---|
| `title_contains` (`seed log`, `seed`, a differently cased word) | `found`, the expected titles only, `coverage.complete` true, states `[active]`, `limit_reached` false |
| selected login-password read, selected note read | `ok`; the returned value equals the seeded value (compared in the harness, not printed) |
| create login (username, email, password), create note | `change: made`; found again by `title_exact`; password/note read back equal; backend `items get` shows the title, username, email and password |
| update login password only | `change: made`; backend readback: password changed, title, username, email, URL, login note and the custom field unchanged; revision 1 to 2 |
| update login username and email | `change: made`; password and title unchanged by readback |
| update note body | `change: made`; product read returns the new body |
| trash one login | `change: made`; backend state active to trashed; `title_exact` then `not_found` with `coverage.complete` true; absent from `enumerate`; the vault's trash listing shows exactly it |
| vault-scoped trash listing | `ok`, `complete` true, items `[id, type, title]`; an empty trash is `complete` true with no rows (count 0, total 0) |
| selected restore | `change: made`; backend state trashed to active; `title_exact` finds it again; trash listing empty; the earlier updated password still read back |

**Completeness and `skipped`, as the binary answered.** Every `items list --limit=0` and `trash list --vault` answer carried exactly the
keys `count`, `items` and `total`, with `total` equal to the number of rows (0, 1, 3 or 4 rows); none carried `skipped`, `has_more` or
`limited`. So the contract-v3 rule (an answer without those marks and with a consistent total is complete, an empty one included) was
confirmed for the zero-skipped case, and the trashed item was absent from the default item listing, as the source reading said. A non-zero
`skipped`, `has_more` or `limited` was **never observed** (the account had no unreadable vault and the listings were tiny).

**Refusals (acceptance criterion: no value returned).** Receipts carried no `value` key and no secret text.
- Another vault's item named under a configured vault (`a` with B's item id, `a` with `share/item` of B, `b` with A's item id): all three
  answered `unavailable` / `upstream_unavailable`. Process trace: `vaults list` exited 0, then `items get` of that share/item exited 3
  (the CLI itself does not find the item under that share), so the refusal came from the backend and no secret was fetched.
- Type denial (`read_note` on a login, `read_login` on a note): `unavailable` / `upstream_unavailable`; here `items get` exited 0 (the item
  JSON reached the server process), and the adapter refused on the type mismatch before returning anything. Nothing reached the receipt.
- The receipt cannot tell these refusals from an unavailable backend (`contained` is always False for the real runner, see Limits); that is
  the documented behaviour, not a regression, and it was not changed.
- Per-vault settings, unchanged: `read_note` in B (note.body not enabled), `read_login` of `login.username` in A (not in its read list),
  `create`, `update`, `trash` and `trash.list` in B (settings off) were all `denied` / `scope_denied`, writes with `change: none`; B's items
  and password were unchanged by backend readback.
- The secret-bearing values of every create and update travelled only on stdin frames (the adapter has no other shape); the title was the
  only value in argv.

**Not exercised, or not established by this run.**
- A failed or uncertain write did not occur, so the report-and-reconcile path was not exercised live.
- A non-zero `skipped`, `has_more`, `limited` or `total` mismatch, a vault above the 100-match or 10 000-record limits, non-ASCII ids or
  titles, session renewal or expiry, update of a trashed item (deliberately not probed), a paid-plan
  account, and `PROTON_NO_LOG` being honoured by the built binary (the run did not inspect the CLI's diagnostic files).
- One account, one session, one day. This is a check of the adopted journey on synthetic data, not production readiness or
  activation.

## Live observations of v5.6.0-ezop.1 (dedicated development account)

Evidence class: observed against the dedicated Proton test account, through the product, with the released binary of `v5.6.0-ezop.1`
(SHA-256 `def97a29...3a29` = the pin; the asset `proton-cli_linux_amd64` was downloaded from the release and its SHA-256 compared with the pin before the
round). Server: `main` at `55a0508`. Date: 2026-11-29. Not a source reading, not an offline test. Account address, vault/share/item ids, alias addresses,
session files and raw CLI output are deliberately not recorded here.

**Setup.** A copy of the test session directory was taken before any 5.6.0 use, so the session was written by 5.1.0 and first used by 5.6.0. The
test account held 1 alias and 1 mailbox before C1 (counted with the 5.1.0 binary). The test configuration was rewritten by `build_config` with the new
executable and the same vaults.

| Step | Observed |
|---|---|
| 0. Session written by 5.1.0, first use by 5.6.0, no new login | `search` of the acceptance vault: `found` / `none`, 6 items, `coverage.complete` true. No sign-in, no session error. |
| 1. Replay of the section above | The through-the-product rows are covered by A2-A4 and B1-B2 below (title search, selected reads with the value compared in the harness, create and update keeping the other fields, trash, the vault's trash listing, restore, refusals for another vault, type and scope). Listings were complete, with no `skipped`, `has_more` or `limited`. |
| 2. T2 | One non-interactive client run in a working directory with the test server. **Deviation:** `login` was `allow` in that run's settings (no prompt), because the backend is what changed. The model called `login` with the origin by itself (`ok` / `none`, username and password filled); `state`: one accepted login, variant `plain`. No other tool wrote into the page. |
| 2. A7 | `acceptance parallel`: `passed` true; round 1 and round 2 all `ok` / `none`; `site_authenticated_all` true; a background loop of server `search` calls on the same backend session: all `found` / `none`. Two earlier attempts failed on stale tabs left in the test browser profile (`AmbiguousTab`, then `no_fields` on a tab already on `/plain/home`), not on the backend; the rerun used fresh tabs. |
| 3. A2 | As specified: list `found`, 6 items, keys `id,type,vault`; title search one match with `title`; titles off: `denied` / `scope_denied`; limit 1: `incomplete` / `resource_limit` with `matches_over_limit`; absent title: `not_found`, complete. |
| 3. A3 part 1 | Stdin and env: `ok`, exit 0, `hash: match`, `echo: [masked]`, `masked_count` 2; a note instead: exit 1, `hash: no match`. `ps` samples saw the child process and no value. Scans clean. |
| 3. A4 | Share id and another vault: `denied` / `scope_denied`; another item under this vault: `unavailable` / `upstream_unavailable` (as with 5.1.0-ezop.3); nothing ran. Scans clean. |
| 4. B1, B2 | B1 `passed` (all 21 steps, control reads by a second process); B2 `passed` (seven refusals, listing unchanged); cleanup `passed`. Scan clean. |
| 5. C1 | `passed`, all 11 steps: one verified default mailbox; an alias created with a 10-character random prefix on `passinbox.com`, forwarding to the default mailbox; listed once, disabled, enabled, mailbox already default (`change: none`); the listing of a second process equal; audit log 10 lines = 10 calls, with no address, title or mailbox in it. The alias stays **enabled** for C4. |
| 5. C2 | `passed`: eight tools refused in the other vault (`denied` / `scope_denied`); a mailbox not in the list refused before the write (`denied` / `invalid_request`); the alias list unchanged. |
| 6. Rollback try | The previous server (`7935784`) with the old binary (configuration of 5.1.0-ezop.3) on the session written by 5.6.0: `search` `found` / `none`, 7 items (6 + the C1 alias), complete. |

Value scans over the session transcripts, the audit log and the result files: 0 hits throughout.

**Not done.**
- The backend-only readbacks with the CLI directly (the environment that ran the round cannot run the backend; the operator's optional control reads were skipped).
- The operator's CLI counts for C1 and C2 part 2; the server's own listings already show +1 alias after the create and no change in C2.
- C4 (mail through the C1 alias) and C5 (contact), stage-4 items, are still open, as are the configuration change that allows the alias tools, the `base_url` check, the host install, the manual `backend-watch` run and the move of `main` to v5.6.0 (part B).

**Note.** The vault used as "another vault" now lists one item of type `alias` (6 items; 5 at stage 2). It is outside this round's writes (C2 refused every
write there); probably an earlier test alias, and it is the 1 alias the account held before C1.

## Live observations of v5.6.0-ezop.2 (dedicated development account)

Evidence class: observed against the dedicated Proton test account, through the product, with the released binary of `v5.6.0-ezop.2`
(SHA-256 `178f848c...3c46743` = the pin; installed by `backendfetch`). Server: `main` at `f0076370abb8`, built with go1.27.5. Date: 2026-12-17.
One round, pass. For the rollback, the previous server (`fc38cae`) with `backendfetch` and the `v5.6.0-ezop.1` pin (`def97a29...`). Tooling: `acceptance/` of `f007637`.
Every `call` and `manage` step was given the test browser's own debugging endpoint, never the default one. Only codes and counts are recorded: no account
address, vault/share/item id, value or raw CLI output. Every step, including the sign-ins, was run by the maintainer's side with the password supplied
to the backend by a secret-handling tool; the maintainer only solved the two CAPTCHAs Proton asked for.

| Step | Observed |
|---|---|
| 0. Build and fetch | New binary `178f848c...`, old `def97a29...`: pass. |
| S1. Session written by `v5.6.0-ezop.1`, first use by ezop.2, no sign-in | `search`: `found` / `none`, 12 items, complete; visibility contract `community-proton-cli-v5.6.0-ezop.2-v3`. |
| A2 | List `found`, 12 items; title search one match with `title`; other vault 9 `found`; titles off `denied` / `scope_denied`; limit 1 `incomplete` / `resource_limit` (`matches_over_limit`); absent title `not_found`, complete. Scan 0. |
| A3 part 1 | Stdin and env: `ok`, exit 0, `hash: match`, `echo: [masked]`, `masked_count` 2; a note instead: exit 1, `hash: no match`. `ps` samples saw the child process and no value. Scans 0; audit 3 lines. |
| A3 TOTP part 1 | Stdin and env: `otp: match` and `[masked]`; item without TOTP `no_totp`; other scope `scope_denied`; 10 of 10 edge runs (started at least 26 s into the period): `ok`, `otp: match`, no `otp_expiring`. Scans 0. |
| A4 | Share id and another vault: `denied` / `scope_denied`; another item: `unavailable` / `upstream_unavailable`; nothing ran. Scans 0. |
| B1 part 1 | Exit 0, `passed` true, 21 of 21 steps; audit as specified, all in the acceptance vault. |
| B2 part 1 | Exit 0, `passed` true, seven `denied` / `scope_denied`, `same_as_before` true. |
| O1 = B1 part 2 (control read, backend run directly, ezop.2) | Login: type, state, title, username, password all `match`; note: all `match`; both exit 0. |
| O2 = B2 part 2 | Other-vault login: every line `match`, exit 0. The vault now holds 6 logins; the other five are other items and were not expected to match. |
| R. Rollback | Previous server with ezop.1 on the session that ezop.2 had used: `found` / `none`, 14 items (12 + B1's two active items), complete. |
| B1 parts 3-4 | Cleanup exit 0, `passed` true (login and note trashed, searches `not_found`). |
| O3. Pin-move checkpoint (new private directory) | `account login` with flags and the password on stdin first stopped at human verification; after the maintainer solved it, `--verified` gave exit 0. `pass vaults list --output=json`: exit 0, with every key the parser requires (`count`, `total`, `vaults[]` with `address_id`, `hidden`, `members`, `name`, `owner`, `share_id`, `shared`, `vault_id`). `account logout` exit 0; the vault list again exit 2, `You are not signed in`. |
| O4. Server `login` / `logout` (new private directory) | Prompts `Email`, `Password` as before; Proton asked for a CAPTCHA (solved by the maintainer, Enter sent after it). `login` exit 0, both vaults listed, directory mode 0700, `sessions/default.json` written. `status` `ok`; `search` `found`, 12 items. `logout` exit 0; `status` `ok`; `sessions/default.json` gone. |
| Session list | `account sessions list` on the main test session: no session created at the O3 or O4 times is listed. |

Value scans over the session transcripts, the audit log and the result files: 0 hits from this round (the only hit anywhere is the synthetic seed in one older transcript line of 2026-12-02).

**Deviations from the run sheet.**
- The test session was used in place, not copied (the `v5.6.0-ezop.1` round worked on a copy); the rollback ran on that same directory.
- O3 used flags, so it showed no prompts; the prompt check was done in the server's `login` (O4: `Email`, `Password`, then the human-verification page), not in the backend's `account login`.
- The account's session list was read with the backend's `account sessions list`, not in the web settings.
- O1 and O2 (backend run directly) were run by the same side as the rest; the wording of `ACCEPTANCE.md` that the assistant does not run the backend's program on the hosts is outdated and is left for a later docs change.

**One mismatch, not caused by the pin.** After `logout`, `search` returns `unavailable` / `upstream_unavailable`, while `docs/ACCEPTANCE.md` (L3) and
`docs/linux.md` say `session_unavailable`. `v5.6.0-ezop.1` on the same signed-out directory gives the same `upstream_unavailable`, and both backends print
`You are not signed in` with exit 2. The behaviour is identical across the pins, so the pin move changes nothing here. The server's classification and
those two docs are not changed in this release.

**Left on the test account:** B1's login and note, in the trash. The account already held one session created earlier the same day, before this round.

## The weekly check

The workflow `.github/workflows/backend-watch.yml` runs every Monday and on request (`workflow_dispatch`); it has no pull request or push
trigger. It reads the pinned repository, release and the SHA-256 of the Linux binary from `backend.lock.json`, downloads the asset `proton-cli_linux_amd64` of that release with the default `GITHUB_TOKEN` and stops, scanning
nothing, when its SHA-256 is not the pin. It then runs `govulncheck -mode=binary` on the verified binary and compares the pinned tag (above `v5.10.1`) with the latest release of the pinned repository; "newer" means a higher version. The decision code is
`tools/backendwatch`, tested by its own Go tests.

It reports through one issue of this repository with the fixed title "Pinned backend: newer release or known vulnerability" (no label). When
there is a finding (a GO- ID, with its CVE aliases where govulncheck gives them), a newer upstream release, or both, it opens the issue or
updates the open one with the pinned release, the latest release with a link to its notes, and the findings. When both
checks are clean it creates nothing and closes an open issue with a comment linking the run; a later finding opens a new issue. A failure of
the check itself (download, hash, API, govulncheck) fails the run and leaves the issue as it is.

When the issue opens: read the release notes and the findings with the operator, then file the pin move as a separate request and follow
"Upgrading the binary". The workflow never changes `live.CommunityPin`, `backend.lock.json` or any file here, never opens a pull request and has only
`contents: read` and `issues: write`.

## Upgrading the binary

A new binary is never accepted by an operator-supplied hash. A new release needs a reviewed pull request here that: puts the repository, tag, version and the
archive and executable hashes of the four platforms in `backend.lock.json`, taken from the release's `checksums.txt` and the downloaded archives (each in its own new, empty directory;
upstream's `checksums.txt.sig` is not checked, the lock is the protection); replaces `live.CommunityPin`, the backend value, the host
identity and the contract id; and **reviews the contract** (listing completeness, flags, JSON shapes, the `--secret-file` rules, sign-in) against that release in a section like
"Contract review of v5.10.1" above, with the account-free checks of its binary, and updates these documents. Until that merges, the server refuses any other file.

## Offline and live boundary

Established offline: the fake-CLI tests (the adapter's argv, the value on stdin, one value per call and the partial results, parsers, completeness rule, permissions, no retries), the process
tests against a synthetic stand-in, and the account-free checks of the released binary above. Established live on 2026-11-16 (section "Live
observations"): that the binary prints the JSON the parsers expect for vault and item listings, `items get`, trash listing and the write
results; real create, update, trash, restore; vault-scoped trash listing; a trashed item absent from the default listing while the listing
stays complete; refusal of a selected read that names another vault's item and of a type mismatch; per-vault permission refusals. Still open:
what the section lists under "Not exercised, or not established". CI stays synthetic and offline; a live run is a separate local invocation
on a dedicated test account.

## Tests

`internal/backend/community` (the adapter and its parsers, over the fake CLI in `internal/backend/community/fakecli`), `internal/core` and
`internal/mcp` (the core and the tools over the same fake), `internal/boundary` (the real runner and real pipes, on Linux) and
the value vectors of `internal/backend/community` (a value ending in `\r\n`, in `\n`, 1 MiB - 1 byte, UTF-8, and the refused ones: only white space, a lone trailing `\r`; for each, no value in argv and stdin exactly the value and one line feed). The commands are in [development.md](development.md).
