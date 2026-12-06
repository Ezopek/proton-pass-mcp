# Mutation testing of the decision code

A mutation run changes the code one small step at a time (a `==` becomes `!=`, a constant changes, a check disappears) and runs the tests
again. A *killed* mutant was noticed by a test; a *survivor* was not, so either a test is missing or the change makes no difference.

The run is **advisory**. It never fails a pull request, it is not the `gate` job and no branch rule waits for it. Its only job is to show
where an assertion is too weak in the code that decides what a login may be filled into.

## Scope

Only the decision code where a wrong result releases a secret or changes the wrong thing: the browser login (a secret typed into the wrong place), the permission lookup
that every read, search, fill, create, update and trash goes through (a value or a title returned, or an item written or trashed, for a vault that did not allow it), the entry title that a read must name (a value returned for another entry than the one the person approved), the masking of `run_with_secret`
(a value left in the output of a command) the argv of the trash verbs (one item trashed or restored, never a whole vault) and the decisions of the eight alias tools (an alias in the wrong mailbox, a second alias made by a retry, the wrong item switched off, a contact's reverse address taken from the wrong row, a mailbox change that is not the one asked for):

| module | functions |
|---|---|
| `protonpass_tools/core.py` | `url_origin`, `_origins`, `Core._fill`, `Core._fill_item` (the choice of the login by the page's origin and the checks that it is still the one listed); `Core._allows` (the permission lookup per vault and operation, including the `read` selector check `request.field in vault.read`, the separate `create`, `update` and `trash` flags and the `trash` plus `titles` rule of the trash listing), `Core._check_scope` (it refuses before the backend is asked for anything) and `Core._precheck` (the same lookup again before each backend step); `_parse_read`, `_parse_read_note`, `_read_title` (the shape of the entry title that `read_login` and `read_note` require), `Core._read`, `Core._check_title` and `Core._require_title` (the titles permission, the exact comparison and the duplicate check, all before the value is read), and `Core.call` / `Core._run` (the keyword `title_check`, which only `run_with_secret` and the selected read switch off, and the choice of the parser it makes) |
| `protonpass_tools/core.py` (alias tools, part `core-alias`) | `_parse_alias_create` (the arguments of `create_alias`: the prefix pattern `[a-z0-9._-]{1,40}` checked before any backend call, the mailbox and the title), `_parse_alias_address` (the arguments of `create_alias_contact` and `set_alias_mailbox`: the contact's address as one token with an `@` inside, the mailbox), `new_prefix` (10 characters of `a-z0-9`, each drawn with `secrets`), `Core._choose_mailbox` (the exact, verified, default-when-none mailbox and the `mailbox_not_unique` refusal), `Core._created_as_asked` (the control read after a create), `Core._require_alias` (an active alias with a status, before a toggle), `Core._alias_row_fits` (a row of the alias listing), `Core._alias`, `_alias_request`, `_alias_read`, `_alias_create`, `_alias_toggle`, `_alias_list`, `_alias_contact_create`, `_alias_contact_list`, `_alias_set_mailbox` (the order of the steps, no retry, `change: none` for an alias already in the state asked for, the uncertain write after any later mismatch, a contact believed only when the listing after the write shows exactly one row with the id the create printed and the address asked for, one mailbox exactly and the read after the write that must show it) and `Core._dispatch_write` (the one write-capable call, shared with the other writes); the alias branch of `Core._allows` is in the permission lookup above |
| `protonpass_tools/community_cli.py` | `argv_allowed` (the only shapes the adapter can start; for `items trash` and `trash restore` exactly one `SHARE/ITEM` reference after `--`, no vault filter, `--all`, `--yes` or limit, and no permanent-delete verb; and the alias shapes `settings mailboxes list`, `aliases create`, `aliases enable\|disable`, `aliases contacts list\|create` and `items update --mailbox=`, values only as `--option=value`), with its helpers `_option`, `_is_ref`, `_is_pair` and `_built`, and `build_trash_argv`, `build_restore_argv` (the builders of the two argvs; a vault filter and a bare item id are not expressible) |
| `protonpass_tools/community_cli.py` (alias steps, part `community_alias`) | `_is_prefix`, `_is_mailbox`, `_is_contact_email`, `_alias_create_shape` (the prefix, the mailbox and the five tokens of `aliases create`), `_alias_contacts_shape` (the two contact shapes), `build_mailboxes_argv`, `build_alias_create_argv`, `build_alias_toggle_argv`, `build_contacts_argv`, `build_contact_create_argv`, `build_mailbox_set_argv`, `parse_mailboxes`, `parse_alias_item`, `parse_alias_created`, `parse_contacts`, `parse_contact_created` and `parse_mutation` (the strict readers: a partial mailbox or contact list, the address that must start with the prefix, the item's alias facts, the result objects of a write, the contact id the create printed), `_row` (the alias address and status of a listing row), `CommunityAdapter._plan_alias` (a step only for the operation it belongs to and only when the contract binds it) |
| `protonpass_tools/cdp.py` | `_open` (the choice of the one tab with the origin: `ambiguous_tab` and "no tab") |
| `protonpass_tools/browser_fill.py` | `_result`, `_parse`, `_gate`, `_inspect` (including `origin_changed` for a form whose `action` is on another origin), `_write`, `_clean`, `fill_login`, `_fill_login`, `_fill_page` (the mapping to result codes) |
| `protonpass_tools/secret_run.py` | `parse_request` with `_plain`, `_timeout` and `_size_ok` (the arguments of `run_with_secret`: a non-empty argv, the variable name, the directory and the time limit, all checked before any secret is read), `Capture` (`__init__`, `feed`, `finish`, `_keep`, `text`: every exact occurrence of the value becomes `[masked]` first and the output is cut to the limit after that, across the reads of the pipe), `conclude` (how the command ended -> `ok`, `spawn_failed` or `unknown` / `timeout`), `run_with_secret` and `_read_operation` (the order: arguments, then the core's read with its `read` selector check, then the command) |

Not in scope: the MCP transport and the tool table (`server.py`; the tests of `search`, `read_login`, `read_note`, `run_with_secret` and the management tools in `tests/test_server_tools.py`, `tests/test_run_with_secret.py` and `tests/test_server_management.py` are in the run as tests, not as mutated code), the rest of `community_cli.py` (the parsers and the other builders), the rest of the CDP client, the page scripts (they are strings, not Python), the process
runner and the process boundary of `run_with_secret` (`protonpass_tools/child.py`: process groups, pipes and time limits give mostly mutants that end by timeout; `process_tests/test_run_with_secret.py` checks them on real processes), the other backend adapters. The list is `SCOPE` in `scripts/test_mutation.py`; a later stage adds the functions it writes or changes.

## Run it

```
/usr/bin/python3 -B -I scripts/test_mutation.py
```

The first run makes a virtualenv `.venv-mutation` and installs the tool from `scripts/mutation-requirements.txt`
(`pip install --require-hashes`: a pinned version and the hashes of every file; this is the only step that needs the network). It needs
`python3-venv` and `bubblewrap` (the CI workflow installs both on the GitHub-hosted runner). Then it copies the sources and tests into a scratch directory, runs the tool there in a sandbox without
network and prints, per module, the mutants killed, timed out, survived and uncovered, and the name of every survivor. The whole scope is
about 2300 mutants. In one process on a two-core runner it did not finish inside 50 minutes, so the CI run is split. `SCOPE` is divided into parts
(`--part NAME`; `--list-parts` prints them): one part for each of `browser_fill`, `cdp`, `community_cli`, `community_alias` and `secret_run`, and four for
`core.py` (`core-checks`, `core-fill`, `core-run`, `core-alias`), each of 130 to 450 mutants. The workflow lists the parts with `--list-parts` and runs one job per
part (a matrix; a part added to `SCOPE` is run without a change to the workflow). The jobs run in parallel on GitHub-hosted runners. A job has a
limit of 60 minutes, with `--timeout 3300` for the tool inside it. Every job writes the table of its own part to its job summary, so the summary of
the workflow run has a row for every module of `SCOPE`; `core.py` has three rows, one for each of its parts. Without `--part` the command runs the whole
scope in one process (`--timeout SECONDS`, default 3000, ends a run that hangs; raise it for the whole scope). `--max-children N` sets the number
of parallel test processes (default: the processor count, at most 4), `--keep DIR` keeps the
scratch directory so that `mutmut show NAME` (run there with `/venv/bin/mutmut`, or `.venv-mutation/bin/mutmut` from outside the sandbox) shows the change
behind a survivor. The same command runs in CI (`.github/workflows/mutation.yml`, on every pull request).

The tool is a development tool only: nothing of it is imported by the product, which stays standard-library only. To raise the pinned
version, follow the header of `scripts/mutation-requirements.txt`.

## The Go port

The Go server has the same advisory run with [gremlins](https://github.com/go-gremlins/gremlins) (`.github/workflows/mutation-go.yml`, pinned
version, one job per package, never red on survivors). Its scope is the Go counterpart of the table above: `internal/core` (permissions,
titles, aliases, the choice of the login), `internal/fill` (the browser fill), `internal/cdp`, `internal/backend/community` (argv and parsers)
and `internal/secretrun` (masking and the argument checks). To run one package locally:

```
go install github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0
gremlins unleash ./internal/secretrun
```

Survivors are classified as below (B, C, D, E). The Python run stays until the Python server is removed; the Go workflow replaces it then.

## Why this does not weaken the offline test guards

The tests import the package `tests`, which installs the audit hook of `tests/support/guards.py` (it refuses sockets, processes including
`os.fork`, and the real home directory). The usual way to run mutants forks the *test process* once per mutant, which that hook forbids.
The run therefore uses `mutmut` in `forkserver` mode with `forkserver_warmup=none` (`setup.cfg`):

- the tool's own processes (the controller and the fork server) never import `tests`, so they run without the hook and do the forking;
- every process that runs test code is a fresh child that imports `tests` itself, so the hook is installed in it before the first test;
- `tests/conftest.py` makes that a checked fact: every test first asserts that its process has the hook, and a process without it fails all
  its tests. (A test run by `unittest`, as in the gate, never reads that file.)

`tests/support/guards.py` is unchanged: no switch turns the hook off and it does not allow `os.fork`. The run also happens inside the same
kind of `bwrap` sandbox as `scripts/test_offline.py` (no network, read-only system, empty synthetic home), so the operating system enforces
what the hook only observes. The tool needs no network during the run.

`tests/test_static_imports.py` is left out of the run (`--ignore` in `setup.cfg`): it checks the import boundaries of the sources, which a
mutant copy of the sources does not break meaningfully. `tests/test_backend_watch.py` is left out the same way: it tests `scripts/` and a workflow file, which
the copy does not hold and the run does not mutate. Both still run in the gate.

## Classifying survivors

Each survivor is one of:

- **B**: a different result for an input that can occur. It gets a test in the same pull request.
- **C**: diagnostic only (the text of an error that is dropped on purpose).
- **D**: equivalent: no input makes the mutant behave differently from the original.
- **E**: an artefact of the tool.

A pull request that changes the decision code says, for the survivors it leaves, which class they are and why in one line. A D in the code
that masks values or checks permissions needs a short reason why no input exists.

## If the tool stops working

If a new version of the tool no longer runs with the hook in place, do not weaken the hook. Pin the previous version, or replace the tool
by `cosmic-ray` running `/usr/bin/python3 -B -I -m unittest <modules>` as a separate process per mutant (the hook is installed by the
tests themselves there). Tried first for this repository: `mutmut` 3.8.1 in `forkserver` mode, which works as described above.
