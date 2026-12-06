# Port parity map (Python to Go)

The server is being ported from Python to Go (module `github.com/Ezopek/proton-pass-mcp`, `cmd/proton-pass-mcp`
and `internal/`). Until the Python server is removed, both live in this repository. This file is the test map of
the port: every test method of `tests/` and `process_tests/` has a Go counterpart named here, or an entry that
says why it has none. It is kept up to date by every pull request of the port and is deleted with the Python server.

Parity is checked three ways:

- **Translated tests.** The Go test is written from the Python one and asserts the same behaviour.
- **Shared vectors.** A vector file read by both suites, while Python exists.
- **Differential harness.** `scripts/differential.py` sends the same requests (corpus:
  `testdata/differential/corpus.json`) to `server.py` and to the Go binary and compares every reply and every
  audit line. It runs in the `go` job of the `gate` workflow on Linux. Every difference is a port bug, except an
  approved known difference: a case of the corpus that has a `known_difference` reason and is limited to malformed input. A listed case that
  turns out identical fails the run, so the list stays true.

## Stage G1: skeleton, transport, 21 tool definitions, configuration, audit log

### Translated in this stage

| Python | Go |
|---|---|
| `tests/test_config.py::InvalidConfigs.test_H1_file_missing` | `internal/config` `TestH1FileMissing` |
| `...test_H1_path_is_a_directory` | `TestH1PathIsADirectory` |
| `...test_H1_malformed_json_variants` | `TestH1MalformedJSONVariants` |
| `...test_H1_duplicate_keys_at_every_level` | `TestH1DuplicateKeysAtEveryLevel` |
| `...test_H1_schema_and_unknown_keys` | `TestH1SchemaAndUnknownKeys` |
| `...test_H1_unknown_or_future_selectors` | `TestH1UnknownOrFutureSelectors` |
| `...test_H1_session_defects` | `TestH1SessionDefects` |
| `...test_H1_vault_map_defects` | `TestH1VaultMapDefects` |
| `...test_H1_boundary_values_that_are_valid` | `TestH1BoundaryValuesThatAreValid` |
| `...test_H1_defaults_for_omitted_search_titles_read` | `TestH1DefaultsForOmittedSearchTitlesRead` |
| `...test_H1_write_flags_default_off_and_must_be_booleans` | `TestH1WriteFlagsDefaultOffAndMustBeBooleans`, `TestH1FillFlagsAreRead` |
| `...test_H1_oversize_file` | `TestH1OversizeFile` |
| `...test_H1_load_config_raises_only_config_error_for_every_defect` | every `TestH1*` asserts the one error type `*config.Error` |
| `...test_H1_a_fifo_or_other_non_regular_file_is_refused_without_blocking` | `TestH1AFifoIsRefusedWithoutBlocking` (not on Windows: no FIFOs) |
| `...test_H1_unusable_locators_on_a_direct_core` | `TestH1UnusableLocators` (the part that is the loader's; the core's part is G3) |
| `...test_H1_no_last_good_fallback_and_no_port_use` | `TestH1NoLastGoodFallback` (the port part is G3) |
| `...Immutability.test_snapshots_are_independent_per_load` | `TestSnapshotsAreIndependentPerLoadAndKeepFileOrder` |
| `...Immutability.test_load_config_rejects_what_core_rejects` | `TestH1SchemaAndUnknownKeys` (the empty object lacks every required key) |
| `tests/test_server.py::Protocol.test_initialize_list_and_call_over_the_scripted_client` | `internal/mcp` `TestInitializeListAndCall`; harness cases `initialize ...`, `tools/list` |
| `...test_unknown_client_version_gets_the_newest_supported_one` | `TestUnknownClientVersionGetsTheNewestSupportedOne`; harness `initialize 1999-01-01` |
| `...test_json_rpc_errors` | `TestJSONRPCErrors`, `TestIdMustBeAStringOrAnInteger`; harness `malformed: ...` |
| `...test_a_notification_is_never_executed` | `TestANotificationIsNeverExecuted`; harness |
| `...test_an_oversized_message_is_refused_and_the_next_one_is_served` | `TestAnOversizedMessageIsRefusedAndTheNextOneIsServed`; harness |
| `...test_only_json_rpc_reaches_stdout_and_it_is_ascii` | `TestOnlyJSONRPCReachesStdoutAndItIsASCII` (every `exchange` also fails on a non-ASCII byte) |
| `...AuditLog.test_one_line_per_tool_call_and_none_for_other_methods` | `TestAuditOneLinePerToolCallAndNoneForOtherMethods`; harness compares the audit lines |
| `...AuditLog.test_fail_closed_calls_are_logged_too` | `TestEveryToolAnswersWithAFixedDisabledReceiptUntilTheCoreIsPorted` |
| `...AuditLog.test_the_log_is_private_and_appended_to` | `internal/audit` `TestOneLinePerAppendAndTheLogIsAppendedTo`, `TestTheLogIsPrivate` (not on Windows; its access control list is G11) |
| `...AuditLog.test_a_call_whose_line_cannot_be_written_fails_closed` | `TestACallWhoseAuditLineCannotBeWrittenFailsClosed`, `TestAppendFailsWhenTheParentIsAFile` |
| `...AuditLog.test_the_log_is_not_followed_through_a_symlink` | `TestTheLogIsNotFollowedThroughASymlink` |
| `...DefaultPaths.test_default_configuration_and_log_paths` | `cmd/proton-pass-mcp` `TestDefaultLogPath` (the configuration path is read from G3) |
| `...DefaultPaths.test_options_override_the_defaults` | `TestOptionsOverrideTheDefaults` |
| `tests/test_cdp_active_port.py` `--min-otp-validity` cases | `TestMinOTPValidity` (the rest of that file is G6) |
| new: strict JSON (duplicate keys, NaN, Infinity, ...) | `internal/strictjson` tests; `TestMessagesWithDuplicateKeysNaNOrInfinityAreRejectedAndNothingRuns` |

### Left for a later stage, from the same files

| Python | Stage and reason |
|---|---|
| `test_config.py::InvalidConfigs.test_H1_permissions_added_and_removed_between_calls_are_honored`, `Eligibility.*` (H2) | G3: they test the core's scope, not the file reader |
| `test_config.py::Immutability.test_contract_*`, `test_core_copies_the_contract_sequence`, `test_host_identity_and_platform_pin_are_immutable_values`, `test_status_receipt_is_a_fresh_plain_structure_each_time` | G2/G3, with the contract and the core |
| `test_config.py::Immutability.test_snapshot_is_deeply_immutable` | not translated: it tests Python's frozen dataclasses and read-only proxies; a Go snapshot is a value, and `TestSnapshotsAreIndependentPerLoadAndKeepFileOrder` covers independence |
| `test_config.py::InvalidConfigs.test_H1_locator_is_fixed_for_the_life_of_the_core` | G3 (the core) |
| `test_server.py::Status.*`, `FailClosed.*`, `ConfigIsReadOnly.test_calls_leave_the_configuration_untouched`, `test_a_read_only_configuration_works` | G3 (`status` and the core) |
| `test_server.py::AuditLog.test_no_value_reaches_the_log` | G3 (the placeholder handlers read no configuration yet) |
| `test_server.py::ConfigIsReadOnly.test_the_server_has_no_builtin_open_and_one_write_open`, `Imports.*` | not translated: AST checks of Python imports and `open`. The Go counterparts are the module's dependency list (reviewed in each pull request, `go.mod`) and `internal/audit` being the only writer (G7 may add a check) |

## The 21 tool definitions

`internal/mcp/tools.json` is the `tools/list` array of `server.py` (names, descriptions, input schemas, annotations),
dumped once. The harness compares what the Go server answers with what the Python server answers. Until the Python
server is removed the two must agree; afterwards this file is the source.
Until the core is ported (G3 and later) every tool call answers `unavailable` / `capability_disabled`
and is audited, as the Python server does with a missing configuration.

## Other test files, by stage

Each later pull request moves its files from this list to a table like the one above.

| Stage | Python test files |
|---|---|
| G2 (backend boundary, Linux) | `process_tests/test_runner.py`, `test_runner_spawn.py`, `test_community.py`, `test_qualification.py`, `test_live.py`; `tests/test_community.py`, `test_adapter.py`, `test_private_transport.py`, `test_live.py`, `test_backend_watch.py`, `test_build_core.py` |
| G3 (core) | `tests/test_read.py`, `test_read_title.py`, `test_selected_read.py`, `test_note.py`, `test_discovery.py`, `test_discovery_faults.py`, `test_limit_reason.py`, `test_search_trash.py`, `test_trash_list_restore.py`, `test_write.py`, `test_core_checks.py`, `test_server_tools.py`, `test_server_management.py`, `test_journey.py`, `test_guards.py`, `test_review_followup.py`; `process_tests/test_server_management.py`, `test_server_process.py` |
| G4 (aliases) | `tests/test_alias.py`, `test_alias_contacts.py` |
| G5 (`run_with_secret`) | `tests/test_run_with_secret.py`; `process_tests/test_run_with_secret.py` |
| G6 (`login`) | `tests/test_login.py`, `test_login_totp.py`, `test_fill.py`, `test_fill_www.py`, `test_formless.py`, `test_browser_fill.py`, `test_cdp.py`, `test_cdp_active_port.py`; `process_tests/test_cdp_loopback.py` |
| G7 (equivalence, acceptance) | `tests/test_acceptance_*.py`, `test_matrix_coverage.py`, `test_static_imports.py`; `process_tests/test_acceptance_*.py` |
