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
| G5 (`run_with_secret`) | `tests/test_run_with_secret.py`; `process_tests/test_run_with_secret.py` (see "Stage G5" below; what needs the core's reads is listed there as G3) |
| G6 (`login`) | `tests/test_login.py`, `test_login_totp.py`, `test_fill.py`, `test_fill_www.py`, `test_formless.py`, `test_browser_fill.py`, `test_cdp.py`, `test_cdp_active_port.py`; `process_tests/test_cdp_loopback.py` |
| G7 (equivalence, acceptance) | `tests/test_acceptance_*.py`, `test_matrix_coverage.py`, `test_static_imports.py`; `process_tests/test_acceptance_*.py` |

## Stage G2: runner (`internal/runner`)

`protonpass_tools/runner.py` is `internal/runner` (Linux; Windows is `runner_windows.go`, see Stage G11 below; any other system answers `unsupported_platform`). The runner has no default
profile: the argv shapes, the stdin rule and the environment of the backend are a `Profile` given to `runner.New` (the community profile is
`internal/backend/community`). The tests use a stand-in profile with the shapes the Python process tests use, because those shapes are what the
translated assertions are written against. The synthetic executable of the tests is a copy of the test binary named `sentinel`
(`sentinel_test.go`, the Go form of `process_tests/fixtures/sentinel.py`).

Mechanism changes, with the same rule (plan §5.2): goroutines instead of threads and `selectors`; `waitid(WNOWAIT)` instead of `pidfd_open`
(the leader's exit is seen without reaping it, so the group is still killed before the reap); a leader that outlives the reap bound is reaped by
its own goroutine, which gives the slot back, instead of by a later admission that polls the list.

### `process_tests/test_runner.py`

| Python | Go (`internal/runner`) |
|---|---|
| `RefusalTests.test_foreign_executable_and_session_directory` | `TestForeignExecutableAndSessionDirectory` |
| `...test_invalid_argv_shapes_and_alphabet` | `TestInvalidArgvShapesAndAlphabet` (the cases about Python types, such as bytes or a list, cannot be written in Go) |
| `...test_invalid_limits_and_timeouts` | `TestInvalidLimitsAndTimeouts` (typed limits: no `True`, `1.0`, `"1"`, NaN) |
| `...test_hash_mismatch_vanished_and_changed_binary` | `TestHashMismatchVanishedAndChangedBinary` |
| `...test_session_directory_that_became_insecure_or_a_symlink` | `TestSessionDirectoryThatBecameInsecureOrASymlink` |
| `...test_swap_between_lstat_and_open_is_refused_by_the_post_hash_recheck` | `TestSwapBetweenLstatAndOpenIsRefusedByThePostHashRecheck` |
| `FiniteTimeBoundTests.test_caller_grace_is_the_reap_bound_plus_half_a_second` | `TestCallerGraceIsTheReapBoundPlusHalfASecond` |
| `...test_hash_and_stat_checks_the_deadline_between_chunks_and_fails_closed` | `TestHashAndStatChecksTheDeadlineBetweenChunksAndFailsClosed` |
| `...test_slow_cooperative_hashing_is_cut_at_the_deadline_and_nothing_spawns` | `TestSlowCooperativeHashingIsCutAtTheDeadlineAndNothingSpawns` |
| `...test_non_cooperative_blocked_verification_is_bounded_and_never_spawns_afterwards` | `TestNonCooperativeBlockedVerificationIsBoundedAndNeverSpawnsAfterwards` |
| `...test_slow_popen_returns_timeout_in_bound_and_the_late_process_is_killed_and_reaped` | `TestSlowSpawnReturnsTimeoutInBoundAndTheLateProcessIsKilledAndReaped` |
| `...test_probe_version_has_the_same_bound_and_cleans_up_a_late_process` | `TestProbeVersionHasTheSameBoundAndCleansUpALateProcess` |
| `...test_probe_version_with_slow_hashing_never_spawns` | `TestProbeVersionWithSlowHashingNeverSpawns` |
| `...test_positive_control_slow_but_in_budget_hashing_still_succeeds` | `TestPositiveControlSlowButInBudgetHashingStillSucceeds` |
| `...test_positive_control_slow_but_in_budget_spawn_still_succeeds` | `TestPositiveControlSlowButInBudgetSpawnStillSucceeds` |
| `...test_the_slot_is_released_last_after_the_outcome_is_published_and_the_worker_has_finished` | `TestTheSlotIsReleasedLastAfterTheOutcomeIsPublishedAndTheWorkerHasFinished` (the check that the thread is gone becomes: `Run` waits for the worker's last act) |
| `...test_an_unreaped_leader_keeps_its_slot_until_a_nonblocking_reap_confirms_it` | `TestAnUnreapedLeaderKeepsItsSlotUntilItIsReaped` (the reaper goroutine gives the slot back; no admission polling) |
| `...test_a_child_forked_but_not_yet_published_is_a_visible_limit_that_ends_when_popen_returns` | `TestAChildStartedButNotYetPublishedIsAVisibleLimitThatEndsWhenTheStartReturns` |
| `...test_the_admission_pool_is_shared_by_every_runner_instance` | `TestTheAdmissionPoolIsSharedByEveryRunnerInstance` |
| `...test_caller_kills_a_published_process_when_the_worker_hangs_after_spawn` | `TestCallerKillsAPublishedProcessWhenTheWorkerHangsAfterSpawn` |
| `...test_a_worker_paused_before_popen_never_spawns_once_the_caller_abandoned` | `TestAWorkerPausedBeforeTheStartNeverSpawnsOnceTheCallerAbandoned` |
| `...test_a_worker_paused_before_popen_never_spawns_once_the_deadline_passed` | `TestAWorkerPausedBeforeTheStartNeverSpawnsOnceTheDeadlinePassed` |
| `...test_stuck_workers_keep_their_admission_slot_and_later_calls_fail_closed` | `TestStuckWorkersKeepTheirAdmissionSlotAndLaterCallsFailClosed` |
| `...test_hash_and_stat_refuses_a_fifo_and_a_directory_without_blocking` | `TestHashAndStatRefusesAFifoAndADirectoryWithoutBlocking` |
| `...test_failure_to_start_the_worker_is_spawn_failed_because_nothing_ran` | `TestFailureToStartTheWorkerIsSpawnFailedBecauseNothingRan` |
| `PostSpawnFailureTests.test_failures_right_after_popen_are_timeouts_and_the_process_is_killed_and_reaped` | `TestFailuresRightAfterTheStartAreTimeoutsAndTheProcessIsKilledAndReaped` (the four Python failure points, allocation, `pidfd_open`, `set_blocking` and the selector, are four steps that Go does not have; one hook right after the start, as an error and as a panic, stands for them) |
| `...test_failures_right_after_popen_on_the_version_probe_are_timeouts_too` | the same test, second half |
| `...test_an_exception_escaping_the_supervisor_is_timeout_after_spawn_and_spawn_failed_before` | `TestAnExceptionEscapingTheSupervisorIsTimeoutAfterSpawnAndSpawnFailedBefore` |
| `...test_a_popen_that_itself_fails_is_spawn_failed_because_nothing_started` | `TestAStartThatItselfFailsIsSpawnFailedBecauseNothingStarted` |
| `...test_the_kill_and_reap_block_starts_in_the_same_try_as_popen` | not translated: an AST check of Python source. The Go counterpart is that `supervise` kills and reaps in one place after the start, whatever happened in between (`TestExceptionDuringSupervisionStillKillsAndReapsTheGroup`, `TestFailuresRightAfterTheStart...`) |
| `StdinTests.test_the_whole_payload_reaches_the_child_and_nothing_else_changes` | `TestTheWholePayloadReachesTheChildAndNothingElseChanges` |
| `...test_both_kinds_are_allowed_and_nothing_else_may_carry_stdin` | `TestBothKindsAreAllowedAndNothingElseMayCarryStdin` |
| `...test_a_create_without_a_payload_and_malformed_creates_are_refused_and_run_nothing` | `TestACreateWithoutAPayloadAndMalformedCreatesAreRefusedAndRunNothing` |
| `...test_the_payload_never_appears_in_a_repr_or_in_the_outcome` | `TestThePayloadNeverAppearsInTheOutcomeOrTheRunner` (`contract.ProcessSpec` has no redacting formatter: `%v` of a spec shows `Stdin`; see the stage report) |
| `...test_a_child_that_ignores_or_closes_stdin_does_not_hang_the_runner` | `TestAChildThatIgnoresOrClosesStdinDoesNotHangTheRunner` |
| `...test_the_deadline_still_binds_while_the_child_does_not_read_its_stdin` | `TestTheDeadlineStillBindsWhileTheChildDoesNotReadItsStdin` |
| `...test_the_outcome_says_whether_the_pipe_accepted_the_whole_template_and_never_that_the_child_consumed_it` | `TestTheOutcomeSaysWhetherThePipeAcceptedTheWholeTemplateAndNeverThatTheChildConsumedIt` |
| `...test_a_timeout_or_limit_with_an_unsent_tail_reports_it_too` | `TestATimeoutOrLimitWithAnUnsentTailReportsItToo` |
| `...test_the_feed_is_complete_only_when_every_byte_was_accepted` | not translated: it tests Python's `_Feed` with a mocked `os.write`. The Go writer is a goroutine; its rule (complete only when the pipe accepted every byte) is shown end to end by the two tests above (child closes stdin: `false`; the pipe took it whole: `true`) |
| `...test_output_limits_still_bind_with_a_payload` | `TestOutputLimitsStillBindWithAPayload` |
| `AdapterThroughRunnerTests.*` (8 tests), `CoreEndToEndTests.*`, `CreateEndToEndTests.*` | not translated here: they test the reference `pass_cli` adapter and the core through the runner. The community adapter through the runner is tested with the adapter (G2, `internal/backend/community`), the core with G3 |
| `SandboxGateTests.*`, `StaticTests.*` | not translated: they test the Python harness's `bwrap` gate and AST checks of Python imports. The Go counterparts are the module's dependency list (`go.mod`, reviewed in each pull request) and the `gate` job's `go vet`, `gosec` and `govulncheck` |

### `process_tests/test_runner_spawn.py`

| Python | Go (`internal/runner`) |
|---|---|
| `ConstructionTests.test_valid_runner_and_constant_repr` | `TestValidRunnerAndConstantString` (`String`, `%+v` and `%#v` are constant) |
| `...test_invalid_session_directories_are_rejected_not_repaired` | `TestInvalidSessionDirectoriesAreRejectedNotRepaired` |
| `...test_session_directory_ancestor_writability_rules` | `TestSessionDirectoryAncestorWritabilityRules` |
| `...test_config_errors_carry_no_chained_path_in_tracebacks` | `TestConfigErrorsCarryNoPathInTheirText` |
| `...test_a_foreign_owner_of_the_session_directory_is_refused` | `TestAForeignOwnerOfTheSessionDirectoryIsRefused` |
| `...test_a_foreign_owner_of_the_executable_is_refused` | `TestAForeignOwnerOfTheExecutableIsRefused` |
| `...test_public_config_errors_have_no_raw_exception_in_their_chain` | `TestPublicConfigErrorsHaveNoWrappedCause` |
| `...test_runtime_failure_of_pidfd_open_makes_the_platform_unsupported` | not translated: Go does not use `pidfd_open`. The platform refusal is `TestTheBoundaryIsUnsupportedOffLinux` (non-Linux build) |
| `...test_a_processspec_subclass_is_refused` | not translated: a Go struct has no subclass |
| `...test_invalid_executables_are_rejected` | `TestInvalidExecutablesAreRejected` |
| `...test_invalid_pins_and_max_timeouts_are_rejected` | `TestInvalidPinsAndMaxTimeoutsAreRejected`, `TestAnInvalidProfileIsRefused` (new: no profile, no runner) |
| `...test_key_provider_is_keyword_only_and_accepts_only_none_or_the_exact_string_fs` | not translated: `key_provider` is a setting of the reference `pass_cli` backend; the community backend's environment is its profile's (`internal/backend/community`) |
| `...test_key_provider_is_checked_before_any_filesystem_work_hashing_or_spawn` | not translated: same reason |
| `...test_sha256_file_streams_and_never_follows_symlinks` | `TestSHA256FileStreamsAndNeverFollowsSymlinks` |
| `RunTests.test_success_returns_exact_bytes_and_is_never_contained` | `TestSuccessReturnsExactBytesAndIsNeverContained` |
| `...test_nonzero_and_signal_exits_are_exited_with_that_code` | `TestNonzeroAndSignalExitsAreExitedWithThatCode` |
| `...test_default_scenario_echoes_the_item_id` | `TestDefaultScenarioEchoesTheItemID` |
| `...test_overflow_is_limit_and_never_exited` | `TestOverflowIsLimitAndNeverExited` |
| `...test_exact_limit_boundary` | `TestExactLimitBoundary` |
| `...test_hang_times_out_within_the_deadline_plus_bounded_reap` | `TestHangTimesOutWithinTheDeadlinePlusBoundedReap` |
| `...test_pipe_holder_gets_a_short_finite_drain_grace_then_timeout` | `TestPipeHolderGetsAShortFiniteDrainGraceThenTimeout` |
| `...test_descendant_that_closed_its_pipes_is_killed_after_a_normal_exit` | `TestDescendantThatClosedItsPipesIsKilledAfterANormalExit` |
| `...test_setsid_escapee_survives_and_containment_stays_false` | `TestSetsidEscapeeSurvivesAndContainmentStaysFalse` |
| `...test_exception_during_supervision_still_kills_and_reaps_the_group` | `TestExceptionDuringSupervisionStillKillsAndReapsTheGroup` |
| `...test_child_environment_is_exactly_three_keys_with_a_hostile_parent_environment` | `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment` |
| `...test_explicit_none_key_provider_keeps_the_three_key_environment`, `test_filesystem_session_mode_*` (4), `test_neither_the_spec_nor_the_mode_flag_can_choose_environment_names_or_values` | not translated: the `fs` key-provider mode belongs to `pass_cli`. The Go guarantee, that the environment is exactly what the profile returns and that `ProcessSpec` has no field that could add to it, is the previous test plus the type itself |
| `...test_child_has_no_network_real_home_or_keyctl` | not translated: it needs the Python gate's `bwrap` sandbox to show a denied network and keyring; outside it the Go child shares the host's. The scrubbed environment and the private session are shown by the environment test |
| `...test_concurrent_calls_on_one_runner_never_mix_values` | `TestConcurrentCallsOnOneRunnerNeverMixValues` |
| `...test_wrong_timeout_budget_is_enforced_per_runner_maximum` | `TestWrongTimeoutBudgetIsEnforcedPerRunnerMaximum` |
| `...test_probe_version_runs_only_the_version_argv_with_small_limits` | `TestProbeVersionRunsOnlyTheVersionArgvWithSmallLimits` |
| `...test_no_sentinel_in_repr_exception_text_or_logs` | `TestNoSentinelInStringErrorTextOrOutcomeFields` (the runner never logs: it imports no logger) |
| `FilesystemSessionModeAdapterTests.*` (2) | not translated: the `pass_cli` adapter in `fs` mode |

## Stage G2: community adapter (`internal/backend/community`)

`internal/backend/community` is `protonpass_tools/community_cli.py`: the frames writer, the argv allow-list and the builders, the
runner profile, the strict parsers and the adapter. `internal/backend/community/fakecli` is `tests/support/fake_community_cli.py` as a
`contract.ProcessRunner`; the later stages' tests use it too. The Python tests that drive the whole core (`Core`) are translated only as far
as they exercise the adapter through a port request; what the core adds (receipts, permissions, titles) is left for G3 and listed below.
Receipt codes of those tests map to adapter results: `schema_mismatch` is `malformed`, `scope_denied` from a bad row or vault is
`scope_mismatch`, `field_missing` is `unresolved`, `uncertain_write` is an `unclassified` result of a write that was `started`, and "change none" is
`spawn_failed` with dispatch `not_started`.

### Translated in this stage

| Python | Go (`internal/backend/community`) |
|---|---|
| `tests/test_community.py::FrameEncoding.*` (3 tests) | `TestEveryAcceptedVectorIsReproducedByteForByteAndReadBackByTheFakeCli` (reads the shared `tests/support/secret-frames-vectors.json`), `TestValuesAreNeverTrimmedAndTheLengthIsTheByteLength`, `TestWhatTheCliWouldRefuseIsRefusedBeforeAProcessWithoutEchoingIt` |
| `...ArgvShapes.*` (5 tests) | `TestTheBuildersMakeOnlyShapesTheRunnerProfileAllows`, `TestTheProfileRefusesEverythingElse`, `TestTheBuildersRefuseWhatTheProfileWouldRefuse`, `TestStdinIsAllowedOnlyForTheShapesThatNameTheFramesFlagAndIsBounded`, `TestTheChildEnvironmentIsTheSessionDirectoryAndFixedConstantsOnly` |
| `...Reads.*` except the permission ones | `TestTheLoginPasswordIsReturnedExactly...`, `TestAnEmptyPasswordIsAnEmptyValue...`, `TestTheLoginUsernameAndEmailAreEachReturnedAlone...`, `TestAnAbsentOrEmptyUsernameOrEmail...`, `TestAUsernameOrEmailThatIsNotText...`, `TestTheNoteBodyIsReturnedExactlyUntrimmed`, `TestAWrongTypeIsUnresolved...`, `TestAnItemOfAnotherShareIsRefused...`, `TestAVaultWhoseIdIsNotTheConfiguredShare...`, `TestAMalformedItemIsMalformed...`, `TestTheProducersSkippedCount...` |
| `...Discovery.*` (the listing part) | `TestEnumerationOfANonEmptyListing...`, `TestAnEmptyItemListingIsCompleteOnlyWithoutPartialMarks...`, `TestAVaultMappingMismatchStopsDiscovery...`, `TestARowOfAnotherShareIsReportedAsItIs...` |
| `...Creates.*` except the flag test | all nine, same names with the Python words (`TestALoginCreateSendsPasswordAndUsername...`, `TestAnUnprovedCreateIsUncertain...`, `TestExitZeroProvesACreateOnlyTogether...`, ...) |
| `...Updates.*` except the two permission tests | all eight, same names (`TestAPasswordUpdateChangesOnlyThePassword...`, `TestExitZeroProvesAnUpdateOnlyTogether...`, ...) |
| `...RealRunnerContainment.*` | `TestTheContainedFlagOfTheOutcomeIsReportedAsItIs` (the adapter passes the flag on; the core's tolerance of `contained=False` is G3) |
| `...Adapter.*` (3 tests) | `TestARunnerThatPanicsOrReturnsGarbageIsANotStartedWrite...`, `TestARequestWithoutAVaultId...`, `TestTheBudgetIsOneDeadlineAcrossTheCallsOfOneOperation` |
| `tests/test_private_transport.py::Transport.*` (11 tests) and `Shapes.*` (2 tests) | `transport_test.go`: `TestCreateSendsUsernameEmailAndPasswordOnlyAsFrames`, `TestValuesAreStoredExactly...`, `TestOnlyAUsernameOrOnlyAnEmail...`, `TestACreateWithoutAnySecretValue...`, `TestAnExplicitlyEmptyUsernameOrEmail...`, `TestANoteCreateCannotCarryALoginIdentity`, `TestUpdateChangesExactlyTheNamedLoginFields...`, `TestUpdateOfTheIdentityIsRefusedForANote...`, `TestAnUnprovedIdentityUpdate...`, `TestAProducerThatDoesNotKnowTheNewFrames...`, `TestTheAdapterCanNoLongerExpressAUsernameOrEmailFlag`, `TestTheFramesWriterKnowsTheFourFields...` |
| `process_tests/test_community.py::CommunityThroughTheRealRunner.*` (adapter part) | the same scenarios against `fakecli`: `TestOneTrashGoesThroughWithExactArgvAndNoStdin`, `TestOneTrashListingAndOneRestoreGoThrough...`, `TestARestoreWithoutTheProducersResultObject...`, `TestAChildThatNeverReadsALargeStdin...`, `TestAFailingWriteIsUncertain...`, `TestAWrongTypeUpdateTargetIsRefused...` (an empty-listing and a frames-on-stdin scenario are covered by the discovery and create tests above) |
| `process_tests/test_community.py::ProfileBoundary.*` (profile part) | `TestTheProfileRefusesAnAliasShapeThatIsNotOneOfTheThree`, `TestStdinIsAllowedOnly...`, `TestTheMaximumFramesInputEncodesWhole` |
| new: roles the Python suites reach only through the alias, fill and login tests | `TestTheTotpCodeAndTheFillRoles...`, `TestTheAliasStepsRunOnlyUnderTheirOwnOperation`, `TestAPartialMailboxOrContactListIsMalformed`, `TestATrashListingWithAnActiveRowIsMalformed`, `TestAReadItemWithADuplicateKey...` (strict JSON of the CLI's output) |

### Left for a later stage, from the same files

| Python | Stage and reason |
|---|---|
| `test_community.py::Reads.test_the_username_and_email_need_their_own_read_permission_and_the_login_type`, `test_the_read_permission_still_decides`, `Creates.test_create_stays_off_unless_its_own_flag_is_on`, `Updates.test_update_stays_off_unless_its_own_flag_is_on`, `test_the_other_vault_keeps_its_own_permissions` | G3: they test the core's scope check, not the adapter |
| `Discovery.test_an_exact_id_and_a_unique_exact_title_are_found_and_titles_are_withheld_unless_asked` | G3: matching and the title projection are the core's (the adapter's listing carries every title) |
| `Registration.*` (4 tests) | the stage that wires `live_backend` and the pin (`build_core` equivalent) |
| `process_tests/test_community.py::CommunityThroughTheRealRunner`: `test_a_binary_whose_digest_is_not_the_code_pin_is_never_run`, `test_a_password_update_reaches_the_child_...`, `test_a_note_create_and_the_reads_and_discovery_...` (create, note read and the listing role), `test_a_title_search_and_one_trash_...` (listing argv and trash; the title search is G3), `test_one_trash_listing_and_one_restore_...`, `test_a_restore_without_the_producers_result_object_...`, `test_a_username_and_an_email_reach_the_child_...`, `test_an_empty_listing_is_complete_...`, `test_a_wrong_type_update_target_...`, `test_a_child_that_never_reads_a_large_stdin_...`, `test_a_failing_write_is_uncertain_...` | `internal/boundary` (real runner, community adapter, a stand-in child that is the test binary): `TestABinaryWhoseDigestIsNotTheCodePinIsNeverRun`, `TestAPasswordUpdateReachesTheChildOnlyAsExactFramesOnStdinWithAFixedEnvironment`, `TestANoteCreateAndTheNoteReadWorkEndToEndWithExactText`, `TestADiscoveryListingAndOneTrashGoThroughTheRealRunnerWithExactArgvAndNoStdin`, `TestOneTrashListingAndOneRestoreGoThroughTheRealRunnerWithExactArgvAndNoStdin`, `TestARestoreWithoutTheProducersResultObjectIsUncertainAndNeverRetriedThroughTheRealRunner`, `TestAUsernameAndAnEmailReachTheChildOnlyAsFramesOnStdinThroughTheRealRunner`, `TestAnEmptyListingIsCompleteUnlessTheProducerCountsASkippedVault`, `TestAWrongTypeUpdateTargetIsRefusedBeforeTheWriteProcessIsStarted`, `TestAChildThatNeverReadsALargeStdinMakesAnExitZeroUpdateUncertain`, `TestAFailingWriteIsUncertainAndRevealsNothing` |
| `process_tests/test_community.py::ProfileBoundary`: `test_the_community_profile_refuses_the_official_shapes_...` (first half), `test_the_community_profile_refuses_an_alias_shape_...`, `test_stdin_rules_are_enforced_...`, `test_a_profile_must_answer_exactly_the_three_questions`, `test_the_maximum_frames_input_goes_through_whole` | `internal/boundary`: `TestTheCommunityProfileRefusesTheOfficialShapes`, `TestTheCommunityProfileRefusesAnAliasShapeThatIsNotOneOfTheThreeBeforeASpawn`, `TestStdinRulesAreEnforcedByTheProfileBeforeASpawn`, `TestAProfileMustBeGiven` (a nil profile is `profile_invalid`; a profile that does not answer the three questions does not compile), `TestTheMaximumFramesInputGoesThroughWhole` |
| `process_tests/test_community.py::ProfileBoundary.test_...the_default_runner_refuses_the_community_ones` (second half) | not translated: the default (official) profile belongs to `pass_cli`, which is not ported (plan 5.1) |
| `process_tests/test_community.py::CommunityThroughTheRealRunner.test_a_note_create_...` (the discovery half) and `test_a_title_search_...` (the title search) | G3: they call `Core.call`; the listing argv they check is covered by `internal/boundary` |
| `test_private_transport.py::Documentation.test_the_write_docstring_...` | not translated: it asserts the wording of a Python docstring of `Core._write` |

### Not translated

| Python | Reason |
|---|---|
| `tests/test_adapter.py` (all) | not translated: `PassCliAdapter` is the unported reference adapter (plan 5.1: `pass_cli.py` is not moved; `server.py` always builds the fork's adapter). Its argv builders and parsers have no Go counterpart to test |

### Known differences of the adapter from Python

- A number outside the 64-bit integer range, or with more than 4300 digits, in the CLI's output is `malformed` (Python accepts the first
  kind). A lone surrogate escape (`\ud800`) anywhere in the output is `malformed` (strict JSON of G1); Python rejects it only in the
  fields it checks as text. Both fail closed.
- A `name` of a fill item that is not text is `malformed`; Python passes the value on.
- A request that lacks an item id where one is needed starts nothing; Python would build `.../None`.

## Stage G2: qualification and status

The `status` tool is served by `internal/core` from this stage: the configuration is re-read on every call, the scope
is built from the vault flags and from the bound contract, and every other operation still answers the fixed
"capability disabled" receipt until its stage. `internal/live` holds the contract of the community backend, its pin
(equal to the lock's binary hash for `linux/amd64`, checked by a test) and the lazy port; the runner and the adapter reach
it through two factories, so the package imports neither. `internal/qualification` takes the three runner checks it needs
through a `Host`. The harness gains 21 `status` cases (a configuration with every flag, session types, arguments, bad
configurations); all are identical in both servers, none is a known difference.

### Translated in this stage

| Python | Go |
|---|---|
| `tests/test_server.py::Status.test_status_reports_the_scope_and_no_value` | `internal/core` `TestStatusReportsTheScopeAndNoValue`; `internal/mcp` `TestStatusReportsTheScopeNotAnErrorAndLogsOneOkLine`; harness `status: ...` |
| `...Status.test_fill_and_fill_otp_are_off_unless_the_file_turns_them_on` | `TestFillAndFillOTPAreOffUnlessTheFileTurnsThemOn` (also `fill_formless`, `fill_www`) |
| `...Status.test_status_takes_no_arguments` | `TestStatusTakesNoArguments`, `TestAStatusWithArgumentsIsInvalidAndAnErrorResult`; harness `status: arguments ...` |
| `...Status.test_a_change_to_the_file_takes_effect_on_the_next_call`, `test_the_file_changes_between_two_calls_of_one_running_server` | `TestAChangeToTheFileTakesEffectOnTheNextCall` (one core, two calls) |
| `...Status.test_the_example_configuration_is_valid_and_synthetic` | not translated here: the example file is read by the G1 configuration tests and by the harness |
| `tests/test_build_core.py::DefaultCore.*` | `TestWithoutAPortOrAHostNothingIsEnabledAndStatusStillAnswers`, `TestUnusableLocatorsAndFilesFailClosedEvenForStatus`, `internal/live` `TestUnusableLocatorsFailClosedEvenForStatus` (the three spawning operations answer disabled: `TestEveryOtherOperationFailsClosedUntilItsStageAndUnknownOnesAreDenied`) |
| `tests/test_live.py::DefaultDisabled`, `UnknownValueWarning` (setting handling) | `internal/live` `TestAbsentAndEmptySettingsKeepTheFailClosedCoreAndLogNothing`, `TestANonEmptyUnknownStringWarnsOnceWithFixedTextAndStaysDisabled`, `TestAnUnboundRunnerOrAdapterFallsBackClosedWithTheFixedWarning`. Python's non-string settings have no Go counterpart: the setting is a Go string |
| `tests/test_live.py::EnabledWiring` (port wiring), for the community contract | `TestTheCommunitySettingBindsTheContractAndStartsNothing`, `TestThePortAsksTheFactoryWithExecutableSessionAndPinAndReusesWhatItBuilt`, `TestARunnerRefusalIsSpawnFailedNotStartedNotCachedAndRetried`, `TestConcurrentFirstCallsKeepTheFirstStoredAdapter` |
| `tests/test_live.py::ContractConstants` (community contract and pin) | `TestTheContractIsExactlyTheOneObserved`, `TestThePinIsTheLinuxBinaryHashOfTheLock` |
| `process_tests/test_qualification.py::VendorClaimTests`, `VersionParsingTests`, `EvaluateTests`, `CandidateTests`, `DescriptorTests`, and the pure parts of `InspectAndProbeTests` | `internal/qualification` tests of the same names (`TestExactlyTheControllerSuppliedClaimAndItIsUnverified`, `TestNearNamesAndMalformedOutputAreUnknown`, `TestMismatchesAreIncompatibleAndUnrecognizedInputIsUnknown`, `TestLstatOnlyStatesOverExactlyTwoFixedPaths`, `TestDefaultDescriptorIsPlainAndFresh`, `TestProbeReturnsStdoutOnlyForExitZero`, ...) |

### Not translated in this stage, with the reason

| Python | Reason |
|---|---|
| `tests/test_live.py` classes `DiscoveryMatrix`, `ReadMatrix`, `RegressionProtection`, `ExactQueryOutcomes`, `ContractConstants` (official contract, `PIN`, `new_runner`), `EnabledWiring` (`key_provider`) | they test `pass_cli.py` and the official 2.6.0 contract, a reference adapter the server never builds (`server.py` always selects the community backend); the discovery and read behaviour is G3, over the community adapter |
| `process_tests/test_live.py` | the same official adapter, through the real runner |
| `process_tests/test_qualification.py::InspectAndProbeTests`: `test_inspect_observes_size_and_hash_without_executing`, `test_inspect_errors_carry_no_raw_exception_in_their_chain`, `test_inspect_refuses_unusable_paths`, `test_probe_runs_the_pinned_binary_...`, `test_probe_with_an_insecure_or_unusable_directory_...`, `test_probe_ignores_a_hostile_tmpdir_...`, `test_probe_returns_stdout_only_for_exit_zero`, `test_probe_with_a_wrong_hash_pin_executes_nothing` | `internal/boundary`: `TestInspectObservesSizeAndHashWithoutExecuting`, `TestInspectErrorsCarryOnlyACode`, `TestInspectRefusesUnusablePaths`, `TestProbeRunsThePinnedBinaryInTheCallersDirectoryAndLeavesItUntouched`, `TestProbeWithAnInsecureOrUnusableDirectoryIsNilAndChangesNothing`, `TestProbeIgnoresAHostileTmpdir`, `TestProbeReturnsStdoutOnlyForExitZero`, `TestProbeWithAWrongHashPinExecutesNothing` (qualification `Host` bound to the real runner) |
| `test_probe_with_a_late_spawn_is_bounded_...` | covered by the runner's own late-spawn tests (`internal/runner`); the hook it needs is internal to that package |
| `test_qualification_never_creates_chmods_or_deletes_anything` | not translated: an AST check of Python imports; the Go package takes every filesystem and process action through `Host` |
| `test_never_hashes_executes_or_names_another_program` | not translated: `ProposeCandidates(home)` has no `Host` parameter, so it cannot hash or execute by construction; `TestLstatOnlyStatesOverExactlyTwoFixedPaths` covers its result |
| `process_tests/test_qualification.py::test_qualification_never_creates_chmods_or_deletes_anything` | an AST check of Python imports; the Go package imports no `os` call that writes (reviewed in the diff) |
| `tests/test_backend_watch.py` (pin read from `COMMUNITY_PIN`, `--verify`, workflow permissions and pinned actions) | the scheduled check stays `scripts/backend_watch.py` and its workflow until the Python server is removed; `tools/backendwatch` covers the decision table and the issue texts (`TestDecideTable` and the tests of that file) |

## Stage G5: `run_with_secret` on Linux (`internal/secretrun`, `internal/child`)

`protonpass_tools/secret_run.py` is `internal/secretrun` (the request check, `Capture`, the receipt) and `protonpass_tools/child.py` is
`internal/child` (Linux; a build for another system starts nothing and answers `spawn_failed`, until the Windows stage). The tool is served by
`internal/mcp` through `secretrun.Run`: the audit line carries the vault, the item id, `argv0` and `field` as Python writes them
(`audit.Vaults`, `audit.ItemID`, `secretrun.AuditFields`), and a panic anywhere in the call is the fixed internal-failure receipt, audited without
those details.

The tool reads its value through `core.ReadSelected`, the Go form of the `title_check=False` call of `Core.call`. Until G3 ports the reads it
answers the fixed "capability disabled" receipt, so the tool cannot run a command in a real server yet: **G3 must put the reads behind
`ReadSelected` (the same checks as `read.login` and `read.note`, without the entry-title rule), and the end-to-end cases of the harness
(the community stub backend and `fake_child.py`) are G7**. Everything the tool decides itself is covered here, over a fake read and the real process
boundary.

Mechanism changes, with the same rule (plan §5.3): goroutines instead of `selectors`; `waitid(WNOWAIT)` as in the runner (the group is killed before
the leader is reaped); the program name is searched on the `PATH` of the child's environment by `internal/child` itself, as Python's
`Popen` did, because Go's `os.StartProcess` does not search. Output that is not UTF-8 is decoded as Python's `errors="replace"` does it, one
U+FFFD per maximal invalid subpart (`TestEveryVectorGivesTheRecordedTextCountAndCut`).

The vectors of `Capture` are one file read by both suites: `tests/support/capture-vectors.json` (made with the Python code; Python reads it in
`MaskingVectors`, Go in `internal/secretrun`).

### `tests/test_run_with_secret.py`

| Python | Go |
|---|---|
| `Listing.test_the_tool_is_listed_between_search_and_the_reads_with_a_closed_schema` | `internal/mcp` `TestTheToolIsListedBetweenSearchAndTheReadsWithAClosedSchema`; harness `tools/list` |
| `...test_the_description_says_what_masking_does_not_do_and_where_the_value_goes` | `TestTheToolIsListedBetweenSearchAndTheReadsWithAClosedSchema` (the phrases) |
| `...test_the_server_starts_commands_through_the_real_process_boundary_by_default` | `TestTheServerStartsCommandsThroughTheRealProcessBoundaryByDefault` |
| `...test_the_tools_of_before_are_unchanged` | not translated: the reads are G3; `TestInitializeListAndCall` compares the 21 definitions |
| `Refusals.test_an_empty_command_and_a_command_that_is_not_a_list_of_text_are_refused`, `test_the_variable_name_must_be_...`, `test_the_directory_is_a_non_empty_path...` (refused half), `test_the_time_limit_is_a_number...` (refused half), `test_an_argument_that_is_missing_unknown_or_of_the_wrong_kind_is_refused` (every case except `item_id: ""` and `"L\n1"`) | `TestRefusedBeforeTheReadAndWithoutAStart`, `TestEachRequiredArgumentIsRequired`; harness `run_with_secret: refused, ...` (with and without a configuration) |
| `...test_a_good_variable_name_is_accepted_whatever_its_shape` | `TestAGoodVariableNameIsAcceptedWhateverItsShape` |
| `...test_the_directory_is_a_non_empty_path...` (accepted half) | `TestTheDirectoryIsANonEmptyPathWithoutNulAbsoluteOrNot` |
| `...test_the_time_limit_is_a_number...` (accepted half), `test_the_default_time_limit_is_the_one_of_the_limits` | `TestTheTimeLimitIsANumberAboveZeroUpToTheMaximum` |
| `...test_not_a_finite_number_is_not_a_time_limit` | `TestNotAFiniteNumberIsNotATimeLimit` (the strict parser has no `NaN` or `Infinity`; an out-of-range literal is not finite either) |
| `...test_a_request_just_within_the_size_limit_is_accepted_and_one_byte_more_is_not` | `TestARequestJustWithinTheSizeLimitIsAcceptedAndOneByteMoreIsNot`, `TestTheSizeIsCountedOnPythonsText`; harness `run_with_secret: a request ... the size limit` |
| `...test_text_that_cannot_be_written_as_utf8_is_refused` | not translated: a lone surrogate escape is refused by the strict transport before the tool (harness known difference `malformed: lone surrogate escape`); Go strings are valid UTF-8 by construction |
| `...test_the_decision_function_takes_only_a_dict` | `TestADecisionFunctionTakesOnlyAnObject` |
| `...test_a_vault_without_the_read_selector_is_denied_...`, `test_an_unknown_vault_and_a_vault_with_no_reads_are_denied_too`, `test_a_refusal_has_only_the_fixed_words_and_names_this_tool` (the denial itself) | G3: the denial is the core's own check of the vault's read list. The tool's part is `TestTheCoresRefusalIsTheReceiptWithNothingElseItCarries` |
| `...test_an_item_that_cannot_be_resolved_is_not_found_and_starts_nothing` | `TestAnItemThatCannotBeResolvedIsNotFoundAndStartsNothing` (the tool's mapping of `field_missing`); the resolution is G3 |
| `...test_an_item_that_is_not_there_is_not_run_against` | `TestTheCoresRefusalIsTheReceiptWithNothingElseItCarries`; the item lookup is G3 |
| `Delivery.test_the_value_goes_to_stdin_as_its_exact_bytes_by_default_and_nowhere_else` | `TestTheValueGoesToStdinAsItsExactBytesByDefaultAndNowhereElse` |
| `...test_the_bytes_are_those_of_the_field_whatever_they_are` | `TestTheBytesAreThoseOfTheFieldWhateverTheyAre` |
| `...test_every_field_of_a_login_and_the_body_of_a_note_can_be_delivered` | `TestTheReadIsOfTheFieldAndBindsNothingElse` (the operation and arguments asked for); the values are G3 |
| `...test_with_env_the_value_is_in_that_one_variable_and_stdin_is_not_used` | `TestWithEnvTheValueIsInThatOneVariableAndStdinIsNotUsed` |
| `...test_a_value_with_a_nul_byte_cannot_be_put_in_a_variable_and_is_not_started` | `TestAValueWithANulByteCannotBePutInAVariableAndIsNotStarted` |
| `...test_the_command_is_handed_over_as_the_argv_it_was` | `TestTheCommandIsHandedOverAsTheArgvItWas` |
| `...test_an_empty_value_is_delivered_as_no_bytes_and_nothing_is_masked` | `TestAnEmptyValueIsDeliveredAsNoBytesAndNothingIsMasked` |
| `Results.test_a_command_that_ran_is_ok_with_its_exit_code_whatever_it_is` | `TestACommandThatRanIsOkWithItsExitCodeWhateverItIs` |
| `...test_the_result_has_exactly_these_fields_and_never_the_value` | `TestTheResultHasExactlyTheseFieldsAndNeverTheValue` |
| `...test_the_value_on_stdout_and_on_stderr_is_masked_and_counted` | `TestTheValueOnStdoutAndOnStderrIsMaskedAndCounted` |
| `...test_a_value_split_over_two_reads_is_masked` | `TestAValueSplitOverTwoReadsIsMasked` |
| `...test_a_value_split_across_many_single_byte_reads_is_masked` | `TestAValueSplitAcrossManySingleByteReadsIsMasked` |
| `...test_a_value_that_straddles_the_output_limit_is_masked_before_the_cut` | `TestAValueThatStraddlesTheOutputLimitIsMaskedBeforeTheCut` |
| `...test_the_output_is_cut_after_the_mask_so_a_masked_value_shortens_it` | `TestTheOutputIsCutAfterTheMaskSoAMaskedValueShortensIt` |
| `...test_each_stream_is_cut_on_its_own_and_a_value_after_the_cut_is_still_counted` | `TestEachStreamIsCutOnItsOwnAndAValueAfterTheCutIsStillCounted` |
| `...test_output_that_is_not_text_is_kept_as_replacement_characters_not_dropped` | `TestOutputThatIsNotTextIsKeptAsReplacementCharactersNotDropped` and the vectors |
| `...test_a_timeout_is_unknown_never_a_result_of_the_command_and_it_started_once` | `TestATimeoutIsUnknownNeverAResultOfTheCommandAndItStartedOnce` |
| `...test_a_timeout_with_an_exit_code_from_the_boundary_still_has_none` | `TestATimeoutWithAnExitCodeFromTheBoundaryStillHasNone` |
| `...test_a_command_that_could_not_be_started_is_failed_with_no_output` | `TestACommandThatCouldNotBeStartedIsFailedWithNoOutput` |
| `...test_any_other_report_of_the_boundary_is_taken_as_unknown` | `TestAnyOtherReportOfTheBoundaryIsTakenAsUnknown` |
| `...test_a_boundary_that_raises_ends_as_an_internal_failure_without_text_and_is_audited` | `internal/mcp` `TestABoundaryThatPanicsEndsAsAnInternalFailureWithoutTextAndIsAudited` |
| `...test_a_core_that_returns_no_usable_text_value_is_an_upstream_failure_and_starts_nothing` | `TestACoreThatReturnsNoUsableTextValueIsAnUpstreamFailureAndStartsNothing` (Go has no lone surrogate: invalid UTF-8 stands for it), `TestAReadThatIsNotAReceiptPanicsAndStartsNothing` |
| `...test_the_limits_it_is_given_are_the_ones_applied` | `TestTheLimitsItIsGivenAreTheOnesApplied` |
| `Audit.test_one_line_per_call_with_tool_vault_item_program_and_outcome_and_no_value` | `internal/mcp` `TestOneLinePerCallWithToolVaultItemProgramAndOutcomeAndNoValue` |
| `...test_the_field_is_logged_by_name_only_when_it_is_a_known_selector` | `TestTheFieldAndTheProgramAreLoggedOnlyWhenTheyHaveTheShapeOfANameAndAKnownSelector`, `TestTheFieldAndTheVaultAndTheItemInTheLineAreOnlyWhatHasTheShapeOfThem`; harness `run_with_secret: audit line ...` |
| `...test_a_refusal_and_a_timeout_are_audited_with_their_codes` | `TestARefusalAndATimeoutAreAuditedWithTheirCodes` |
| `...test_an_odd_program_name_is_not_written_down` | `TestAnOddProgramNameIsNotWrittenDown`; harness `run_with_secret: audit line names the program, never an odd one` |
| `...test_the_vault_and_the_item_in_the_line_are_only_text_shaped_like_keys_and_ids` | `TestTheFieldAndTheVaultAndTheItemInTheLineAreOnlyWhatHasTheShapeOfThem`; harness `run_with_secret: audit line shows only a vault key and an item id ...` |
| `...test_the_audit_line_that_cannot_be_written_withholds_the_result` | `TestTheAuditLineThatCannotBeWrittenWithholdsTheResult` |
| `ConfigFile.*` | G3: the configuration is the core's; the tool reads nothing from the file (`TestWithoutAConfigurationTheCoreItselfAnswersCapabilityDisabledAndNothingStarts` shows the fail-closed answer) |
| `Masking.*` (11 tests) | `capture_test.go`: `TestEveryExactOccurrenceIsReplacedAndTheRestIsKept`, `TestAValueIsFoundWhereverTheReadsFall`, `TestMatchesDoNotOverlapAndTheFirstOneWins`, `TestTheStartOfAValueThatNeverCompletesIsOutputAtTheEnd`, `TestEndingAStreamTwiceGivesTheHeldBytesOnce`, `TestAOneByteValueIsReplacedEverywhere`, `TestAValueThatIsEmptyHidesNothingAndDoesNotLoop`, `TestTheCutComesAfterTheMask`, `TestTheLimitIsExact`, `TestWhatIsOverTheLimitIsStillReadAndStillCountedButNeverKept`, `TestAHeldStartThatWouldBeCutIsNotShownBeyondTheLimit` |
| new: `MaskingVectors.test_every_vector_gives_the_recorded_text_count_and_cut` | `TestEveryVectorGivesTheRecordedTextCountAndCut` |

### `process_tests/test_run_with_secret.py` (`internal/secretrun/process_linux_test.go`)

The synthetic command is a copy of the test binary that acts as `process_tests/fixtures/fake_child.py`.

| Python | Go |
|---|---|
| `Delivery.test_stdin_gets_exactly_the_bytes_of_the_field_then_end_of_input` | `TestStdinGetsExactlyTheBytesOfTheFieldThenEndOfInput` |
| `...test_the_body_of_a_note_is_delivered_the_same_way` | `TestTheReadIsOfTheFieldAndBindsNothingElse`; the delivery is the same code as for a login field |
| `...test_with_env_the_named_variable_holds_the_value_and_stdin_is_empty` | `TestWithEnvTheNamedVariableHoldsTheValueAndStdinIsEmpty` |
| `...test_the_rest_of_the_environment_is_inherited` | `TestTheRestOfTheEnvironmentIsInherited`, `TestTheVariableReplacesAnInheritedOneOfTheSameName` |
| `...test_a_refusal_before_the_read_starts_nothing_and_asks_the_backend_for_nothing` | `TestRefusedBeforeTheReadAndWithoutAStart` (the fake read records that it was not asked) |
| `...test_a_missing_read_selector_is_denied_before_the_backend_is_asked_for_anything_with_a_read_only_file`, `test_the_server_leaves_the_configuration_file_as_it_found_it` | G3 (the core's read list and configuration file) |
| `...test_the_child_has_its_own_session_and_only_the_three_standard_descriptors` | `TestTheChildHasItsOwnSessionAndOnlyTheThreeStandardDescriptors` (a shell reports its own group, session and descriptors) |
| `...test_a_command_that_never_reads_a_large_stdin_does_not_block_the_server` | `TestACommandThatNeverReadsALargeStdinDoesNotBlockTheServer` |
| `Output.test_the_value_split_over_two_writes_of_the_pipe_is_masked_in_stdout_and_stderr` | `TestTheValueSplitOverTwoWritesOfThePipeIsMaskedInStdoutAndStderr` |
| `...test_a_value_across_the_output_limit_is_masked_before_the_cut` | `TestAValueAcrossTheOutputLimitIsMaskedBeforeTheCut` |
| `...test_output_far_over_the_limit_is_drained_and_kept_to_the_limit` | `TestOutputFarOverTheLimitIsDrainedAndKeptToTheLimit` |
| `...test_the_exit_code_of_the_command_is_reported_as_it_is` | `TestTheExitCodeOfTheCommandIsReportedAsItIs` (also a signal, as a negative code) |
| `...test_a_program_that_does_not_exist_and_a_directory_that_does_not_exist_are_not_started` | `TestAProgramThatDoesNotExistAndADirectoryThatDoesNotExistAreNotStarted`; new: `TestAProgramIsFoundOnThePathOfTheChildsEnvironmentAndTheRelativeOneInTheDirectory` |
| `...test_a_value_that_cannot_be_in_a_variable_is_not_started_with_env` | `TestAValueWithANulByteCannotBePutInAVariableAndIsNotStarted` |
| `Containment.test_a_timeout_kills_the_whole_group_a_grandchild_included_and_starts_the_command_once` | `TestATimeoutKillsTheWholeGroupAGrandchildIncludedAndStartsTheCommandOnce` (the audit line of a timeout: `TestARefusalAndATimeoutAreAuditedWithTheirCodes`) |
| `...test_a_process_left_behind_by_a_command_that_has_exited_does_not_outlive_the_call` | `TestAProcessLeftBehindByACommandThatHasExitedDoesNotOutliveTheCall` |

## G10 - release tooling

Test map of this stage. The stage adds no behaviour of the server and translates no Python test; the Python server has no release tooling.

| Part | Test |
|---|---|
| `tools/notices` (module lists from a binary's build information, licence and notice files, rendering, refusal of a module without a licence) | `tools/notices` tests, copied with the tool (`docs/provenance.md`) |
| the layout of both archives: exact file set, the backend equal to the pinned binary, Windows notices naming `github.com/ProtonMail/winhello` and `github.com/minio/selfupdate`, `SHA256SUMS` covering both archives with the right hashes | `tools/archivecheck` `TestAGoodReleasePasses`, `TestARelease`, `TestSums`, `TestAStrayFileInTheDirectory`, `TestRunUsage`; `scripts/release.sh` runs the tool on its own output |
| the workflow creates a draft only, attests the archives, uses a GitHub-hosted runner | `tools/archivecheck` `TestReleaseWorkflow` |
| Linux install and `status` from the archive | `docs/ACCEPTANCE.md` section 9, steps L1 and L2 (by hand, live) |


## Stage G11: native Windows, step 1 (`internal/runner`, `internal/backend/community`)

No Python test is translated here: Python has no Windows build. The new tests carry the Windows parts of plan 6.1.

| Part | Go test |
|---|---|
| The access rule (owner, no DACL, ALLOW entries of other principals, inherited and `INHERIT_ONLY` entries; one table per role) | `internal/runner/dacl_rule_test.go` (all systems) |
| A session directory with a loose ACL is refused; a private one is accepted; a junction is refused | `TestASessionDirectoryWithALooseACLIsRefused`, `TestASessionDirectoryThatIsALinkIsRefused` (Windows) |
| The backend file: group-writable by `Users` is refused, a name without `.exe` is refused; paths that are not drive paths are refused | `TestAnExecutableThatOthersMayWriteIsRefused`, `TestPathsThatAreNotDrivePathsAreRefused` (Windows) |
| The default ACLs of `C:\` and `C:\Users` pass the ancestor rule | `TestTheDefaultACLsOfTheDriveRootAndTheUsersDirectoryPass` (Windows) |
| The backend's child processes are killed with the job, at exit and at the deadline | `TestTheBackendsChildProcessesAreKilledWithTheJobWhenTheBackendExits`, `...OnTheDeadline` (Windows) |
| The hash is checked at every start | `TestAnExecutableWhoseHashIsNotThePinIsNeverRun` (Windows) |
| The backend's environment: `APPDATA`, `LOCALAPPDATA`, `SystemRoot`, the fixed constants | `TestTheChildEnvironmentIsTheSessionDirectoryAndFixedConstantsOnly` (`internal/backend/community`, per system), `TestTheChildSeesTheSessionDirectoryAsItsApplicationDataAndNothingOfTheParent` (Windows) |

Differences from the Linux runner: no process-group kill but a Job Object; the digest is not cached (the file is hashed at every start); the
caller's goroutine does the work (no worker and no abandoned call), under the same admission pool. The stand-in backend is the test binary
itself, never built or copied into a temporary directory, so no test leaves a running `.exe` to delete.
