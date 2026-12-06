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
The tools of the core (stage G3) are served by `internal/core`. Until their stage ports them, `login` and `run_with_secret` answer `unavailable` / `capability_disabled` and are audited, as the Python server does with a missing configuration.

## Other test files, by stage

Each later pull request moves its files from this list to a table like the one above.

| Stage | Python test files |
|---|---|
| G2 (backend boundary, Linux) | `process_tests/test_runner.py`, `test_runner_spawn.py`, `test_community.py`, `test_qualification.py`, `test_live.py`; `tests/test_community.py`, `test_adapter.py`, `test_private_transport.py`, `test_live.py`, `test_backend_watch.py`, `test_build_core.py` |
| G4 (aliases) | translated in "Stage G4" below |
| G5 (`run_with_secret`) | `tests/test_run_with_secret.py`; `process_tests/test_run_with_secret.py` (see "Stage G5" below; what needs the core's reads is listed there as G3) |
| G6 (`login`) | done: see "Stage G6" below |
| G7 (equivalence, acceptance) | done: see "Stage G7" below |

## Stage G3: the core tools (`internal/core`, `internal/mcp`)

`protonpass_tools/core.py` (status, discover, read.login, read.note, the three write kinds, trash.list and the policy layer) is
`internal/core`; the tool handlers and the audit line are `internal/mcp`. The operations of later stages (`fill`) still answer the fixed `capability_disabled` receipt; the eight alias operations are stage G4. The one value `login.totp` returns (the current code) is served here, because
`read.login` is.

How the Python tests were translated:

- **The production path.** Many Python tests run the core over the official reference adapter (`PassCliAdapter`, `tests/support/fake_pass_cli.py`),
  which is not ported (plan §5.1). Their core behaviour is asserted over the real community adapter and its fake CLI (`internal/backend/community/fakecli`)
  through `rig` (`internal/core/rig_linux_test.go`), or, where the test is about how the core judges a port result, a limit, a lost process
  or a clock, over a scripted port and a fake monotonic clock. A test that is only about the official adapter's argv or JSON view is listed as not translated.
- **Community differences, asserted in the community form.** The community contract has no error classes, so an item that is not in the
  share is `upstream_unavailable` where the official adapter answered `field_missing`; the adapter takes ids of a fixed alphabet and refuses others before a
  process starts; the CLI omits an empty password or note, so an absent key is the empty value; a create's id is read from the CLI's result
  object; every discovery makes two processes (`vaults list`, then `items list`).
- **No core logger.** The Python core logs one record per call through `logging`, which `server.py` never configures. The Go core has no logger;
  the audit line of the server (tested in `internal/mcp`) is the record. Python assertions on log records became assertions on the receipt,
  the recorded argv and the recorded stdin of the fake CLI.
- **Types.** A Go call takes a map, so the Python cases of a non-dict, a non-string key or a `PortResult` of the wrong type cannot be written; the cases of a
  float or a boolean where an integer is required are kept (`strictjson.Number`).
- **Shared vectors.** `tests/support/fold-title-vectors.json` is the output of Python's `fold_title` for 96 inputs; `tests/test_fold_title_vectors.py` and
  `internal/core` `TestFoldTitleVectorsAreSharedWithPython` read it (plan Z8). `FoldTitle` is NFKD, drop `Mn`, full case folding, NFKC; the folder of
  `golang.org/x/text` maps Cherokee to small letters where Python's `casefold` maps it to capitals, which `FoldTitle` corrects. Known difference: a
  combining mark that a newer Unicode assigned than the one of the Python in use (76 code points of Unicode 16 and 17 in Go's tables) is dropped by Go and kept by Python 3.12; it
  changes a title search only for a title that contains such a mark.
- **Differential harness.** `testdata/differential/corpus.json` has 157 new cases for the refusal paths of the eleven tools (shape, scope, reason, eligibility,
  a missing or unusable configuration, the audit line); both servers answer them identically. Paths that reach a backend are covered by the translated tests,
  because the pinned binary cannot be replaced by a stand-in in either server. The harness now also drops the `started_at` and `ended_at` of a search's coverage.
- **Concurrency.** The Python `BoundedSemaphore` and per-directory `Lock` are a buffered channel and one-slot channels per directory; a waiter gives up at the call's deadline.

Rows whose second column is `not translated` give the reason. Rows that the first stage listed as left for G3 (`Eligibility.*`, the core parts of the `H1` tests,
`Status.*`, `FailClosed.*` and the rest of `test_server.py`'s core cases) are translated below.

| Python | Go |
|---|---|
| `test_read.py::SelectedValue.test_A4_value_is_byte_exact_for_awkward_values` | `TestA4ValueIsByteExactForAwkwardValues` |
| `test_read.py::SelectedValue.test_A4_exact_argv_and_spec_for_a_read` | `TestA4ExactArgvAndSpecForARead` |
| `test_read.py::SelectedValue.test_A4_each_selector_uses_only_its_own_token_and_never_falls_back` | `TestA4EachSelectorUsesOnlyItsOwnTokenAndNeverFallsBack` |
| `test_read.py::SelectedValue.test_A4_item_id_starting_with_a_dash_is_a_single_token_option` | `TestA4ItemIDStartingWithADashIsASingleTokenOption` |
| `test_read.py::SelectedValue.test_A4_unusual_but_legal_item_ids` | `TestA4UnusualButLegalItemIDs` |
| `test_read.py::SelectedValue.test_A4_value_at_the_selected_value_limit_is_delivered_one_byte_more_is_not` | `TestA4ValueAtTheSelectedValueLimitIsDeliveredOneByteMoreIsNot` |
| `test_read.py::SelectedValue.test_A4_value_appears_only_in_the_value_field` | `TestA4ValueAppearsOnlyInTheValueField` |
| `test_read.py::SelectedValue.test_A4_multibyte_value_limit_is_in_bytes` | `TestA4MultibyteValueLimitIsInBytes` |
| `test_read.py::ScopeAndShape.test_B1_unconfigured_vault_and_field_not_in_read` | `TestB1UnconfiguredVaultAndFieldNotInRead` |
| `test_read.py::ScopeAndShape.test_B1_search_permission_is_not_read_permission_and_vice_versa` | `TestB1SearchPermissionIsNotReadPermissionAndViceVersa` |
| `test_read.py::ScopeAndShape.test_B1_scope_is_read_from_the_current_file` | `TestB1ScopeIsReadFromTheCurrentFile` |
| `test_read.py::ScopeAndShape.test_B2_unknown_and_upstream_arguments` | `TestB2UnknownAndUpstreamArguments` |
| `test_read.py::ScopeAndShape.test_B2_notes_and_unknown_selectors_are_invalid_before_scope` | `TestB2NotesAndUnknownSelectorsAreInvalidBeforeScope` |
| `test_read.py::ScopeAndShape.test_B2_wrong_json_types_and_null` | `TestB2WrongJSONTypesAndNull` |
| `test_read.py::ScopeAndShape.test_B2_missing_required_keys` | `TestB2MissingRequiredKeys` |
| `test_read.py::ScopeAndShape.test_B2_item_id_bounds_and_forbidden_characters` | `TestB2ItemIDBoundsAndForbiddenCharacters` |
| `test_read.py::ScopeAndShape.test_B2_arguments_that_are_not_a_dict_and_oversize` | `TestB2ArgumentsThatAreNotADictAndOversize` |
| `test_read.py::ScopeAndShape.test_B4_reason_is_validated_then_discarded_for_reads` | `TestB4ReasonIsValidatedThenDiscardedForReads` |
| `test_read.py::ScopeAndShape.test_B4_reason_does_not_widen_scope` | `TestB4ReasonDoesNotWidenScope` |
| `test_read.py::ScopeAndShape.test_disabled_read_without_eligible_backend` | `TestDisabledReadWithoutEligibleBackend` |
| `test_read.py::Unresolved.test_D2_item_of_another_share_is_field_missing_with_no_fallback` | `TestD2ItemOfAnotherShareIsFieldMissingWithNoFallback` |
| `test_read.py::Unresolved.test_D2_unknown_item_missing_field_and_wrong_type` | `TestD2UnknownItemMissingFieldAndWrongType` |
| `test_read.py::Unresolved.test_D2_missing_field_does_not_fall_back_to_another_selector` | `TestD2MissingFieldDoesNotFallBackToAnotherSelector` |
| `test_read.py::SelectedItemJson.test_a_login_read_is_one_selected_item_json_view_and_never_a_field_view` | `TestALoginReadIsOneSelectedItemJSONViewAndNeverAFieldView` |
| `test_read.py::SelectedItemJson.test_each_login_selector_reads_only_its_own_builtin_key_and_a_same_named_custom_field_never_shadows_it` | `TestEachLoginSelectorReadsOnlyItsOwnBuiltinKeyAndASameNamedCustomFieldNeverShadowsIt` |
| `test_read.py::SelectedItemJson.test_a_custom_field_of_every_kind_named_password_never_shadows_the_builtin` | `TestACustomFieldOfEveryKindNamedPasswordNeverShadowsTheBuiltin` |
| `test_read.py::SelectedItemJson.test_an_empty_builtin_password_stays_empty_and_never_falls_back_to_a_custom_field` | `TestAnEmptyBuiltinPasswordStaysEmptyAndNeverFallsBackToACustomField` |
| `test_read.py::SelectedItemJson.test_value_is_byte_exact_for_awkward_values` | `TestValueIsByteExactForAwkwardValues` |
| `test_read.py::SelectedItemJson.test_a_trashed_login_passes_validation_as_before` | `TestATrashedLoginPassesValidationAsBefore` |
| `test_read.py::SelectedItemJson.test_an_item_of_another_type_is_field_missing_even_if_it_exposes_a_password_or_a_password_named_custom_field` | `TestAnItemOfAnotherTypeIsFieldMissingEvenIfItExposesAPasswordOrAPasswordNamedCustomField` |
| `test_read.py::SelectedItemJson.test_real_items_of_other_types_that_expose_a_password_are_field_missing_not_their_password` | `TestRealItemsOfOtherTypesThatExposeAPasswordAreFieldMissingNotTheirPassword` |
| `test_read.py::SelectedItemJson.test_a_returned_item_with_another_identity_is_a_scope_failure_judged_before_the_type` | `TestAReturnedItemWithAnotherIdentityIsAScopeFailureJudgedBeforeTheType` |
| `test_read.py::SelectedItemJson.test_a_missing_or_malformed_builtin_key_is_a_schema_failure_and_never_a_fallback` | `TestAMissingOrMalformedBuiltinKeyIsASchemaFailureAndNeverAFallback` |
| `test_read.py::SelectedItemJson.test_ill_formed_documents_are_schema_failures_with_no_value_and_one_dispatch` | `TestIllFormedDocumentsAreSchemaFailuresWithNoValueAndOneDispatch` |
| `test_read.py::SelectedItemJson.test_unknown_or_ill_formed_content_variants_are_schema_failures` | `TestUnknownOrIllFormedContentVariantsAreSchemaFailures` |
| `test_read.py::SelectedItemJson.test_text_encoding_inside_the_json` | `TestTextEncodingInsideTheJSON` |
| `test_read.py::SelectedItemJson.test_the_value_limit_is_unchanged_65535_bytes_delivered_and_one_more_is_not` | `TestTheValueLimitIsUnchanged65535BytesDeliveredAndOneMoreIsNot` |
| `test_read.py::SelectedItemJson.test_a_document_over_the_item_budget_is_a_resource_limit_with_no_value` | `TestADocumentOverTheItemBudgetIsAResourceLimitWithNoValue` |
| `test_read.py::SelectedItemJson.test_unselected_item_content_never_leaves` | `TestUnselectedItemContentNeverLeaves` |
| `test_read.py::SelectedItemJson.test_failures_carry_no_payload_in_receipts_or_logs` | `TestFailuresCarryNoPayloadInReceiptsOrLogs` |
| `test_read.py::SelectedItemJson.test_process_failures_stay_as_before_and_are_never_retried_on_another_path` | `TestProcessFailuresStayAsBeforeAndAreNeverRetriedOnAnotherPath` |
| `test_read.py::SelectedItemJson.test_an_item_id_starting_with_a_dash_is_still_a_single_token_option_on_the_json_view` | `TestAnItemIDStartingWithADashIsStillASingleTokenOptionOnTheJSONView` |
| `test_read.py::SelectedItemJson.test_scripted_port_results_for_a_login_read_follow_the_json_accounting` | `TestScriptedPortResultsForALoginReadFollowTheJSONAccounting` |
| `test_read.py::Sessions.test_E1_locked_and_expired` | `TestE1LockedAndExpired` |
| `test_read.py::Sessions.test_E2_unknown_session_is_upstream_and_stderr_stays_out` | `TestE2UnknownSessionIsUpstreamAndStderrStaysOut` |
| `test_read.py::Sessions.test_permission_and_other_classes` | `TestPermissionAndOtherClasses` |
| `test_read.py::Sessions.test_E3_reads_only_ever_run_item_view` | `TestE3ReadsOnlyEverRunItemView` |
| `test_read.py::PortResults.test_I1_limit_and_timeout_deliver_nothing_even_if_the_output_looks_valid` | `TestI1LimitAndTimeoutDeliverNothingEvenIfTheOutputLooksValid` |
| `test_read.py::PortResults.test_I1_spawn_failure_and_runner_exception_are_upstream` | `TestI1SpawnFailureAndRunnerExceptionAreUpstream` |
| `test_read.py::PortResults.test_I1_malformed_and_unclassified_output` | `TestI1MalformedAndUnclassifiedOutput` |
| `test_read.py::PortResults.test_I1_contained_false_with_validated_output_still_delivers_the_value` | `TestI1ContainedFalseWithValidatedOutputStillDeliversTheValue` |
| `test_read.py::PortResults.test_I1_contained_false_without_validated_output_is_upstream` | `TestI1ContainedFalseWithoutValidatedOutputIsUpstream` |
| `test_read.py::PortResults.test_I1_nothing_is_retried` | `TestI1NothingIsRetried` |
| `test_read.py::PortResults.test_I1_the_core_never_exposes_a_value_from_a_non_success_port_result` | `TestI1TheCoreNeverExposesAValueFromANonSuccessPortResult` |
| `test_read.py::PortResults.test_I1_the_core_rechecks_stderr_and_value_size_against_its_own_budgets` | `TestI1TheCoreRechecksStderrAndValueSizeAgainstItsOwnBudgets` |
| `test_read.py::PortResults.test_I1_a_port_that_returns_garbage_is_upstream_unavailable_and_exposes_no_value` | `TestI1APortThatReturnsGarbageIsUpstreamUnavailableAndExposesNoValue` |
| `test_read.py::PortResults.test_I1_a_port_that_raises_is_upstream_without_text` | `TestI1APortThatRaisesIsUpstreamWithoutText` |
| `test_read.py::Deadline.test_I1_a_late_fully_qualified_read_delivers_nothing` | `TestI1ALateFullyQualifiedReadDeliversNothing` |
| `test_read.py::Deadline.test_I1_the_deadline_is_exclusive_at_remaining_zero` | `TestI1TheDeadlineIsExclusiveAtRemainingZero` |
| `test_read.py::Deadline.test_I1_a_late_read_that_also_lost_containment_keeps_the_containment_precedence` | `TestI1ALateReadThatAlsoLostContainmentKeepsTheContainmentPrecedence` |
| `test_read.py::Deadline.test_I1_a_non_positive_remaining_time_is_never_dispatched` | `TestI1ANonPositiveRemainingTimeIsNeverDispatched` |
| `test_read.py::Deadline.test_I1_an_already_expired_budget_is_refused_before_the_port` | `TestI1AnAlreadyExpiredBudgetIsRefusedBeforeThePort` |
| `test_read.py::ValueFraming.test_A4_exactly_framed_values_are_delivered_unchanged` | `TestA4ExactlyFramedValuesAreDeliveredUnchanged` |
| `test_read.py::ValueFraming.test_A4_a_fully_qualified_value_after_lost_containment_still_stands` | `TestA4AFullyQualifiedValueAfterLostContainmentStillStands` |
| `test_read.py::ValueFraming.test_I1_lone_surrogates_are_not_a_representable_value` | `TestI1LoneSurrogatesAreNotARepresentableValue` |
| `test_read.py::ValueFraming.test_I1_consumption_must_cover_the_utf8_bytes_plus_the_two_quotes` | `TestI1ConsumptionMustCoverTheUTF8BytesPlusTheTwoQuotes` |
| `test_read.py::ValueFraming.test_I1_over_budget_stays_resource_limit_before_framing_is_judged` | `TestI1OverBudgetStaysResourceLimitBeforeFramingIsJudged` |
| `test_read.py::ValueFraming.test_I1_non_str_values_and_other_completions_remain_fail_closed` | `TestI1NonStrValuesAndOtherCompletionsRemainFailClosed` |
| `test_read.py::Concurrency.test_I3_read_on_a_new_directory_completes_while_the_old_directory_read_is_blocked` | `TestI3ReadOnANewDirectoryCompletesWhileTheOldDirectoryReadIsBlocked` |
| `test_read.py::Concurrency.test_D3_config_changes_while_waiting_for_the_slot_are_refused_before_the_port_call` | `TestD3ConfigChangesWhileWaitingForTheSlotAreRefusedBeforeThePortCall` |
| `test_read.py::Concurrency.test_I2_fifth_concurrent_read_is_refused_and_slots_are_released_afterwards` | `TestI2FifthConcurrentReadIsRefusedAndSlotsAreReleasedAfterwards` |
| `test_read.py::Concurrency.test_I2_slot_wait_expiry_for_a_read` | `TestI2SlotWaitExpiryForARead` |
| `test_read.py::Concurrency.test_discovery_and_read_share_the_same_directory_slot_and_cap` | `TestDiscoveryAndReadShareTheSameDirectorySlotAndCap` |
| `test_selected_read.py::Returns.test_each_field_returns_exactly_its_value` | `TestEachFieldReturnsExactlyItsValue` |
| `test_selected_read.py::Returns.test_the_value_keeps_leading_and_trailing_whitespace` | `TestTheValueKeepsLeadingAndTrailingWhitespace` |
| `test_selected_read.py::Returns.test_the_note_body_is_returned_whole` | `TestTheNoteBodyIsReturnedWhole` |
| `test_selected_read.py::Returns.test_the_same_argv_as_the_tool_path` | `TestTheSameArgvAsTheToolPath` |
| `test_selected_read.py::Refusals.test_vault_denial_refuses_before_any_runner_call` | `TestVaultDenialRefusesBeforeAnyRunnerCall` |
| `test_selected_read.py::Refusals.test_field_denial_refuses_before_any_runner_call` | `TestFieldDenialRefusesBeforeAnyRunnerCall` |
| `test_selected_read.py::Refusals.test_the_permission_is_read_from_the_current_file_on_each_call` | `TestThePermissionIsReadFromTheCurrentFileOnEachCall` |
| `test_selected_read.py::Refusals.test_an_item_of_another_vault_or_unknown_id_is_refused` | `TestAnItemOfAnotherVaultOrUnknownIDIsRefused` |
| `test_selected_read.py::Refusals.test_the_wrong_type_is_refused` | `TestTheWrongTypeIsRefused` |
| `test_selected_read.py::Refusals.test_bad_ids_are_invalid_requests` | `TestBadIDsAreInvalidRequests` |
| `test_selected_read.py::NoLeaks.test_a_returned_value_is_in_no_log_and_no_argv` | `TestAReturnedValueIsInNoLogAndNoArgv` |
| `test_selected_read.py::NoLeaks.test_exception_text_carries_only_the_fixed_outcome_and_code` | `TestExceptionTextCarriesOnlyTheFixedOutcomeAndCode` |
| `test_selected_read.py::Bootstrap.test_without_a_backend_every_read_fails_closed_and_nothing_is_logged` | `TestWithoutABackendEveryReadFailsClosedAndNothingIsLogged` |
| `test_read_title.py::Accepted.test_a_correct_unique_title_returns_the_value_after_one_listing_and_one_get` | `TestACorrectUniqueTitleReturnsTheValueAfterOneListingAndOneGet` |
| `test_read_title.py::Accepted.test_the_value_is_the_one_the_call_without_a_title_returns` | `TestTheValueIsTheOneTheCallWithoutATitleReturns` |
| `test_read_title.py::Accepted.test_the_search_permission_is_not_needed_to_read_the_title_for_the_check` | `TestTheSearchPermissionIsNotNeededToReadTheTitleForTheCheck` |
| `test_read_title.py::Accepted.test_a_title_that_only_looks_like_another_items_is_not_a_duplicate` | `TestATitleThatOnlyLooksLikeAnotherItemsIsNotADuplicate` |
| `test_read_title.py::Accepted.test_a_same_title_in_another_vault_is_not_a_duplicate` | `TestASameTitleInAnotherVaultIsNotADuplicate` |
| `test_read_title.py::Refused.test_a_vault_without_the_titles_permission_refuses_every_title_the_same_and_asks_for_nothing` | `TestAVaultWithoutTheTitlesPermissionRefusesEveryTitleTheSameAndAsksForNothing` |
| `test_read_title.py::Refused.test_a_title_that_differs_in_any_way_is_a_mismatch_and_nothing_is_read` | `TestATitleThatDiffersInAnyWayIsAMismatchAndNothingIsRead` |
| `test_read_title.py::Refused.test_an_item_whose_title_another_active_item_has_is_refused_as_not_unique_and_nothing_is_read` | `TestAnItemWhoseTitleAnotherActiveItemHasIsRefusedAsNotUniqueAndNothingIsRead` |
| `test_read_title.py::Refused.test_the_mismatch_is_checked_before_the_duplicate_and_a_missing_item_is_field_missing` | `TestTheMismatchIsCheckedBeforeTheDuplicateAndAMissingItemIsFieldMissing` |
| `test_read_title.py::Refused.test_an_item_that_is_not_active_is_not_read` | `TestAnItemThatIsNotActiveIsNotRead` |
| `test_read_title.py::Refused.test_a_title_cannot_be_used_on_the_read_permission_alone` | `TestATitleCannotBeUsedOnTheReadPermissionAlone` |
| `test_read_title.py::Refused.test_a_listing_that_cannot_prove_it_is_complete_proves_no_uniqueness` | `TestAListingThatCannotProveItIsCompleteProvesNoUniqueness` |
| `test_read_title.py::Refused.test_a_listing_that_fails_or_is_malformed_ends_the_call_before_any_value_is_read` | `TestAListingThatFailsOrIsMalformedEndsTheCallBeforeAnyValueIsRead` |
| `test_read_title.py::Shape.test_a_call_without_a_title_or_with_a_bad_one_is_invalid_and_starts_nothing` | `TestACallWithoutATitleOrWithABadOneIsInvalidAndStartsNothing` |
| `test_read_title.py::Shape.test_a_title_as_long_as_a_search_query_may_be_is_a_mismatch_not_a_shape_error` | `TestATitleAsLongAsASearchQueryMayBeIsAMismatchNotAShapeError` |
| `test_read_title.py::Shape.test_the_title_check_is_no_argument_of_the_call` | `TestTheTitleCheckIsNoArgumentOfTheCall` |
| `test_read_title.py::Bounds.test_a_request_over_the_size_limit_is_invalid_before_the_vault_is_looked_up` | `TestARequestOverTheSizeLimitIsInvalidBeforeTheVaultIsLookedUp` |
| `test_read_title.py::Bounds.test_a_vault_name_or_reason_over_one_mebibyte_is_invalid_whatever_the_request_limit_is` | `TestAVaultNameOrReasonOverOneMebibyteIsInvalidWhateverTheRequestLimitIs` |
| `test_read_title.py::Bounds.test_an_item_id_of_one_byte_is_a_valid_id` | `TestAnItemIDOfOneByteIsAValidID` |
| `test_read_title.py::TitleListing.test_the_listing_is_made_in_the_bound_session_for_the_bound_vault` | `TestTheListingIsMadeInTheBoundSessionForTheBoundVault` |
| `test_read_title.py::TitleListing.test_a_listing_that_returns_after_the_deadline_is_never_accepted_and_the_deadline_itself_is_late` | `TestAListingThatReturnsAfterTheDeadlineIsNeverAcceptedAndTheDeadlineItselfIsLate` |
| `test_read_title.py::TitleListing.test_a_result_that_is_no_port_result_ends_the_call_as_upstream_unavailable` | `TestAResultThatIsNoPortResultEndsTheCallAsUpstreamUnavailable` |
| `test_read_title.py::TitleListing.test_a_listing_that_lost_its_process_but_is_complete_and_valid_stands` | `TestAListingThatLostItsProcessButIsCompleteAndValidStands` |
| `test_read_title.py::TitleListing.test_the_record_ceiling_counts_the_listing_from_zero` | `TestTheRecordCeilingCountsTheListingFromZero` |
| `test_read_title.py::WithoutATitle.test_the_untitled_read_asks_for_the_item_only_and_takes_no_title` | `TestTheUntitledReadAsksForTheItemOnlyAndTakesNoTitle` |
| `test_read_title.py::WithoutATitle.test_the_untitled_read_works_in_a_vault_without_titles` | `TestTheUntitledReadWorksInAVaultWithoutTitles` |
| `test_read_title.py::WithoutATitle.test_the_titled_call_is_the_default` | `TestTheTitledCallIsTheDefault` |
| `test_read_title.py::WithoutATitle.test_the_flag_changes_nothing_for_the_other_operations` | `TestTheFlagChangesNothingForTheOtherOperations` |
| `test_note.py::SelectedNote.test_N1_value_is_byte_exact_for_awkward_notes` | `TestN1ValueIsByteExactForAwkwardNotes` |
| `test_note.py::SelectedNote.test_N1_exact_json_argv_and_spec_for_a_note_read` | `TestN1ExactJSONArgvAndSpecForANoteRead` |
| `test_note.py::SelectedNote.test_N1_item_id_starting_with_a_dash_is_a_single_token_option` | `TestN1ItemIDStartingWithADashIsASingleTokenOption` |
| `test_note.py::SelectedNote.test_N1_the_second_vault_uses_its_own_bound_share` | `TestN1TheSecondVaultUsesItsOwnBoundShare` |
| `test_note.py::SelectedNote.test_N1_log_record_is_the_standard_one_with_operation_read_note` | `TestN1LogRecordIsTheStandardOneWithOperationReadNote` |
| `test_note.py::SelectedNote.test_N1_the_note_appears_only_in_the_value_field` | `TestN1TheNoteAppearsOnlyInTheValueField` |
| `test_note.py::ScopeAndConfig.test_N2_config_accepts_note_body_and_status_lists_read_note` | `TestN2ConfigAcceptsNoteBodyAndStatusListsReadNote` |
| `test_note.py::ScopeAndConfig.test_N2_a_note_is_readable_only_where_note_body_is_configured` | `TestN2ANoteIsReadableOnlyWhereNoteBodyIsConfigured` |
| `test_note.py::ScopeAndConfig.test_N2_search_permission_is_not_note_permission_and_vice_versa` | `TestN2SearchPermissionIsNotNotePermissionAndViceVersa` |
| `test_note.py::ScopeAndConfig.test_N2_login_permission_does_not_read_notes_and_note_permission_does_not_read_logins` | `TestN2LoginPermissionDoesNotReadNotesAndNotePermissionDoesNotReadLogins` |
| `test_note.py::ScopeAndConfig.test_N2_read_login_still_refuses_the_note_selector` | `TestN2ReadLoginStillRefusesTheNoteSelector` |
| `test_note.py::ScopeAndConfig.test_N2_scope_is_read_from_the_current_file` | `TestN2ScopeIsReadFromTheCurrentFile` |
| `test_note.py::RequestShape.test_N2_unknown_and_upstream_arguments_are_invalid` | `TestN2UnknownAndUpstreamArgumentsAreInvalid` |
| `test_note.py::RequestShape.test_N2_wrong_json_types_and_null` | `TestN2WrongJSONTypesAndNull` |
| `test_note.py::RequestShape.test_N2_missing_required_keys` | `TestN2MissingRequiredKeys` |
| `test_note.py::RequestShape.test_N2_item_id_bounds_and_forbidden_characters` | `TestN2ItemIDBoundsAndForbiddenCharacters` |
| `test_note.py::RequestShape.test_N2_arguments_that_are_not_a_dict_and_oversize` | `TestN2ArgumentsThatAreNotADictAndOversize` |
| `test_note.py::RequestShape.test_N2_reason_is_validated_then_discarded_and_confers_no_authority` | `TestN2ReasonIsValidatedThenDiscardedAndConfersNoAuthority` |
| `test_note.py::Binding.test_N3_every_other_item_type_is_field_missing_and_never_leaks_its_content` | `TestN3EveryOtherItemTypeIsFieldMissingAndNeverLeaksItsContent` |
| `test_note.py::Binding.test_N3_a_returned_item_with_another_identity_is_a_scope_failure` | `TestN3AReturnedItemWithAnotherIdentityIsAScopeFailure` |
| `test_note.py::Binding.test_N3_schema_is_judged_before_identity_including_the_note_unit_payload` | `TestN3SchemaIsJudgedBeforeIdentityIncludingTheNoteUnitPayload` |
| `test_note.py::Binding.test_N3_identity_is_judged_before_type` | `TestN3IdentityIsJudgedBeforeType` |
| `test_note.py::Binding.test_N3_an_item_id_of_another_share_is_a_qualified_item_not_resolved` | `TestN3AnItemIDOfAnotherShareIsAQualifiedItemNotResolved` |
| `test_note.py::Binding.test_N3_item_state_is_validated_not_filtered` | `TestN3ItemStateIsValidatedNotFiltered` |
| `test_note.py::BuiltinOnly.test_N4_custom_fields_named_like_a_note_are_never_selected` | `TestN4CustomFieldsNamedLikeANoteAreNeverSelected` |
| `test_note.py::BuiltinOnly.test_N4_a_timestamp_custom_field_and_many_custom_fields_do_not_matter` | `TestN4ATimestampCustomFieldAndManyCustomFieldsDoNotMatter` |
| `test_note.py::BuiltinOnly.test_N4_an_empty_builtin_note_is_a_successful_empty_string_never_a_fallback` | `TestN4AnEmptyBuiltinNoteIsASuccessfulEmptyStringNeverAFallback` |
| `test_note.py::BuiltinOnly.test_N4_a_custom_item_section_field_named_note_does_not_turn_a_custom_item_into_a_note` | `TestN4ACustomItemSectionFieldNamedNoteDoesNotTurnACustomItemIntoANote` |
| `test_note.py::BuiltinOnly.test_N4_absent_null_or_mistyped_builtin_note_is_a_schema_failure` | `TestN4AbsentNullOrMistypedBuiltinNoteIsASchemaFailure` |
| `test_note.py::StrictSchema.test_N5_raw_stdout_defects_are_schema_failures_with_no_value` | `TestN5RawStdoutDefectsAreSchemaFailuresWithNoValue` |
| `test_note.py::StrictSchema.test_N5_missing_extra_and_mistyped_schema_paths_are_schema_failures` | `TestN5MissingExtraAndMistypedSchemaPathsAreSchemaFailures` |
| `test_note.py::StrictSchema.test_N5_valid_variations_are_accepted` | `TestN5ValidVariationsAreAccepted` |
| `test_note.py::StrictSchema.test_N5_key_order_and_whitespace_do_not_matter` | `TestN5KeyOrderAndWhitespaceDoNotMatter` |
| `test_note.py::StrictSchema.test_N5_a_surrogate_pair_escape_is_one_character_and_escapes_are_decoded` | `TestN5ASurrogatePairEscapeIsOneCharacterAndEscapesAreDecoded` |
| `test_note.py::Budgets.test_N6_item_json_larger_than_the_note_limit_but_within_its_own_budget_is_delivered` | `TestN6ItemJSONLargerThanTheNoteLimitButWithinItsOwnBudgetIsDelivered` |
| `test_note.py::Budgets.test_N6_item_json_exactly_at_the_budget_is_delivered_one_byte_more_is_not` | `TestN6ItemJSONExactlyAtTheBudgetIsDeliveredOneByteMoreIsNot` |
| `test_note.py::Budgets.test_N6_note_exactly_at_the_value_limit_is_delivered_one_byte_more_is_not` | `TestN6NoteExactlyAtTheValueLimitIsDeliveredOneByteMoreIsNot` |
| `test_note.py::Budgets.test_N6_oversize_stdout_and_stderr_deliver_nothing` | `TestN6OversizeStdoutAndStderrDeliverNothing` |
| `test_note.py::Budgets.test_N6_stderr_exactly_at_its_limit_is_within_budget` | `TestN6StderrExactlyAtItsLimitIsWithinBudget` |
| `test_note.py::Budgets.test_N6_smaller_core_limits_apply_to_both_budgets` | `TestN6SmallerCoreLimitsApplyToBothBudgets` |
| `test_note.py::Budgets.test_N6_the_core_rechecks_the_value_size_and_accounting_against_its_own_budgets` | `TestN6TheCoreRechecksTheValueSizeAndAccountingAgainstItsOwnBudgets` |
| `test_note.py::Budgets.test_N6_consumption_cannot_be_smaller_than_the_value_it_claims_to_have_read` | `TestN6ConsumptionCannotBeSmallerThanTheValueItClaimsToHaveRead` |
| `test_note.py::Budgets.test_N6_unrepresentable_or_non_text_values_are_schema_failures` | `TestN6UnrepresentableOrNonTextValuesAreSchemaFailures` |
| `test_note.py::Budgets.test_N6_other_completions_never_expose_a_value` | `TestN6OtherCompletionsNeverExposeAValue` |
| `test_note.py::ProcessFailures.test_N7_spawn_failure_and_runner_exception_are_upstream_without_text` | `TestN7SpawnFailureAndRunnerExceptionAreUpstreamWithoutText` |
| `test_note.py::ProcessFailures.test_N7_unclassified_and_classified_errors` | `TestN7UnclassifiedAndClassifiedErrors` |
| `test_note.py::ProcessFailures.test_N7_containment_follows_the_validated_read_rule` | `TestN7ContainmentFollowsTheValidatedReadRule` |
| `test_note.py::ProcessFailures.test_N7_a_lost_process_never_vouches_for_a_wrong_item` | `TestN7ALostProcessNeverVouchesForAWrongItem` |
| `test_note.py::ProcessFailures.test_N7_nothing_is_retried_and_only_the_json_view_form_ever_runs` | `TestN7NothingIsRetriedAndOnlyTheJSONViewFormEverRuns` |
| `test_note.py::Deadline.test_N7_a_late_fully_qualified_note_delivers_nothing` | `TestN7ALateFullyQualifiedNoteDeliversNothing` |
| `test_note.py::Deadline.test_N7_the_deadline_is_exclusive_at_remaining_zero` | `TestN7TheDeadlineIsExclusiveAtRemainingZero` |
| `test_note.py::Deadline.test_N7_a_late_note_that_also_lost_containment_keeps_the_containment_precedence` | `TestN7ALateNoteThatAlsoLostContainmentKeepsTheContainmentPrecedence` |
| `test_note.py::Deadline.test_N7_the_port_request_carries_the_bound_ids_and_a_positive_allowance` | `TestN7ThePortRequestCarriesTheBoundIDsAndAPositiveAllowance` |
| `test_note.py::Eligibility.test_N9_no_contract_listing_read_note_no_host_no_port_or_two_contracts_is_capability_disabled` | `TestN9NoContractListingReadNoteNoHostNoPortOrTwoContractsIsCapabilityDisabled` |
| `test_note.py::Eligibility.test_N9_a_note_read_needs_no_selector_token_and_a_login_selector_map_does_not_enable_it` | `TestN9ANoteReadNeedsNoSelectorTokenAndALoginSelectorMapDoesNotEnableIt` |
| `test_note.py::Eligibility.test_N9_status_enabled_follows_the_contract_operations` | `TestN9StatusEnabledFollowsTheContractOperations` |
| `test_note.py::Eligibility.test_N9_status_for_a_note_only_vault_lists_no_login_operation` | `TestN9StatusForANoteOnlyVaultListsNoLoginOperation` |
| `test_note.py::Journey.test_N9_a_correct_note_gets_200_a_wrong_one_401_and_a_refused_read_never_reaches_the_transport` | `TestN9ACorrectNoteGets200AWrongOne401AndARefusedReadNeverReachesTheTransport` |
| `test_note.py::Journey.test_N9_login_and_discovery_journeys_are_unchanged_beside_the_note_tool` | `TestN9LoginAndDiscoveryJourneysAreUnchangedBesideTheNoteTool` |
| `test_note.py::Concurrency.test_N9_config_changes_while_waiting_for_the_slot_are_refused_before_the_port_call` | `TestN9ConfigChangesWhileWaitingForTheSlotAreRefusedBeforeThePortCall` |
| `test_note.py::Concurrency.test_N9_a_note_read_on_a_new_directory_completes_while_the_old_directory_read_is_blocked` | `TestN9ANoteReadOnANewDirectoryCompletesWhileTheOldDirectoryReadIsBlocked` |
| `test_note.py::Concurrency.test_N9_fifth_concurrent_call_is_refused_and_slots_are_released_afterwards` | `TestN9FifthConcurrentCallIsRefusedAndSlotsAreReleasedAfterwards` |
| `test_note.py::Concurrency.test_N9_slot_wait_expiry_for_a_note_read` | `TestN9SlotWaitExpiryForANoteRead` |
| `test_note.py::Concurrency.test_N9_login_discovery_and_note_reads_share_the_same_directory_slot_and_cap` | `TestN9LoginDiscoveryAndNoteReadsShareTheSameDirectorySlotAndCap` |
| `test_note.py::LeakSweep.test_N8_unselected_sentinels_are_absent_from_receipts_logs_argv_and_reprs` | `TestN8UnselectedSentinelsAreAbsentFromReceiptsLogsArgvAndReprs` |
| `test_note.py::LeakSweep.test_N8_adapter_results_and_process_outcomes_carry_and_show_only_the_note` | `TestN8AdapterResultsAndProcessOutcomesCarryAndShowOnlyTheNote` |
| `test_note.py::LeakSweep.test_N8_no_component_retains_the_document_or_the_note_after_a_call` | `TestN8NoComponentRetainsTheDocumentOrTheNoteAfterACall` |
| `test_note.py::LeakSweep.test_N8_every_failed_result_carries_no_value_and_no_text` | `TestN8EveryFailedResultCarriesNoValueAndNoText` |
| `test_note.py::AdapterBoundary.test_N3_the_adapter_refuses_a_request_its_contract_or_selector_does_not_allow_without_running_anything` | `TestN3TheAdapterRefusesARequestItsContractOrSelectorDoesNotAllowWithoutRunningAnything` |
| `test_note.py::AdapterBoundary.test_N3_without_a_bound_vault_id_the_returned_item_cannot_be_bound_and_is_not_delivered` | `TestN3WithoutABoundVaultIDTheReturnedItemCannotBeBoundAndIsNotDelivered` |
| `test_note.py::AdapterBoundary.test_N3_the_returned_item_is_bound_to_the_requests_ids_not_to_the_configuration` | `TestN3TheReturnedItemIsBoundToTheRequestsIDsNotToTheConfiguration` |
| `test_write.py::Create.test_a_login_create_sends_the_content_on_stdin_only_and_identifies_the_new_item` | `TestALoginCreateSendsTheContentOnStdinOnlyAndIdentifiesTheNewItem` |
| `test_write.py::Create.test_a_note_create_sends_title_and_body_on_stdin_only` | `TestANoteCreateSendsTitleAndBodyOnStdinOnly` |
| `test_write.py::Create.test_a_title_only_create_and_an_empty_value_are_allowed` | `TestATitleOnlyCreateAndAnEmptyValueAreAllowed` |
| `test_write.py::Create.test_awkward_values_reach_the_cli_exactly_and_never_the_argv` | `TestAwkwardValuesReachTheCLIExactlyAndNeverTheArgv` |
| `test_write.py::Create.test_the_created_item_can_be_read_back_with_the_existing_read_tools` | `TestTheCreatedItemCanBeReadBackWithTheExistingReadTools` |
| `test_write.py::Create.test_create_needs_neither_search_nor_read_permission` | `TestCreateNeedsNeitherSearchNorReadPermission` |
| `test_write.py::Create.test_a_create_lands_in_the_vault_named_by_its_key_only` | `TestACreateLandsInTheVaultNamedByItsKeyOnly` |
| `test_write.py::Create.test_the_log_record_carries_the_operation_and_outcome_but_no_content` | `TestTheLogRecordCarriesTheOperationAndOutcomeButNoContent` |
| `test_write.py::Create.test_the_bare_id_the_cli_prints_becomes_the_item_id_bound_to_the_requested_vault_only` | `TestTheBareIDTheCLIPrintsBecomesTheItemIDBoundToTheRequestedVaultOnly` |
| `test_write.py::Create.test_anything_but_one_bare_id_line_still_proves_the_create_by_the_exit_and_omits_the_id` | `TestAnythingButOneBareIDLineStillProvesTheCreateByTheExitAndOmitsTheID` |
| `test_write.py::Create.test_a_json_document_that_names_another_share_is_never_trusted_and_changes_no_outcome` | `TestAJSONDocumentThatNamesAnotherShareIsNeverTrustedAndChangesNoOutcome` |
| `test_write.py::Create.test_the_binding_says_requested_and_a_readback_confirms_the_id_in_that_vault_only` | `TestTheBindingSaysRequestedAndAReadbackConfirmsTheIDInThatVaultOnly` |
| `test_write.py::Scope.test_create_is_off_unless_its_own_flag_is_true_and_update_never_enables_it` | `TestCreateIsOffUnlessItsOwnFlagIsTrueAndUpdateNeverEnablesIt` |
| `test_write.py::Scope.test_the_create_flag_is_per_vault` | `TestTheCreateFlagIsPerVault` |
| `test_write.py::Scope.test_unknown_vaults_and_other_vault_ids_are_refused_before_dispatch` | `TestUnknownVaultsAndOtherVaultIDsAreRefusedBeforeDispatch` |
| `test_write.py::Scope.test_permissions_are_read_from_the_current_file_on_every_call` | `TestPermissionsAreReadFromTheCurrentFileOnEveryCall` |
| `test_write.py::Scope.test_no_backend_or_unbound_operation_is_capability_disabled_and_starts_nothing` | `TestNoBackendOrUnboundOperationIsCapabilityDisabledAndStartsNothing` |
| `test_write.py::Scope.test_write_flags_must_be_booleans_and_unknown_vault_keys_stay_invalid` | `TestWriteFlagsMustBeBooleansAndUnknownVaultKeysStayInvalid` |
| `test_write.py::Scope.test_status_lists_each_write_operation_only_where_its_flag_is_on` | `TestStatusListsEachWriteOperationOnlyWhereItsFlagIsOn` |
| `test_write.py::Requests.test_malformed_create_requests_are_refused_before_dispatch` | `TestMalformedCreateRequestsAreRefusedBeforeDispatch` |
| `test_write.py::Requests.test_a_note_create_accepts_only_the_note_selector_and_a_login_create_only_login_selectors` | `TestANoteCreateAcceptsOnlyTheNoteSelectorAndALoginCreateOnlyLoginSelectors` |
| `test_write.py::Requests.test_non_dict_arguments_are_invalid` | `TestNonDictArgumentsAreInvalid` |
| `test_write.py::Requests.test_the_reason_is_validated_then_discarded` | `TestTheReasonIsValidatedThenDiscarded` |
| `test_write.py::Outcomes.test_a_timeout_after_the_create_was_committed_is_uncertain_and_never_retried` | `TestATimeoutAfterTheCreateWasCommittedIsUncertainAndNeverRetried` |
| `test_write.py::Outcomes.test_every_unproved_ending_is_uncertain_with_exactly_one_spawn` | `TestEveryUnprovedEndingIsUncertainWithExactlyOneSpawn` |
| `test_write.py::Outcomes.test_a_start_whose_input_was_not_fully_handed_to_the_child_is_uncertain_even_on_exit_zero` | `TestAStartWhoseInputWasNotFullyHandedToTheChildIsUncertainEvenOnExitZero` |
| `test_write.py::Outcomes.test_short_input_never_turns_into_made_for_any_ending_or_kind` | `TestShortInputNeverTurnsIntoMadeForAnyEndingOrKind` |
| `test_write.py::Outcomes.test_a_proving_error_class_still_wins_over_short_input` | `TestAProvingErrorClassStillWinsOverShortInput` |
| `test_write.py::Outcomes.test_a_qualified_class_that_does_not_prove_no_change_stays_uncertain` | `TestAQualifiedClassThatDoesNotProveNoChangeStaysUncertain` |
| `test_write.py::Outcomes.test_a_qualified_class_that_proves_no_change_maps_by_category` | `TestAQualifiedClassThatProvesNoChangeMapsByCategory` |
| `test_write.py::Outcomes.test_a_proving_class_with_a_non_exit_ending_is_still_uncertain` | `TestAProvingClassWithANonExitEndingIsStillUncertain` |
| `test_write.py::Outcomes.test_a_process_that_never_started_changes_nothing` | `TestAProcessThatNeverStartedChangesNothing` |
| `test_write.py::Outcomes.test_lost_containment_does_not_downgrade_a_proved_success` | `TestLostContainmentDoesNotDowngradeAProvedSuccess` |
| `test_write.py::Outcomes.test_scripted_port_results_follow_the_write_rules` | `TestScriptedPortResultsFollowTheWriteRules` |
| `test_write.py::UncertainPort.test_a_port_that_raises_after_it_was_called_is_an_unproved_write_for_both_kinds` | `TestAPortThatRaisesAfterItWasCalledIsAnUnprovedWriteForBothKinds` |
| `test_write.py::UncertainPort.test_the_log_of_a_raising_port_carries_neither_the_exception_nor_the_content` | `TestTheLogOfARaisingPortCarriesNeitherTheExceptionNorTheContent` |
| `test_write.py::UncertainPort.test_a_result_that_is_not_a_write_result_is_an_unproved_write` | `TestAResultThatIsNotAWriteResultIsAnUnprovedWrite` |
| `test_write.py::UncertainPort.test_a_result_with_an_unknown_dispatch_is_an_unproved_write` | `TestAResultWithAnUnknownDispatchIsAnUnprovedWrite` |
| `test_write.py::UncertainPort.test_a_valid_not_started_result_is_the_only_port_answer_that_proves_no_change` | `TestAValidNotStartedResultIsTheOnlyPortAnswerThatProvesNoChange` |
| `test_write.py::UncertainPort.test_positive_control_a_valid_started_success_is_still_made_with_the_id` | `TestPositiveControlAValidStartedSuccessIsStillMadeWithTheID` |
| `test_write.py::UncertainPort.test_a_started_write_with_an_unproved_ending_is_still_uncertain_through_the_scripted_port` | `TestAStartedWriteWithAnUnprovedEndingIsStillUncertainThroughTheScriptedPort` |
| `test_write.py::UncertainPort.test_every_refusal_before_the_port_is_called_stays_no_change_and_never_calls_it` | `TestEveryRefusalBeforeThePortIsCalledStaysNoChangeAndNeverCallsIt` |
| `test_write.py::UncertainPort.test_a_raising_port_for_an_update_the_contract_claims_is_also_unproved` | `TestARaisingPortForAnUpdateTheContractClaimsIsAlsoUnproved` |
| `test_write.py::UncertainPort.test_the_short_input_fix_still_holds_through_the_real_adapter` | `TestTheShortInputFixStillHoldsThroughTheRealAdapter` |
| `test_write.py::UpdateBoundary.test_update_is_off_unless_its_own_flag_is_true` | `TestUpdateIsOffUnlessItsOwnFlagIsTrue` |
| `test_write.py::UpdateBoundary.test_with_the_flag_on_update_is_capability_disabled_and_starts_nothing` | `TestWithTheFlagOnUpdateIsCapabilityDisabledAndStartsNothing` |
| `test_write.py::UpdateBoundary.test_update_requests_are_validated_before_anything_else` | `TestUpdateRequestsAreValidatedBeforeAnythingElse` |
| `test_trash_list_restore.py::Contract.test_both_operations_are_bound_by_the_community_contract_only_and_its_identity_is_unchanged` | `TestBothOperationsAreBoundByTheCommunityContractOnlyAndItsIdentityIsUnchanged` |
| `test_trash_list_restore.py::Contract.test_no_permanent_deletion_operation_exists` | `TestNoPermanentDeletionOperationExists` |
| `test_trash_list_restore.py::ArgvShapes.test_the_two_new_shapes_are_exact_and_the_builders_make_only_them` | `TestTheTwoNewShapesAreExactAndTheBuildersMakeOnlyThem` |
| `test_trash_list_restore.py::ArgvShapes.test_no_other_trash_shape_can_be_expressed` | `TestNoOtherTrashShapeCanBeExpressed` |
| `test_trash_list_restore.py::ArgvShapes.test_stdin_is_never_allowed_for_either_shape` | `TestStdinIsNeverAllowedForEitherShape` |
| `test_trash_list_restore.py::TrashList.test_the_answer_holds_exactly_the_vaults_trashed_ids_titles_and_types_and_no_secret_value` | `TestTheAnswerHoldsExactlyTheVaultsTrashedIDsTitlesAndTypesAndNoSecretValue` |
| `test_trash_list_restore.py::TrashList.test_each_row_is_judged_alone_the_title_of_an_unnamed_row_is_empty_and_the_order_is_by_id` | `TestEachRowIsJudgedAloneTheTitleOfAnUnnamedRowIsEmptyAndTheOrderIsByID` |
| `test_trash_list_restore.py::TrashList.test_both_settings_are_needed_and_nothing_starts_without_them` | `TestBothSettingsAreNeededAndNothingStartsWithoutThem` |
| `test_trash_list_restore.py::TrashList.test_status_lists_the_operation_only_where_both_settings_are_on` | `TestStatusListsTheOperationOnlyWhereBothSettingsAreOn` |
| `test_trash_list_restore.py::TrashList.test_a_row_of_another_share_is_a_scope_failure_as_in_the_item_listing_and_nothing_is_shown` | `TestARowOfAnotherShareIsAScopeFailureAsInTheItemListingAndNothingIsShown` |
| `test_trash_list_restore.py::TrashList.test_a_row_that_is_not_trashed_is_malformed` | `TestARowThatIsNotTrashedIsMalformed` |
| `test_trash_list_restore.py::TrashList.test_the_strict_row_and_envelope_rules_of_the_item_listing_apply` | `TestTheStrictRowAndEnvelopeRulesOfTheItemListingApply` |
| `test_trash_list_restore.py::TrashList.test_two_rows_with_one_id_and_different_content_are_refused` | `TestTwoRowsWithOneIDAndDifferentContentAreRefused` |
| `test_trash_list_restore.py::TrashList.test_a_listing_the_producer_marks_partial_is_incomplete_but_still_shows_what_it_listed` | `TestAListingTheProducerMarksPartialIsIncompleteButStillShowsWhatItListed` |
| `test_trash_list_restore.py::TrashList.test_a_valid_empty_trash_is_complete_but_an_unreadable_vault_is_not` | `TestAValidEmptyTrashIsCompleteButAnUnreadableVaultIsNot` |
| `test_trash_list_restore.py::TrashList.test_an_empty_trash_with_a_partial_mark_or_an_inconsistent_total_is_not_complete` | `TestAnEmptyTrashWithAPartialMarkOrAnInconsistentTotalIsNotComplete` |
| `test_trash_list_restore.py::TrashList.test_more_than_a_hundred_entries_are_cut_and_said_to_be_incomplete` | `TestMoreThanAHundredEntriesAreCutAndSaidToBeIncomplete` |
| `test_trash_list_restore.py::TrashList.test_a_failing_cli_is_never_an_answer_and_is_asked_exactly_once` | `TestAFailingCLIIsNeverAnAnswerAndIsAskedExactlyOnce` |
| `test_trash_list_restore.py::TrashList.test_the_vault_pair_is_verified_first_and_a_mismatch_lists_nothing` | `TestTheVaultPairIsVerifiedFirstAndAMismatchListsNothing` |
| `test_trash_list_restore.py::TrashList.test_a_request_names_a_vault_and_a_reason_and_nothing_else` | `TestARequestNamesAVaultAndAReasonAndNothingElse` |
| `test_trash_list_restore.py::TrashList.test_the_official_backend_does_not_offer_it` | `TestTheOfficialBackendDoesNotOfferIt_Restore`, `TestTheOfficialBackendDoesNotOfferIt_TrashList` |
| `test_trash_list_restore.py::TrashList.test_the_log_record_names_no_item_title_or_value` | `TestTheLogRecordNamesNoItemTitleOrValue` |
| `test_trash_list_restore.py::Restore.test_one_trashed_item_comes_back_and_every_other_item_is_untouched` | `TestOneTrashedItemComesBackAndEveryOtherItemIsUntouched` |
| `test_trash_list_restore.py::Restore.test_a_restored_item_is_active_again_and_a_trash_restore_round_trip_changes_nothing_else` | `TestARestoredItemIsActiveAgainAndATrashRestoreRoundTripChangesNothingElse` |
| `test_trash_list_restore.py::Restore.test_the_trash_setting_alone_authorizes_it_and_nothing_else_does` | `TestTheTrashSettingAloneAuthorizesItAndNothingElseDoes` |
| `test_trash_list_restore.py::Restore.test_status_lists_the_operation_only_where_the_setting_is_on` | `TestStatusListsTheOperationOnlyWhereTheSettingIsOn` |
| `test_trash_list_restore.py::Restore.test_the_target_must_be_the_trashed_item_asked_for_before_anything_is_restored` | `TestTheTargetMustBeTheTrashedItemAskedForBeforeAnythingIsRestored` |
| `test_trash_list_restore.py::Restore.test_an_unproved_restore_is_uncertain_after_exactly_one_attempt` | `TestAnUnprovedRestoreIsUncertainAfterExactlyOneAttempt` |
| `test_trash_list_restore.py::Restore.test_exit_zero_proves_a_restore_only_together_with_the_producers_own_matching_result_object` | `TestExitZeroProvesARestoreOnlyTogetherWithTheProducersOwnMatchingResultObject` |
| `test_trash_list_restore.py::Restore.test_a_request_may_name_a_vault_and_an_item_and_nothing_else` | `TestARequestMayNameAVaultAndAnItemAndNothingElse` |
| `test_trash_list_restore.py::Restore.test_the_official_backend_does_not_offer_it` | `TestTheOfficialBackendDoesNotOfferIt_Restore`, `TestTheOfficialBackendDoesNotOfferIt_TrashList` |
| `test_trash_list_restore.py::Restore.test_the_log_record_names_no_item_title_or_value` | `TestTheLogRecordNamesNoItemTitleOrValue` |
| `test_discovery.py::Found.test_A1_enumerate_one_vault_id_type_and_exact_argv` | `TestA1EnumerateOneVaultIdTypeAndExactArgv` |
| `test_discovery.py::Found.test_A1_matches_carry_only_vault_id_type_and_never_upstream_ids_or_secrets` | `TestA1MatchesCarryOnlyVaultIdTypeAndNeverUpstreamIdsOrSecrets` |
| `test_discovery.py::Found.test_A1_states_type_filter_and_normalized_state_order` | `TestA1StatesTypeFilterAndNormalizedStateOrder` |
| `test_discovery.py::Found.test_A1_vaults_listed_in_request_order_matches_sorted_by_upstream_ids` | `TestA1VaultsListedInRequestOrderMatchesSortedByUpstreamIds` |
| `test_discovery.py::Found.test_A1_ids_are_ordinal_sorted` | `TestA1IdsAreOrdinalSorted` |
| `test_discovery.py::Found.test_A2_title_exact_found_single_identity_and_title_only_with_id_type_title` | `TestA2TitleExactFoundSingleIdentityAndTitleOnlyWithIdTypeTitle` |
| `test_discovery.py::Found.test_A2_item_id_exact_found_and_title_gated_by_projection` | `TestA2ItemIdExactFoundAndTitleGatedByProjection` |
| `test_discovery.py::Found.test_A2_item_id_exact_does_not_match_other_vaults_or_trashed_by_default` | `TestA2ItemIdExactDoesNotMatchOtherVaultsOrTrashedByDefault` |
| `test_discovery.py::Found.test_A2_comparison_is_exact_code_point_equality` | `TestA2ComparisonIsExactCodePointEquality` |
| `test_discovery.py::Found.test_A3_complete_lookup_without_match_is_not_found` | `TestA3CompleteLookupWithoutMatchIsNotFound` |
| `test_discovery.py::Disabled.test_disabled_discover_carries_empty_matches_and_null_contract_coverage` | `TestDisabledDiscoverCarriesEmptyMatchesAndNullContractCoverage` |
| `test_discovery.py::Disabled.test_disabled_when_the_operation_is_missing_from_the_contract` | `TestDisabledWhenTheOperationIsMissingFromTheContract` |
| `test_discovery.py::Disabled.test_disabled_with_two_eligible_contracts_or_no_port` | `TestDisabledWithTwoEligibleContractsOrNoPort` |
| `test_discovery.py::Scope.test_B1_unconfigured_vault_is_denied_and_not_echoed` | `TestB1UnconfiguredVaultIsDeniedAndNotEchoed` |
| `test_discovery.py::Scope.test_B1_search_off_denies_even_a_valid_request` | `TestB1SearchOffDeniesEvenAValidRequest` |
| `test_discovery.py::Scope.test_B1_titles_off_denies_title_projection_and_title_query_for_the_whole_request` | `TestB1TitlesOffDeniesTitleProjectionAndTitleQueryForTheWholeRequest` |
| `test_discovery.py::Scope.test_B1_scope_is_read_from_the_current_file_not_cached` | `TestB1ScopeIsReadFromTheCurrentFileNotCached` |
| `test_discovery.py::Scope.test_B1_read_permission_is_not_search_permission` | `TestB1ReadPermissionIsNotSearchPermission` |
| `test_discovery.py::Scope.test_B1_scope_precedes_eligibility` | `TestB1ScopePrecedesEligibility` |
| `test_discovery.py::Scope.test_B1_invalid_config_precedes_scope` | `TestB1InvalidConfigPrecedesScope` |
| `test_discovery.py::Shape.test_B2_unknown_and_upstream_arguments` | `TestB2UnknownAndUpstreamArguments` |
| `test_discovery.py::Shape.test_B2_wrong_json_types_and_null_for_every_field` | `TestB2WrongJsonTypesAndNullForEveryField` |
| `test_discovery.py::Shape.test_B2_limit_bounds` | `TestB2LimitBounds` |
| `test_discovery.py::Shape.test_B2_query_rules_per_mode` | `TestB2QueryRulesPerMode` |
| `test_discovery.py::Shape.test_B2_item_id_exact_needs_exactly_one_vault` | `TestB2ItemIdExactNeedsExactlyOneVault` |
| `test_discovery.py::Shape.test_B2_vault_list_rules` | `TestB2VaultListRules` |
| `test_discovery.py::Shape.test_B2_enum_values` | `TestB2EnumValues` |
| `test_discovery.py::Shape.test_B2_missing_required_keys` | `TestB2MissingRequiredKeys` |
| `test_discovery.py::Shape.test_B2_arguments_that_are_not_a_dict` | `TestB2ArgumentsThatAreNotADict` |
| `test_discovery.py::Shape.test_B2_oversize_request` | `TestB2OversizeRequest` |
| `test_discovery.py::Shape.test_B2_invalid_unicode_and_control_characters` | `TestB2InvalidUnicodeAndControlCharacters` |
| `test_discovery.py::Shape.test_B2_shape_precedes_reason_snapshot_and_scope` | `TestB2ShapePrecedesReasonSnapshotAndScope` |
| `test_discovery.py::Shape.test_B2_non_string_keys_and_hostile_values_never_reach_dispatch` | `TestB2NonStringKeysAndHostileValuesNeverReachDispatch` |
| `test_discovery.py::Reasons.test_B4_invalid_reasons_are_refused_with_zero_invocations` | `TestB4InvalidReasonsAreRefusedWithZeroInvocations` |
| `test_discovery.py::Reasons.test_B4_valid_reason_is_discarded_everywhere` | `TestB4ValidReasonIsDiscardedEverywhere` |
| `test_discovery.py::Reasons.test_B4_reason_is_checked_before_snapshot_and_scope` | `TestB4ReasonIsCheckedBeforeSnapshotAndScope` |
| `test_discovery.py::Reasons.test_B4_reason_is_not_an_authority` | `TestB4ReasonIsNotAnAuthority` |
| `test_discovery.py::Ambiguity.test_C1_same_title_in_two_vaults_is_ambiguous_without_selection` | `TestC1SameTitleInTwoVaultsIsAmbiguousWithoutSelection` |
| `test_discovery.py::Ambiguity.test_C1_same_title_twice_in_one_vault_is_ambiguous` | `TestC1SameTitleTwiceInOneVaultIsAmbiguous` |
| `test_discovery.py::Ambiguity.test_C1_unique_title_across_two_vaults_is_found` | `TestC1UniqueTitleAcrossTwoVaultsIsFound` |
| `test_discovery.py::Ambiguity.test_C2_more_matches_than_limit_is_incomplete_with_sorted_prefix` | `TestC2MoreMatchesThanLimitIsIncompleteWithSortedPrefix` |
| `test_discovery.py::Ambiguity.test_C2_exactly_limit_matches_is_complete` | `TestC2ExactlyLimitMatchesIsComplete` |
| `test_discovery.py::Ambiguity.test_C2_exact_modes_also_report_limit_not_ambiguity` | `TestC2ExactModesAlsoReportLimitNotAmbiguity` |
| `test_discovery.py::Ambiguity.test_C2_prefix_is_taken_after_global_sort_across_vaults` | `TestC2PrefixIsTakenAfterGlobalSortAcrossVaults` |
| `test_discovery.py::Ambiguity.test_C3_uncovered_requested_state_is_coverage_unknown_never_not_found` | `TestC3UncoveredRequestedStateIsCoverageUnknownNeverNotFound` |
| `test_discovery.py::Ambiguity.test_C3_coverage_unknown_never_establishes_a_unique_result` | `TestC3CoverageUnknownNeverEstablishesAUniqueResult` |
| `test_discovery.py::Ambiguity.test_C3_unproved_restrictions_are_coverage_unknown` | `TestC3UnprovedRestrictionsAreCoverageUnknown` |
| `test_discovery.py::Ambiguity.test_C3_listing_complete_false_is_coverage_unknown` | `TestC3ListingCompleteFalseIsCoverageUnknown` |
| `test_discovery.py::Ambiguity.test_C3_one_incomplete_vault_makes_the_whole_answer_incomplete` | `TestC3OneIncompleteVaultMakesTheWholeAnswerIncomplete` |
| `test_discovery.py::PositiveExactId.test_a_validated_positive_exact_id_is_found_with_incomplete_coverage_and_the_match_preserved` | `TestAValidatedPositiveExactIdIsFoundWithIncompleteCoverageAndTheMatchPreserved` |
| `test_discovery.py::PositiveExactId.test_the_positive_exact_id_also_works_for_a_requested_state_the_contract_does_not_cover` | `TestThePositiveExactIdAlsoWorksForARequestedStateTheContractDoesNotCover` |
| `test_discovery.py::PositiveExactId.test_absence_stays_coverage_unknown_never_not_found` | `TestAbsenceStaysCoverageUnknownNeverNotFound` |
| `test_discovery.py::PositiveExactId.test_title_and_enumeration_stay_coverage_unknown_even_with_a_single_match` | `TestTitleAndEnumerationStayCoverageUnknownEvenWithASingleMatch` |
| `test_discovery.py::PositiveExactId.test_conflicting_duplicates_foreign_identity_and_unknown_state_are_refused_not_found` | `TestConflictingDuplicatesForeignIdentityAndUnknownStateAreRefusedNotFound` |
| `test_discovery.py::PositiveExactId.test_an_identical_duplicate_is_still_one_identity_and_found` | `TestAnIdenticalDuplicateIsStillOneIdentityAndFound` |
| `test_discovery.py::PositiveExactId.test_true_upstream_failures_and_bounds_are_never_found` | `TestTrueUpstreamFailuresAndBoundsAreNeverFound` |
| `test_discovery.py::PositiveExactId.test_a_partial_listing_still_proves_existence_of_a_listed_id_but_not_absence` | `TestAPartialListingStillProvesExistenceOfAListedIdButNotAbsence` |
| `test_discovery.py::PositiveExactId.test_a_discovered_match_is_not_necessarily_readable_because_reads_have_their_own_permission` | `TestADiscoveredMatchIsNotNecessarilyReadableBecauseReadsHaveTheirOwnPermission` |
| `test_discovery.py::PositiveExactId.test_a_proved_complete_contract_is_unchanged` | `TestAProvedCompleteContractIsUnchanged` |
| `test_discovery.py::ObservedTitleMultiplicity.test_two_observed_matches_in_one_vault_are_ambiguous_with_incomplete_coverage_and_the_matches_listed` | `TestTwoObservedMatchesInOneVaultAreAmbiguousWithIncompleteCoverageAndTheMatchesListed` |
| `test_discovery.py::ObservedTitleMultiplicity.test_the_same_title_in_two_vaults_is_ambiguous_across_them` | `TestTheSameTitleInTwoVaultsIsAmbiguousAcrossThem` |
| `test_discovery.py::ObservedTitleMultiplicity.test_an_active_and_a_trashed_item_with_the_same_title_are_ambiguous_only_when_both_states_are_requested` | `TestAnActiveAndATrashedItemWithTheSameTitleAreAmbiguousOnlyWhenBothStatesAreRequested` |
| `test_discovery.py::ObservedTitleMultiplicity.test_a_single_exact_title_match_is_never_found_and_stays_coverage_unknown_with_the_match_listed` | `TestASingleExactTitleMatchIsNeverFoundAndStaysCoverageUnknownWithTheMatchListed` |
| `test_discovery.py::ObservedTitleMultiplicity.test_the_single_title_match_action_is_none_for_both_projections_and_every_unknown_coverage_cause` | `TestTheSingleTitleMatchActionIsNoneForBothProjectionsAndEveryUnknownCoverageCause` |
| `test_discovery.py::ObservedTitleMultiplicity.test_only_the_single_title_match_changes_every_other_partial_answer_keeps_inspect_capability` | `TestOnlyTheSingleTitleMatchChangesEveryOtherPartialAnswerKeepsInspectCapability` |
| `test_discovery.py::ObservedTitleMultiplicity.test_absence_stays_coverage_unknown_and_enumeration_is_unchanged` | `TestAbsenceStaysCoverageUnknownAndEnumerationIsUnchanged` |
| `test_discovery.py::ObservedTitleMultiplicity.test_an_identical_duplicate_row_is_one_identity_not_an_ambiguity` | `TestAnIdenticalDuplicateRowIsOneIdentityNotAnAmbiguity` |
| `test_discovery.py::ObservedTitleMultiplicity.test_conflicting_duplicates_foreign_rows_failures_and_bounds_are_unchanged` | `TestConflictingDuplicatesForeignRowsFailuresAndBoundsAreUnchanged` |
| `test_discovery.py::ObservedTitleMultiplicity.test_a_proved_complete_contract_is_unchanged` | `TestAProvedCompleteContractIsUnchanged` |
| `test_discovery_faults.py::SchemaFailures.test_C4_malformed_listing_variants_are_schema_mismatch_and_discard_everything` | `TestC4MalformedListingVariantsAreSchemaMismatchAndDiscardEverything` |
| `test_discovery_faults.py::SchemaFailures.test_C4_malformed_second_vault_discards_the_valid_first` | `TestC4MalformedSecondVaultDiscardsTheValidFirst` |
| `test_discovery_faults.py::SchemaFailures.test_C4_identical_duplicate_is_deduplicated` | `TestC4IdenticalDuplicateIsDeduplicated` |
| `test_discovery_faults.py::SchemaFailures.test_C4_identical_duplicate_does_not_create_ambiguity` | `TestC4IdenticalDuplicateDoesNotCreateAmbiguity` |
| `test_discovery_faults.py::SchemaFailures.test_C4_conflicting_duplicates_matter_even_if_filtered_out` | `TestC4ConflictingDuplicatesMatterEvenIfFilteredOut` |
| `test_discovery_faults.py::SchemaFailures.test_D1_foreign_share_or_vault_is_scope_failure_and_discards` | `TestD1ForeignShareOrVaultIsScopeFailureAndDiscards` |
| `test_discovery_faults.py::SchemaFailures.test_D1_foreign_record_in_second_vault_discards_the_first` | `TestD1ForeignRecordInSecondVaultDiscardsTheFirst` |
| `test_discovery_faults.py::SchemaFailures.test_D1_foreign_records_are_scope_failure_even_if_filtered_out_by_type_or_state` | `TestD1ForeignRecordsAreScopeFailureEvenIfFilteredOutByTypeOrState` |
| `test_discovery_faults.py::ResourceFailures.test_C5_oversize_truncated_and_timeout_are_resource_incomplete` | `TestC5OversizeTruncatedAndTimeoutAreResourceIncomplete` |
| `test_discovery_faults.py::ResourceFailures.test_C5_second_vault_timeout_retains_the_first_vault` | `TestC5SecondVaultTimeoutRetainsTheFirstVault` |
| `test_discovery_faults.py::ResourceFailures.test_C5_failed_vault_contributes_nothing_even_if_its_output_looked_valid` | `TestC5FailedVaultContributesNothingEvenIfItsOutputLookedValid` |
| `test_discovery_faults.py::ResourceFailures.test_C5_process_schema_or_scope_failure_in_second_vault_discards_both` | `TestC5ProcessSchemaOrScopeFailureInSecondVaultDiscardsBoth` |
| `test_discovery_faults.py::ResourceFailures.test_C5_scanned_record_ceiling_is_core_owned_across_vaults` | `TestC5ScannedRecordCeilingIsCoreOwnedAcrossVaults` |
| `test_discovery_faults.py::ResourceFailures.test_C5_output_and_stderr_budgets_are_shared_not_reset_per_vault` | `TestC5OutputAndStderrBudgetsAreSharedNotResetPerVault` |
| `test_discovery_faults.py::ResourceFailures.test_C5_exhausted_budget_before_next_vault_is_resource_with_first_retained` | `TestC5ExhaustedBudgetBeforeNextVaultIsResourceWithFirstRetained` |
| `test_discovery_faults.py::ResourceFailures.test_C5_wall_clock_is_shared_across_vaults` | `TestC5WallClockIsSharedAcrossVaults` |
| `test_discovery_faults.py::ResourceFailures.test_C5_wall_clock_exhausted_during_a_vault_is_a_timeout_and_the_next_is_not_dispatched` | `TestC5WallClockExhaustedDuringAVaultIsATimeoutAndTheNextIsNotDispatched` |
| `test_discovery_faults.py::Deadline.test_C5_late_result_on_the_only_vault_is_resource_incomplete_not_complete` | `TestC5LateResultOnTheOnlyVaultIsResourceIncompleteNotComplete` |
| `test_discovery_faults.py::Deadline.test_C5_late_last_vault_keeps_only_the_earlier_validated_vault` | `TestC5LateLastVaultKeepsOnlyTheEarlierValidatedVault` |
| `test_discovery_faults.py::Deadline.test_C5_late_first_vault_stops_the_call_and_retains_nothing` | `TestC5LateFirstVaultStopsTheCallAndRetainsNothing` |
| `test_discovery_faults.py::Deadline.test_C5_the_deadline_is_exclusive_at_remaining_zero` | `TestC5TheDeadlineIsExclusiveAtRemainingZero` |
| `test_discovery_faults.py::Deadline.test_C5_late_result_that_also_lost_containment_keeps_the_containment_precedence` | `TestC5LateResultThatAlsoLostContainmentKeepsTheContainmentPrecedence` |
| `test_discovery_faults.py::Deadline.test_C5_a_non_positive_remaining_time_is_never_dispatched` | `TestC5ANonPositiveRemainingTimeIsNeverDispatched` |
| `test_discovery_faults.py::Deadline.test_C5_an_exhausted_allowance_is_refused_before_the_port` | `TestC5AnExhaustedAllowanceIsRefusedBeforeThePort` |
| `test_discovery_faults.py::PortContract.test_C5_the_core_rechecks_the_stdout_and_stderr_budget_itself` | `TestC5TheCoreRechecksTheStdoutAndStderrBudgetItself` |
| `test_discovery_faults.py::PortContract.test_C5_over_budget_in_a_later_vault_keeps_only_the_validated_first` | `TestC5OverBudgetInALaterVaultKeepsOnlyTheValidatedFirst` |
| `test_discovery_faults.py::PortContract.test_E2_a_port_that_returns_garbage_is_upstream_unavailable_never_a_success` | `TestE2APortThatReturnsGarbageIsUpstreamUnavailableNeverASuccess` |
| `test_discovery_faults.py::PortContract.test_E2_a_garbage_result_in_a_later_vault_discards_the_earlier_one` | `TestE2AGarbageResultInALaterVaultDiscardsTheEarlierOne` |
| `test_discovery_faults.py::PortContract.test_E2_a_negative_consumption_cannot_grow_the_shared_budget` | `TestE2ANegativeConsumptionCannotGrowTheSharedBudget` |
| `test_discovery_faults.py::Containment.test_contained_false_on_the_last_validated_vault_stands` | `TestContainedFalseOnTheLastValidatedVaultStands` |
| `test_discovery_faults.py::Containment.test_contained_false_before_remaining_vaults_stops_the_call_and_discards` | `TestContainedFalseBeforeRemainingVaultsStopsTheCallAndDiscards` |
| `test_discovery_faults.py::Containment.test_contained_false_without_validated_output_is_upstream_and_discards` | `TestContainedFalseWithoutValidatedOutputIsUpstreamAndDiscards` |
| `test_discovery_faults.py::Sessions.test_E1_locked_and_expired_sessions` | `TestE1LockedAndExpiredSessions` |
| `test_discovery_faults.py::Sessions.test_E1_session_failure_in_second_vault_discards_first` | `TestE1SessionFailureInSecondVaultDiscardsFirst` |
| `test_discovery_faults.py::Sessions.test_E2_unknown_session_state_is_upstream_unavailable` | `TestE2UnknownSessionStateIsUpstreamUnavailable` |
| `test_discovery_faults.py::Sessions.test_permission_and_other_error_classes` | `TestPermissionAndOtherErrorClasses` |
| `test_discovery_faults.py::Sessions.test_E1_ready_session_is_the_control` | `TestE1ReadySessionIsTheControl` |
| `test_discovery_faults.py::Sessions.test_E3_every_call_runs_only_item_list` | `TestE3EveryCallRunsOnlyItemList` |
| `test_discovery_faults.py::Sessions.test_E3_a_locked_session_is_never_unlocked_or_retried` | `TestE3ALockedSessionIsNeverUnlockedOrRetried` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_pair_remapped_between_vaults` | `TestD3PairRemappedBetweenVaults` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_permission_removed_between_vaults` | `TestD3PermissionRemovedBetweenVaults` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_titles_removed_between_vaults_for_a_title_request` | `TestD3TitlesRemovedBetweenVaultsForATitleRequest` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_vault_removed_between_vaults` | `TestD3VaultRemovedBetweenVaults` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_session_value_changed_between_vaults` | `TestD3SessionValueChangedBetweenVaults` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_contract_no_longer_eligible_after_session_type_change` | `TestD3ContractNoLongerEligibleAfterSessionTypeChange` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_file_made_invalid_between_vaults` | `TestD3FileMadeInvalidBetweenVaults` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_file_deleted_between_vaults` | `TestD3FileDeletedBetweenVaults` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_unrelated_config_change_is_not_a_refusal` | `TestD3UnrelatedConfigChangeIsNotARefusal` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_added_permission_elsewhere_does_not_retarget` | `TestD3AddedPermissionElsewhereDoesNotRetarget` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_first_port_call_is_prechecked_after_slot_wait` | `TestD3FirstPortCallIsPrecheckedAfterSlotWait` |
| `test_discovery_faults.py::ConfigChangesBetweenVaults.test_D3_binding_is_to_the_snapshot_taken_at_call_start` | `TestD3BindingIsToTheSnapshotTakenAtCallStart` |
| `test_discovery_faults.py::Concurrency.test_I3_new_directory_proceeds_while_old_is_blocked_and_same_directory_waits` | `TestI3NewDirectoryProceedsWhileOldIsBlockedAndSameDirectoryWaits` |
| `test_discovery_faults.py::Concurrency.test_I3_two_vault_discovery_whose_directory_changed_is_refused_pre_port_for_the_next_vault` | `TestI3TwoVaultDiscoveryWhoseDirectoryChangedIsRefusedPrePortForTheNextVault` |
| `test_discovery_faults.py::Concurrency.test_I3_slots_are_never_removed_so_a_returning_directory_still_excludes` | `TestI3SlotsAreNeverRemovedSoAReturningDirectoryStillExcludes` |
| `test_discovery_faults.py::Concurrency.test_I2_fifth_concurrent_call_is_refused_without_dispatch` | `TestI2FifthConcurrentCallIsRefusedWithoutDispatch` |
| `test_discovery_faults.py::Concurrency.test_I2_the_cap_counts_calls_on_every_directory` | `TestI2TheCapCountsCallsOnEveryDirectory` |
| `test_discovery_faults.py::Concurrency.test_I2_slot_wait_expiry_is_resource_limit_without_dispatch` | `TestI2SlotWaitExpiryIsResourceLimitWithoutDispatch` |
| `test_discovery_faults.py::Concurrency.test_I2_cap_and_slots_are_per_core_instance` | `TestI2CapAndSlotsArePerCoreInstance` |
| `test_limit_reason.py::Causes.test_four_different_causes_give_the_same_enumerate_receipt_triple` | `TestFourDifferentCausesGiveTheSameEnumerateReceiptTriple` |
| `test_limit_reason.py::Causes.test_a_title_search_is_not_hurt_by_the_vault_having_more_than_limit_entries_but_is_by_every_listing_limit` | `TestATitleSearchIsNotHurtByTheVaultHavingMoreThanLimitEntriesButIsByEveryListingLimit` |
| `test_limit_reason.py::Causes.test_exactly_the_limit_is_not_a_limit` | `TestExactlyTheLimitIsNotALimit` |
| `test_limit_reason.py::Reasons.test_more_than_limit_matches` | `TestMoreThanLimitMatches` |
| `test_limit_reason.py::Reasons.test_the_listing_output_budget` | `TestTheListingOutputBudget` |
| `test_limit_reason.py::Reasons.test_the_scanned_record_ceiling` | `TestTheScannedRecordCeiling` |
| `test_limit_reason.py::Reasons.test_a_timeout_reported_by_the_process_and_a_listing_that_returns_after_the_deadline` | `TestATimeoutReportedByTheProcessAndAListingThatReturnsAfterTheDeadline` |
| `test_limit_reason.py::Reasons.test_a_busy_instance_is_named_as_such` | `TestABusyInstanceIsNamedAsSuch` |
| `test_limit_reason.py::Reasons.test_no_reason_is_given_when_no_limit_was_reached_or_the_answer_failed_for_another_reason` | `TestNoReasonIsGivenWhenNoLimitWasReachedOrTheAnswerFailedForAnotherReason` |
| `test_limit_reason.py::Reasons.test_the_reason_is_one_of_five_fixed_words_and_never_carries_data` | `TestTheReasonIsOneOfFiveFixedWordsAndNeverCarriesData` |
| `test_search_trash.py::Contract.test_the_community_listing_is_declared_complete_for_active_items_and_for_nothing_else` | `TestTheCommunityListingIsDeclaredCompleteForActiveItemsAndForNothingElse` |
| `test_search_trash.py::Search.test_the_result_does_not_depend_on_how_large_the_vault_is` | `TestTheResultDoesNotDependOnHowLargeTheVaultIs` |
| `test_search_trash.py::Search.test_only_titles_are_searched_never_emails_urls_notes_or_passwords` | `TestOnlyTitlesAreSearchedNeverEmailsUrlsNotesOrPasswords` |
| `test_search_trash.py::Search.test_case_accents_width_and_compatibility_forms_do_not_matter` | `TestCaseAccentsWidthAndCompatibilityFormsDoNotMatter` |
| `test_search_trash.py::Search.test_every_word_of_the_query_must_occur_in_any_order_and_extra_whitespace_is_ignored` | `TestEveryWordOfTheQueryMustOccurInAnyOrderAndExtraWhitespaceIsIgnored` |
| `test_search_trash.py::Search.test_the_user_journey_find_a_title_fragment_disambiguate_then_read_the_selected_field` | `TestTheUserJourneyFindATitleFragmentDisambiguateThenReadTheSelectedField` |
| `test_search_trash.py::Search.test_no_match_in_a_non_empty_vault_is_not_found_and_complete` | `TestNoMatchInANonEmptyVaultIsNotFoundAndComplete` |
| `test_search_trash.py::Search.test_the_hundred_result_limit_applies_to_matches_not_to_an_early_unfiltered_hundred` | `TestTheHundredResultLimitAppliesToMatchesNotToAnEarlyUnfilteredHundred` |
| `test_search_trash.py::Search.test_zero_exactly_one_hundred_and_one_hundred_and_one_matches` | `TestZeroExactlyOneHundredAndOneHundredAndOneMatches` |
| `test_search_trash.py::Search.test_a_smaller_requested_limit_truncates_honestly` | `TestASmallerRequestedLimitTruncatesHonestly` |
| `test_search_trash.py::Search.test_type_filter_narrows_a_contains_search` | `TestTypeFilterNarrowsAContainsSearch` |
| `test_search_trash.py::Search.test_the_title_permission_decides_before_anything_is_listed` | `TestTheTitlePermissionDecidesBeforeAnythingIsListed` |
| `test_search_trash.py::Search.test_several_vaults_are_searched_and_labelled_by_their_own_keys` | `TestSeveralVaultsAreSearchedAndLabelledByTheirOwnKeys` |
| `test_search_trash.py::Search.test_unsuitable_queries_are_refused_before_any_process` | `TestUnsuitableQueriesAreRefusedBeforeAnyProcess` |
| `test_search_trash.py::Search.test_the_existing_exact_modes_stay_exact_and_are_distinct_from_contains` | `TestTheExistingExactModesStayExactAndAreDistinctFromContains` |
| `test_search_trash.py::Search.test_a_listing_the_producer_marks_partial_keeps_its_matches_and_says_coverage_is_unknown` | `TestAListingTheProducerMarksPartialKeepsItsMatchesAndSaysCoverageIsUnknown` |
| `test_search_trash.py::Search.test_a_vault_the_producer_counts_as_skipped_is_never_reported_absent_or_complete_in_any_mode` | `TestAVaultTheProducerCountsAsSkippedIsNeverReportedAbsentOrCompleteInAnyMode` |
| `test_search_trash.py::Search.test_one_skipped_vault_makes_the_whole_multi_vault_answer_incomplete_but_keeps_what_was_seen` | `TestOneSkippedVaultMakesTheWholeMultiVaultAnswerIncompleteButKeepsWhatWasSeen` |
| `test_search_trash.py::Search.test_a_row_without_a_name_cannot_make_a_title_search_complete_or_report_absence` | `TestARowWithoutANameCannotMakeATitleSearchCompleteOrReportAbsence` |
| `test_search_trash.py::Search.test_a_vault_without_untitled_rows_is_unaffected` | `TestAVaultWithoutUntitledRowsIsUnaffected` |
| `test_search_trash.py::Search.test_trashed_items_are_not_listed_so_asking_for_them_is_unknown_not_empty` | `TestTrashedItemsAreNotListedSoAskingForThemIsUnknownNotEmpty` |
| `test_search_trash.py::Search.test_a_trashed_item_is_absent_from_an_active_search` | `TestATrashedItemIsAbsentFromAnActiveSearch` |
| `test_search_trash.py::Search.test_backend_failures_are_failures_never_empty_results` | `TestBackendFailuresAreFailuresNeverEmptyResults` |
| `test_search_trash.py::Search.test_a_row_with_an_unknown_shape_fails_the_whole_listing_closed` | `TestARowWithAnUnknownShapeFailsTheWholeListingClosed` |
| `test_search_trash.py::Trash.test_one_item_goes_to_the_trash_and_every_other_item_is_untouched` | `TestOneItemGoesToTheTrashAndEveryOtherItemIsUntouched` |
| `test_search_trash.py::Trash.test_the_item_then_disappears_from_search_and_the_recovery_path_is_the_producers_own` | `TestTheItemThenDisappearsFromSearchAndTheRecoveryPathIsTheProducersOwn` |
| `test_search_trash.py::Trash.test_permanent_deletion_and_bulk_selection_cannot_be_expressed` | `TestPermanentDeletionAndBulkSelectionCannotBeExpressed` |
| `test_search_trash.py::Trash.test_nothing_named_delete_exists_among_the_operations` | `TestNothingNamedDeleteExistsAmongTheOperations` |
| `test_search_trash.py::Trash.test_the_trash_setting_is_its_own_standing_permission` | `TestTheTrashSettingIsItsOwnStandingPermission` |
| `test_search_trash.py::Trash.test_the_other_write_settings_never_authorize_a_trash` | `TestTheOtherWriteSettingsNeverAuthorizeATrash` |
| `test_search_trash.py::Trash.test_status_lists_the_operation_only_where_the_setting_is_on` | `TestStatusListsTheOperationOnlyWhereTheSettingIsOn` |
| `test_search_trash.py::Trash.test_the_target_must_be_the_active_item_asked_for_before_anything_is_trashed` | `TestTheTargetMustBeTheActiveItemAskedForBeforeAnythingIsTrashed` |
| `test_search_trash.py::Trash.test_an_unproved_trash_is_uncertain_after_exactly_one_attempt` | `TestAnUnprovedTrashIsUncertainAfterExactlyOneAttempt` |
| `test_search_trash.py::Trash.test_exit_zero_proves_a_trash_only_together_with_the_producers_own_matching_result_object` | `TestExitZeroProvesATrashOnlyTogetherWithTheProducersOwnMatchingResultObject` |
| `test_search_trash.py::Trash.test_a_request_may_name_a_vault_and_an_item_and_nothing_else` | `TestARequestMayNameAVaultAndAnItemAndNothingElse` |
| `test_search_trash.py::Trash.test_the_log_record_names_no_item_title_or_value` | `TestTheLogRecordNamesNoItemTitleOrValue` |
| `test_search_trash.py::Trash.test_the_official_backend_does_not_offer_trash` | `TestTheOfficialBackendDoesNotOfferTrash` |
| `test_review_followup.py::UntitledRecords.test_an_untitled_note_does_not_make_a_login_only_search_unknown` | `TestAnUntitledNoteDoesNotMakeALoginOnlySearchUnknown` |
| `test_review_followup.py::UntitledRecords.test_an_untitled_login_does_not_make_a_note_only_search_unknown` | `TestAnUntitledLoginDoesNotMakeANoteOnlySearchUnknown` |
| `test_review_followup.py::UntitledRecords.test_an_untitled_record_of_the_requested_type_keeps_the_answer_unknown` | `TestAnUntitledRecordOfTheRequestedTypeKeepsTheAnswerUnknown` |
| `test_review_followup.py::UntitledRecords.test_without_a_type_filter_any_untitled_record_keeps_the_answer_unknown` | `TestWithoutATypeFilterAnyUntitledRecordKeepsTheAnswerUnknown` |
| `test_review_followup.py::UntitledRecords.test_the_other_modes_ignore_untitled_records_as_before` | `TestTheOtherModesIgnoreUntitledRecordsAsBefore` |
| `test_review_followup.py::UntitledRecords.test_an_untitled_record_is_judged_the_same_for_two_vaults_by_its_own_type` | `TestAnUntitledRecordIsJudgedTheSameForTwoVaultsByItsOwnType` |
| `test_review_followup.py::TwoHundredEntries.test_limit_ten_returns_exactly_the_ten_with_no_truncation_and_no_reason` | `TestLimitTenReturnsExactlyTheTenWithNoTruncationAndNoReason` |
| `test_review_followup.py::TwoHundredEntries.test_one_below_the_matches_is_a_real_truncation_with_its_reason` | `TestOneBelowTheMatchesIsARealTruncationWithItsReason` |
| `test_review_followup.py::TwoHundredEntries.test_more_than_ten_matches_with_limit_ten_truncates_to_ten` | `TestMoreThanTenMatchesWithLimitTenTruncatesToTen` |
| `test_review_followup.py::TwoHundredEntries.test_the_existing_proof_with_limit_one_hundred_is_still_the_same_shape` | `TestTheExistingProofWithLimitOneHundredIsStillTheSameShape` |
| `test_core_checks.py::Vocabulary.test_every_triple_the_core_and_the_harness_can_emit_is_in_the_vocabulary` | `TestEveryTripleTheCoreAndTheHarnessCanEmitIsInTheVocabulary` |
| `test_core_checks.py::UnknownOperation.test_B3_unknown_operations_are_denied_without_dispatch_or_echo` | `TestB3UnknownOperationsAreDeniedWithoutDispatchOrEcho` |
| `test_core_checks.py::UnknownOperation.test_B3_unknown_operation_is_independent_of_configuration_state` | `TestB3UnknownOperationIsIndependentOfConfigurationState` |
| `test_core_checks.py::StatusShape.test_status_takes_no_arguments_not_even_reason` | `TestStatusTakesNoArgumentsNotEvenReason` |
| `test_core_checks.py::StatusShape.test_shape_failure_precedes_snapshot_so_it_needs_no_valid_config` | `TestShapeFailurePrecedesSnapshotSoItNeedsNoValidConfig` |
| `test_core_checks.py::StatusShape.test_core_call_never_raises_on_hostile_input` | `TestCoreCallNeverRaisesOnHostileInput` |
| `test_core_checks.py::StatusShape.test_vocabulary_is_the_closed_fixed_set` | `TestVocabularyIsTheClosedFixedSet` |
| `test_core_checks.py::StatusShape.test_receipt_envelope_keys_and_timestamp_format` | `TestReceiptEnvelopeKeysAndTimestampFormat` |
| `test_build_core.py::DefaultCore.test_G1_status_ok_with_everything_disabled_and_discover_read_fail_closed` | `TestG1StatusOkWithEverythingDisabledAndDiscoverReadFailClosed` |
| `test_build_core.py::DefaultCore.test_G1_unusable_locators_fail_closed_even_for_status` | `TestG1UnusableLocatorsFailClosedEvenForStatus` |
| `test_live.py::DefaultDisabled.test_absent_empty_unknown_and_non_string_settings_keep_the_fail_closed_core_without_importing_the_live_module` | `TestAbsentEmptyUnknownAndNonStringSettingsKeepTheFailClosedCoreWithoutImportingTheLiveModule` |
| `test_live.py::DefaultDisabled.test_non_string_and_absent_and_empty_settings_log_nothing` | `TestNonStringAndAbsentAndEmptySettingsLogNothing` |
| `test_live.py::EnabledWiring.test_a_runner_construction_refusal_is_upstream_unavailable_not_cached_and_retried_on_the_next_call` | `TestARunnerConstructionRefusalIsUpstreamUnavailableNotCachedAndRetriedOnTheNextCall` |
| `test_live.py::EnabledWiring.test_a_failed_cli_operation_is_never_retried` | `TestAFailedCliOperationIsNeverRetried` |
| `test_live.py::DiscoveryMatrix.test_every_port_level_failure_ends_as_the_fixed_upstream_receipt_without_text` | `TestEveryPortLevelFailureEndsAsTheFixedUpstreamReceiptWithoutText` |
| `test_live.py::ReadMatrix.test_login_password_returns_only_the_selected_value` | `TestLoginPasswordReturnsOnlyTheSelectedValue` |
| `test_live.py::ReadMatrix.test_other_login_selectors_are_capability_disabled_or_scope_denied_and_start_nothing` | `TestOtherLoginSelectorsAreCapabilityDisabledOrScopeDeniedAndStartNothing` |
| `test_live.py::ReadMatrix.test_note_read_returns_only_the_builtin_note` | `TestNoteReadReturnsOnlyTheBuiltinNote` |
| `test_live.py::ReadMatrix.test_a_foreign_item_a_wrong_type_item_and_read_failures_give_no_value` | `TestAForeignItemAWrongTypeItemAndReadFailuresGiveNoValue` |
| `test_live.py::ReadMatrix.test_a_wrong_binary_or_platform_or_session_type_never_starts_a_process` | `TestAWrongBinaryOrPlatformOrSessionTypeNeverStartsAProcess` |
| `test_live.py::RegressionProtection.test_login_email_in_the_read_list_is_capability_disabled_and_starts_no_process` | `TestLoginEmailInTheReadListIsCapabilityDisabledAndStartsNoProcess` |
| `test_live.py::RegressionProtection.test_changing_the_session_directory_on_the_same_port_builds_a_distinct_runner` | `TestChangingTheSessionDirectoryOnTheSamePortBuildsADistinctRunner` |
| `test_live.py::ExactQueryOutcomes.test_a_true_upstream_failure_during_an_exact_query_is_never_reported_as_absence` | `TestATrueUpstreamFailureDuringAnExactQueryIsNeverReportedAsAbsence` |
| `test_server_management.py::Listing.test_each_tool_has_the_schema_of_its_core_parser` | `TestEachToolHasTheSchemaOfItsCoreParser` |
| `test_server_management.py::Listing.test_the_descriptions_say_what_the_tool_does_what_the_title_is_and_that_the_trash_is_recoverable` | `TestTheDescriptionsSayWhatTheToolDoesWhatTheTitleIsAndThatTheTrashIsRecoverable` |
| `test_server_management.py::Listing.test_the_trash_listing_is_read_only_and_nothing_else_here_is` | `TestTheTrashListingIsReadOnlyAndNothingElseHereIs` |
| `test_server_management.py::Create.test_a_login_create_is_a_receipt_with_the_new_id_and_the_values_only_on_stdin` | `TestALoginCreateIsAReceiptWithTheNewIdAndTheValuesOnlyOnStdin` |
| `test_server_management.py::Create.test_a_note_create_sends_the_body_as_one_frame` | `TestANoteCreateSendsTheBodyAsOneFrame` |
| `test_server_management.py::Create.test_a_title_alone_is_a_create` | `TestATitleAloneIsACreate` |
| `test_server_management.py::Create.test_the_audit_line_names_the_new_id_and_neither_a_title_nor_a_value` | `TestTheAuditLineNamesTheNewIdAndNeitherATitleNorAValue` |
| `test_server_management.py::Create.test_a_create_the_backend_refused_carries_no_value_and_no_item_id` | `TestACreateTheBackendRefusedCarriesNoValueAndNoItemId` |
| `test_server_management.py::Create.test_the_wrong_fields_and_the_wrong_shape_are_refused_before_the_backend` | `TestTheWrongFieldsAndTheWrongShapeAreRefusedBeforeTheBackend` |
| `test_server_management.py::AuditFailure.test_a_write_whose_audit_line_cannot_be_written_still_says_that_it_happened` | `TestAWriteWhoseAuditLineCannotBeWrittenStillSaysThatItHappened` |
| `test_server_management.py::AuditFailure.test_a_listing_or_a_refusal_with_no_audit_line_carries_nothing` | `TestAListingOrARefusalWithNoAuditLineCarriesNothing` |
| `test_server_management.py::Update.test_an_empty_value_cannot_be_written_and_changes_nothing` | `TestAnEmptyValueCannotBeWrittenAndChangesNothing` |
| `test_server_management.py::Update.test_only_the_named_field_is_sent_and_every_other_field_keeps_its_value` | `TestOnlyTheNamedFieldIsSentAndEveryOtherFieldKeepsItsValue` |
| `test_server_management.py::Update.test_two_named_fields_are_two_frames_and_nothing_more` | `TestTwoNamedFieldsAreTwoFramesAndNothingMore` |
| `test_server_management.py::Update.test_a_note_update_names_only_the_body` | `TestANoteUpdateNamesOnlyTheBody` |
| `test_server_management.py::Update.test_an_update_audit_line_names_the_item_and_no_value` | `TestAnUpdateAuditLineNamesTheItemAndNoValue` |
| `test_server_management.py::Update.test_no_fields_and_the_wrong_fields_are_refused_before_the_backend` | `TestNoFieldsAndTheWrongFieldsAreRefusedBeforeTheBackend` |
| `test_server_management.py::Update.test_a_failed_update_does_not_echo_the_value_the_backend_printed` | `TestAFailedUpdateDoesNotEchoTheValueTheBackendPrinted` |
| `test_server_management.py::Trash.test_trash_and_restore_act_on_one_share_item_reference_and_nothing_else` | `TestTrashAndRestoreActOnOneShareItemReferenceAndNothingElse` |
| `test_server_management.py::Trash.test_every_trash_argv_has_exactly_one_reference_and_never_a_filter_or_a_bulk_option` | `TestEveryTrashArgvHasExactlyOneReferenceAndNeverAFilterOrABulkOption` |
| `test_server_management.py::Trash.test_the_trash_listing_returns_id_type_and_title_only` | `TestTheTrashListingReturnsIdTypeAndTitleOnly` |
| `test_server_management.py::Trash.test_the_audit_line_of_a_trash_call_names_the_item_and_no_title` | `TestTheAuditLineOfATrashCallNamesTheItemAndNoTitle` |
| `test_server_management.py::Trash.test_there_is_no_tool_to_delete_for_good_or_to_empty_the_trash` | `TestThereIsNoToolToDeleteForGoodOrToEmptyTheTrash` |

| `test_server_management.py::Permissions.test_a_vault_without_the_permission_is_refused_before_the_backend_is_started` | `TestAVaultWithoutThePermissionIsRefusedBeforeTheBackendIsStarted` |
| `test_server_management.py::Permissions.test_the_default_is_off_for_every_flag_and_an_unknown_vault_is_refused_too` | `TestTheDefaultIsOffForEveryFlagAndAnUnknownVaultIsRefusedToo` |
| `test_server_management.py::Permissions.test_each_flag_enables_its_own_tools_and_nothing_else` | `TestEachFlagEnablesItsOwnToolsAndNothingElse` |
| `test_server_management.py::Permissions.test_the_trash_listing_needs_the_titles_permission_as_well` | `TestTheTrashListingNeedsTheTitlesPermissionAsWell` |
| `test_server_management.py::Permissions.test_the_permissions_are_read_from_the_file_on_every_call` | `TestManagementPermissionsAreReadFromTheFileOnEveryCall` |
| `test_server_management.py::Permissions.test_the_other_tools_behave_as_before` | `TestTheOtherToolsBehaveAsBefore` |
| `test_server_tools.py::Listing.test_the_tools_are_listed_with_their_schemas` | `TestTheToolsAreListedWithTheirSchemas` |
| `test_server_tools.py::Listing.test_the_read_tools_name_item_title_as_a_required_property_copied_from_search` | `TestTheReadToolsNameItemTitleAsARequiredPropertyCopiedFromSearch` |
| `test_server_tools.py::Listing.test_the_read_tools_say_they_return_the_value_and_name_run_with_secret` | `TestTheReadToolsSayTheyReturnTheValueAndNameRunWithSecret` |
| `test_server_tools.py::Listing.test_status_and_login_are_the_ones_of_before` | `TestStatusAndLoginAreTheOnesOfBefore` |
| `test_server_tools.py::Search.test_a_search_returns_ids_and_types_and_never_a_value_or_a_title_without_the_permission` | `TestASearchReturnsIdsAndTypesAndNeverAValueOrATitleWithoutThePermission` |
| `test_server_tools.py::Search.test_titles_come_only_from_a_vault_with_the_titles_permission` | `TestTitlesComeOnlyFromAVaultWithTheTitlesPermission` |
| `test_server_tools.py::Search.test_without_the_search_permission_nothing_is_listed` | `TestWithoutTheSearchPermissionNothingIsListed` |
| `test_server_tools.py::Search.test_a_query_without_a_mode_matches_words_in_the_title_and_the_mode_can_be_named` | `TestAQueryWithoutAModeMatchesWordsInTheTitleAndTheModeCanBeNamed` |
| `test_server_tools.py::Search.test_an_incomplete_listing_is_reported_as_incomplete_never_as_no_match` | `TestAnIncompleteListingIsReportedAsIncompleteNeverAsNoMatch` |
| `test_server_tools.py::Search.test_more_matches_than_the_limit_is_incomplete_too` | `TestMoreMatchesThanTheLimitIsIncompleteToo` |
| `test_server_tools.py::Search.test_bad_arguments_are_refused_before_the_backend` | `TestBadArgumentsAreRefusedBeforeTheBackend` |
| `test_server_tools.py::Search.test_an_unknown_vault_is_a_scope_refusal` | `TestAnUnknownVaultIsAScopeRefusal` |
| `test_server_tools.py::Search.test_the_permissions_are_read_from_the_file_on_every_call` | `TestThePermissionsAreReadFromTheFileOnEveryCall` |
| `test_server_tools.py::OutOfTime.test_a_read_that_is_out_of_time_is_a_resource_limit_and_starts_nothing` | `TestAReadThatIsOutOfTimeIsAResourceLimitAndStartsNothing` |
| `test_server_tools.py::OutOfTime.test_a_search_that_is_out_of_time_says_which_limit_and_is_never_an_empty_answer` | `TestASearchThatIsOutOfTimeSaysWhichLimitAndIsNeverAnEmptyAnswer` |
| `test_server_tools.py::Reads.test_a_login_field_and_a_note_body_are_returned_as_the_value` | `TestALoginFieldAndANoteBodyAreReturnedAsTheValue` |
| `test_server_tools.py::Reads.test_a_missing_read_selector_refuses_before_the_backend_is_asked_for_anything` | `TestAMissingReadSelectorRefusesBeforeTheBackendIsAskedForAnything` |
| `test_server_tools.py::Reads.test_the_selectors_are_read_from_the_file_on_every_call` | `TestTheSelectorsAreReadFromTheFileOnEveryCall` |
| `test_server_tools.py::Reads.test_bad_arguments_and_wrong_items_are_refused_with_the_core_codes` | `TestBadArgumentsAndWrongItemsAreRefusedWithTheCoreCodes` |
| `test_server_tools.py::ConfigAndAudit.test_the_server_never_writes_its_configuration_file` | `TestTheServerNeverWritesItsConfigurationFile` |
| `test_server_tools.py::ConfigAndAudit.test_one_audit_line_per_call_with_the_tool_the_vault_the_item_and_the_outcome_and_no_value` | `TestOneAuditLinePerCallWithTheToolTheVaultTheItemAndTheOutcomeAndNoValue` |
| `test_server_tools.py::ConfigAndAudit.test_a_search_over_several_vaults_names_them_all` | `TestASearchOverSeveralVaultsNamesThemAll` |
| `test_server_tools.py::ConfigAndAudit.test_only_text_shaped_like_a_key_or_an_id_reaches_the_log` | `TestOnlyTextShapedLikeAKeyOrAnIdReachesTheLog` |
| `test_server_tools.py::ConfigAndAudit.test_a_call_whose_audit_line_cannot_be_written_returns_no_value` | `TestACallWhoseAuditLineCannotBeWrittenReturnsNoValue` |
| `test_journey.py::Journey.test_G2_registered_handler_to_mock_api_returns_200` | `TestG2RegisteredHandlerToMockApiReturns200` |
| `test_journey.py::Journey.test_G2_wrong_value_gets_401` | `TestG2WrongValueGets401` |
| `test_journey.py::Journey.test_G2_refused_or_failed_reads_never_reach_the_transport` | `TestG2RefusedOrFailedReadsNeverReachTheTransport` |
| `test_journey.py::Journey.test_G2_session_and_port_failures_never_reach_the_transport` | `TestG2SessionAndPortFailuresNeverReachTheTransport` |
| `test_journey.py::Journey.test_G2_read_permission_removed_between_calls_is_honored_by_the_consumer` | `TestG2ReadPermissionRemovedBetweenCallsIsHonoredByTheConsumer` |
| `test_journey.py::Journey.test_G2_default_core_is_fail_closed_for_the_consumer` | `TestG2DefaultCoreIsFailClosedForTheConsumer` |
| `test_journey.py::Journey.test_G2_consumer_result_never_contains_the_value` | `TestG2ConsumerResultNeverContainsTheValue` |
| `test_journey.py::Journey.test_G2_consumer_tolerates_a_handler_that_returns_garbage` | `TestG2ConsumerToleratesAHandlerThatReturnsGarbage` |
| `test_journey.py::Sentinels.test_F1_no_unselected_sentinel_in_any_result_log_argv_or_transport` | `TestF1NoUnselectedSentinelInAnyResultLogArgvOrTransport` |
| `test_journey.py::Sentinels.test_F1_stderr_sentinel_in_every_upstream_failure_stays_out_of_everything` | `TestF1StderrSentinelInEveryUpstreamFailureStaysOutOfEverything` |
| `test_journey.py::Sentinels.test_F1_title_sentinel_only_where_titles_are_configured_and_requested` | `TestF1TitleSentinelOnlyWhereTitlesAreConfiguredAndRequested` |
| `test_journey.py::Sentinels.test_F1_whole_item_output_is_never_requested` | `TestF1WholeItemOutputIsNeverRequested` |
| `test_journey.py::Sentinels.test_F1_exceptions_and_refusals_carry_no_secret_bearing_chains` | `TestF1ExceptionsAndRefusalsCarryNoSecretBearingChains` |
| `test_journey.py::Sentinels.test_F1_sentinel_set_is_what_the_fake_actually_holds` | `TestF1SentinelSetIsWhatTheFakeActuallyHolds` |
| `test_selected_read.py::NoLeaks.test_a_core_that_raises_gives_a_fixed_error` | not translated: tests the Python `read_selected` wrapper, which has no Go counterpart; a Go `Call` never panics |
| `test_selected_read.py::NoLeaks.test_a_core_that_answers_ok_without_a_string_value_is_an_error` | not translated: tests the Python `read_selected` wrapper, which has no Go counterpart; a Go `Call` never panics |
| `test_selected_read.py::Bootstrap.test_an_unknown_backend_value_fails_closed_with_the_one_fixed_warning` | `live.TestANonEmptyUnknownStringWarnsOnceWithFixedTextAndStaysDisabled` |
| `test_selected_read.py::Bootstrap.test_the_module_prints_nothing_and_has_no_main` | not translated: a Python module attribute check |
| `test_note.py::Binding.test_N3_unknown_or_ill_formed_content_variants_are_schema_failures` | not translated: the content variants of the official reference document; the community document's type word and key set are `TestUnknownOrIllFormedContentVariantsAreSchemaFailures` |
| `test_note.py::StrictSchema.test_N5_parser_exceptions_carry_no_payload_and_no_chain` | not translated: Python parser exception objects |
| `test_note.py::ProcessFailures.test_N7_sessions` | not translated: the reference adapter's session probe; the session classes are `TestE1LockedAndExpired` |
| `test_note.py::LeakSweep.test_N8_the_shared_argv_guard_accepts_the_json_view_and_the_field_view_only_where_a_test_allows_it` | not translated: the Python harness's argv guard |
| `test_write.py::UpdateBoundary.test_even_a_contract_that_claimed_update_cannot_make_the_adapter_build_a_command` | not translated: tests the unported reference adapter, which builds no update command |
| `test_write.py::UpdateBoundary.test_the_adapter_builds_no_update_command_under_any_role` | not translated: tests the unported reference adapter, which builds no update command |
| `test_discovery.py::OneLogRecord.test_discovery_emits_exactly_one_record_with_only_the_specified_fields` | not translated: a Python logger record; the Go core has no logger (the audit line is `mcp.TestAuditOneLinePerToolCallAndNoneForOtherMethods`) |
| `test_search_trash.py::Contract.test_the_official_contract_is_not_changed_by_the_community_analysis` | not translated: the unported official reference contract |
| `test_search_trash.py::Search.test_200_entries_with_10_bank_titles_return_exactly_those_ten_with_no_coverage_warning` | `TestSearch200EntriesWith10BankTitlesReturnExactlyThoseTenWithNoCoverageWarning` |
| `test_search_trash.py::Search.test_a_valid_empty_listing_without_partial_marks_is_complete_and_so_a_search_may_say_not_found` | `TestAValidEmptyListingWithoutPartialMarksIsCompleteAndSoASearchMayNotFound` |
| `test_core_checks.py::Vocabulary.test_contracts_vocabulary_equals_the_independent_design_sets` | not translated: the Go port has no vocabulary constants to compare; `TestEveryTripleTheCoreAndTheHarnessCanEmitIsInTheVocabulary` covers the closed set |
| `test_core_checks.py::Logging.test_J1_internal_failure_still_emits_exactly_one_record_and_no_exception_text` | not translated: a Python core log record; the Go core has no logger (the server's audit line replaces it) |
| `test_core_checks.py::Logging.test_J1_one_record_per_call_with_exact_fields` | not translated: a Python core log record; the Go core has no logger (the server's audit line replaces it) |
| `test_core_checks.py::Logging.test_J1_operation_and_vault_keys_values` | not translated: a Python core log record; the Go core has no logger (the server's audit line replaces it) |
| `test_core_checks.py::Logging.test_J1_without_a_valid_snapshot_vault_keys_are_empty` | not translated: a Python core log record; the Go core has no logger (the server's audit line replaces it) |
| `test_core_checks.py::Logging.test_J1_log_never_carries_values_reasons_paths_or_exception_text` | not translated: a Python core log record; the Go core has no logger (the server's audit line replaces it) |
| `test_core_checks.py::Logging.test_J1_message_is_json_with_no_extra_formatting` | not translated: a Python core log record; the Go core has no logger (the server's audit line replaces it) |
| `test_live.py::UnknownValueWarning.test_a_non_empty_unknown_string_logs_exactly_one_fixed_valueless_warning_and_stays_disabled` | covered by `live.TestANonEmptyUnknownStringWarnsOnceWithFixedTextAndStaysDisabled` |
| `test_live.py::UnknownValueWarning.test_an_error_while_enabling_falls_back_with_the_same_fixed_warning_and_no_error_text` | not translated: Go has no enabling-time error path (the factories run lazily); `live.TestAnUnboundRunnerOrAdapterFallsBackClosedWithTheFixedWarning` |
| `test_live.py::UnknownValueWarning.test_an_import_failure_of_the_live_module_falls_back_closed_with_the_fixed_warning` | not translated: Python import machinery |
| `test_live.py::ContractConstants.test_the_contract_is_exactly_the_observed_one` | not translated: the official contract; the community contract is `live.TestTheContractIsExactlyTheOneObserved` |
| `test_live.py::ContractConstants.test_the_pin_is_the_observed_release_digest_and_equals_the_vendor_claim` | not translated: the official pin; `live.TestThePinIsTheLinuxBinaryHashOfTheLock` |
| `test_live.py::ContractConstants.test_the_default_runner_factory_forwards_pin_and_key_provider_to_the_real_runner_class` | not translated: the unported official runner class; `live.TestThePortAsksTheFactoryWithExecutableSessionAndPinAndReusesWhatItBuilt` |
| `test_live.py::EnabledWiring.test_status_with_the_setting_reports_a_bound_contract_not_a_verified_binary_and_starts_nothing` | covered by `live.TestTheCommunitySettingBindsTheContractAndStartsNothing` |
| `test_live.py::EnabledWiring.test_the_port_asks_the_factory_with_executable_session_the_pin_and_the_fs_provider` | covered by `live.TestThePortAsksTheFactoryWithExecutableSessionAndPinAndReusesWhatItBuilt` |
| `test_live.py::EnabledWiring.test_a_runner_that_was_built_successfully_is_reused` | covered by `live.TestThePortAsksTheFactoryWithExecutableSessionAndPinAndReusesWhatItBuilt` |
| `test_live.py::DiscoveryMatrix.test_default_enumerate_with_100_active_and_1_trashed_returns_100_matches_as_coverage_unknown` | not translated: the official contract's coverage semantics (it covers no state); the community's are in the search and trash tests |
| `test_live.py::DiscoveryMatrix.test_asking_for_trashed_too_hits_the_cores_cap_of_100` | not translated: the official contract's coverage semantics (it covers no state); the community's are in the search and trash tests |
| `test_live.py::DiscoveryMatrix.test_trashed_only_returns_exactly_the_trashed_row` | not translated: the official contract's coverage semantics (it covers no state); the community's are in the search and trash tests |
| `test_live.py::DiscoveryMatrix.test_exact_title_selects_the_last_entry_and_an_absent_title_is_never_not_found` | not translated: the official contract's coverage semantics (it covers no state); the community's are in the search and trash tests |
| `test_live.py::DiscoveryMatrix.test_no_discovery_receipt_is_ever_found_not_found_or_ambiguous` | not translated: the official contract's coverage semantics (it covers no state); the community's are in the search and trash tests |
| `test_live.py::DiscoveryMatrix.test_a_discovery_naming_two_vaults_ends_upstream_unavailable_with_an_uncontained_runner` | not translated: the official contract's coverage semantics (it covers no state); the community's are in the search and trash tests |
| `test_live.py::RegressionProtection.test_exact_title_of_the_trashed_row_is_excluded_by_default_and_included_when_trashed_is_requested` | not translated: the official contract's coverage semantics |
| `test_live.py::ExactQueryOutcomes.test_a_positive_exact_match_is_visible_and_an_absent_query_is_coverage_unknown_with_no_matches` | not translated: the official contract's coverage semantics |
| `test_live.py::ExactQueryOutcomes.test_two_observed_same_title_matches_are_ambiguous_one_is_not_unique_and_absence_is_unknown` | not translated: the official contract's coverage semantics |
| `test_live.py::ExactQueryOutcomes.test_the_trashed_row_is_reachable_by_exact_id_only_when_trashed_is_requested` | not translated: the official contract's coverage semantics |
| `test_journey.py::Journey.test_G2_mock_request_hides_the_header_in_its_repr` | not translated: a Python dataclass `repr` |
| `test_matrix_coverage.py::MatrixCoverage.test_every_matrix_row_has_a_covering_test` | not translated: a Python AST scan of the test files (the mapping in this file replaces it) |
| `test_matrix_coverage.py::MatrixCoverage.test_the_coverage_check_itself_detects_a_gap` | not translated: a Python AST scan of the test files (the mapping in this file replaces it) |
| `test_matrix_coverage.py::MatrixCoverage.test_no_test_is_skipped_or_expected_to_fail` | not translated: a Python AST scan of the test files (the mapping in this file replaces it) |
| `test_matrix_coverage.py::MatrixCoverage.test_expected_harness_modules_exist` | not translated: a Python AST scan of the test files (the mapping in this file replaces it) |
| `process_tests/test_server_management.py::Values.*` (4) | `internal/boundary` `TestTheValuesOfALoginCreateReachTheChildOnlyAsStdinFrames`, `TestTheBodyOfANoteCreateAndOfANoteUpdateReachTheChildOnlyAsStdinFrames`, `TestAnUpdateAsksTheChildForTheNamedFieldAndNoOther`, `TestAChildThatFailsAndPrintsTheValueDoesNotPutItInTheResult` |
| `process_tests/test_server_management.py::Trash.*` (2) | `internal/boundary` `TestTrashListingAndRestoreStartTheChildWithExactlyOneReferenceAndNoStdin`, `TestAVaultWithoutThePermissionNeverStartsTheChild` |
| `process_tests/test_server_process.py::ServerProcess.test_the_install_command_serves_the_session_from_another_directory` | `cmd/proton-pass-mcp` `TestTheInstallCommandServesTheSessionFromAnotherDirectory` |
| `...test_default_paths_come_from_the_home_directory` | `TestDefaultPathsComeFromTheHomeDirectory` |
| `tests/test_guards.py` (17 tests) and `tests/support/guards.py` | not translated: guards of the Python test environment (no network, no process, no real home) |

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
| `tests/test_server.py::Status.test_status_reports_the_scope_and_no_value` | `internal/mcp` `TestStatusReportsTheScopeAndNoValue`; `internal/mcp` `TestStatusReportsTheScopeNotAnErrorAndLogsOneOkLine`; harness `status: ...` |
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
`internal/child` (Linux and Windows; a build for another system starts nothing and answers `spawn_failed`). The tool is served by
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

## Stage G4: the eight alias tools (`internal/core/alias.go`, `internal/core/request.go`)

`create_alias`, `list_aliases`, `list_mailboxes`, `disable_alias`, `enable_alias`, `create_alias_contact`, `list_alias_contacts` and
`set_alias_mailbox` are the alias operations of `protonpass_tools/core.py` (`_alias` and its steps), served through `internal/core`; the tool
handlers are the ones of stage G3 (`create_alias` names the new item id in its audit line, as every create does). The value types of the alias
steps (`Mailbox`, `Contact`, `AliasItem`, `AliasCreated`, `ContactCreated`) moved to `internal/contract`, so that the core reads them without
importing the backend; `internal/backend/community` keeps its names as aliases of them.

How the Python tests were translated:

- **Tool-level tests** run the real server, the real core and the real community adapter over the fake CLI (`newAliasRig`,
  `internal/mcp/alias_helpers_linux_test.go`), as the Python `AliasCase` does. Where the Python test patches an internal (`secrets.choice`, `Core._acquire`,
  `_write_triple`) the Go test is `not translated` below, with the reason.
- **Adapter, parser and decision tests** are in `internal/backend/community/alias_test.go` and `internal/core/alias_decisions_test.go`.
- **Types.** The Python cases that pass a non-string argument element, a list for a tuple or a non-dict item cannot be written in Go and are dropped; the
  cases of the wrong JSON type at the tool boundary are kept.
- **Differential harness.** `testdata/differential/corpus.json` has 163 new cases for the refusal paths of the eight tools (shape, scope by flag, reason,
  a missing configuration, the prefix, mailbox and address rules, the audit line); both servers answer them identically.

### tests/test_alias.py

| Python | Go |
|---|---|
| `tests/test_alias.py::ArgvShapes.test_the_three_new_shapes_are_accepted_by_the_check_the_builders_and_the_profile` | `TestTheThreeNewShapesAreAcceptedByTheCheckTheBuildersAndTheProfile` (`internal/backend/community`) |
| `tests/test_alias.py::ArgvShapes.test_every_other_form_is_refused` | `TestEveryOtherFormIsRefused` (the non-string and list-not-tuple argv cases cannot be written in Go) |
| `tests/test_alias.py::ArgvShapes.test_the_prefix_is_accepted_at_its_bounds_and_the_title_may_be_long_and_spaced` | `TestThePrefixIsAcceptedAtItsBoundsAndTheTitleMayBeLongAndSpaced` |
| `tests/test_alias.py::ArgvShapes.test_a_builder_refuses_what_the_check_refuses` | `TestABuilderRefusesWhatTheCheckRefuses` |
| `tests/test_alias.py::ArgvShapes.test_no_stdin_is_allowed_for_any_of_them` | `TestNoStdinIsAllowedForAnyOfThem` |
| `tests/test_alias.py::Parsers.test_the_mailbox_list_keeps_the_address_the_default_and_the_verified_flag_only` | `TestTheMailboxListKeepsTheAddressTheDefaultAndTheVerifiedFlagOnly` |
| `tests/test_alias.py::Parsers.test_a_mailbox_row_needs_only_its_four_fields` | `TestAMailboxRowNeedsOnlyItsFourFields` |
| `tests/test_alias.py::Parsers.test_a_partial_or_odd_mailbox_list_is_malformed` | `TestAPartialOrOddMailboxListIsMalformed` |
| `tests/test_alias.py::Parsers.test_a_create_result_gives_the_item_and_the_address_only_when_it_fits_the_prefix` | `TestACreateResultGivesTheItemAndTheAddressOnlyWhenItFitsThePrefix` |
| `tests/test_alias.py::Parsers.test_a_write_result_may_be_the_bare_object_or_carry_every_key_it_can` | `TestAWriteResultMayBeTheBareObjectOrCarryEveryKeyItCan` |
| `tests/test_alias.py::Parsers.test_the_alias_key_is_no_part_of_any_other_create` | `TestTheAliasKeyIsNoPartOfAnyOtherCreate` |
| `tests/test_alias.py::Parsers.test_an_item_is_read_for_its_alias_facts_and_nothing_else` | `TestAnItemIsReadForItsAliasFactsAndNothingElse` |
| `tests/test_alias.py::Parsers.test_a_listing_row_is_read_strictly` | `TestAListingRowIsReadStrictly` |
| `tests/test_alias.py::Parsers.test_a_listing_row_keeps_the_alias_and_its_status_for_an_alias_only_and_never_judges_them` | `TestAListingRowKeepsTheAliasAndItsStatusForAnAliasOnlyAndNeverJudgesThem` |
| `tests/test_alias.py::Decisions.test_the_default_mailbox_is_used_when_none_is_named` | `internal/core` `TestTheDefaultMailboxIsUsedWhenNoneIsNamed` |
| `tests/test_alias.py::Decisions.test_a_named_mailbox_must_be_listed_exactly_and_verified` | `TestANamedMailboxMustBeListedExactlyAndVerified` |
| `tests/test_alias.py::Decisions.test_no_default_two_defaults_or_an_unverified_default_are_refused` | `TestNoDefaultTwoDefaultsOrAnUnverifiedDefaultAreRefused` |
| `tests/test_alias.py::Decisions.test_an_address_that_another_mailbox_contains_is_not_unique_whoever_is_verified` | `TestAnAddressThatAnotherMailboxContainsIsNotUniqueWhoeverIsVerified` |
| `tests/test_alias.py::Decisions.test_a_created_alias_must_be_the_one_asked_for_in_all_four_things` | `TestACreatedAliasMustBeTheOneAskedForInAllFourThings` |
| `tests/test_alias.py::Decisions.test_a_toggle_needs_an_active_alias_with_a_status` | `TestAToggleNeedsAnActiveAliasWithAStatus` |
| `tests/test_alias.py::Decisions.test_the_prefix_is_ten_characters_of_the_alphabet_each_drawn_from_the_secrets_module` | `TestThePrefixIsTenCharactersOfTheAlphabetEachDrawnFromTheOperatingSystem` (the mock of Python's `secrets.choice` is not translated: Go draws from `crypto/rand`; the test checks length, alphabet and variety) |
| `tests/test_alias.py::Uncontained.test_all_five_tools_work_with_a_runner_that_reports_no_containment` | `internal/mcp` `TestAllFiveToolsWorkWithARunnerThatReportsNoContainment` |
| `tests/test_alias.py::Uncontained.test_a_step_that_is_not_validated_is_still_upstream_unavailable` | `TestAStepThatIsNotValidatedIsStillUpstreamUnavailable` |
| `tests/test_alias.py::AdapterRoles.test_a_step_asked_for_by_another_operation_or_an_unbound_contract_never_starts_a_process` | `internal/backend/community` `TestAStepAskedForByAnotherOperationOrAnUnboundContractNeverStartsAProcess` (the non-string title case cannot be written in Go) |
| `tests/test_alias.py::AdapterRoles.test_a_step_of_its_own_operation_runs` | `TestAStepOfItsOwnOperationRuns` |
| `tests/test_alias.py::AdapterRoles.test_an_item_of_another_share_in_a_step_is_a_scope_mismatch` | `TestAnItemOfAnotherShareInAStepIsAScopeMismatch` |
| `tests/test_alias.py::CreateAlias.test_a_create_without_options_uses_a_random_prefix_and_the_default_mailbox` | `TestACreateWithoutOptionsUsesARandomPrefixAndTheDefaultMailbox` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_the_argv_of_the_create_has_exactly_the_five_options_with_the_default_mailbox_named` | `TestTheArgvOfTheCreateHasExactlyTheFiveOptionsWithTheDefaultMailboxNamed` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_named_mailbox_is_used_when_it_is_verified_and_listed_exactly` | `TestANamedMailboxIsUsedWhenItIsVerifiedAndListedExactly` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_prefix_the_model_names_is_used_at_the_bounds_of_its_pattern` | `TestAPrefixTheModelNamesIsUsedAtTheBoundsOfItsPattern` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_prefix_outside_the_pattern_is_refused_before_the_backend_is_asked` | `TestAPrefixOutsideThePatternIsRefusedBeforeTheBackendIsAsked` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_other_arguments_are_refused_before_the_backend_is_asked` | `TestOtherArgumentsAreRefusedBeforeTheBackendIsAsked` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_reason_is_accepted_and_never_sent` | `TestAReasonIsAcceptedAndNeverSent` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_mailbox_that_is_not_listed_exactly_or_not_verified_is_refused_before_anything_is_written` | `TestAMailboxThatIsNotListedExactlyOrNotVerifiedIsRefusedBeforeAnythingIsWritten` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_no_default_mailbox_or_an_unverified_one_is_refused_and_the_model_may_name_one` | `TestNoDefaultMailboxOrAnUnverifiedOneIsRefusedAndTheModelMayNameOne` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_mailbox_whose_address_another_contains_is_refused_because_the_backend_would_pick_the_other` | `TestAMailboxWhoseAddressAnotherContainsIsRefusedBecauseTheBackendWouldPickTheOther` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_an_incomplete_or_odd_mailbox_list_proves_nothing_and_stops_the_create` | `TestAnIncompleteOrOddMailboxListProvesNothingAndStopsTheCreate` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_control_read_that_does_not_show_what_was_asked_is_an_uncertain_write_with_the_id_and_no_second_create` | `TestAControlReadThatDoesNotShowWhatWasAskedIsAnUncertainWriteWithTheIdAndNoSecondCreate` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_control_read_that_fails_or_is_odd_is_an_uncertain_write_with_the_id` | `TestAControlReadThatFailsOrIsOddIsAnUncertainWriteWithTheId` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_configuration_that_changes_after_the_write_leaves_the_write_unproved_and_names_the_item` | `TestAConfigurationThatChangesAfterTheWriteLeavesTheWriteUnprovedAndNamesTheItem` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_configuration_that_changes_before_the_write_stops_it` | `TestAConfigurationThatChangesBeforeTheWriteStopsIt` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_failed_create_is_an_uncertain_write_and_is_never_repeated` | `TestAFailedCreateIsAnUncertainWriteAndIsNeverRepeated` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_create_result_that_does_not_fit_the_request_is_an_uncertain_write` | `TestACreateResultThatDoesNotFitTheRequestIsAnUncertainWrite` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_a_port_that_raises_after_the_write_started_is_an_uncertain_write` | `TestAPortThatRaisesAfterTheWriteStartedIsAnUncertainWrite` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_an_alias_in_a_vault_without_the_create_flag_is_refused_before_the_backend` | `TestAnAliasInAVaultWithoutTheCreateFlagIsRefusedBeforeTheBackend` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_the_audit_line_names_the_vault_and_the_new_id_and_no_address_prefix_mailbox_or_title` | `TestTheAuditLineNamesTheVaultAndTheNewIdAndNoAddressPrefixMailboxOrTitle` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_the_audit_line_of_an_uncertain_create_has_the_id_only_when_it_is_known` | `TestTheAuditLineOfAnUncertainCreateHasTheIdOnlyWhenItIsKnown` (`internal/mcp`) |
| `tests/test_alias.py::OutOfTime.test_a_mailbox_list_that_comes_too_late_is_a_resource_limit_and_nothing_is_created` | `TestAMailboxListThatComesTooLateIsAResourceLimitAndNothingIsCreated` (`internal/mcp`) |
| `tests/test_alias.py::OutOfTime.test_an_item_that_is_read_too_late_is_not_switched` | `TestAnItemThatIsReadTooLateIsNotSwitched` (`internal/mcp`) |
| `tests/test_alias.py::OutOfTime.test_a_listing_that_comes_too_late_is_incomplete_never_a_list` | `TestAListingThatComesTooLateIsIncompleteNeverAList` (`internal/mcp`) |
| `tests/test_alias.py::OutOfTime.test_a_control_read_that_comes_too_late_leaves_the_create_unproved` | `TestAControlReadThatComesTooLateLeavesTheCreateUnproved` (`internal/mcp`) |
| `tests/test_alias.py::ThePortBehindTheCore.test_a_read_step_whose_port_raises_or_answers_with_no_result_is_upstream_unavailable_and_changes_nothing` | `TestAReadStepWhosePortRaisesOrAnswersWithNoResultIsUpstreamUnavailableAndChangesNothing` (`internal/mcp`) |
| `tests/test_alias.py::ThePortBehindTheCore.test_a_read_step_that_ends_in_an_error_the_contract_does_not_know_is_upstream_unavailable` | `TestAReadStepThatEndsInAnErrorTheContractDoesNotKnowIsUpstreamUnavailable` (`internal/mcp`) |
| `tests/test_alias.py::ThePortBehindTheCore.test_a_write_that_gets_no_result_back_is_an_uncertain_write` | `TestAWriteThatGetsNoResultBackIsAnUncertainWrite` (`internal/mcp`) |
| `tests/test_alias.py::ThePortBehindTheCore.test_a_create_that_names_no_address_or_no_item_is_never_called_ok` | `TestACreateThatNamesNoAddressOrNoItemIsNeverCalledOk` (`internal/mcp`) |
| `tests/test_alias.py::ThePortBehindTheCore.test_a_create_that_the_port_proved_is_called_ok_only_after_the_control_read` | `TestACreateThatThePortProvedIsCalledOkOnlyAfterTheControlRead` (`internal/mcp`) |
| `tests/test_alias.py::ThePortBehindTheCore.test_a_write_the_port_says_was_not_started_changed_nothing` | `TestAWriteThePortSaysWasNotStartedChangedNothing` (`internal/mcp`) |
| `tests/test_alias.py::Listing.test_the_five_tools_have_the_arguments_of_their_core_parsers` | `TestTheFiveToolsHaveTheArgumentsOfTheirCoreParsers` (`internal/mcp`) |
| `tests/test_alias.py::Listing.test_disable_alias_and_trash_item_say_that_the_trash_does_not_stop_the_mail` | `TestDisableAliasAndTrashItemSayThatTheTrashDoesNotStopTheMail` (`internal/mcp`) |
| `tests/test_alias.py::Listing.test_the_create_description_says_what_a_model_needs_to_know` | `TestTheCreateDescriptionSaysWhatAModelNeedsToKnow` (`internal/mcp`) |
| `tests/test_alias.py::Listing.test_there_is_no_new_key_in_the_configuration` | `TestThereIsNoNewKeyInTheConfiguration` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_a_disable_and_an_enable_change_the_one_alias_and_say_so` | `TestADisableAndAnEnableChangeTheOneAliasAndSaySo` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_an_alias_that_is_already_so_is_left_alone_and_the_call_is_ok_with_no_change` | `TestAnAliasThatIsAlreadySoIsLeftAloneAndTheCallIsOkWithNoChange` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_something_that_is_not_an_alias_or_is_in_the_trash_is_refused_before_the_write` | `TestSomethingThatIsNotAnAliasOrIsInTheTrashIsRefusedBeforeTheWrite` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_a_status_that_is_neither_enabled_nor_disabled_is_a_schema_mismatch` | `TestAStatusThatIsNeitherEnabledNorDisabledIsASchemaMismatch` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_an_item_that_cannot_be_read_is_refused_before_the_write` | `TestAnItemThatCannotBeReadIsRefusedBeforeTheWrite` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_a_write_result_that_does_not_fit_is_an_uncertain_write_and_a_second_call_is_safe` | `TestAWriteResultThatDoesNotFitIsAnUncertainWriteAndASecondCallIsSafe` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_the_other_arguments_are_refused_before_the_backend_is_asked` | `TestTheOtherArgumentsAreRefusedBeforeTheBackendIsAsked` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_a_configuration_that_loses_the_flag_between_the_read_and_the_write_stops_the_write` | `TestAConfigurationThatLosesTheFlagBetweenTheReadAndTheWriteStopsTheWrite` (`internal/mcp`) |
| `tests/test_alias.py::Toggle.test_the_audit_line_names_the_item_and_nothing_of_the_alias` | `TestTheAuditLineNamesTheItemAndNothingOfTheAlias` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_the_alias_listing_has_id_title_address_enabled_and_state_for_the_active_aliases_of_the_vault` | `TestTheAliasListingHasIdTitleAddressEnabledAndStateForTheActiveAliasesOfTheVault` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_a_partial_listing_is_incomplete_never_complete` | `TestAPartialListingIsIncompleteNeverComplete` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_the_answer_is_cut_at_the_result_limit_and_says_so` | `TestTheAnswerIsCutAtTheResultLimitAndSaysSo` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_a_row_without_an_address_or_with_a_status_of_another_word_is_a_schema_mismatch` | `TestARowWithoutAnAddressOrWithAStatusOfAnotherWordIsASchemaMismatch` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_a_row_of_the_trash_in_the_answer_is_no_answer` | `TestARowOfTheTrashInTheAnswerIsNoAnswer` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_a_failing_listing_is_not_an_empty_list` | `TestAFailingListingIsNotAnEmptyList` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_a_vault_with_no_alias_has_a_complete_empty_list` | `TestAVaultWithNoAliasHasACompleteEmptyList` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_the_mailbox_listing_has_the_address_the_default_and_the_verified_flag_only` | `TestTheMailboxListingHasTheAddressTheDefaultAndTheVerifiedFlagOnly` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_a_partial_mailbox_list_or_a_failing_one_is_no_answer` | `TestAPartialMailboxListOrAFailingOneIsNoAnswer` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_search_still_shows_an_alias_by_id_type_and_title_without_its_address` | `TestSearchStillShowsAnAliasByIdTypeAndTitleWithoutItsAddress` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_the_listings_take_a_vault_and_a_reason_only` | `TestTheListingsTakeAVaultAndAReasonOnly` (`internal/mcp`) |
| `tests/test_alias.py::Listings.test_the_audit_lines_of_the_listings_have_no_item_and_no_address` | `TestTheAuditLinesOfTheListingsHaveNoItemAndNoAddress` (`internal/mcp`) |
| `tests/test_alias.py::Permissions.test_each_flag_enables_its_own_tools_and_nothing_else` | `TestEachAliasFlagEnablesItsOwnToolsAndNothingElse` (`internal/mcp`) |
| `tests/test_alias.py::Permissions.test_no_flag_means_every_tool_is_refused_before_the_backend_and_the_other_flags_do_not_help` | `TestNoFlagMeansEveryToolIsRefusedBeforeTheBackendAndTheOtherFlagsDoNotHelp` (`internal/mcp`) |
| `tests/test_alias.py::Permissions.test_an_unknown_vault_is_refused_and_so_is_a_vault_that_has_only_the_other_flags` | `TestAnUnknownVaultIsRefusedAndSoIsAVaultThatHasOnlyTheOtherFlags` (`internal/mcp`) |
| `tests/test_alias.py::Permissions.test_the_permissions_are_read_from_the_file_on_every_call` | `TestTheAliasPermissionsAreReadFromTheFileOnEveryCall` (`internal/mcp`) |
| `tests/test_alias.py::Permissions.test_status_shows_each_alias_operation_under_its_own_flag` | `TestStatusShowsEachAliasOperationUnderItsOwnFlag` (`internal/mcp`) |
| `tests/test_alias.py::Everything.test_the_whole_path_and_its_audit` | `TestTheWholePathAndItsAudit` (`internal/mcp`) |
| `tests/test_alias.py::Boundaries.test_a_title_is_checked_against_the_size_of_a_write_request` | `TestATitleIsCheckedAgainstTheSizeOfAWriteRequest` (`internal/mcp`) |
| `tests/test_alias.py::Boundaries.test_a_mailbox_of_one_character_is_looked_up_and_not_found` | `TestAMailboxOfOneCharacterIsLookedUpAndNotFound` (`internal/mcp`) |
| `tests/test_alias.py::Boundaries.test_exactly_the_result_limit_of_aliases_is_a_complete_listing` | `TestExactlyTheResultLimitOfAliasesIsACompleteListing` (`internal/mcp`) |
| `tests/test_alias.py::CreateAlias.test_the_prefix_comes_from_the_secrets_module_and_is_the_one_in_argv_and_in_the_address` | not translated: it patches Python's `secrets.choice`; `TestACreateWithoutOptionsUsesARandomPrefixAndTheDefaultMailbox` checks the 10-character `[a-z0-9]` prefix and that the argv and the address carry the same one |
| `tests/test_alias.py::ThePortBehindTheCore.test_a_failure_of_the_core_itself_after_the_write_was_started_is_an_uncertain_write` | not translated: Python patches the private `_write_triple` to raise; the Go core has no such seam. A panic of the port is covered by `TestAWriteThatGetsNoResultBackIsAnUncertainWrite` |
| `tests/test_alias.py::Boundaries.test_every_alias_call_takes_the_concurrency_slot_of_the_configured_session` | not translated: it patches Python's `Core._acquire`; the Go `acquire` is unexported. Every process of every alias test is checked to run in the configured session (`newAliasRig` cleanup), and the slot itself is the one of the other write tools |

### tests/test_alias_contacts.py

| Python | Go |
|---|---|
| `tests/test_alias_contacts.py::ArgvShapes.test_the_three_shapes_are_accepted_by_the_check_the_builders_and_the_profile` | `TestTheThreeShapesAreAcceptedByTheCheckTheBuildersAndTheProfile` (`internal/backend/community`) |
| `tests/test_alias_contacts.py::ArgvShapes.test_every_other_form_is_refused` | `TestEveryOtherFormOfTheContactsIsRefused` (the non-string argv case cannot be written in Go) |
| `tests/test_alias_contacts.py::ArgvShapes.test_the_frames_update_of_a_login_is_still_the_only_other_update` | `TestTheFramesUpdateOfALoginIsStillTheOnlyOtherUpdate` |
| `tests/test_alias_contacts.py::ArgvShapes.test_a_builder_refuses_what_the_check_refuses` | `TestABuilderRefusesWhatTheCheckRefusesForTheContacts` |
| `tests/test_alias_contacts.py::Parsers.test_a_contact_listing_keeps_the_id_the_two_addresses_and_the_blocked_flag_only` | `TestAContactListingKeepsTheIdTheTwoAddressesAndTheBlockedFlagOnly` |
| `tests/test_alias_contacts.py::Parsers.test_a_row_needs_only_its_three_fields_and_a_missing_blocked_state_is_none` | `TestARowNeedsOnlyItsThreeFieldsAndAMissingBlockedStateIsNone` |
| `tests/test_alias_contacts.py::Parsers.test_a_partial_or_odd_listing_is_malformed` | `TestAPartialOrOddListingIsMalformed` |
| `tests/test_alias_contacts.py::Parsers.test_a_create_result_gives_the_contact_id_only_when_it_is_the_producers_object_for_this_address` | `TestACreateResultGivesTheContactIdOnlyWhenItIsTheProducersObjectForThisAddress` |
| `tests/test_alias_contacts.py::AdapterRoles.test_a_step_asked_for_by_another_operation_or_an_unbound_contract_never_starts_a_process` | `TestAContactStepAskedForByAnotherOperationOrAnUnboundContractNeverStartsAProcess` |
| `tests/test_alias_contacts.py::AdapterRoles.test_a_step_of_its_own_operation_runs` | `TestAContactStepOfItsOwnOperationRuns` |
| `tests/test_alias_contacts.py::Uncontained.test_all_three_tools_work_with_a_runner_that_reports_no_containment` | `internal/mcp` `TestAllThreeToolsWorkWithARunnerThatReportsNoContainment` (and `TestAllThreeContactToolsWorkWithARunnerThatReportsNoContainmentOverTheAdapter`) |
| `tests/test_alias_contacts.py::CreateContact.test_a_contact_is_made_and_its_reverse_address_comes_from_the_listing_after_the_write` | `TestAContactIsMadeAndItsReverseAddressComesFromTheListingAfterTheWrite` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_the_reverse_address_is_taken_from_the_row_the_create_named_not_from_another_contact_of_the_same_alias` | `TestTheReverseAddressIsTakenFromTheRowTheCreateNamedNotFromAnotherContactOfTheSameAlias` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_something_that_is_not_an_active_alias_is_refused_before_the_write` | `TestSomethingThatIsNotAnActiveAliasIsRefusedBeforeTheWrite` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_a_listing_that_does_not_show_the_contact_leaves_the_write_unproved_and_nothing_is_written_again` | `TestAListingThatDoesNotShowTheContactLeavesTheWriteUnprovedAndNothingIsWrittenAgain` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_a_listing_that_shows_two_rows_for_the_contact_another_address_or_nothing_usable_is_not_a_match` | `TestAListingThatShowsTwoRowsForTheContactAnotherAddressOrNothingUsableIsNotAMatch` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_the_case_of_the_address_does_not_matter_to_the_match_and_the_receipt_has_the_backends_spelling` | `TestTheCaseOfTheAddressDoesNotMatterToTheMatchAndTheReceiptHasTheBackendsSpelling` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_a_create_result_that_does_not_fit_is_an_uncertain_write_and_the_listing_is_not_asked` | `TestACreateResultThatDoesNotFitIsAnUncertainWriteAndTheListingIsNotAsked` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_a_plan_without_contacts_is_an_uncertain_write_like_any_failed_write` | `TestAPlanWithoutContactsIsAnUncertainWriteLikeAnyFailedWrite` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_the_address_and_the_other_arguments_are_checked_before_the_backend_is_asked` | `TestTheAddressAndTheOtherArgumentsAreCheckedBeforeTheBackendIsAsked` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_the_shortest_address_with_an_at_inside_and_a_one_character_item_id_and_a_reason_are_fine` | `TestTheShortestAddressWithAnAtInsideAndAOneCharacterItemIDAndAReasonAreFine` (`internal/mcp`) |
| `tests/test_alias_contacts.py::CreateContact.test_a_configuration_that_loses_the_flag_between_the_read_and_the_write_stops_the_write` | `TestCreateContactAConfigurationThatLosesTheFlagBetweenTheReadAndTheWriteStopsTheWrite` (`internal/mcp`) |
| `tests/test_alias_contacts.py::ListContacts.test_each_contact_has_its_address_its_reverse_address_and_the_blocked_state_and_nothing_else` | `TestEachContactHasItsAddressItsReverseAddressAndTheBlockedStateAndNothingElse` (`internal/mcp`) |
| `tests/test_alias_contacts.py::ListContacts.test_a_row_that_does_not_say_blocked_has_no_blocked_key_and_an_alias_without_contacts_has_an_empty_list` | `TestARowThatDoesNotSayBlockedHasNoBlockedKeyAndAnAliasWithoutContactsHasAnEmptyList` (`internal/mcp`) |
| `tests/test_alias_contacts.py::ListContacts.test_something_that_is_not_an_active_alias_is_refused_before_the_listing` | `TestListContactsSomethingThatIsNotAnActiveAliasIsRefusedBeforeTheListing` (`internal/mcp`) |
| `tests/test_alias_contacts.py::ListContacts.test_a_listing_that_is_partial_or_odd_is_a_schema_mismatch_and_gives_no_contact` | `TestAListingThatIsPartialOrOddIsASchemaMismatchAndGivesNoContact` (`internal/mcp`) |
| `tests/test_alias_contacts.py::ListContacts.test_the_other_arguments_are_refused` | `TestListContactsTheOtherArgumentsAreRefused` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_the_alias_is_pointed_at_the_one_mailbox_and_the_result_is_read_back` | `TestTheAliasIsPointedAtTheOneMailboxAndTheResultIsReadBack` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_an_alias_that_forwards_to_two_mailboxes_ends_with_exactly_one` | `TestAnAliasThatForwardsToTwoMailboxesEndsWithExactlyOne` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_an_alias_that_already_forwards_to_exactly_that_mailbox_is_left_alone` | `TestAnAliasThatAlreadyForwardsToExactlyThatMailboxIsLeftAlone` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_a_mailbox_that_is_unknown_unverified_or_only_part_of_another_is_refused_before_the_write` | `TestAMailboxThatIsUnknownUnverifiedOrOnlyPartOfAnotherIsRefusedBeforeTheWrite` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_something_that_is_not_an_active_alias_is_refused_before_the_account_is_asked` | `TestSetMailboxSomethingThatIsNotAnActiveAliasIsRefusedBeforeTheAccountIsAsked` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_a_result_that_does_not_show_the_mailbox_is_an_uncertain_write_and_nothing_is_written_again` | `TestAResultThatDoesNotShowTheMailboxIsAnUncertainWriteAndNothingIsWrittenAgain` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_a_result_that_shows_another_or_two_mailboxes_is_not_the_one_asked_for` | `TestAResultThatShowsAnotherOrTwoMailboxesIsNotTheOneAskedFor` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_a_write_or_a_read_back_that_fails_is_an_uncertain_write` | `TestAWriteOrAReadBackThatFailsIsAnUncertainWrite` (`internal/mcp`) |
| `tests/test_alias_contacts.py::SetMailbox.test_the_arguments_are_checked_before_the_backend_is_asked` | `TestSetMailboxTheArgumentsAreCheckedBeforeTheBackendIsAsked` (`internal/mcp`) |
| `tests/test_alias_contacts.py::Permissions.test_each_flag_enables_its_own_tool_and_nothing_else` | `TestContactsEachFlagEnablesItsOwnToolAndNothingElse` (`internal/mcp`) |
| `tests/test_alias_contacts.py::Permissions.test_no_flag_or_another_vault_means_every_tool_is_refused_before_the_backend` | `TestNoFlagOrAnotherVaultMeansEveryToolIsRefusedBeforeTheBackend` (`internal/mcp`) |
| `tests/test_alias_contacts.py::Permissions.test_the_status_shows_each_new_operation_under_its_own_flag` | `TestTheStatusShowsEachNewOperationUnderItsOwnFlag` (`internal/mcp`) |
| `tests/test_alias_contacts.py::TheAuditLog.test_the_audit_lines_name_the_tool_the_vault_and_the_item_and_no_address_or_title` | `TestTheAuditLinesNameTheToolTheVaultAndTheItemAndNoAddressOrTitle` (`internal/mcp`) |

## Stage G13: `run_with_secret` on Windows (`internal/child`)

No Python test is translated here: Python has no Windows build. `child_windows.go` is the Windows form of `child_linux.go` (plan §5.3, Z5):
the command is created suspended (`CREATE_SUSPENDED`), assigned to a Job Object without breakaway rights, and only then resumed, so it has run
no instruction and started no process before the job holds it; there is no window in which a descendant can escape. The job is terminated on
every way out (the Linux rule "kill the group on every way out"). A failure before the resume is `spawn_failed` (the command never ran).
The masking and capture tests of G5 (`internal/secretrun`, the vectors) use fake processes and run on both systems.

| Case | Go test |
|---|---|
| A background process of a command that has exited does not outlive the call (20 runs, the grandchild starts at the first instruction) | `TestAChildThatOutlivesItsLeaderDoesNotOutliveTheCall` (Windows) |
| A timeout kills the whole job, a grandchild included | `TestATimeoutKillsTheWholeJobAGrandchildIncluded` (Windows) |
| A child cannot break away from the job | `TestAChildCannotBreakAwayFromTheJob` (Windows) |
| Stdin, the one environment variable and the output reach the command | `TestStdinEnvironmentAndOutputReachTheCommand` (Windows) |
| The exit code; a program that does not exist is not started | `TestTheExitCodeIsReportedAsItIs`, `TestAProgramThatDoesNotExistIsNotStarted` (Windows) |

## Stage G6: login, the part that needs no core (`internal/cdp`, `internal/fill`, `internal/core/origin.go`)

## Stage G6: login (`internal/cdp`, `internal/fill`, `internal/core/fill.go`, `internal/core/origin.go`)

`cdp.py` is `internal/cdp`; `browser_fill.py` is `internal/fill`, with the page scripts copied unchanged into `internal/fill/js` and
embedded (a test compares them with the Python server's while it exists). `core.url_origin` and `core.www_twin` are
`core.URLOrigin` and `core.WWWTwin`. The fakes of `tests/support/fake_cdp.py` are `internal/cdp/cdptest`. The `fill` operation of the core is
`internal/core/fill.go`; the `login` tool is `internal/mcp` (`login`), wired to the browser by `cmd/proton-pass-mcp` (`browserOpener`).

### Translated: the page, the CDP client, the origins

| Python | Go |
|---|---|
| `tests/test_fill.py::UrlOrigin.*` | `internal/core` `TestURLOrigin`, `TestURLOriginLimitsAreInclusiveAndALaterSchemeMarkerIsData`, `TestNoSubdomainAndNoWWWGuessing` |
| `tests/test_fill_www.py::Twin.*` | `TestWWWTwinSwapsOneLabelAndKeepsSchemeAndPort`, `TestAnIPHostHasNoTwinNorOneThatBecomesAnIP` |
| `tests/test_cdp.py::Endpoint`, `Connection`, `Tabs`, `Framing` | `internal/cdp` `TestHostAndPort` and the tests of the same names (`TestTheHandleIsThePageSession...`, `TestTwoTabsWith...`, `TestProtocolViolationsAreErrors`, ...) |
| `tests/test_cdp_active_port.py::ActivePort` | `TestAValidFileConnectsStraight...`, `TestAWrongPortOrPathFailsAndNeverFallsBack`, `TestNoClickTimesOut`, `TestDefaultDirectories`, ... |
| `tests/test_cdp_active_port.py::Options`, `MinOtpValidityOption` | `cmd/proton-pass-mcp` option tests (G1: `TestMinOTPValidity`, the two options exclude each other) |
| `process_tests/test_cdp_loopback.py::Loopback.*` | `internal/cdp` `TestLoopback...` (real loopback sockets; plain `go test`, the `bwrap` launcher for Go tests comes with G7) |
| `tests/test_browser_fill.py::Login`, `FinalCheck`, `BetweenInspectionAndWrite`, `WriteFailures`, `WriteReplies`, `Inspection`, `Handler`, the page-facing part of `Refusals` | `internal/fill` tests of the same names, over a scripted core (`scriptedCore`) instead of the real one |
| `tests/test_browser_fill.py::ComposedEvents`, `CodeFieldRules`; `tests/test_formless.py::PageScripts` | the script-text tests of `internal/fill`; `TestThePageScriptsAreThePythonServersScripts` is new (byte equality with Python) |
| `tests/test_formless.py::Formless` (the page-facing tests) | `internal/fill` `TestTheOneButtonIsClicked...`, `TestWithoutOneButtonATrustedEnter...`, `TestALostEnter...`, ... |

### Translated: the core `fill` operation (`internal/core`, Linux, over the fake community CLI)

Go test names are the Python method names in CamelCase, without `test_`. Files: `fill_linux_test.go` (`test_fill.py`),
`fill_www_linux_test.go` (`test_fill_www.py`), `formless_linux_test.go` (`test_formless.py::CoreFlag`), rig in `fill_helpers_linux_test.go`.

| Python | Go |
|---|---|
| `test_fill.py::Selection`, `ItemTitle`, `Limited`, `SnapshotInvariant`, `Totp`, `TotpWait`, `TotpGuards`, `Backend` | the tests of the same names in `fill_linux_test.go` |
| `test_fill_www.py::TwinTier`, `FlagOff`, `Config` | the tests of the same names in `fill_www_linux_test.go` |
| `test_formless.py::CoreFlag` | the tests of the same names in `formless_linux_test.go` |

Not translated, with the reason: `Selection.test_the_official_backend_has_no_fill` (the Go port has no official contract; the community half
is translated); the log-record assertions of the fill tests (the Go core logs nothing; the audit line is checked in `internal/mcp`);
`TotpGuards.test_a_code_answer_that_is_not_a_text_and_a_number_of_seconds` is translated with the Go analogues of the tampered values;
`TotpWait.test_the_range_is_above_the_browser_write_budget...` (a Python constant), `...a_value_outside_the_range_or_not_a_whole_number_is_refused`
(`TestMinOTPValidity` in `cmd/proton-pass-mcp`).

### Translated: the `login` tool through the MCP server (`internal/mcp`, Linux, fake browser and fake community CLI)

| Python | Go |
|---|---|
| `test_login.py` (`Success`, `ItemChoice`, `TabChoice`, `FormAction`, `Permissions`, `ResultCodes`) | `login_linux_test.go` |
| `test_login_totp.py` (`Read`, `Wait`, `RunWithSecret`) | `login_totp_linux_test.go` (not translated: `Read.test_the_plain_read_role_never_returns_the_seed`, covered by the adapter's `TestTheTotpSeedAndForeignSelectorsAreNotAReadValue`) |
| `test_formless.py::Formless` | `formless_linux_test.go` |
| `test_browser_fill.py::Login`, `Totp`, `Refusals`, `BetweenInspectionAndWrite`, `WriteFailures` (the core-facing tests) | `login_browser_linux_test.go` (the page-facing duplicates are in `internal/fill`) |
| `test_fill_www.py::Handler`, `Audit` | `login_www_linux_test.go` |
| `test_cdp_active_port.py::Options`, `MinOtpValidityOption` | `cmd/proton-pass-mcp` `TestBrowserOptionsExcludeEachOther`, `TestAnExplicitEndpointNeverReadsTheFile`, `TestAMalformedCDPEndpointIsRefused`, `TestTheMinimumOTPValidityReachesTheOptions`, `TestABadMinimumOTPValidityStopsTheStartWithAMessage` |

Three tests differ from their Python form because Go has no clock to patch in the page flow: `TestTheEnterIsNotSentWhenTheWriteCallHasUsedItsTime`
(shortens `fill.WriteTimeout` during the write call), the timeout case of `TestACDPErrorDuringTheInspectionIsBrowserRequiredAndItsTextIsDropped`
(a peer that never answers), and the tests that move a tab off its origin (they set the tab's URL first and move the page afterwards).

### A deliberate difference from the Python server

`fill_www` is re-read before every backend step once a login was chosen by the twin origin, like `fill_otp` and `fill_formless` (`TestFillWWWSwitchedOffAfterTheTwinWasSelectedReturnsNothing`). The Python core does not re-read it; the same hardening belongs in Python as a bug fix, listed as a follow-up on the issue.

### A second deliberate difference: the submit wait

Go waits up to 10 s (`fill.SubmitWait`) after a submit for the page to leave the document before the one cleanup check; Python waits 3 s (`protonpass_tools/browser_fill.py`). A sign-in page that keeps the password filled while its own submit runs longer than 3 s made the check fail although the sign-in succeeded. The check itself (`left==0 && ready`) is unchanged, and Python is not changed (1A). Tests: `TestASlowSubmitThatLeavesTheDocumentAfterSixSecondsIsOk`, `TestASlowSubmitThatNeverLeavesTheDocumentIsStillCleanupUnverified`.

### Differential harness

The corpus has 27 `login:` cases that the server answers without a browser: no configuration, every shape of invalid request (with and without a
configuration), fill off, and fill on with no backend bound. What the harness cannot drive (a tab, the page scripts, the write and the final check)
is covered by `internal/fill` over the fake page, the fake DevTools endpoint tests and the live acceptance steps (T2 to T5, T7 to T15).

## Stage G7: parity harness, acceptance runner, the last files

The Python server and the Go server are compared by the differential harness over the whole corpus (`scripts/differential.py`; corpus
`testdata/differential/corpus.json`, every tool and every audit line; five approved known differences, all for malformed input). The map is
checked by `scripts/check_port_parity.py` in the `gate` job: a Python test method that no row names (by its method name, by its class, or by
`(all)` for its file) fails the gate.

### The acceptance driver stays

`acceptance/` (the synthetic site, the scripted steps, the scans) is not part of the server. It stays Python and takes the server command as a
parameter (`--server-command`, see `docs/ACCEPTANCE.md`), so it runs the same procedure against `server.py` and against the Go binary. Its
tests are not translated: they test the driver, which is not ported, and they stay in the gate.

| Python | Go |
|---|---|
| `tests/test_acceptance_command.py` (all) | new: the `--server-command` option; no Go counterpart, the driver is Python |
| `tests/test_acceptance_doc.py` (all) | not translated: the procedure document is checked against the driver, which stays Python |
| `tests/test_acceptance_procedure.py` (all) | not translated: the driver's steps, which stay Python |
| `tests/test_acceptance_site.py` (all) | not translated: the synthetic site, which stays Python |
| `tests/test_acceptance_stage2.py` (all) | not translated: the driver's stage 2, which stays Python |
| `tests/test_acceptance_stage3.py` (all) | not translated: the driver's stage 3, which stays Python |
| `tests/test_acceptance_stage4.py` (all) | not translated: the driver's stage 4, which stays Python |
| `tests/test_acceptance_tools.py` (all) | not translated: the driver's scan, audit and control tools, which stay Python |
| `process_tests/test_acceptance_live.py` (all) | not translated: the driver's real sessions; they start `server.py` and stay Python. The Go binary answers the same session (checked by hand, see the pull request) |
| `process_tests/test_acceptance_stage2.py` (all) | not translated: the driver's probe, which stays Python |

### Import and `open` checks, Python's audit guards

| Python | Go |
|---|---|
| `tests/test_static_imports.py::ProductImports.*` (the allowlists of imports, no process or network, no dynamic code, no write calls) | `cmd/proton-pass-mcp` `TestTheBinaryIsBuiltOnlyFromTheReviewedModules` (every dependency of the binary, on Linux and on Windows, is a reviewed module), `TestOnlyTheChildStartsProcessesAndOnlyTheBrowserClientUsesTheNetwork`; the layering of packages is the compiler's (no import cycles) |
| `tests/test_server.py::ConfigIsReadOnly.test_the_server_has_no_builtin_open_and_one_write_open` | `TestOnlyTheAuditLogIsWrittenAndOnlyTheConfigurationAndTheAuditLogAreOpened` |
| `tests/test_server.py::ConfigIsReadOnly.test_calls_leave_the_configuration_untouched` | `TestCallsLeaveTheConfigurationUntouched` (`internal/mcp`, `status_linux_test.go`) |
| `tests/test_server.py::ConfigIsReadOnly.test_a_read_only_configuration_works` | `TestAReadOnlyConfigurationWorks` (`internal/mcp`, `status_linux_test.go`) |
| `tests/test_server.py::AuditLog.test_no_value_reaches_the_log` | `TestNoValueReachesTheLog` (`internal/mcp`, `status_linux_test.go`) |
| `tests/test_guards.py` (all) | not translated: they test the audit hook that the Python suite installs against sockets, processes and the real home directory. Go has no such hook. The Go tests use only synthetic data, `t.TempDir` and loopback sockets they start themselves (the rule of `AGENTS.md`), and `gosec` and `gitleaks` run in the gate |
| `tests/test_backend_watch.py` (all) | not translated: they test `scripts/backend_watch.py` and its workflow, which stay until the Python server is removed; `tools/backendwatch` has its own tests |
| `process_tests/test_live.py` (all) | not translated: the official adapter through the real runner, see "Not translated in this stage" of G2 |

### Tests that the whole-class rows did not name

The check of `scripts/check_port_parity.py` accepts a class only through `Class.*` or a code token of a row for its file. These tests were named only by their class in earlier stages; each now has its own row.

| Python | Go |
|---|---|
| `process_tests/test_run_with_secret.py::Delivery.test_the_body_of_a_note_is_delivered_the_same_way` | `internal/core` `TestTheNoteBodyIsReturnedWhole`; `internal/secretrun` `TestTheValueGoesToStdinAsItsExactBytesByDefaultAndNowhereElse` |
| `process_tests/test_run_with_secret.py::Delivery.test_with_env_the_named_variable_holds_the_value_and_stdin_is_empty` | `internal/secretrun` `TestWithEnvTheNamedVariableHoldsTheValueAndStdinIsEmpty` |
| `process_tests/test_run_with_secret.py::Delivery.test_the_rest_of_the_environment_is_inherited` | `internal/secretrun` `TestTheRestOfTheEnvironmentIsInherited` |
| `process_tests/test_run_with_secret.py::Delivery.test_a_refusal_before_the_read_starts_nothing_and_asks_the_backend_for_nothing` | `internal/secretrun` `TestRefusedBeforeTheReadAndWithoutAStart` |
| `process_tests/test_run_with_secret.py::Delivery.test_a_missing_read_selector_is_denied_before_the_backend_is_asked_for_anything_with_a_read_only_file` | `internal/core` `TestFieldDenialRefusesBeforeAnyRunnerCall`; `internal/secretrun` `TestTheCoresRefusalIsTheReceiptWithNothingElseItCarries`; `internal/mcp` `TestAMissingReadSelectorRefusesBeforeTheBackendIsAskedForAnything` (the read tools; no Go test runs `run_with_secret` through a real core and a read-only file) |
| `process_tests/test_run_with_secret.py::Delivery.test_the_server_leaves_the_configuration_file_as_it_found_it` | `internal/mcp` `TestTheServerNeverWritesItsConfigurationFile` (search and the reads), `TestCallsLeaveTheConfigurationUntouched` (`status`); no Go test calls `run_with_secret` and then compares the file. The structural guard is `cmd/proton-pass-mcp` `TestOnlyTheAuditLogIsWrittenAndOnlyTheConfigurationAndTheAuditLogAreOpened`: nothing but `internal/audit` writes a file, and the configuration is only opened |
| `process_tests/test_run_with_secret.py::Delivery.test_the_child_has_its_own_session_and_only_the_three_standard_descriptors` | `internal/secretrun` `TestTheChildHasItsOwnSessionAndOnlyTheThreeStandardDescriptors` |
| `process_tests/test_run_with_secret.py::Delivery.test_a_command_that_never_reads_a_large_stdin_does_not_block_the_server` | `internal/secretrun` `TestACommandThatNeverReadsALargeStdinDoesNotBlockTheServer` |
| `process_tests/test_run_with_secret.py::Output.test_a_value_across_the_output_limit_is_masked_before_the_cut` | `internal/secretrun` `TestAValueAcrossTheOutputLimitIsMaskedBeforeTheCut` |
| `process_tests/test_run_with_secret.py::Output.test_output_far_over_the_limit_is_drained_and_kept_to_the_limit` | `internal/secretrun` `TestOutputFarOverTheLimitIsDrainedAndKeptToTheLimit` |
| `process_tests/test_run_with_secret.py::Output.test_the_exit_code_of_the_command_is_reported_as_it_is` | `internal/secretrun` `TestTheExitCodeOfTheCommandIsReportedAsItIs` |
| `process_tests/test_run_with_secret.py::Output.test_a_program_that_does_not_exist_and_a_directory_that_does_not_exist_are_not_started` | `internal/secretrun` `TestAProgramThatDoesNotExistAndADirectoryThatDoesNotExistAreNotStarted` |
| `process_tests/test_run_with_secret.py::Output.test_a_value_that_cannot_be_in_a_variable_is_not_started_with_env` | `internal/secretrun` `TestAValueWithANulByteCannotBePutInAVariableAndIsNotStarted` |
| `process_tests/test_run_with_secret.py::Containment.test_a_process_left_behind_by_a_command_that_has_exited_does_not_outlive_the_call` | `internal/secretrun` `TestAProcessLeftBehindByACommandThatHasExitedDoesNotOutliveTheCall` |
| `process_tests/test_runner.py::RefusalTests.test_invalid_argv_shapes_and_alphabet` | `internal/runner` `TestInvalidArgvShapesAndAlphabet` |
| `process_tests/test_runner.py::RefusalTests.test_invalid_limits_and_timeouts` | `internal/runner` `TestInvalidLimitsAndTimeouts` |
| `process_tests/test_runner.py::RefusalTests.test_hash_mismatch_vanished_and_changed_binary` | `internal/runner` `TestHashMismatchVanishedAndChangedBinary` |
| `process_tests/test_runner.py::RefusalTests.test_session_directory_that_became_insecure_or_a_symlink` | `internal/runner` `TestSessionDirectoryThatBecameInsecureOrASymlink` |
| `process_tests/test_runner.py::RefusalTests.test_swap_between_lstat_and_open_is_refused_by_the_post_hash_recheck` | `internal/runner` `TestSwapBetweenLstatAndOpenIsRefusedByThePostHashRecheck` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_hash_and_stat_checks_the_deadline_between_chunks_and_fails_closed` | `internal/runner` `TestHashAndStatChecksTheDeadlineBetweenChunksAndFailsClosed` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_slow_cooperative_hashing_is_cut_at_the_deadline_and_nothing_spawns` | `internal/runner` `TestSlowCooperativeHashingIsCutAtTheDeadlineAndNothingSpawns` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_non_cooperative_blocked_verification_is_bounded_and_never_spawns_afterwards` | `internal/runner` `TestNonCooperativeBlockedVerificationIsBoundedAndNeverSpawnsAfterwards` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_slow_popen_returns_timeout_in_bound_and_the_late_process_is_killed_and_reaped` | `internal/runner` `TestSlowSpawnReturnsTimeoutInBoundAndTheLateProcessIsKilledAndReaped` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_probe_version_has_the_same_bound_and_cleans_up_a_late_process` | `internal/runner` `TestProbeVersionHasTheSameBoundAndCleansUpALateProcess` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_probe_version_with_slow_hashing_never_spawns` | `internal/runner` `TestProbeVersionWithSlowHashingNeverSpawns` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_positive_control_slow_but_in_budget_hashing_still_succeeds` | `internal/runner` `TestPositiveControlSlowButInBudgetHashingStillSucceeds` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_positive_control_slow_but_in_budget_spawn_still_succeeds` | `internal/runner` `TestPositiveControlSlowButInBudgetSpawnStillSucceeds` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_the_slot_is_released_last_after_the_outcome_is_published_and_the_worker_has_finished` | `internal/runner` `TestTheSlotIsReleasedLastAfterTheOutcomeIsPublishedAndTheWorkerHasFinished` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_an_unreaped_leader_keeps_its_slot_until_a_nonblocking_reap_confirms_it` | `internal/runner` `TestAnUnreapedLeaderKeepsItsSlotUntilItIsReaped` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_a_child_forked_but_not_yet_published_is_a_visible_limit_that_ends_when_popen_returns` | `internal/runner` `TestAChildStartedButNotYetPublishedIsAVisibleLimitThatEndsWhenTheStartReturns` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_the_admission_pool_is_shared_by_every_runner_instance` | `internal/runner` `TestTheAdmissionPoolIsSharedByEveryRunnerInstance` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_caller_kills_a_published_process_when_the_worker_hangs_after_spawn` | `internal/runner` `TestCallerKillsAPublishedProcessWhenTheWorkerHangsAfterSpawn` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_a_worker_paused_before_popen_never_spawns_once_the_caller_abandoned` | `internal/runner` `TestAWorkerPausedBeforeTheStartNeverSpawnsOnceTheCallerAbandoned` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_a_worker_paused_before_popen_never_spawns_once_the_deadline_passed` | `internal/runner` `TestAWorkerPausedBeforeTheStartNeverSpawnsOnceTheDeadlinePassed` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_stuck_workers_keep_their_admission_slot_and_later_calls_fail_closed` | `internal/runner` `TestStuckWorkersKeepTheirAdmissionSlotAndLaterCallsFailClosed` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_hash_and_stat_refuses_a_fifo_and_a_directory_without_blocking` | `internal/runner` `TestHashAndStatRefusesAFifoAndADirectoryWithoutBlocking` |
| `process_tests/test_runner.py::FiniteTimeBoundTests.test_failure_to_start_the_worker_is_spawn_failed_because_nothing_ran` | `internal/runner` `TestFailureToStartTheWorkerIsSpawnFailedBecauseNothingRan` |
| `process_tests/test_runner.py::PostSpawnFailureTests.test_failures_right_after_popen_on_the_version_probe_are_timeouts_too` | `internal/runner` `TestFailuresRightAfterTheStartAreTimeoutsAndTheProcessIsKilledAndReaped` |
| `process_tests/test_runner.py::PostSpawnFailureTests.test_an_exception_escaping_the_supervisor_is_timeout_after_spawn_and_spawn_failed_before` | `internal/runner` `TestAnExceptionEscapingTheSupervisorIsTimeoutAfterSpawnAndSpawnFailedBefore` |
| `process_tests/test_runner.py::PostSpawnFailureTests.test_a_popen_that_itself_fails_is_spawn_failed_because_nothing_started` | `internal/runner` `TestAStartThatItselfFailsIsSpawnFailedBecauseNothingStarted` |
| `process_tests/test_runner.py::PostSpawnFailureTests.test_the_kill_and_reap_block_starts_in_the_same_try_as_popen` | not translated: the order of statements in the Python supervisor; the Go runner has one start path, covered by `TestFailuresRightAfterTheStartAreTimeoutsAndTheProcessIsKilledAndReaped` |
| `process_tests/test_runner.py::StdinTests.test_both_kinds_are_allowed_and_nothing_else_may_carry_stdin` | `internal/runner` `TestBothKindsAreAllowedAndNothingElseMayCarryStdin` |
| `process_tests/test_runner.py::StdinTests.test_a_create_without_a_payload_and_malformed_creates_are_refused_and_run_nothing` | `internal/runner` `TestACreateWithoutAPayloadAndMalformedCreatesAreRefusedAndRunNothing` |
| `process_tests/test_runner.py::StdinTests.test_the_payload_never_appears_in_a_repr_or_in_the_outcome` | `internal/runner` `TestThePayloadNeverAppearsInTheOutcomeOrTheRunner` (the outcome and the runner; Go has no `repr` and no log records of the spec) |
| `process_tests/test_runner.py::StdinTests.test_a_child_that_ignores_or_closes_stdin_does_not_hang_the_runner` | `internal/runner` `TestAChildThatIgnoresOrClosesStdinDoesNotHangTheRunner` |
| `process_tests/test_runner.py::StdinTests.test_the_deadline_still_binds_while_the_child_does_not_read_its_stdin` | `internal/runner` `TestTheDeadlineStillBindsWhileTheChildDoesNotReadItsStdin` |
| `process_tests/test_runner.py::StdinTests.test_the_outcome_says_whether_the_pipe_accepted_the_whole_template_and_never_that_the_child_consumed_it` | `internal/runner` `TestTheOutcomeSaysWhetherThePipeAcceptedTheWholeTemplateAndNeverThatTheChildConsumedIt` |
| `process_tests/test_runner.py::StdinTests.test_a_timeout_or_limit_with_an_unsent_tail_reports_it_too` | `internal/runner` `TestATimeoutOrLimitWithAnUnsentTailReportsItToo` |
| `process_tests/test_runner.py::StdinTests.test_the_feed_is_complete_only_when_every_byte_was_accepted` | `internal/runner` `TestTheOutcomeSaysWhetherThePipeAcceptedTheWholeTemplateAndNeverThatTheChildConsumedIt` (end to end through `StdinWritten`; Go has no separate feed type to unit test) |
| `process_tests/test_runner.py::StdinTests.test_output_limits_still_bind_with_a_payload` | `internal/runner` `TestOutputLimitsStillBindWithAPayload` |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_invalid_session_directories_are_rejected_not_repaired` | `internal/runner` `TestInvalidSessionDirectoriesAreRejectedNotRepaired` |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_session_directory_ancestor_writability_rules` | `internal/runner` `TestSessionDirectoryAncestorWritabilityRules` |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_config_errors_carry_no_chained_path_in_tracebacks` | `internal/runner` `TestConfigErrorsCarryNoPathInTheirText` |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_a_foreign_owner_of_the_session_directory_is_refused` | `internal/runner` `TestAForeignOwnerOfTheSessionDirectoryIsRefused` |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_a_foreign_owner_of_the_executable_is_refused` | `internal/runner` `TestAForeignOwnerOfTheExecutableIsRefused` |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_public_config_errors_have_no_raw_exception_in_their_chain` | `internal/runner` `TestPublicConfigErrorsHaveNoWrappedCause` (the same calls; `pidfd_open` and `exc.args` are Python only) |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_runtime_failure_of_pidfd_open_makes_the_platform_unsupported` | not translated: `pidfd_open` is a Python runner detail; the Go runner does not use it |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_a_processspec_subclass_is_refused` | not translated: Python subclassing; Go has no such thing as a subclass of the spec |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_invalid_executables_are_rejected` | `internal/runner` `TestInvalidExecutablesAreRejected` |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_invalid_pins_and_max_timeouts_are_rejected` | `internal/runner` `TestInvalidPinsAndMaxTimeoutsAreRejected` |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_key_provider_is_keyword_only_and_accepts_only_none_or_the_exact_string_fs` | not translated: the Python runner's `key_provider` parameter and its second (filesystem) environment mode, seven fixed keys; the Go runner has the one environment of the three keys (`internal/runner` `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment`) and no such parameter |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_key_provider_is_checked_before_any_filesystem_work_hashing_or_spawn` | not translated: the Python runner's `key_provider` parameter and its second (filesystem) environment mode, seven fixed keys; the Go runner has the one environment of the three keys (`internal/runner` `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment`) and no such parameter |
| `process_tests/test_runner_spawn.py::ConstructionTests.test_sha256_file_streams_and_never_follows_symlinks` | `internal/runner` `TestSHA256FileStreamsAndNeverFollowsSymlinks` |
| `process_tests/test_runner_spawn.py::RunTests.test_nonzero_and_signal_exits_are_exited_with_that_code` | `internal/runner` `TestNonzeroAndSignalExitsAreExitedWithThatCode` |
| `process_tests/test_runner_spawn.py::RunTests.test_default_scenario_echoes_the_item_id` | `internal/runner` `TestDefaultScenarioEchoesTheItemID` |
| `process_tests/test_runner_spawn.py::RunTests.test_overflow_is_limit_and_never_exited` | `internal/runner` `TestOverflowIsLimitAndNeverExited` |
| `process_tests/test_runner_spawn.py::RunTests.test_exact_limit_boundary` | `internal/runner` `TestExactLimitBoundary` |
| `process_tests/test_runner_spawn.py::RunTests.test_hang_times_out_within_the_deadline_plus_bounded_reap` | `internal/runner` `TestHangTimesOutWithinTheDeadlinePlusBoundedReap` |
| `process_tests/test_runner_spawn.py::RunTests.test_pipe_holder_gets_a_short_finite_drain_grace_then_timeout` | `internal/runner` `TestPipeHolderGetsAShortFiniteDrainGraceThenTimeout` |
| `process_tests/test_runner_spawn.py::RunTests.test_descendant_that_closed_its_pipes_is_killed_after_a_normal_exit` | `internal/runner` `TestDescendantThatClosedItsPipesIsKilledAfterANormalExit` |
| `process_tests/test_runner_spawn.py::RunTests.test_setsid_escapee_survives_and_containment_stays_false` | `internal/runner` `TestSetsidEscapeeSurvivesAndContainmentStaysFalse` |
| `process_tests/test_runner_spawn.py::RunTests.test_exception_during_supervision_still_kills_and_reaps_the_group` | `internal/runner` `TestExceptionDuringSupervisionStillKillsAndReapsTheGroup` |
| `process_tests/test_runner_spawn.py::RunTests.test_child_environment_is_exactly_three_keys_with_a_hostile_parent_environment` | `internal/runner` `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment` |
| `process_tests/test_runner_spawn.py::RunTests.test_explicit_none_key_provider_keeps_the_three_key_environment` | not translated: the Python runner's `key_provider` parameter and its second (filesystem) environment mode, seven fixed keys; the Go runner has the one environment of the three keys (`internal/runner` `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment`) and no such parameter |
| `process_tests/test_runner_spawn.py::RunTests.test_filesystem_session_mode_child_environment_is_exactly_seven_fixed_keys` | not translated: the Python runner's `key_provider` parameter and its second (filesystem) environment mode, seven fixed keys; the Go runner has the one environment of the three keys (`internal/runner` `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment`) and no such parameter |
| `process_tests/test_runner_spawn.py::RunTests.test_filesystem_session_mode_keeps_the_process_semantics` | not translated: the Python runner's `key_provider` parameter and its second (filesystem) environment mode, seven fixed keys; the Go runner has the one environment of the three keys (`internal/runner` `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment`) and no such parameter |
| `process_tests/test_runner_spawn.py::RunTests.test_filesystem_session_mode_probe_version` | not translated: the Python runner's `key_provider` parameter and its second (filesystem) environment mode, seven fixed keys; the Go runner has the one environment of the three keys (`internal/runner` `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment`) and no such parameter; the version probe itself is `TestProbeVersionRunsOnlyTheVersionArgvWithSmallLimits` |
| `process_tests/test_runner_spawn.py::RunTests.test_neither_the_spec_nor_the_mode_flag_can_choose_environment_names_or_values` | `internal/runner` `TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment` (the one Go environment; the filesystem mode and the spec's type errors are Python only) |
| `process_tests/test_runner_spawn.py::RunTests.test_child_has_no_network_real_home_or_keyctl` | not translated: it checks the Python runner's Linux sandbox (no network, real home or key ring); the Go child's environment is the profile's alone (`TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment`) |
| `process_tests/test_runner_spawn.py::RunTests.test_concurrent_calls_on_one_runner_never_mix_values` | `internal/runner` `TestConcurrentCallsOnOneRunnerNeverMixValues` |
| `process_tests/test_runner_spawn.py::RunTests.test_wrong_timeout_budget_is_enforced_per_runner_maximum` | `internal/runner` `TestWrongTimeoutBudgetIsEnforcedPerRunnerMaximum` |
| `process_tests/test_runner_spawn.py::RunTests.test_probe_version_runs_only_the_version_argv_with_small_limits` | `internal/runner` `TestProbeVersionRunsOnlyTheVersionArgvWithSmallLimits` |
| `process_tests/test_runner_spawn.py::RunTests.test_no_sentinel_in_repr_exception_text_or_logs` | `internal/runner` `TestNoSentinelInStringErrorTextOrOutcomeFields` (string forms, errors and outcome fields; Go has no log records of the runner) |
| `process_tests/test_server_process.py::ServerProcess.test_default_paths_come_from_the_home_directory` | `cmd/proton-pass-mcp` `TestDefaultPathsComeFromTheHomeDirectory` |
| `tests/test_config.py::InvalidConfigs.test_H1_path_is_a_directory` | `internal/config` `TestH1PathIsADirectory` (the loader's error; the `status` sequence through the core is covered by `internal/core` `TestH1NoLastGoodFallbackAndNoPortUse`) |
| `tests/test_config.py::InvalidConfigs.test_H1_malformed_json_variants` | `internal/config` `TestH1MalformedJSONVariants` |
| `tests/test_config.py::InvalidConfigs.test_H1_duplicate_keys_at_every_level` | `internal/config` `TestH1DuplicateKeysAtEveryLevel` |
| `tests/test_config.py::InvalidConfigs.test_H1_schema_and_unknown_keys` | `internal/config` `TestH1SchemaAndUnknownKeys` |
| `tests/test_config.py::InvalidConfigs.test_H1_unknown_or_future_selectors` | `internal/config` `TestH1UnknownOrFutureSelectors` |
| `tests/test_config.py::InvalidConfigs.test_H1_session_defects` | `internal/config` `TestH1SessionDefects` |
| `tests/test_config.py::InvalidConfigs.test_H1_vault_map_defects` | `internal/config` `TestH1VaultMapDefects` |
| `tests/test_config.py::InvalidConfigs.test_H1_boundary_values_that_are_valid` | `internal/config` `TestH1BoundaryValuesThatAreValid` (the parse of 64 vaults; the `status` scope of the same file is not compared) |
| `tests/test_config.py::InvalidConfigs.test_H1_defaults_for_omitted_search_titles_read` | `internal/config` `TestH1DefaultsForOmittedSearchTitlesRead` (the parsed vault; the `status` scope shape is checked in `internal/mcp` `TestStatusReportsTheScopeAndNoValue`) |
| `tests/test_config.py::InvalidConfigs.test_H1_write_flags_default_off_and_must_be_booleans` | `internal/config` `TestH1WriteFlagsDefaultOffAndMustBeBooleans` (the parse; the `status` scope is checked in `internal/mcp` `TestStatusReportsTheScopeAndNoValue`) |
| `tests/test_config.py::InvalidConfigs.test_H1_oversize_file` | `internal/config` `TestH1OversizeFile` |
| `tests/test_config.py::InvalidConfigs.test_H1_load_config_raises_only_config_error_for_every_defect` | not translated: Python exception types; Go returns errors, and every `TestH1*` of `internal/config` checks them |
| `tests/test_config.py::InvalidConfigs.test_H1_a_fifo_or_other_non_regular_file_is_refused_without_blocking` | `internal/config` `TestH1AFifoIsRefusedWithoutBlocking` |
| `tests/test_config.py::InvalidConfigs.test_H1_unusable_locators_on_a_direct_core` | `internal/core` `TestH1UnusableLocatorsOnADirectCore` |
| `tests/test_config.py::InvalidConfigs.test_H1_no_last_good_fallback_and_no_port_use` | `internal/core` `TestH1NoLastGoodFallbackAndNoPortUse` |
| `tests/test_config.py::Immutability.test_contract_mappings_cannot_be_mutated_or_aliased` | not translated: Python mapping proxies; Go copies the contract (`TestCoreCopiesTheContractSequence`) |
| `tests/test_config.py::Immutability.test_contract_collections_are_copied_from_mutable_inputs` | not translated: Python's `make_contract` freezes a set and a list into a `frozenset` and a tuple; Go has no such constructor. The nearest Go check is `internal/core` `TestCoreCopiesTheContractSequence` (the core copies the caller's slice) |
| `tests/test_config.py::Immutability.test_core_copies_the_contract_sequence` | `internal/core` `TestCoreCopiesTheContractSequence` |
| `tests/test_config.py::Immutability.test_host_identity_and_platform_pin_are_immutable_values` | `internal/core` `TestHostIdentityAndPlatformPinAreImmutableValues` |
| `tests/test_config.py::Immutability.test_status_receipt_is_a_fresh_plain_structure_each_time` | `internal/core` `TestStatusReceiptIsAFreshPlainStructureEachTime` |
| `tests/test_fold_title_vectors.py::FoldTitleVectors.test_every_vector` | `internal/core` `TestFoldTitleVectorsAreSharedWithPython` |
| `tests/test_private_transport.py::Documentation.test_the_write_docstring_says_transport_is_backend_specific_and_names_what_is_in_argv` | not translated: it asserts the wording of a Python docstring of `Core._write` |
| `tests/test_run_with_secret.py::Listing.test_the_description_says_what_masking_does_not_do_and_where_the_value_goes` | `internal/mcp` `TestTheToolIsListedBetweenSearchAndTheReadsWithAClosedSchema` (checks the same phrases and the limits) |
| `tests/test_run_with_secret.py::Listing.test_the_server_starts_commands_through_the_real_process_boundary_by_default` | `internal/mcp` `TestTheServerStartsCommandsThroughTheRealProcessBoundaryByDefault` |
| `tests/test_run_with_secret.py::Listing.test_the_tools_of_before_are_unchanged` | `internal/mcp` `TestTheToolsAreListedWithTheirSchemas` (the required lists); the live part is `TestStatusReportsTheScopeNotAnErrorAndLogsOneOkLine` and the audit-key checks of the read tests |
| `tests/test_run_with_secret.py::Refusals.test_the_variable_name_must_be_capitals_digits_and_underscore_and_not_start_with_a_digit` | `internal/secretrun` `TestRefusedBeforeTheReadAndWithoutAStart` (its `env` cases are the same names; `TestAGoodVariableNameIsAcceptedWhateverItsShape` has the accepted ones) |
| `tests/test_run_with_secret.py::Refusals.test_a_good_variable_name_is_accepted_whatever_its_shape` | `internal/secretrun` `TestAGoodVariableNameIsAcceptedWhateverItsShape` |
| `tests/test_run_with_secret.py::Refusals.test_the_directory_is_a_non_empty_path_without_nul_absolute_or_not` | `internal/secretrun` `TestTheDirectoryIsANonEmptyPathWithoutNulAbsoluteOrNot` (accepted paths), with the refused ones in `TestRefusedBeforeTheReadAndWithoutAStart` |
| `tests/test_run_with_secret.py::Refusals.test_the_time_limit_is_a_number_above_zero_up_to_the_maximum` | `internal/secretrun` `TestTheTimeLimitIsANumberAboveZeroUpToTheMaximum` (accepted values), with the refused values in `TestRefusedBeforeTheReadAndWithoutAStart` and `TestNotAFiniteNumberIsNotATimeLimit` |
| `tests/test_run_with_secret.py::Refusals.test_the_default_time_limit_is_the_one_of_the_limits` | `internal/secretrun` `TestTheTimeLimitIsANumberAboveZeroUpToTheMaximum` (checks the default) |
| `tests/test_run_with_secret.py::Refusals.test_not_a_finite_number_is_not_a_time_limit` | `internal/secretrun` `TestNotAFiniteNumberIsNotATimeLimit` |
| `tests/test_run_with_secret.py::Refusals.test_an_argument_that_is_missing_unknown_or_of_the_wrong_kind_is_refused` | `internal/secretrun` `TestEachRequiredArgumentIsRequired`, `TestRefusedBeforeTheReadAndWithoutAStart` (unknown and wrongly typed arguments) |
| `tests/test_run_with_secret.py::Refusals.test_a_request_just_within_the_size_limit_is_accepted_and_one_byte_more_is_not` | `internal/secretrun` `TestARequestJustWithinTheSizeLimitIsAcceptedAndOneByteMoreIsNot` |
| `tests/test_run_with_secret.py::Refusals.test_text_that_cannot_be_written_as_utf8_is_refused` | `internal/mcp` `TestMessagesWithDuplicateKeysNaNOrInfinityAreRejectedAndNothingRuns` (the case "lone surrogate"; a Go string from the transport cannot hold one) |
| `tests/test_run_with_secret.py::Refusals.test_the_decision_function_takes_only_a_dict` | `internal/secretrun` `TestADecisionFunctionTakesOnlyAnObject` |
| `tests/test_run_with_secret.py::Refusals.test_a_vault_without_the_read_selector_is_denied_before_the_backend_is_asked_for_anything` | `internal/core` `TestFieldDenialRefusesBeforeAnyRunnerCall`, `TestVaultDenialRefusesBeforeAnyRunnerCall`; `internal/secretrun` `TestTheCoresRefusalIsTheReceiptWithNothingElseItCarries` (a denial starts nothing) |
| `tests/test_run_with_secret.py::Refusals.test_an_unknown_vault_and_a_vault_with_no_reads_are_denied_too` | `internal/core` `TestVaultDenialRefusesBeforeAnyRunnerCall` (unknown vault), `TestB1SearchPermissionIsNotReadPermissionAndViceVersa` (a vault with no reads) |
| `tests/test_run_with_secret.py::Refusals.test_a_refusal_has_only_the_fixed_words_and_names_this_tool` | `internal/secretrun` `TestTheCoresRefusalIsTheReceiptWithNothingElseItCarries` |
| `tests/test_run_with_secret.py::Refusals.test_an_item_that_cannot_be_resolved_is_not_found_and_starts_nothing` | `internal/secretrun` `TestAnItemThatCannotBeResolvedIsNotFoundAndStartsNothing` (a stubbed `field_missing` receipt; the note item case is a core matter, `internal/core` `TestTheWrongTypeIsRefused`) |
| `tests/test_run_with_secret.py::Refusals.test_an_item_that_is_not_there_is_not_run_against` | `internal/core` `TestAnItemOfAnotherVaultOrUnknownIDIsRefused` (an unknown item ID through the real selected-read path), `internal/secretrun` `TestAnItemThatCannotBeResolvedIsNotFoundAndStartsNothing` (a stubbed receipt); no Go test covers the complete `run_with_secret` path with a nonexistent item |
| `tests/test_run_with_secret.py::Delivery.test_the_bytes_are_those_of_the_field_whatever_they_are` | `internal/secretrun` `TestTheBytesAreThoseOfTheFieldWhateverTheyAre` |
| `tests/test_run_with_secret.py::Delivery.test_every_field_of_a_login_and_the_body_of_a_note_can_be_delivered` | `internal/core` `TestEachFieldReturnsExactlyItsValue`, `TestTheNoteBodyIsReturnedWhole`; `internal/secretrun` `TestTheBytesAreThoseOfTheFieldWhateverTheyAre` |
| `tests/test_run_with_secret.py::Delivery.test_with_env_the_value_is_in_that_one_variable_and_stdin_is_not_used` | `internal/secretrun` `TestWithEnvTheValueIsInThatOneVariableAndStdinIsNotUsed` |
| `tests/test_run_with_secret.py::Delivery.test_a_value_with_a_nul_byte_cannot_be_put_in_a_variable_and_is_not_started` | `internal/secretrun` `TestAValueWithANulByteCannotBePutInAVariableAndIsNotStarted` |
| `tests/test_run_with_secret.py::Delivery.test_the_command_is_handed_over_as_the_argv_it_was` | `internal/secretrun` `TestTheCommandIsHandedOverAsTheArgvItWas` |
| `tests/test_run_with_secret.py::Delivery.test_an_empty_value_is_delivered_as_no_bytes_and_nothing_is_masked` | `internal/secretrun` `TestAnEmptyValueIsDeliveredAsNoBytesAndNothingIsMasked` |
| `tests/test_run_with_secret.py::Results.test_the_result_has_exactly_these_fields_and_never_the_value` | `internal/secretrun` `TestTheResultHasExactlyTheseFieldsAndNeverTheValue` |
| `tests/test_run_with_secret.py::Results.test_the_value_on_stdout_and_on_stderr_is_masked_and_counted` | `internal/secretrun` `TestTheValueOnStdoutAndOnStderrIsMaskedAndCounted` |
| `tests/test_run_with_secret.py::Results.test_a_value_split_over_two_reads_is_masked` | `internal/secretrun` `TestAValueSplitOverTwoReadsIsMasked` |
| `tests/test_run_with_secret.py::Results.test_a_value_split_across_many_single_byte_reads_is_masked` | `internal/secretrun` `TestAValueSplitAcrossManySingleByteReadsIsMasked` |
| `tests/test_run_with_secret.py::Results.test_a_value_that_straddles_the_output_limit_is_masked_before_the_cut` | `internal/secretrun` `TestAValueThatStraddlesTheOutputLimitIsMaskedBeforeTheCut` |
| `tests/test_run_with_secret.py::Results.test_the_output_is_cut_after_the_mask_so_a_masked_value_shortens_it` | `internal/secretrun` `TestTheOutputIsCutAfterTheMaskSoAMaskedValueShortensIt` |
| `tests/test_run_with_secret.py::Results.test_each_stream_is_cut_on_its_own_and_a_value_after_the_cut_is_still_counted` | `internal/secretrun` `TestEachStreamIsCutOnItsOwnAndAValueAfterTheCutIsStillCounted` |
| `tests/test_run_with_secret.py::Results.test_output_that_is_not_text_is_kept_as_replacement_characters_not_dropped` | `internal/secretrun` `TestOutputThatIsNotTextIsKeptAsReplacementCharactersNotDropped` |
| `tests/test_run_with_secret.py::Results.test_a_timeout_is_unknown_never_a_result_of_the_command_and_it_started_once` | `internal/secretrun` `TestATimeoutIsUnknownNeverAResultOfTheCommandAndItStartedOnce` |
| `tests/test_run_with_secret.py::Results.test_a_timeout_with_an_exit_code_from_the_boundary_still_has_none` | `internal/secretrun` `TestATimeoutWithAnExitCodeFromTheBoundaryStillHasNone` |
| `tests/test_run_with_secret.py::Results.test_a_command_that_could_not_be_started_is_failed_with_no_output` | `internal/secretrun` `TestACommandThatCouldNotBeStartedIsFailedWithNoOutput` |
| `tests/test_run_with_secret.py::Results.test_any_other_report_of_the_boundary_is_taken_as_unknown` | `internal/secretrun` `TestAnyOtherReportOfTheBoundaryIsTakenAsUnknown` |
| `tests/test_run_with_secret.py::Results.test_a_boundary_that_raises_ends_as_an_internal_failure_without_text_and_is_audited` | `internal/mcp` `TestABoundaryThatPanicsEndsAsAnInternalFailureWithoutTextAndIsAudited` |
| `tests/test_run_with_secret.py::Results.test_a_core_that_returns_no_usable_text_value_is_an_upstream_failure_and_starts_nothing` | `internal/secretrun` `TestACoreThatReturnsNoUsableTextValueIsAnUpstreamFailureAndStartsNothing` |
| `tests/test_run_with_secret.py::Results.test_the_limits_it_is_given_are_the_ones_applied` | `internal/secretrun` `TestTheLimitsItIsGivenAreTheOnesApplied` |
| `tests/test_run_with_secret.py::Audit.test_the_field_is_logged_by_name_only_when_it_is_a_known_selector` | `internal/secretrun` `TestTheFieldAndTheProgramAreLoggedOnlyWhenTheyHaveTheShapeOfANameAndAKnownSelector` |
| `tests/test_run_with_secret.py::Audit.test_a_refusal_and_a_timeout_are_audited_with_their_codes` | `internal/mcp` `TestARefusalAndATimeoutAreAuditedWithTheirCodes` |
| `tests/test_run_with_secret.py::Audit.test_an_odd_program_name_is_not_written_down` | `internal/mcp` `TestAnOddProgramNameIsNotWrittenDown` |
| `tests/test_run_with_secret.py::Audit.test_the_vault_and_the_item_in_the_line_are_only_text_shaped_like_keys_and_ids` | `internal/mcp` `TestTheFieldAndTheVaultAndTheItemInTheLineAreOnlyWhatHasTheShapeOfThem`, with the code in `TestARefusalAndATimeoutAreAuditedWithTheirCodes` |
| `tests/test_run_with_secret.py::Audit.test_the_audit_line_that_cannot_be_written_withholds_the_result` | `internal/mcp` `TestTheAuditLineThatCannotBeWrittenWithholdsTheResult` |
| `tests/test_server.py::Protocol.test_unknown_client_version_gets_the_newest_supported_one` | `internal/mcp` `TestUnknownClientVersionGetsTheNewestSupportedOne` |
| `tests/test_server.py::Protocol.test_json_rpc_errors` | `internal/mcp` `TestJSONRPCErrors` |
| `tests/test_server.py::Protocol.test_a_notification_is_never_executed` | `internal/mcp` `TestANotificationIsNeverExecuted` |
| `tests/test_server.py::Protocol.test_an_oversized_message_is_refused_and_the_next_one_is_served` | `internal/mcp` `TestAnOversizedMessageIsRefusedAndTheNextOneIsServed` |
| `tests/test_server.py::Protocol.test_only_json_rpc_reaches_stdout_and_it_is_ascii` | `internal/mcp` `TestOnlyJSONRPCReachesStdoutAndItIsASCII` (ASCII and JSON; that stdout is exactly one line is not asserted) |

### Executables in tests

No Go test builds an executable or copies one into `t.TempDir`: the process tests start the test binary itself (`os.Executable`, with a role word
as its first argument), because Windows cannot delete a running `.exe`. The Linux runner tests copy the test binary into a `t.TempDir`, where the
runner needs its own file under a private directory; they do not run on Windows (`//go:build linux`).
