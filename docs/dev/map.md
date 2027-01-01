# Implementation map

Frozen design: `tsic/lume-design@7233919ae9e1536b6081c668cde2502f6cc73740`
(ADR-027 option A).
Clause references below are the design clauses this repository implements; the
behavior and acceptance oracles are taken from the frozen design, not inferred
from this implementation.

## Contracts to implementation and tests

| Clause | Behavior implemented | Implementation | Tests |
| --- | --- | --- | --- |
| C-1 endpoint readiness | Publish `WAYLAND_DISPLAY` or `DISPLAY`/`XAUTHORITY` only from a current, verified domain-host endpoint report with a valid login, matching host/authority generation, monotonic revision and a current C-1 `GetSessionSeatGate(login,domain,seat_id,generation)` receipt bound to the current source seat binding. Both `presentation_valid` and `input_route_valid` must be true in the same snapshot, only `desktop` may carry true verdicts, the receipt authority generation must equal the negotiated connection authority and the receipt revision must not regress for the same authority/seat/generation projection. Any failure, false verdict, stale generation or authority change closes the environment and requires a fresh readback. Retire stale addresses. Enforce `profile=luwe_managed`, `role=seatloom_domain`. | `src/readiness.rs` (`EnvironmentGate`, `EndpointsResponse`, `SeatGate`, `SeatState`), `src/agent.rs` (`SessionAgent::observe_endpoints`, `invalidate_environment`, `sync_launch_context`), `src/control.rs` (`SeatloomControlClient::get_session_seat_gate`), `src/runtime.rs` (`poll_control`) | `readiness::tests::{publishes_only_current_wayland_and_x11_environment,rejects_preparing_unavailable_retired_and_address_only_reports,rejects_error_types_old_registration_and_old_authority_receipts,lower_revision_receipt_cannot_replace_a_newer_environment,login_and_seat_gate_failures_clear_the_environment,retired_endpoint_invalidates_previous_environment,wrong_publisher_and_malformed_entries_are_rejected,malformed_seat_gate_receipts_are_rejected_without_publishing,seat_gate_seat_generation_and_authority_mismatches_fail_closed,stale_seat_gate_revision_is_ignored_and_fresh_readback_recovers,seat_gate_wire_is_strict_about_fields_states_and_revisions}`, `control::tests::control_client_frames_seat_gate_and_validates_echo_authority_and_state`, `agent::tests::{shell_starts_only_after_current_registration_endpoints_and_seat_gate,empty_full_source_invalidates_launch_context_until_new_seat_attaches}`, `runtime::tests::{control_readback_publishes_environment_with_current_seat_gate,seat_gate_loss_closes_environment_until_fresh_readback,missing_seat_binding_and_control_failures_keep_environment_closed}` |
| C-1 registration loss / AC-31 | A registration generation is used once; losing registration invalidates endpoint facts and launch context and requires a new verified generation before new tests or dispatch. Old receipts cannot publish. | `src/agent.rs` (`reverify`, `lose_registration`, `observe_endpoints`), `src/readiness.rs` (`EnvironmentGate::observe`) | `agent::tests::{registration_loss_requires_a_new_generation_and_rejects_old_receipts,shell_generation_mismatch_does_not_consume_registration,dispatch_after_registration_loss_is_rejected_until_reverified}`, `readiness::tests::a_second_login_cannot_use_another_registration_environment` |
| C-2 launch in the origin login | Structured app id, arguments, optional location and request id plus the install revision input, working directory and original requested-location JSON; caller/origin validation; application only in the originating login; no cross-login redirect; C-2-R8 stores the operation id, original caller, manager-resolved Session instance, launch id/revision, handoff id and parameter digest; request-level rejects leave the launch phase unchanged and preserve the stable reason. | `src/launch.rs` (`LaunchService`, `LaunchRequest`, `LaunchFingerprint`, `LaunchRecord`, `parameter_digest`, `validate_delegation`), `src/control.rs` (`PrepareLaunchRequest`, `PrepareLaunchReply`), `src/supervised.rs` (`LaunchApp`, `LaunchContext`) | `launch::tests::{launches_only_in_the_originating_login_and_separates_process_from_first_window,duplicate_requests_dispatch_once_and_changed_parameters_conflict,cancelling_before_dispatch_produces_no_process_but_late_cancel_does_not_stop_it,prepare_rejection_reports_cannot_open_without_redirecting_to_another_login,app_ids_locations_and_arguments_are_structured_not_command_text,delegation_must_match_the_verified_caller_origin_and_expiry}`, `supervised::tests::validates_delegate_request_context_and_location_limits` |
| C-2 process vs first window | Session no longer starts or confirms an app process. `PrepareLaunch` yields `registered`, `DelegateLaunch` only hands the slot to the manager-discovered registered supervisor, and only `GetLaunch` readback advances `dispatched`/`presented`/`interactive`; a windowless app gets no first window; stale revisions, mismatched endpoint refs or terminal failures never regress or rewrite `unknown`. | `src/launch.rs` (`LaunchView`, `apply_readback`, `LaunchStatus`, `DelegateOutcome`), `src/supervised.rs` (`LaunchDelegate`), `src/control.rs` (`GetLaunchResult::validate`), `src/agent.rs` (`apply_launch_readback`) | `launch::tests::{first_window_requires_matching_readback_and_windowless_apps_get_no_window,readback_requires_monotonic_launch_revision_and_does_not_rewrite_terminal_unknown,delegated_launch_keeps_registered_phase_and_rejection_does_not_consume_slot,unknown_prepare_outcome_is_never_redispatched}`, `control::tests::{validated_launch_separates_process_and_first_window_evidence,malformed_first_window_facts_are_rejected}`, `agent::tests::app_launch_and_readback_keep_shell_receipts_out_of_new_ui` |
| C-R8-Q-WIRE / AC-R8-Q1 | Control client performs C-R2 `Negotiate(major)` first, sends `GetEndpoints`/`GetSessionSeatGate`/`GetLaunch` as reads without mutation headers, calls `ReserveRequestId()` before `PrepareLaunch`, carries C-R2 `meta`, and directly encodes operation objects and stable errors. `GetSessionSeatGate` sends only `login`, `domain`, `seat_id` and `generation` (no client role/UID/login-generation fields), checks the reply echo and negotiated authority generation, and maps `invalid_argument`/`unauthenticated`/`not_authorized`/`not_available`/`authority_unavailable`/`stale_generation` to stable reasons. The 4-byte little-endian JSON framing is an internal adapter under ADR-027 option A; `launch_revision` is validated and echoed. | `src/control.rs` (`SeatloomControlClient`, `LaunchMeta`, `PrepareLaunchReply`, `GetLaunchResult`, `DomainControl`) | `control::tests::{control_client_frames_negotiate_get_endpoints_and_launch,control_client_rejects_negotiate_mismatch_and_authority_drift,control_client_frames_seat_gate_and_validates_echo_authority_and_state,prepare_launch_request_and_reply_echo_fields,validated_launch_separates_process_and_first_window_evidence,malformed_first_window_facts_are_rejected}` |
| C-R8-Q-SESSION / C-R8-Q-SUPERVISED / AC-R8-Q2/Q3 | `session_instance` is a `session_instance:Ref` issued by the login/manager binding and cannot be supplied by a launch request; `GetLaunchSupervisor` discovery returns it and Session records the manager-validated target, supervisor instance, login/Session binding and expiry. `DelegateLaunch` encodes the frozen v1 request/context and parses exact accepted/rejected/error envelopes for the injected private `AF_UNIX SOCK_SEQPACKET` connection; accepted deadlines must be strictly after the current monotonic time and no later than the request deadline and discovery expiry. Complete envelopes and nested `Ref` key sets are checked before `version`, and raw JSON number tokens are classified before type/range checks: non-integer decimal/exponent `version` tokens and field type, string, out-of-range integer or `Ref` kind violations are business `invalid_argument` rejections with a reusable connection; integer versions other than 1 and structural envelope violations (16 KiB limit, non-UTF-8/JSON, duplicate/unknown/missing keys, trailing data, including mixed nested anomalies) close the connection without a reply. Rejections, mismatches, `busy`, peer failure and timeouts keep the launch at `registered`, leave the slot unconsumed and audited, never auto-retry, never change Seatloom phase to `failed`/`unknown`. Session has no `ConfirmLaunch` path and never starts a process itself. | `src/schema.rs` (`RefKind::{SessionInstance,TargetSupervisor,SupervisorInstance,ServiceManagerInstance}`, `Reason::{Expired,Busy,Internal}`), `src/supervised.rs` (`SupervisedLaunchClient`, `SessionBinding`, `SupervisorReceipt`, `DelegateLaunchRequest`, `LaunchContext`, `LaunchDelegate`, strict encoders/parsers), `src/launch.rs` (`LaunchService::dispatch`, `delegate_launch`, `delegate_launch_with_deadline`), `src/agent.rs` (`delegate_launch`, `delegate_launch_with_deadline`) | `supervised::tests::{encodes_exact_get_supervisor_and_delegate_launch_requests,parses_discovery_receipt_and_accepts_strict_identity_and_expiry,rejects_malformed_discovery_envelopes_and_closes,rejects_malformed_delegate_replies_and_enforces_deadline_bounds,keeps_connection_usable_after_complete_business_errors,invalid_argument_is_a_business_rejection_and_keeps_connection_usable,client_delegates_and_handles_busy_rejection_without_closing,times_out_at_request_deadline_and_closes_connection,peer_disconnect_while_waiting_reports_unauthenticated_and_closes,malformed_reply_closes_actual_client_connection,duplicate_keys_in_found_error_and_accepted_envelopes_close_connection,raw_discovery_tokens_and_structural_key_sets_are_classified_first,raw_delegate_tokens_and_structural_key_sets_are_classified_first,raw_record_tokens_keep_connection_usable_or_close_actual_connections,validates_delegate_request_context_and_location_limits}`, `launch::tests::{delegated_launch_keeps_registered_phase_and_rejection_does_not_consume_slot,delegate_failures_keep_registered_slot_and_allow_retry_without_implicit_resend}` |
| C-R8-Q-VIEW / AC-R8-Q4 | Only `presented`/`interactive` readbacks carry endpoint/protocol/window/view/layout/frame/time evidence; `registered`/`dispatched` reject first-window facts; refs must match allowed endpoint generations and current host generation; `launch_revision` is monotonic; terminal `unknown`/`failed` is not rewritten. | `src/control.rs` (`GetLaunchResult::validate`, `ValidatedLaunch`), `src/launch.rs` (`apply_readback`, `DispatchContext`) | `control::tests::{validated_launch_separates_process_and_first_window_evidence,malformed_first_window_facts_are_rejected}`, `launch::tests::readback_requires_monotonic_launch_revision_and_does_not_rewrite_terminal_unknown` |
| C-3 per-login lifecycle / seat switch | Shell rebuild keeps applications, endpoints and other logins; old Shell callers lose read/act access and closed-caller pending records never dispatch; logout or source loss only affects the selected login; seat switch or empty seat full read invalidates the dispatch context without recreating the agent or Shell. | `src/agent.rs` (`on_shell_lost`, `on_logout`, `apply_input_sources_event`, `sync_launch_context`), `src/launch.rs` (`close_caller`, `invalidate_context`, `on_logout`) | `agent::tests::{shell_loss_allows_one_rebuild_then_requires_trusted_recovery,logout_and_registration_loss_are_isolated_to_this_login,seat_switch_updates_startup_without_recreating_agent_or_shell,empty_full_source_invalidates_launch_context_until_new_seat_attaches}`, `launch::tests::{shell_rebuild_discards_old_ui_receipts_without_cancelling_apps,invalidated_context_keeps_old_pending_undispatched_and_blocks_new_work_until_recovered,logout_ends_only_the_selected_login,seat_switch_keeps_existing_apps_but_new_dispatch_requires_current_context}` |
| C-32 rebuild boundary | Session/registration loss or empty seat attachment stops new dispatch; provably undispatched operations end as `not_dispatched`, in-flight operations without proof end as `unknown`; same request is only queried, never redispatched; closed caller pending records are rejected before any control or launcher effect; new requests require explicit user action and a current registration. | `src/launch.rs` (`lose_registration`, `invalidate_context`, `close_caller`, `submit`, `dispatch`, `apply_readback`), `src/agent.rs` (`reverify`, `lose_registration`, `sync_launch_context`) | `launch::tests::{registration_loss_settles_undispatched_as_not_dispatched_and_in_flight_as_unknown,stale_registration_context_cannot_be_recovered_or_dispatched,shell_rebuild_discards_old_ui_receipts_without_cancelling_apps,invalidated_context_keeps_old_pending_undispatched_and_blocks_new_work_until_recovered}`, `agent::tests::{registration_loss_requires_a_new_generation_and_rejects_old_receipts,dispatch_after_registration_loss_is_rejected_until_reverified,empty_full_source_invalidates_launch_context_until_new_seat_attaches}` |
| C-218 startup orchestration | C-222 schema 1.0 strict envelope; `negotiate` selects 1.0 only; `read_startup`/`subscribe_startup` continuous full snapshots; sequence/cursor binding; `resync_required` on gap, conflict, unknown cursor or history overflow; 10 s heartbeats; startup channel peer authenticated per message by pidfd; exact `launch_shell` hand-off with one connected socket and echoed `shell_generation`; oversized read replies and known oversized replay during `subscribe_startup` report `resource_limit`, invalidate the subscription and keep the channel open for later re-subscription; asynchronous push overflow sends the frozen `resync_required` notification; received descriptors are closed on every rejection path. | `src/schema.rs`, `src/protocol.rs`, `src/startup.rs` (`StartupStore`, `StartupChannelServer`), `src/authority.rs` (`LauncherWire`, `StartupPeers`), `src/agent.rs` (`launch_shell`, `poll_startup`), `src/runtime.rs` | `schema::tests::*`, `protocol::tests::{*descriptors*,seqpacket_moves_packets_and_descriptors_between_ends}`, `startup::tests::{negotiates_reads_and_replays_continuous_full_snapshots,unknown_cursor_and_history_overflow_require_resync,oversized_read_reply_reports_resource_limit_and_allows_later_resubscription,replay_overflow_reports_resource_limit_to_subscribe_before_any_replay,oversized_push_invalidates_subscription_until_a_later_snapshot_fits}`, `authority::tests::{launcher_wire_sends_one_socket_and_checks_echoed_launch,launcher_wire_maps_rejections_and_mismatched_replies}`, `agent::tests::{startup_channel_serves_continuous_full_snapshots_for_source_changes,launch_startup_channel_protocol_matches_the_shell_consumer}` |
| C-218 / C-221 input sources and capture availability | Session reads and subscribes to Seatloom's per-seat source registration, projects `host`, `screenshot`, `screencast` and `recorder` as separate availability values, drops removed seats, invalidates all old addresses on source loss/gap/disconnect, tracks 10 s heartbeats against the 30 s liveness limit, treats subscription `resync_required` as recoverable loss, and recovers only after a protected full read is confirmed by a new subscription cursor; an unconfirmed binding is never published, and a source disconnect does not mark the Shell lost. | `src/input_sources.rs` (`SourceTracker`), `src/schema.rs` (`InputSourcesRecord`, `SeatBinding`, `PortalEndpoint`, `HostEndpoint`, `Endpoint`), `src/authority.rs` (`read_input_sources`, `subscribe_input_sources`), `src/agent.rs` (`apply_input_sources_read`, `apply_input_sources_event`, `on_source_lost`), `src/runtime.rs` (`SourceClock`, `SourceState`, `poll_sources`, `read_and_subscribe_sources`, `drain_source_events`) | `input_sources::tests::{applies_a_full_read_then_consecutive_events,rejects_foreign_logins_gaps_and_conflicting_repeats,stopping_only_recorder_preserves_valid_screenshot_registration,portal_owner_change_replaces_the_endpoint_generation_in_full,source_loss_invalidates_every_seat_without_old_addresses_and_read_restores,a_full_read_cannot_replace_a_sequence_with_different_content,domain_requires_one_consistent_domain_for_the_login}`, `schema::tests::input_sources_record_applies_the_same_login_isolation`, `runtime::tests::{source_liveness_loss_invalidates_shell_record_then_recovers_from_full_read_and_new_cursor,subscribe_resync_required_invalidates_and_recovers_from_full_read_and_new_cursor,source_disconnect_invalidates_shell_record_and_recovers_without_shell_loss}` |
| M-2 agent supervision | Each login has its own agent, launch registry and rebuild ledger; Shell rebuild is allowed once per login generation and then requires trusted recovery; registration and launch lifetimes are separate; the runtime continuously reads `GetEndpoints` and the C-1 `GetSessionSeatGate` receipt bound to the current source seat binding, and closes the environment/Shell on any gate failure, false verdict, stale generation or authority change until a fresh readback succeeds. | `src/agent.rs` (`SessionAgent`, `ShellRebuildBudget`), `src/runtime.rs` (`RuntimeConfig`, `run_config`, `poll_control`, `poll_sources`, `ensure_shell`) | `agent::tests::{shell_loss_allows_one_rebuild_then_requires_trusted_recovery,shell_starts_only_after_current_registration_endpoints_and_seat_gate}`, `runtime::tests::{runtime_without_frozen_control_readback_keeps_environment_closed,control_readback_publishes_environment_with_current_seat_gate,seat_gate_loss_closes_environment_until_fresh_readback,missing_seat_binding_and_control_failures_keep_environment_closed,*}` |

## Files

- `src/ids.rs` — opaque 128-bit IDs and deterministic/random generators.
- `src/schema.rs` — C-222 schema 1.0 types and validation.
- `src/protocol.rs` — strict JSON framing, `SOCK_SEQPACKET` transport, `SCM_RIGHTS`, `SCM_CREDENTIALS`/`SO_PASSCRED` and pidfd checks.
- `src/readiness.rs` — C-1 endpoint gate, `GetSessionSeatGate` receipt validation/projection and launch environment.
- `src/input_sources.rs` — C-218/C-221 source tracker and capture availability projection.
- `src/startup.rs` — startup snapshot store and C-218 startup channel server.
- `src/authority.rs` — protected authority/launcher socket clients and C-222 message validation.
- `src/control.rs` — C-R2 negotiated Seatloom C-R8-Q client, direct operation objects, `GetSessionSeatGate` receipt, one-time request IDs, launch revision and readback validation.
- `src/launch.rs` — C-2/C-32 launch registry, idempotency, cancellation, dispatch and readback.
- `src/supervised.rs` — C-2 managed `DelegateLaunch` v1 wire consumer, strict discovery/delegation encoders and parsers, and the injected private manager `SOCK_SEQPACKET` client.
- `src/agent.rs` — per-login agent orchestrating all of the above.
- `src/runtime.rs` — binary runtime configuration, control `GetEndpoints` and C-1 `GetSessionSeatGate` readback, authority source connection/reconnect and poll loop over the protected authority/launcher sockets.

## Verification commands

Run from the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo llvm-cov --all-targets --locked --fail-under-lines 80 --summary-only
```

## Known external seams

The frozen design assigns domain-host publication and the Shell launch entry to
other repositories. This repository connects only to the frozen seams and fails
closed when they are absent:

- **C-R8-Q control wire (external alignment).** ADR-027 option A is
  implemented in the Session consumer as a C-R2-shaped internal adapter
  (`Negotiate` first, reads without mutation headers, `ReserveRequestId` plus
  `meta` for `PrepareLaunch`, direct operation objects, stable reasons and
  `launch_revision`). `tsic404/seatloom` main still speaks its older
  length-prefixed wire (numeric `session_instance`/`login_instance`, no
  `Negotiate`/`ReserveRequestId`/`DelegateLaunch`); TSI-5354 owns that
  alignment. The exact public field-level encoding therefore still needs the
  cross-repo implementation to match; the Session-side tests exercise the
  frozen semantics through the internal adapter, not an old-wire compatibility
  claim.
- **C-1 seat-gate readback encoding (internal adapter).** The frozen design
  (`7233919`) defines `GetSessionSeatGate(login,domain,seat_id,generation)` and
  its receipt shape but no field-level JSON encoding. The Session side uses
  the existing internal adapter convention (`snake_case` op plus the four
  fields) and validates the full receipt semantics; `src/runtime.rs` reads the
  gate bound to the current source seat binding and closes the environment on
  any failure or change. Cross-repo wire alignment remains owned by TSI-5354.
- **DelegateLaunch manager connection and resolved session_instance (runtime
  provider gap).** The frozen v1 wire defines `GetLaunchSupervisor` and
  `DelegateLaunch` over an inherited private `AF_UNIX SOCK_SEQPACKET`
  connection, but does not define an environment variable, discoverable socket
  path, or runtime startup-config field for acquiring that inherited fd or the
  login-authority-issued `session_instance`. `src/supervised.rs` implements and
  tests the real strict wire consumer over an explicitly injected `SeqPacket`
  and `SessionBinding`; `LaunchService` calls that consumer through
  `LaunchDelegate`. The runtime does not invent a path/env var or fabricate a
  `SessionBinding`, so it has no application submit/dispatch loop yet, and
  `tsic404/seatloom` main still speaks its older wire (TSI-5354 owns the
  cross-repo alignment and manager peer). Session does not submit
  `ConfirmLaunch` and does not change Seatloom phase on handoff failures.
- **Trusted installation metadata (runtime provider gap).** The frozen
  `launch_context.app` requires `stable_app_id` and
  `install_identity_revision` to come from a trusted installation source. The
  library carries the install revision as an explicit `LaunchRequest` input
  and validates its wire bounds, but no install-registry provider is wired in
  this runtime; callers must not derive it from display names, paths or
  environment.
- **C-4 SessionEnvelope authorization forwarding (out of scope).** The newly
  added C-4 clause is intentionally not implemented by this issue.
- **Asynchronous push overflow notification.** C-222 says a full snapshot that
  cannot be sent reports `resource_limit` and invalidates the subscription;
  `ResourceLimit` is available on replies (used for read and replay), while an
  asynchronous push has no call id and the frozen wire only has
  `{type:"resync",topic,error:"resync_required"}`. The runtime keeps that frozen
  notification for async push and does not extend the schema; an explicit
  async notification format needs coordination.
- The external Shell/Files-to-Session request transport for C-2 and explicit
  login-coordinator re-verification/logout signalling are not defined by the
  frozen contracts in this slice. The library exposes the corresponding
  `SessionAgent` operations; the binary handles `SIGTERM`/`SIGINT` as logout
  and does not invent an unfrozen request protocol. The runtime likewise has
  no application submit/dispatch or `GetLaunch` first-window loop until that
  transport is frozen.

The C-R8-Q-SUPERVISED parser parses raw JSON bytes iteratively within the
16 KiB record bound with no generic decoder depth cap and collapses nested
objects below the envelope/`Ref` layers to an opaque marker, so neither
classification nor releasing a parsed value (including a failed parse)
recurses on input depth. Deeply nested wrong-type field values keep
classification-first `invalid_argument` with a reusable connection; only
`requested_location` retains the frozen depth-8 limit. The `supervised::tests`
regressions `deep_nested_improper_type_stays_reusable_and_invalid_json_or_duplicates_close`
and `near_record_limit_nested_object_stays_reusable_and_parse_failures_close`
exercise this on raw record bytes near the 16 KiB boundary and verify the same
connection can then complete a legal call, while truncated/malformed JSON and
duplicate keys still close.
