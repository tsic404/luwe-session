# Implementation map

Frozen design: `tsic/lume-design@be79e65e8e1072e1992912a7996e67449b8a2a02`.
Clause references below are the design clauses this repository implements; the
behavior and acceptance oracles are taken from the frozen design, not inferred
from this implementation.

## Contracts to implementation and tests

| Clause | Behavior implemented | Implementation | Tests |
| --- | --- | --- | --- |
| C-1 endpoint readiness | Publish `WAYLAND_DISPLAY` or `DISPLAY`/`XAUTHORITY` only from a current, verified domain-host endpoint report with a valid login, matching host/authority generation, monotonic revision and a valid seat presentation/input gate. Retire stale addresses. Enforce `profile=luwe_managed`, `role=seatloom_domain`. | `src/readiness.rs` (`EnvironmentGate`, `EndpointsResponse`, `SeatGate`), `src/agent.rs` (`SessionAgent::observe_endpoints`, `sync_launch_context`), `src/control.rs` (provisional client, not connected by the runtime) | `readiness::tests::{publishes_only_current_wayland_and_x11_environment,rejects_preparing_unavailable_retired_and_address_only_reports,rejects_error_types_old_registration_and_old_authority_receipts,lower_revision_receipt_cannot_replace_a_newer_environment,login_and_seat_gate_failures_clear_the_environment,retired_endpoint_invalidates_previous_environment,wrong_publisher_and_malformed_entries_are_rejected}`, `agent::tests::shell_starts_only_after_current_registration_endpoints_and_seat_gate` |
| C-1 registration loss / AC-31 | A registration generation is used once; losing registration invalidates endpoint facts and launch context and requires a new verified generation before new tests or dispatch. Old receipts cannot publish. | `src/agent.rs` (`reverify`, `lose_registration`, `observe_endpoints`), `src/readiness.rs` (`EnvironmentGate::observe`) | `agent::tests::{registration_loss_requires_a_new_generation_and_rejects_old_receipts,shell_generation_mismatch_does_not_consume_registration,dispatch_after_registration_loss_is_rejected_until_reverified}`, `readiness::tests::a_second_login_cannot_use_another_registration_environment` |
| C-2 launch in the origin login | Structured app id, arguments, optional location and request id; caller/origin validation; application only in the originating login; no cross-login redirect; prepare rejection reported as `cannot_open_in_session`. | `src/launch.rs` (`LaunchService`, `LaunchRequest`, `LaunchFingerprint`, `validate_delegation`), `src/control.rs` (`PrepareLaunchRequest`, `PrepareLaunchReply`) | `launch::tests::{launches_only_in_the_originating_login_and_separates_process_from_first_window,duplicate_requests_dispatch_once_and_changed_parameters_conflict,cancelling_before_dispatch_produces_no_process_but_late_cancel_does_not_stop_it,prepare_rejection_reports_cannot_open_without_redirecting_to_another_login,app_ids_locations_and_arguments_are_structured_not_command_text,delegation_must_match_the_verified_caller_origin_and_expiry}` |
| C-2 process vs first window | Process start and first-window presentation are distinct; a missing first window stays `started`; a windowless app never receives a first window; stale or foreign readbacks do not advance another operation. | `src/launch.rs` (`LaunchView`, `apply_readback`, `LaunchStatus`), `src/control.rs` (`GetLaunchResult::validate`), `src/agent.rs` (`apply_launch_readback`) | `launch::tests::{first_window_requires_matching_readback_and_windowless_apps_get_no_window,unknown_prepare_outcome_is_never_redispatched}`, `control::tests::{validated_launch_separates_process_and_first_window_evidence,malformed_first_window_facts_are_rejected}`, `agent::tests::app_launch_and_readback_keep_shell_receipts_out_of_new_ui` |
| C-3 per-login lifecycle / seat switch | Shell rebuild keeps applications, endpoints and other logins; old Shell callers lose read/act access and closed-caller pending records never dispatch; logout or source loss only affects the selected login; seat switch or empty seat full read invalidates the dispatch context without recreating the agent or Shell. | `src/agent.rs` (`on_shell_lost`, `on_logout`, `apply_input_sources_event`, `sync_launch_context`), `src/launch.rs` (`close_caller`, `invalidate_context`, `on_logout`) | `agent::tests::{shell_loss_allows_one_rebuild_then_requires_trusted_recovery,logout_and_registration_loss_are_isolated_to_this_login,seat_switch_updates_startup_without_recreating_agent_or_shell,empty_full_source_invalidates_launch_context_until_new_seat_attaches}`, `launch::tests::{shell_rebuild_discards_old_ui_receipts_without_cancelling_apps,invalidated_context_keeps_old_pending_undispatched_and_blocks_new_work_until_recovered,logout_ends_only_the_selected_login,seat_switch_keeps_existing_apps_but_new_dispatch_requires_current_context}` |
| C-32 rebuild boundary | Session/registration loss or empty seat attachment stops new dispatch; provably undispatched operations end as `not_dispatched`, in-flight operations without proof end as `unknown`; same request is only queried, never redispatched; closed caller pending records are rejected before any control or launcher effect; new requests require explicit user action and a current registration. | `src/launch.rs` (`lose_registration`, `invalidate_context`, `close_caller`, `submit`, `dispatch`, `apply_readback`), `src/agent.rs` (`reverify`, `lose_registration`, `sync_launch_context`) | `launch::tests::{registration_loss_settles_undispatched_as_not_dispatched_and_in_flight_as_unknown,stale_registration_context_cannot_be_recovered_or_dispatched,shell_rebuild_discards_old_ui_receipts_without_cancelling_apps,invalidated_context_keeps_old_pending_undispatched_and_blocks_new_work_until_recovered}`, `agent::tests::{registration_loss_requires_a_new_generation_and_rejects_old_receipts,dispatch_after_registration_loss_is_rejected_until_reverified,empty_full_source_invalidates_launch_context_until_new_seat_attaches}` |
| C-218 startup orchestration | C-222 schema 1.0 strict envelope; `negotiate` selects 1.0 only; `read_startup`/`subscribe_startup` continuous full snapshots; sequence/cursor binding; `resync_required` on gap, conflict, unknown cursor or history overflow; 10 s heartbeats; startup channel peer authenticated per message by pidfd; exact `launch_shell` hand-off with one connected socket and echoed `shell_generation`; oversized read replies and known oversized replay during `subscribe_startup` report `resource_limit`, invalidate the subscription and keep the channel open for later re-subscription; asynchronous push overflow sends the frozen `resync_required` notification; received descriptors are closed on every rejection path. | `src/schema.rs`, `src/protocol.rs`, `src/startup.rs` (`StartupStore`, `StartupChannelServer`), `src/authority.rs` (`LauncherWire`, `StartupPeers`), `src/agent.rs` (`launch_shell`, `poll_startup`), `src/runtime.rs` | `schema::tests::*`, `protocol::tests::{*descriptors*,seqpacket_moves_packets_and_descriptors_between_ends}`, `startup::tests::{negotiates_reads_and_replays_continuous_full_snapshots,unknown_cursor_and_history_overflow_require_resync,oversized_read_reply_reports_resource_limit_and_allows_later_resubscription,replay_overflow_reports_resource_limit_to_subscribe_before_any_replay,oversized_push_invalidates_subscription_until_a_later_snapshot_fits}`, `authority::tests::{launcher_wire_sends_one_socket_and_checks_echoed_launch,launcher_wire_maps_rejections_and_mismatched_replies}`, `agent::tests::{startup_channel_serves_continuous_full_snapshots_for_source_changes,launch_startup_channel_protocol_matches_the_shell_consumer}` |
| C-218 / C-221 input sources and capture availability | Session reads and subscribes to Seatloom's per-seat source registration, projects `host`, `screenshot`, `screencast` and `recorder` as separate availability values, drops removed seats, invalidates all old addresses on source loss/gap/disconnect, tracks 10 s heartbeats against the 30 s liveness limit, treats subscription `resync_required` as recoverable loss, and recovers only after a protected full read is confirmed by a new subscription cursor; an unconfirmed binding is never published, and a source disconnect does not mark the Shell lost. | `src/input_sources.rs` (`SourceTracker`), `src/schema.rs` (`InputSourcesRecord`, `SeatBinding`, `PortalEndpoint`, `HostEndpoint`, `Endpoint`), `src/authority.rs` (`read_input_sources`, `subscribe_input_sources`), `src/agent.rs` (`apply_input_sources_read`, `apply_input_sources_event`, `on_source_lost`), `src/runtime.rs` (`SourceClock`, `SourceState`, `poll_sources`, `read_and_subscribe_sources`, `drain_source_events`) | `input_sources::tests::{applies_a_full_read_then_consecutive_events,rejects_foreign_logins_gaps_and_conflicting_repeats,stopping_only_recorder_preserves_valid_screenshot_registration,portal_owner_change_replaces_the_endpoint_generation_in_full,source_loss_invalidates_every_seat_without_old_addresses_and_read_restores,a_full_read_cannot_replace_a_sequence_with_different_content,domain_requires_one_consistent_domain_for_the_login}`, `schema::tests::input_sources_record_applies_the_same_login_isolation`, `runtime::tests::{source_liveness_loss_invalidates_shell_record_then_recovers_from_full_read_and_new_cursor,subscribe_resync_required_invalidates_and_recovers_from_full_read_and_new_cursor,source_disconnect_invalidates_shell_record_and_recovers_without_shell_loss}` |
| M-2 agent supervision | Each login has its own agent, launch registry and rebuild ledger; Shell rebuild is allowed once per login generation and then requires trusted recovery; registration and launch lifetimes are separate; the runtime connects only authority and launcher seams, never connects the unfrozen Seatloom control client, and stays fail-closed without publishing an environment or starting a Shell until the frozen C-1 login/seat-gate readback exists. | `src/agent.rs` (`SessionAgent`, `ShellRebuildBudget`), `src/runtime.rs` (`RuntimeConfig`, `run_config`, `poll_sources`, `ensure_shell`) | `agent::tests::{shell_loss_allows_one_rebuild_then_requires_trusted_recovery,shell_starts_only_after_current_registration_endpoints_and_seat_gate}`, `runtime::tests::{runtime_without_frozen_control_readback_keeps_environment_closed,*}` |

## Files

- `src/ids.rs` — opaque 128-bit IDs and deterministic/random generators.
- `src/schema.rs` — C-222 schema 1.0 types and validation.
- `src/protocol.rs` — strict JSON framing, `SOCK_SEQPACKET` transport, `SCM_RIGHTS`, `SCM_CREDENTIALS`/`SO_PASSCRED` and pidfd checks.
- `src/readiness.rs` — C-1 endpoint gate and launch environment.
- `src/input_sources.rs` — C-218/C-221 source tracker and capture availability projection.
- `src/startup.rs` — startup snapshot store and C-218 startup channel server.
- `src/authority.rs` — protected authority/launcher socket clients and C-222 message validation.
- `src/control.rs` — provisional Seatloom C-R8-Q client and launch readback validation; not connected by the runtime until the control wire is frozen.
- `src/launch.rs` — C-2/C-32 launch registry, idempotency, cancellation, dispatch and readback.
- `src/agent.rs` — per-login agent orchestrating all of the above.
- `src/runtime.rs` — binary runtime configuration, authority source connection/reconnect and poll loop over the protected authority/launcher sockets (no control handshake or control reads).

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

- **C-R8-Q control wire (blocked on coordination).** The frozen anchor defines
  C-R2 identity and C-R8-Q logical operations, but it does not freeze the
  control transport/framing, per-message credential envelope, service-instance
  proof, or the exact field shapes for `Negotiate`, `ReserveRequestId`,
  `GetEndpoints`, `PrepareLaunch` and `GetLaunch`. `seatloom` main only exposes
  the older UID-gated control operations, and PR #14 (unmerged) uses different
  shapes (numeric `session_instance`/`login_instance`, no
  `ReserveRequestId`/negotiate). `src/control.rs` therefore remains a
  provisional library client; the runtime does not connect its control socket
  or send the temporary negotiate/`GetEndpoints` requests. A frozen
  control-wire spec must land before that item can be implemented,
  contract-tested and reconnected with connection-instance, per-message
  subject and negotiated-generation mismatch close evidence.
- **C-1 seat-gate readback (blocked on coordination).** The frozen C-R8-Q view
  exposes endpoint readiness and live-login binding but no seat presentation
  or input-route gate readback. `src/runtime.rs` therefore never observes
  endpoints, publishes a launch environment or starts a Shell until that
  readback is frozen; `SessionAgent` still exposes the full library gate for
  library tests.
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
