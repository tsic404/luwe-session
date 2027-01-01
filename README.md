# luwe-session

`luwe-session` is the per-login session agent of the LUWE desktop. For one
graphical login, it registers the display endpoint, prepares the application
environment, and starts and supervises the shell.

## Where it sits

- Started once per graphical login by the login flow, after the system has
  authenticated the user. Seatloom hosts the trusted login and owns the display
  endpoint; the agent connects that authenticated login to a usable endpoint.
- Starts `luwe-shell` for that login. The shell keeps running independently of
  the agent, so a shell restart does not take the login down with it.
- Hands applications an environment tied to the login that requested them.
  Applications launched from one login are not opened in another login, even
  for the same user ID.

The agent has no login page and no user interface of its own: users meet it
through the system login flow and the shell.

## Design intent

- Publish the launch environment only after this login's endpoint is actually
  ready.
- Launch applications only in the login that requested them, and keep
  unaffected applications running when the shell is rebuilt or another login
  logs out.
- After the agent loses contact, recover only logins that are re-verified as
  live; never reuse a stale registration.

## What it will not do

- Verify passwords, assign security domains, or make lock and unlock decisions.
- Isolate files between processes of the same user ID.
- Start a desktop from an unknown endpoint or a stale registration, or redirect
  a request to another login because the user ID, process name, or an address
  happens to be readable.

## Status

Implemented in Rust for the managed LUWE path. The library exposes the per-login
session agent, endpoint readiness gate, launch service, input-source projection
and the Shell startup channel; the `luwe-session` binary wires the protected
authority, launcher and Seatloom control sockets. The Session side consumes the
ADR-027 option A C-R2/C-R8-Q control semantics: negotiate first, read
`GetEndpoints` without a mutation header, reserve a one-time request ID before
`PrepareLaunch`, and track `launch_revision` and first-window readback.

The authoritative behavior is the design in the project design repository
(`tsic/lume-design`, private; ask a maintainer for access), frozen at the issue
anchor, under `luwe-session/`:

- `01-scope.md` — position, goals, in-scope and out-of-scope work, forbidden
  behavior.
- `design/contracts.md` and `design/modules.md` — the external contracts and
  module responsibilities.
- `usage/scenarios.md` and `usage/prototype.md` — login, startup, recovery, and
  how state is presented.
- `verification/criteria.md` and `verification/uat.md` — the criteria and user
  acceptance steps that would settle whether it works.

## Build and test

The repository requires Rust 1.88 or newer and no system libraries:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo llvm-cov --all-targets --fail-under-lines 80
```

The CI workflow (`.github/workflows/ci.yml`) runs the same formatter, clippy,
unit tests and coverage gate for every branch push and pull request.

## Runtime entry

`luwe-session` is started once per graphical login by the login flow. It reads
discovery settings from the Seatloom launch environment and from optional
`LUWE_SESSION_*` overrides:

- `SEATLOOM_LOGIN_INSTANCE`, `SEATLOOM_LOGIN_GENERATION`, `SEATLOOM_DOMAIN`,
  `SEATLOOM_SEAT`, `SEATLOOM_SEAT_GENERATION` identify the login, domain and
  seat. Opaque 32-hex IDs can be supplied through `LUWE_SESSION_LOGIN_ID`,
  `LUWE_SESSION_LOGIN_GENERATION`, `LUWE_SESSION_DOMAIN_ID`,
  `LUWE_SESSION_DOMAIN_GENERATION`, `LUWE_SESSION_SEAT_ID` and
  `LUWE_SESSION_SEAT_GENERATION`; numeric Seatloom values are encoded as the
  low big-endian bytes of the opaque 128-bit ID.
- `LUWE_SESSION_SESSION_GENERATION` sets the Session process generation when the
  system supervisor provides it; otherwise a fresh ID is generated.
- `LUWE_SESSION_AUTHORITY_SOCKET` (default
  `/run/luwe/shell-input/authority.sock`) and `LUWE_SESSION_LAUNCHER_SOCKET`
  (default `/run/luwe/shell-input/launcher.sock`) select the protected peers.
  `LUWE_SESSION_AUTHORITY_UID` and `LUWE_SESSION_LAUNCHER_UID` pin the
  expected peer UIDs (default `0`). `LUWE_SESSION_CONTROL_SOCKET` (default
  `/run/seatloom/runtime/control.sock`) and `LUWE_SESSION_CONTROL_UID` select
  the protected Seatloom control socket. The runtime negotiates C-R2 major 1,
  reads `GetEndpoints`, and reads C-1 `GetSessionSeatGate` bound to the current
  source seat binding; it publishes a launch environment only when both
  presentation and input-route verdicts are true for the current revision, and
  any failure, false verdict, stale generation or authority change closes the
  environment until a fresh readback succeeds.
- `LUWE_SESSION_REBUILD_DIR` stores the per-login Shell rebuild ledger
  (default `$XDG_RUNTIME_DIR/luwe-session`, or
  `/run/user/<uid>/luwe-session`). `--version` prints the binary and schema
  versions.

`SEATLOOM_CREDENTIAL_FD` is accepted for the legacy standalone path only; the
managed path never uses a compositor producer credential and imports no frame
or media channel.

The runtime connects the protected control socket, consumes `GetEndpoints` and
the C-1 `GetSessionSeatGate` receipt, and closes the environment whenever the
seat gate is false, stale or unreadable so it never publishes an environment or
starts a Shell on cached facts. Source subscriptions track the 10 s heartbeat
against the 30 s liveness limit, immediately publish an invalidated full Shell
record without old addresses on loss, disconnect or `resync_required`, and
recover only after a protected full read is confirmed by a new subscription
cursor; an unconfirmed binding is never published to the Shell. A source
disconnect invalidates dependent facts and reconnects through the protected
authority entry without treating the Shell as lost. Oversized startup read
replies and known oversized replay during `subscribe_startup` report
`resource_limit` and invalidate only the subscription; asynchronous push
overflow keeps the frozen `resync_required` notification and never closes the
channel.

The Session side implements the C-R2/C-R8-Q consumer surface, including
`GetEndpoints`, C-1 `GetSessionSeatGate`, `ReserveRequestId`, `PrepareLaunch`,
`GetLaunch` readback, and the C-2 managed `DelegateLaunch` consumer over the
frozen private manager `AF_UNIX SOCK_SEQPACKET` v1 wire (`GetLaunchSupervisor`
discovery followed by `DelegateLaunch`). The client enforces the 16 KiB strict
JSON framing, complete envelope and nested `Ref` key sets before `version`,
identity/connection binding, monotonic receipt and accepted deadlines. Raw JSON
bytes are parsed iteratively within the 16 KiB record bound with no generic
decoder depth cap, so deeply nested wrong-type field values remain
classification-first while only `requested_location` keeps the frozen depth-8
validation limit. Completed nested objects below the envelope/`Ref` layers are
collapsed to an opaque marker, so releasing parsed values or abandoning a
failed parse never recurses on the input depth. Raw JSON number tokens are classified before type and range
checks: decimal/exponent tokens in `version` remain business
`invalid_argument` rejections with a reusable connection, while integer
versions beyond the accepted integer close the connection. Other field type,
string, integer or `Ref` kind violations are business `invalid_argument`
rejections that leave the connection reusable, while integer versions other
than 1 and structural envelope violations close the connection without a
reply. A
rejected, expired or timed-out operation stays at `registered` with its slot
unconsumed and no automatic retry. The inherited
manager connection and the login-authority-issued `session_instance` are
injected explicitly through the library seam; the runtime does not yet have a
frozen startup provider for that inherited connection. The trusted installation
revision is an explicit library input on the launch request until an install
registry provider is wired, and the runtime does not fabricate a supervisor,
Shell launch, application request transport or private manager path. The
public field-level control JSON encoding remains an internal adapter pending
cross-repo alignment. Traceability and current gaps are recorded in
`docs/dev/map.md`.

## Contributing

Open an issue here for contribution, release, or security questions. No license
has been declared.
