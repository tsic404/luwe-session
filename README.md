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

**Design only.** This repository contains no code, no build, no package, and no
release, so there is nothing to install or run yet. The authoritative behavior
is the design in the project design repository (`tsic/lume-design`, private;
ask a maintainer for access), under `luwe-session/`:

- `01-scope.md` — position, goals, in-scope and out-of-scope work, forbidden
  behavior.
- `design/contracts.md` and `design/modules.md` — the external contracts and
  module responsibilities.
- `usage/scenarios.md` and `usage/prototype.md` — login, startup, recovery, and
  how state is presented.
- `verification/criteria.md` and `verification/uat.md` — the criteria and user
  acceptance steps that would settle whether it works.

## Contributing

There is no contribution guide, test suite, release process, or security
policy published yet; open an issue here for now. No license has been declared.
