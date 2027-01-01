use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::authority::{AuthorityApi, AuthorityError, LauncherApi};
use crate::control::GetLaunchResult;
use crate::ids::{Id, IdGenerator};
use crate::input_sources::{EventOutcome, SourceError, SourceTracker};
use crate::launch::{
    CallerAudience, CallerKind, DelegateOutcome, Delegation, DispatchContext, DispatchOutcome,
    LaunchDelegate, LaunchKey, LaunchReject, LaunchRequest, LaunchService, OriginLogin,
    ReadbackOutcome, SubmitOutcome,
};
use crate::protocol::{decode_strict, SeqPacket};
use crate::readiness::{
    EndpointsResponse, EnvironmentGate, GateOutcome, LaunchEnvironment, RegistrationAnchor,
    SeatGate,
};
use crate::schema::{InputSourcesRecord, Reason, Ref, RefKind, Startup};
use crate::startup::{ChannelCloseReason, StartupChannelServer, StartupStore};

const REBUILD_LEDGER_VERSION: u32 = 1;

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub login: Ref,
    pub domain: Ref,
    pub session_generation: Id,
    pub uid: u32,
    pub rebuild_dir: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("session agent is not ready: {0}")]
    NotReady(&'static str),
    #[error("shell is already running")]
    AlreadyRunning,
    #[error("trusted recovery is required")]
    TrustedRecovery,
    #[error("login has already ended")]
    LoginEnded,
    #[error("registration generation was already used")]
    StaleRegistration,
    #[error("authority error: {0}")]
    Authority(#[from] AuthorityError),
    #[error("registration mismatch: {0}")]
    RegistrationMismatch(String),
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for AgentError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellRecovery {
    RebuildAllowed,
    TrustedRecovery,
    LoggedOut,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceUpdate {
    pub published: Option<u64>,
    pub resync_required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellLaunch {
    pub shell_generation: Id,
    pub launch_id: Id,
    pub startup_sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupPoll {
    pub channel_fd: Option<RawFd>,
    pub close_reason: Option<ChannelCloseReason>,
    pub recovery: Option<ShellRecovery>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RebuildLedger {
    version: u32,
    login: Ref,
    session_generation: Id,
    auto_rebuilds_used: u32,
}

struct ShellRebuildBudget {
    directory: Option<PathBuf>,
    login: Ref,
    session_generation: Id,
    used: u32,
}

impl ShellRebuildBudget {
    fn load(
        directory: Option<PathBuf>,
        login: &Ref,
        session_generation: &Id,
    ) -> Result<Self, AgentError> {
        let mut budget = Self {
            directory,
            login: login.clone(),
            session_generation: session_generation.clone(),
            used: 0,
        };
        if let Some(path) = budget.ledger_path() {
            if path.exists() {
                let ledger = read_ledger(&path)?;
                if ledger.version != REBUILD_LEDGER_VERSION
                    || ledger.login != *login
                    || ledger.auto_rebuilds_used > 1
                {
                    return Err(AgentError::Io(
                        "rebuild ledger does not match this login".into(),
                    ));
                }
                budget.used = ledger.auto_rebuilds_used;
            }
        }
        Ok(budget)
    }

    fn used(&self) -> u32 {
        self.used
    }

    fn on_loss(&mut self) -> Result<ShellRecovery, AgentError> {
        if self.used > 0 {
            return Ok(ShellRecovery::TrustedRecovery);
        }
        self.used = 1;
        if let Some(path) = self.ledger_path() {
            write_ledger(
                &path,
                &RebuildLedger {
                    version: REBUILD_LEDGER_VERSION,
                    login: self.login.clone(),
                    session_generation: self.session_generation.clone(),
                    auto_rebuilds_used: self.used,
                },
            )?;
        }
        Ok(ShellRecovery::RebuildAllowed)
    }

    fn ledger_path(&self) -> Option<PathBuf> {
        self.directory.as_ref().map(|directory| {
            directory.join(format!(
                "rebuild-{}-{}.json",
                self.login.id, self.login.generation
            ))
        })
    }
}

fn read_ledger(path: &Path) -> Result<RebuildLedger, AgentError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| AgentError::Io(error.to_string()))?;
    let metadata = file
        .metadata()
        .map_err(|error| AgentError::Io(error.to_string()))?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o022 != 0 {
        return Err(AgentError::Io("rebuild ledger is not protected".into()));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| AgentError::Io(error.to_string()))?;
    let value = decode_strict(&bytes)
        .map_err(|error| AgentError::Io(format!("invalid rebuild ledger: {error}")))?;
    serde_json::from_value(value)
        .map_err(|error| AgentError::Io(format!("invalid rebuild ledger: {error}")))
}

fn write_ledger(path: &Path, ledger: &RebuildLedger) -> Result<(), AgentError> {
    let directory = path
        .parent()
        .ok_or_else(|| AgentError::Io("rebuild ledger has no parent".into()))?;
    fs::create_dir_all(directory).map_err(|error| AgentError::Io(error.to_string()))?;
    let temporary = directory.join(format!(
        ".rebuild-{}-{}.tmp",
        std::process::id(),
        ledger.session_generation
    ));
    let body = serde_json::to_vec(ledger).map_err(|error| AgentError::Io(error.to_string()))?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .map_err(|error| AgentError::Io(error.to_string()))?;
        file.write_all(&body)
            .and_then(|_| file.sync_all())
            .map_err(|error| AgentError::Io(error.to_string()))?;
    }
    fs::rename(&temporary, path).map_err(|error| AgentError::Io(error.to_string()))?;
    let _ = fs::File::open(directory).and_then(|dir| dir.sync_all());
    Ok(())
}

pub struct SessionAgent {
    login: Ref,
    domain: Ref,
    session_generation: Id,
    uid: u32,
    source: SourceTracker,
    anchor: Option<RegistrationAnchor>,
    gate: Option<EnvironmentGate>,
    launch: LaunchService,
    startup_store: StartupStore,
    startup_channel: Option<StartupChannelServer>,
    shell_generation: Option<Id>,
    shell_launch_id: Option<Id>,
    rebuild_budget: ShellRebuildBudget,
    trusted_recovery: bool,
    logged_out: bool,
    used_registrations: BTreeSet<Id>,
    shell_ids: Box<dyn IdGenerator>,
}

impl SessionAgent {
    pub fn new(
        config: AgentConfig,
        launch_ids: Box<dyn IdGenerator>,
        shell_ids: Box<dyn IdGenerator>,
    ) -> Result<Self, AgentError> {
        if config.login.kind != RefKind::Login || config.domain.kind != RefKind::Domain {
            return Err(AgentError::NotReady("login/domain ref kinds are invalid"));
        }
        let rebuild_budget = ShellRebuildBudget::load(
            config.rebuild_dir,
            &config.login,
            &config.session_generation,
        )?;
        let source = SourceTracker::new(config.login.clone(), config.session_generation.clone());
        let launch = LaunchService::new(
            config.login.clone(),
            config.session_generation.clone(),
            launch_ids,
        );
        Ok(Self {
            login: config.login,
            domain: config.domain,
            session_generation: config.session_generation,
            uid: config.uid,
            source,
            anchor: None,
            gate: None,
            launch,
            startup_store: StartupStore::new(),
            startup_channel: None,
            shell_generation: None,
            shell_launch_id: None,
            rebuild_budget,
            trusted_recovery: false,
            logged_out: false,
            used_registrations: BTreeSet::new(),
            shell_ids,
        })
    }

    pub fn login(&self) -> &Ref {
        &self.login
    }

    pub fn session_generation(&self) -> &Id {
        &self.session_generation
    }

    pub fn shell_generation(&self) -> Option<&Id> {
        self.shell_generation.as_ref()
    }

    pub fn shell_launch_id(&self) -> Option<&Id> {
        self.shell_launch_id.as_ref()
    }

    pub fn is_trusted_recovery(&self) -> bool {
        self.trusted_recovery
    }

    pub fn is_logged_out(&self) -> bool {
        self.logged_out
    }

    pub fn rebuilds_used(&self) -> u32 {
        self.rebuild_budget.used()
    }

    pub fn environment(&self) -> Option<&LaunchEnvironment> {
        let gate = self.gate.as_ref()?;
        let seat = self.current_seat_context()?;
        if !gate.matches_seat(&seat) {
            return None;
        }
        gate.current()
    }

    pub fn startup_sequence(&self) -> Option<u64> {
        self.startup_store.sequence()
    }

    pub fn startup_snapshot(&self) -> Option<Startup> {
        self.startup_store
            .current()
            .map(|(_, startup)| startup.clone())
    }

    pub fn launch(&self) -> &LaunchService {
        &self.launch
    }

    pub fn launch_mut(&mut self) -> &mut LaunchService {
        &mut self.launch
    }

    pub fn origin(&self) -> OriginLogin {
        OriginLogin {
            login: self.login.clone(),
            login_generation: self.session_generation.clone(),
        }
    }

    pub fn reverify(
        &mut self,
        registration_generation: Id,
        expected_host: Option<Id>,
        expected_authority: Option<Id>,
    ) -> Result<(), AgentError> {
        if self.logged_out {
            return Err(AgentError::LoginEnded);
        }
        if !self
            .used_registrations
            .insert(registration_generation.clone())
        {
            return Err(AgentError::StaleRegistration);
        }
        let mut anchor = RegistrationAnchor::new(
            self.login.clone(),
            self.session_generation.clone(),
            registration_generation,
            self.domain.clone(),
        );
        if let (Some(host), Some(authority)) = (expected_host, expected_authority) {
            anchor = anchor.with_expected(host, authority);
        }
        self.gate = Some(EnvironmentGate::new(anchor.clone()));
        self.anchor = Some(anchor);
        self.launch.lose_registration();
        Ok(())
    }

    pub fn lose_registration(&mut self) -> SourceUpdate {
        self.gate = None;
        self.anchor = None;
        self.launch.lose_registration();
        self.source_fault(Reason::AuthorityUnavailable)
    }

    pub fn observe_endpoints(
        &mut self,
        login_valid: bool,
        registration_generation: &Id,
        response: Result<EndpointsResponse, String>,
        seat_gate: SeatGate,
    ) -> Result<GateOutcome, AgentError> {
        let seat = self.current_seat_context();
        let Some(gate) = self.gate.as_mut() else {
            return Err(AgentError::NotReady("no verified registration"));
        };
        let Some(seat) = seat else {
            gate.invalidate();
            self.launch.invalidate_context();
            return Ok(GateOutcome::Rejected(
                crate::readiness::EnvReject::SeatBindingMissing,
            ));
        };
        let outcome = gate.observe(
            login_valid,
            registration_generation,
            response,
            &seat,
            seat_gate,
        );
        match &outcome {
            GateOutcome::Published(_) => self.sync_launch_context()?,
            GateOutcome::Rejected(_) | GateOutcome::IgnoredStale(_) => {
                if matches!(outcome, GateOutcome::Rejected(_)) {
                    self.launch.lose_registration();
                }
            }
        }
        Ok(outcome)
    }

    pub fn invalidate_environment(&mut self) {
        if let Some(gate) = self.gate.as_mut() {
            gate.invalidate();
        }
        self.launch.invalidate_context();
    }

    pub fn apply_input_sources_read(
        &mut self,
        snapshot: crate::input_sources::InputSourcesSnapshot,
    ) -> SourceUpdate {
        match self.source.apply_read(snapshot) {
            Ok(startup) => {
                let published = startup.and_then(|startup| self.publish_startup(startup));
                let _ = self.sync_launch_context();
                SourceUpdate {
                    published,
                    resync_required: false,
                }
            }
            Err(error) => self.source_fault(reason_for_source_error(&error)),
        }
    }

    pub fn apply_input_sources_event(
        &mut self,
        sequence: crate::schema::Counter,
        record: InputSourcesRecord,
    ) -> SourceUpdate {
        match self.source.apply_event(sequence, record) {
            Ok(EventOutcome::Unchanged) => SourceUpdate {
                published: None,
                resync_required: false,
            },
            Ok(EventOutcome::Changed(startup)) => {
                let published = self.publish_startup(startup);
                let _ = self.sync_launch_context();
                SourceUpdate {
                    published,
                    resync_required: false,
                }
            }
            Err(error) => self.source_fault(reason_for_source_error(&error)),
        }
    }

    pub fn on_source_lost(&mut self) -> SourceUpdate {
        self.source_fault(Reason::AuthorityUnavailable)
    }

    pub fn launch_shell(
        &mut self,
        launcher: &mut dyn LauncherApi,
        authority: &mut dyn AuthorityApi,
        cursor_ids: Box<dyn IdGenerator>,
        now: Instant,
    ) -> Result<ShellLaunch, AgentError> {
        if self.logged_out {
            return Err(AgentError::LoginEnded);
        }
        if self.trusted_recovery {
            return Err(AgentError::TrustedRecovery);
        }
        if self.startup_channel.is_some() {
            return Err(AgentError::AlreadyRunning);
        }
        let Some(environment) = self.environment().cloned() else {
            return Err(AgentError::NotReady("endpoint is not ready"));
        };
        if self.source.is_faulted() || self.source.current_record().is_none() {
            return Err(AgentError::NotReady("input sources are not current"));
        }
        if self.source.domain().ok().flatten().is_none() {
            return Err(AgentError::NotReady("no current seat attachment"));
        }
        if environment.registration_generation
            != self
                .anchor
                .as_ref()
                .map(|anchor| anchor.registration_generation.clone())
                .unwrap_or_else(|| environment.registration_generation.clone())
        {
            return Err(AgentError::NotReady("environment registration changed"));
        }
        let (our_socket, shell_socket) = SeqPacket::socketpair()?;
        let launch_id = self.shell_ids.next_id();
        let reply = match launcher.launch_shell(
            &self.login,
            &self.session_generation,
            &launch_id,
            shell_socket.into_owned(),
        ) {
            Ok(reply) => reply,
            Err(error) => return Err(AgentError::Authority(error)),
        };
        if reply.launch_id != launch_id {
            return Err(AgentError::RegistrationMismatch(
                "launch_shell reply changed launch_id".into(),
            ));
        }
        let peers = match authority.read_startup_peers() {
            Ok(peers) => peers,
            Err(error) => return Err(AgentError::Authority(error)),
        };
        if let Err(error) = peers.validate_binding(
            &self.login,
            &self.session_generation,
            &launch_id,
            &reply.shell_generation,
        ) {
            return Err(AgentError::RegistrationMismatch(error.to_string()));
        }
        if peers.session_pid != std::process::id() {
            return Err(AgentError::RegistrationMismatch(
                "Session pidfd does not match this process".into(),
            ));
        }
        let shell_identity = peers
            .into_shell_identity(self.uid)
            .map_err(AgentError::from)?;
        let _ = self
            .source
            .set_shell_generation(reply.shell_generation.clone());
        let Some(startup) = self.source.current_startup() else {
            return Err(AgentError::NotReady("startup record is unavailable"));
        };
        let startup_sequence = match self.startup_store.publish(startup.clone()) {
            Ok(crate::startup::PublishOutcome::Published(sequence)) => sequence,
            Ok(crate::startup::PublishOutcome::Unchanged) => {
                self.startup_store.sequence().unwrap_or(1)
            }
            Err(error) => return Err(AgentError::Io(error.to_string())),
        };
        let channel = StartupChannelServer::new(our_socket, shell_identity, cursor_ids, now)
            .map_err(AgentError::from)?;
        self.startup_channel = Some(channel);
        self.shell_generation = Some(reply.shell_generation.clone());
        self.shell_launch_id = Some(launch_id.clone());
        Ok(ShellLaunch {
            shell_generation: reply.shell_generation,
            launch_id,
            startup_sequence,
        })
    }

    pub fn poll_startup(&mut self, now: Instant) -> StartupPoll {
        if self.logged_out {
            return StartupPoll {
                channel_fd: None,
                close_reason: None,
                recovery: Some(ShellRecovery::LoggedOut),
            };
        }
        let (fd, close) = {
            let Some(channel) = self.startup_channel.as_mut() else {
                return StartupPoll {
                    channel_fd: None,
                    close_reason: None,
                    recovery: None,
                };
            };
            let fd = channel.as_raw_fd();
            let mut close = channel.handle_readable(&self.startup_store, now);
            if close.is_none() {
                close = channel.tick(&self.startup_store, now);
            }
            (fd, close)
        };
        if let Some(reason) = close {
            let recovery = self.on_shell_lost();
            StartupPoll {
                channel_fd: None,
                close_reason: Some(reason),
                recovery: Some(recovery),
            }
        } else {
            StartupPoll {
                channel_fd: self
                    .startup_channel
                    .as_ref()
                    .and_then(StartupChannelServer::as_raw_fd)
                    .or(fd),
                close_reason: None,
                recovery: None,
            }
        }
    }

    pub fn on_shell_lost(&mut self) -> ShellRecovery {
        if self.logged_out {
            return ShellRecovery::LoggedOut;
        }
        self.startup_channel = None;
        if let Some(old_generation) = self.shell_generation.take() {
            self.launch.close_caller(&CallerAudience {
                login: self.origin(),
                kind: CallerKind::Shell,
                instance_generation: old_generation,
            });
        }
        self.shell_launch_id = None;
        if self.trusted_recovery {
            return ShellRecovery::TrustedRecovery;
        }
        match self.rebuild_budget.on_loss() {
            Ok(ShellRecovery::RebuildAllowed) => ShellRecovery::RebuildAllowed,
            _ => {
                self.trusted_recovery = true;
                ShellRecovery::TrustedRecovery
            }
        }
    }

    pub fn on_logout(&mut self) {
        if self.logged_out {
            return;
        }
        if let Some(old_generation) = self.shell_generation.take() {
            self.launch.close_caller(&CallerAudience {
                login: self.origin(),
                kind: CallerKind::Shell,
                instance_generation: old_generation,
            });
        }
        self.startup_channel = None;
        self.shell_launch_id = None;
        self.logged_out = true;
        if let Some(gate) = &mut self.gate {
            gate.invalidate();
        }
        self.launch.on_logout();
    }

    pub fn submit_launch(
        &mut self,
        caller: &CallerAudience,
        request: LaunchRequest,
        delegation: Option<&Delegation>,
        now_ns: u64,
    ) -> SubmitOutcome {
        self.launch.submit(caller, request, delegation, now_ns)
    }

    pub fn dispatch_launch(
        &mut self,
        key: &LaunchKey,
        control: &mut dyn crate::control::DomainControl,
    ) -> DispatchOutcome {
        self.launch.dispatch(key, control)
    }

    pub fn delegate_launch(
        &mut self,
        key: &LaunchKey,
        delegate: &mut dyn LaunchDelegate,
    ) -> DelegateOutcome {
        self.launch.delegate_launch(key, delegate)
    }

    pub fn delegate_launch_with_deadline(
        &mut self,
        key: &LaunchKey,
        delegate: &mut dyn LaunchDelegate,
        deadline_monotonic_ns: u64,
    ) -> DelegateOutcome {
        self.launch
            .delegate_launch_with_deadline(key, delegate, deadline_monotonic_ns)
    }

    pub fn apply_launch_readback(&mut self, result: &GetLaunchResult) -> ReadbackOutcome {
        self.launch.apply_readback(result)
    }

    pub fn launch_query(
        &self,
        caller: &CallerAudience,
        origin: &OriginLogin,
        request_id: &Id,
    ) -> Result<crate::launch::LaunchView, LaunchReject> {
        self.launch.query(caller, origin, request_id)
    }

    fn source_fault(&mut self, reason: Reason) -> SourceUpdate {
        let startup = self.source.invalidate(reason);
        let published = startup.and_then(|startup| self.publish_startup(startup));
        if let Some(gate) = self.gate.as_mut() {
            gate.invalidate();
        }
        self.launch.lose_registration();
        SourceUpdate {
            published,
            resync_required: true,
        }
    }

    fn publish_startup(&mut self, startup: Startup) -> Option<u64> {
        match self.startup_store.publish(startup) {
            Ok(crate::startup::PublishOutcome::Published(sequence)) => Some(sequence),
            Ok(crate::startup::PublishOutcome::Unchanged) => None,
            Err(_) => None,
        }
    }

    fn sync_launch_context(&mut self) -> Result<(), AgentError> {
        let Some(anchor) = self.anchor.clone() else {
            self.launch.lose_registration();
            return Ok(());
        };
        let Some(seat) = self.current_seat_context() else {
            if let Some(gate) = self.gate.as_mut() {
                gate.invalidate();
            }
            self.launch.invalidate_context();
            return Ok(());
        };
        let Some(gate) = self.gate.as_ref() else {
            self.launch.lose_registration();
            return Ok(());
        };
        if !gate.matches_seat(&seat) {
            self.invalidate_environment();
            return Ok(());
        }
        let Some(environment) = gate.current().cloned() else {
            self.launch.lose_registration();
            return Ok(());
        };
        let Ok(context) = DispatchContext::from_environment(&anchor, &environment, seat) else {
            self.launch.lose_registration();
            return Err(AgentError::NotReady("dispatch context is not ready"));
        };
        if self.launch.recover_context(context).is_err() {
            self.launch.lose_registration();
            return Err(AgentError::NotReady("dispatch context was rejected"));
        }
        Ok(())
    }

    pub(crate) fn current_seat_context(&self) -> Option<crate::schema::Context> {
        if self.source.is_faulted() {
            return None;
        }
        let record = self.source.current_record()?;
        let seat = record.seats.first()?.context.clone();
        if seat.login != self.login || seat.domain != self.domain {
            return None;
        }
        Some(seat)
    }
}

fn reason_for_source_error(error: &SourceError) -> Reason {
    match error {
        SourceError::Gap { .. }
        | SourceError::Conflict { .. }
        | SourceError::NotInitialized
        | SourceError::MissingShellGeneration => Reason::ResyncRequired,
        SourceError::ForeignLogin
        | SourceError::Invalid(_)
        | SourceError::StaleSequence { .. }
        | SourceError::AmbiguousDomain => Reason::AuthorityUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::StartupPeers;
    use crate::control::{ControlError, PrepareLaunchReply, PrepareLaunchRequest};
    use crate::ids::SequenceIds;
    use crate::input_sources::InputSourcesSnapshot;
    use crate::launch::{CallerKind, LaunchStatus};
    use crate::protocol::encode_call;
    use crate::protocol::{parse_packet, Packet};
    use crate::readiness::{EndpointProtocol, EndpointStatus};
    use crate::schema::test_support::{bound, context, id, login_ref, seat_with_host, unavailable};
    use crate::schema::{Availability, Counter, Endpoint as SchemaEndpoint, InputSourcesRecord};
    use crate::schema::{SCHEMA_MAJOR, SCHEMA_MINOR, SCHEMA_NAME};
    use serde_json::{json, Value};
    use std::os::fd::{FromRawFd, OwnedFd};

    struct FakeAuthority {
        shell_generation: Id,
        launch_id: Id,
        session_generation: Id,
        login: Ref,
        peers_returned: usize,
    }

    fn nid(value: u16) -> Id {
        let mut bytes = [0u8; 16];
        bytes[14..].copy_from_slice(&value.to_be_bytes());
        Id::from_bytes(bytes)
    }

    impl FakeAuthority {
        fn new(shell_generation: Id) -> Self {
            Self {
                shell_generation,
                launch_id: nid(0x2001),
                session_generation: id(0x13),
                login: login_ref(0x11, 0x12),
                peers_returned: 0,
            }
        }
    }

    impl AuthorityApi for FakeAuthority {
        fn read_startup_peers(&mut self) -> Result<StartupPeers, AuthorityError> {
            self.peers_returned += 1;
            Ok(StartupPeers {
                login: self.login.clone(),
                launch_id: self.launch_id.clone(),
                session_generation: self.session_generation.clone(),
                shell_generation: self.shell_generation.clone(),
                session_pidfd: current_pidfd(),
                shell_pidfd: current_pidfd(),
                session_pid: std::process::id(),
                shell_pid: std::process::id(),
            })
        }

        fn read_input_sources(&mut self) -> Result<InputSourcesSnapshot, AuthorityError> {
            Err(AuthorityError::Protocol("unused".into()))
        }

        fn subscribe_input_sources(&mut self, _cursor: &Id) -> Result<(), AuthorityError> {
            Ok(())
        }
    }

    struct FakeLauncher {
        shell_generation: Id,
        socket: Option<SeqPacket>,
        calls: usize,
        fail: Option<AuthorityError>,
    }

    impl FakeLauncher {
        fn new(shell_generation: Id) -> Self {
            Self {
                shell_generation,
                socket: None,
                calls: 0,
                fail: None,
            }
        }
    }

    impl LauncherApi for FakeLauncher {
        fn launch_shell(
            &mut self,
            _login: &Ref,
            _session_generation: &Id,
            launch_id: &Id,
            shell_socket: OwnedFd,
        ) -> Result<crate::authority::LaunchShellReply, AuthorityError> {
            self.calls += 1;
            if let Some(error) = self.fail.clone() {
                return Err(error);
            }
            let socket = SeqPacket::from_owned(shell_socket);
            socket.set_nonblocking().expect("nonblocking shell");
            self.socket = Some(socket);
            Ok(crate::authority::LaunchShellReply {
                launch_id: launch_id.clone(),
                shell_generation: self.shell_generation.clone(),
            })
        }
    }

    struct FakeControl {
        prepare_calls: usize,
        reserve_calls: usize,
        prepare_reply: Option<Result<PrepareLaunchReply, ControlError>>,
        reserve_reply: Option<Result<Id, ControlError>>,
    }

    impl FakeControl {
        fn ok() -> Self {
            Self {
                prepare_calls: 0,
                reserve_calls: 0,
                prepare_reply: None,
                reserve_reply: None,
            }
        }
    }

    impl crate::control::DomainControl for FakeControl {
        fn reserve_request_id(&mut self) -> Result<Id, ControlError> {
            self.reserve_calls += 1;
            match &self.reserve_reply {
                Some(result) => result.clone(),
                None => Ok(id(0x51)),
            }
        }

        fn get_endpoints(
            &mut self,
            login: &Ref,
            domain: &Ref,
        ) -> Result<EndpointsResponse, ControlError> {
            Ok(EndpointsResponse {
                publisher: Some("seatloomd".into()),
                version: Some("1.0".into()),
                profile: crate::readiness::MANAGED_PROFILE.into(),
                role: crate::readiness::DOMAIN_HOST_ROLE.into(),
                login: login.clone(),
                domain: domain.clone(),
                host_generation: id(0x15),
                endpoints: vec![crate::readiness::EndpointEntry {
                    endpoint: Ref::new(RefKind::Endpoint, id(0x71), id(0x72)),
                    protocol: EndpointProtocol::Wayland,
                    state: EndpointStatus::Ready,
                    reason: None,
                    address: Some("wayland-0".into()),
                    xauthority_path: None,
                }],
                authority_generation: id(0x16),
                revision: 4,
            })
        }

        fn prepare_launch(
            &mut self,
            request: &PrepareLaunchRequest,
        ) -> Result<PrepareLaunchReply, ControlError> {
            self.prepare_calls += 1;
            if let Some(result) = &self.prepare_reply {
                return result.clone();
            }
            Ok(PrepareLaunchReply {
                launch_slot: id(0x52),
                launch_id: request.launch_id.clone(),
                host_generation: request.host_generation.clone(),
                launch_revision: 1,
                expires_at_mono_ns: 100,
                already_registered: false,
            })
        }

        fn get_launch(
            &mut self,
            _login: &Ref,
            _domain: &Ref,
            _launch_id: &Id,
        ) -> Result<GetLaunchResult, ControlError> {
            Err(ControlError::Protocol("unused".into()))
        }

        fn get_session_seat_gate(
            &mut self,
            _login: &Ref,
            _domain: &Ref,
            _seat_id: &Ref,
            _generation: &Id,
        ) -> Result<SeatGate, ControlError> {
            Err(ControlError::Protocol("unused".into()))
        }
    }

    fn current_pidfd() -> OwnedFd {
        let pid = std::process::id() as libc::pid_t;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(raw >= 0);
        unsafe { OwnedFd::from_raw_fd(raw as RawFd) }
    }

    fn config(rebuild_dir: Option<PathBuf>) -> AgentConfig {
        AgentConfig {
            login: login_ref(0x11, 0x12),
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            session_generation: id(0x13),
            uid: unsafe { libc::getuid() },
            rebuild_dir,
        }
    }

    fn agent_with(rebuild_dir: Option<PathBuf>) -> SessionAgent {
        let mut agent = SessionAgent::new(
            config(rebuild_dir),
            Box::new(SequenceIds::starting_at(0x1000)),
            Box::new(SequenceIds::starting_at(0x2000)),
        )
        .expect("agent");
        agent
            .reverify(id(0x14), Some(id(0x15)), Some(id(0x16)))
            .expect("reverify");
        agent
    }

    fn source_record(recorder_bound: bool) -> InputSourcesRecord {
        let login = login_ref(0x11, 0x12);
        let mut seat = seat_with_host(login.clone(), id(0x15));
        seat.recorder = if recorder_bound {
            bound(SchemaEndpoint {
                socket_path: "/run/user/1000/recorder.sock".into(),
                generation: id(0x73),
            })
        } else {
            unavailable(Reason::NotReady)
        };
        InputSourcesRecord {
            login,
            seats: vec![seat],
        }
    }

    fn snapshot(sequence: u64, recorder_bound: bool) -> InputSourcesSnapshot {
        InputSourcesSnapshot {
            cursor: id(0x91),
            sequence: Counter(sequence),
            record: source_record(recorder_bound),
        }
    }

    fn endpoint_response(revision: u64) -> EndpointsResponse {
        EndpointsResponse {
            publisher: Some("seatloomd".into()),
            version: Some("0.1.0".into()),
            profile: "luwe_managed".into(),
            role: "seatloom_domain".into(),
            login: login_ref(0x11, 0x12),
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            host_generation: id(0x15),
            endpoints: vec![crate::readiness::EndpointEntry {
                endpoint: Ref::new(RefKind::Endpoint, id(0x71), id(0x72)),
                protocol: EndpointProtocol::Wayland,
                state: EndpointStatus::Ready,
                reason: None,
                address: Some("wayland-0".into()),
                xauthority_path: None,
            }],
            authority_generation: id(0x16),
            revision,
        }
    }

    fn ready_agent() -> SessionAgent {
        let mut agent = agent_with(None);
        let update = agent.apply_input_sources_read(snapshot(1, true));
        assert_eq!(update.published, None);
        let outcome = agent
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .expect("observe");
        assert!(outcome.published().is_some());
        agent
    }

    fn client_call(client: &SeqPacket, id_byte: u8, op: &str, args: Value) {
        client
            .send(&encode_call(&id(id_byte), op, args))
            .expect("client call");
    }

    fn client_packet(client: &SeqPacket) -> Packet {
        let received = client.recv().expect("recv").expect("packet");
        parse_packet(&decode_strict(&received.bytes).expect("json")).expect("packet")
    }

    fn decode_startup_reply(value: &Value) -> Startup {
        assert_ne!(value["sequence"], "0");
        let startup: Startup =
            serde_json::from_value(value["record"].clone()).expect("startup reply record");
        startup.validate().expect("valid startup reply record");
        startup
    }

    fn event_startup(packet: Packet, expected_sequence: u64) -> (Value, Startup) {
        let Packet::Event {
            topic,
            sequence,
            record,
        } = packet
        else {
            panic!("expected startup event, got {packet:?}");
        };
        assert_eq!(topic, "startup");
        assert_eq!(sequence, Counter(expected_sequence));
        let startup: Startup =
            serde_json::from_value(record.clone()).expect("startup event record");
        startup.validate().expect("valid startup event record");
        (record, startup)
    }

    fn assert_full_bound_seat(startup: &Startup, recorder_bound: bool) {
        assert_eq!(startup.login, login_ref(0x11, 0x12));
        assert_eq!(startup.shell_generation, nid(0x2001));
        assert_eq!(startup.session_generation, id(0x13));
        assert_eq!(startup.seats.len(), 1);
        let seat = &startup.seats[0];
        assert_eq!(seat.context, context(login_ref(0x11, 0x12)));
        let host = seat.host.bound().expect("host binding");
        assert_eq!(host.control.socket_path, "/run/luwe/host/control.sock");
        assert_eq!(host.control.generation, id(0x61));
        let panel = host.panel_wayland.bound().expect("panel binding");
        assert_eq!(panel.socket_path, "/run/luwe/host/panel.sock");
        assert_eq!(panel.generation, id(0x62));
        assert_eq!(host.host_generation, id(0x15));
        let screenshot = seat.screenshot.bound().expect("screenshot binding");
        assert_eq!(screenshot.bus_socket_path, "/run/user/1000/bus");
        assert_eq!(screenshot.owner, ":1.42");
        assert_eq!(screenshot.generation, id(0x71));
        assert_eq!(
            seat.screencast,
            Availability::Unavailable {
                reason: Reason::NotReady
            }
        );
        if recorder_bound {
            let recorder = seat.recorder.bound().expect("recorder binding");
            assert_eq!(recorder.socket_path, "/run/user/1000/recorder.sock");
            assert_eq!(recorder.generation, id(0x73));
        } else {
            assert_eq!(
                seat.recorder,
                Availability::Unavailable {
                    reason: Reason::NotReady
                }
            );
        }
    }

    fn assert_invalidated_startup(startup: &Startup) {
        assert_eq!(startup.login, login_ref(0x11, 0x12));
        assert_eq!(startup.shell_generation, nid(0x2001));
        assert_eq!(startup.session_generation, id(0x13));
        assert_eq!(startup.seats.len(), 1);
        let seat = &startup.seats[0];
        assert_eq!(seat.context, context(login_ref(0x11, 0x12)));
        assert!(matches!(
            seat.host,
            Availability::Unavailable {
                reason: Reason::AuthorityUnavailable
            }
        ));
        assert!(matches!(
            seat.screenshot,
            Availability::Unavailable {
                reason: Reason::AuthorityUnavailable
            }
        ));
        assert!(matches!(
            seat.screencast,
            Availability::Unavailable {
                reason: Reason::AuthorityUnavailable
            }
        ));
        assert!(matches!(
            seat.recorder,
            Availability::Unavailable {
                reason: Reason::AuthorityUnavailable
            }
        ));
    }

    fn assert_no_old_addresses(record: &Value) {
        let text = serde_json::to_string(record).expect("serialized record");
        let stale = [
            "/run/luwe/host/control.sock".to_string(),
            "/run/luwe/host/panel.sock".to_string(),
            "/run/user/1000/bus".to_string(),
            "/run/user/1000/recorder.sock".to_string(),
            ":1.42".to_string(),
            id(0x61).to_string(),
            id(0x62).to_string(),
            id(0x71).to_string(),
            id(0x73).to_string(),
        ];
        for value in stale {
            assert!(
                !text.contains(&value),
                "old address or owner {value} remained in invalidated record: {text}"
            );
        }
    }

    #[test]
    fn shell_starts_only_after_current_registration_endpoints_and_seat_gate() {
        let mut agent = agent_with(None);
        let mut launcher = FakeLauncher::new(nid(0x2001));
        let mut authority = FakeAuthority::new(nid(0x2001));
        let now = Instant::now();
        assert!(matches!(
            agent.launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::default()),
                now
            ),
            Err(AgentError::NotReady(_))
        ));
        assert_eq!(launcher.calls, 0);

        agent.apply_input_sources_read(snapshot(1, true));
        assert!(matches!(
            agent.launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::default()),
                now
            ),
            Err(AgentError::NotReady(_))
        ));
        assert_eq!(launcher.calls, 0);

        let stale_receipt = agent
            .observe_endpoints(
                true,
                &id(0x99),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .expect("stale observe");
        assert!(stale_receipt.published().is_none());
        assert!(matches!(
            agent.launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::default()),
                now
            ),
            Err(AgentError::NotReady(_))
        ));
        assert_eq!(launcher.calls, 0);

        let no_seat = agent
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::without_input_route(),
            )
            .expect("gate");
        assert!(no_seat.published().is_none());
        assert!(matches!(
            agent.launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::default()),
                now
            ),
            Err(AgentError::NotReady(_))
        ));
        assert_eq!(launcher.calls, 0);

        let ready = agent
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .expect("ready");
        assert!(ready.published().is_some());
        let launched = agent
            .launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::default()),
                now,
            )
            .expect("launch");
        assert_eq!(launched.shell_generation, nid(0x2001));
        assert_eq!(launcher.calls, 1);
        assert_eq!(
            agent.startup_snapshot().unwrap().shell_generation,
            nid(0x2001)
        );
    }

    #[test]
    fn shell_generation_mismatch_does_not_consume_registration() {
        let mut agent = ready_agent();
        let now = Instant::now();
        let mut launcher = FakeLauncher::new(nid(0x2001));
        let mut authority = FakeAuthority::new(nid(0x2999));
        authority.launch_id = nid(0x2001);
        let error = agent
            .launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::default()),
                now,
            )
            .unwrap_err();
        assert!(matches!(error, AgentError::RegistrationMismatch(_)));
        assert!(agent.shell_generation().is_none());
        assert!(agent.startup_snapshot().is_none());
        assert_eq!(launcher.calls, 1);
    }

    #[test]
    fn startup_channel_serves_continuous_full_snapshots_for_source_changes() {
        let mut agent = ready_agent();
        let now = Instant::now();
        let mut launcher = FakeLauncher::new(nid(0x2001));
        let mut authority = FakeAuthority::new(nid(0x2001));
        agent
            .launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::starting_at(0x500)),
                now,
            )
            .expect("launch");
        let client = launcher.socket.take().expect("shell socket");
        client_call(
            &client,
            1,
            "negotiate",
            json!({"schema": SCHEMA_NAME, "major": SCHEMA_MAJOR, "minor": SCHEMA_MINOR}),
        );
        let poll = agent.poll_startup(now);
        assert!(poll.close_reason.is_none());
        assert!(matches!(
            client_packet(&client),
            Packet::Reply { result: Ok(_), .. }
        ));
        client_call(&client, 2, "read_startup", json!({}));
        agent.poll_startup(now);
        let cursor = match client_packet(&client) {
            Packet::Reply {
                result: Ok(value), ..
            } => {
                assert_eq!(value["sequence"], "1");
                let startup = decode_startup_reply(&value);
                assert_full_bound_seat(&startup, true);
                serde_json::from_value::<Id>(value["cursor"].clone()).expect("cursor")
            }
            other => panic!("unexpected packet {other:?}"),
        };
        client_call(&client, 3, "subscribe_startup", json!({"cursor": cursor}));
        agent.poll_startup(now);
        assert!(matches!(
            client_packet(&client),
            Packet::Reply { result: Ok(_), .. }
        ));

        let update = agent.apply_input_sources_event(Counter(2), source_record(false));
        assert_eq!(update.published, Some(2));
        agent.poll_startup(now);
        let (record, startup) = event_startup(client_packet(&client), 2);
        assert_full_bound_seat(&startup, false);
        let record_text = serde_json::to_string(&record).expect("serialized record");
        assert!(!record_text.contains("/run/user/1000/recorder.sock"));
        assert!(!record_text.contains(&id(0x73).to_string()));

        let lost = agent.on_source_lost();
        assert_eq!(lost.published, Some(3));
        assert!(lost.resync_required);
        agent.poll_startup(now);
        let (record, startup) = event_startup(client_packet(&client), 3);
        assert_invalidated_startup(&startup);
        assert_no_old_addresses(&record);

        let restored = agent.apply_input_sources_read(snapshot(4, true));
        assert_eq!(restored.published, Some(4));
        assert!(!restored.resync_required);
        agent.poll_startup(now);
        let (record, startup) = event_startup(client_packet(&client), 4);
        assert_full_bound_seat(&startup, true);
        let record_text = serde_json::to_string(&record).expect("serialized record");
        assert!(record_text.contains("/run/luwe/host/control.sock"));
        assert!(record_text.contains("/run/user/1000/recorder.sock"));
    }

    #[test]
    fn shell_loss_allows_one_rebuild_then_requires_trusted_recovery() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut agent = agent_with(Some(directory.path().to_path_buf()));
        agent.apply_input_sources_read(snapshot(1, true));
        agent
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .unwrap();
        let now = Instant::now();
        let mut launcher = FakeLauncher::new(nid(0x2001));
        let mut authority = FakeAuthority::new(nid(0x2001));
        agent
            .launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::default()),
                now,
            )
            .expect("first launch");
        assert_eq!(agent.on_shell_lost(), ShellRecovery::RebuildAllowed);
        assert_eq!(agent.rebuilds_used(), 1);

        // A restarted Session for the same login keeps the rebuild budget.
        let mut restarted = agent_with(Some(directory.path().to_path_buf()));
        assert_eq!(restarted.rebuilds_used(), 1);
        restarted.apply_input_sources_read(snapshot(1, true));
        restarted
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .unwrap();
        let mut launcher = FakeLauncher::new(nid(0x2003));
        let mut authority = FakeAuthority::new(nid(0x2003));
        restarted
            .launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::default()),
                now,
            )
            .expect("rebuild launch");
        assert_eq!(restarted.on_shell_lost(), ShellRecovery::TrustedRecovery);
        assert!(restarted.is_trusted_recovery());
        assert_eq!(
            restarted
                .launch_shell(
                    &mut launcher,
                    &mut authority,
                    Box::new(SequenceIds::default()),
                    now
                )
                .unwrap_err()
                .to_string(),
            "trusted recovery is required"
        );
    }

    #[test]
    fn logout_and_registration_loss_are_isolated_to_this_login() {
        let mut first = ready_agent();
        first.submit_launch(
            &CallerAudience {
                login: first.origin(),
                kind: CallerKind::Shell,
                instance_generation: id(0x21),
            },
            LaunchRequest {
                origin: first.origin(),
                request_id: id(0x01),
                app_id: "org.luwe.Terminal".into(),
                arguments: vec![],
                location: None,
                install_identity_revision: "rev-1".into(),
                working_directory: None,
                requested_location: None,
            },
            None,
            0,
        );
        first.on_logout();
        assert!(first.is_logged_out());
        assert_eq!(first.on_shell_lost(), ShellRecovery::LoggedOut);

        let mut second = SessionAgent::new(
            AgentConfig {
                login: login_ref(0x21, 0x22),
                domain: Ref::new(RefKind::Domain, id(0x33), id(0x34)),
                session_generation: id(0x23),
                uid: unsafe { libc::getuid() },
                rebuild_dir: None,
            },
            Box::new(SequenceIds::starting_at(0x3000)),
            Box::new(SequenceIds::starting_at(0x4000)),
        )
        .expect("second agent");
        second
            .reverify(id(0x24), Some(id(0x25)), Some(id(0x26)))
            .expect("second reverify");
        assert!(!second.is_logged_out());
        assert!(second.environment().is_none());
    }

    #[test]
    fn registration_loss_requires_a_new_generation_and_rejects_old_receipts() {
        let mut agent = ready_agent();
        let lost = agent.lose_registration();
        assert!(lost.resync_required);
        assert!(agent.environment().is_none());
        assert!(agent.launch().is_registration_lost());
        assert!(matches!(
            agent.reverify(id(0x14), Some(id(0x15)), Some(id(0x16))),
            Err(AgentError::StaleRegistration)
        ));
        assert!(matches!(
            agent.observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(2)),
                SeatGate::authorized(),
            ),
            Err(AgentError::NotReady(_))
        ));

        agent
            .reverify(id(0x24), Some(id(0x15)), Some(id(0x16)))
            .expect("new registration");
        agent.apply_input_sources_read(snapshot(2, true));
        let outcome = agent
            .observe_endpoints(
                true,
                &id(0x24),
                Ok(endpoint_response(2)),
                SeatGate::authorized(),
            )
            .expect("observe new");
        assert!(outcome.published().is_some());
        assert!(agent.environment().is_some());
    }

    #[test]
    fn seat_switch_updates_startup_without_recreating_agent_or_shell() {
        let mut agent = ready_agent();
        let now = Instant::now();
        let mut launcher = FakeLauncher::new(nid(0x2001));
        let mut authority = FakeAuthority::new(nid(0x2001));
        agent
            .launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::starting_at(0x500)),
                now,
            )
            .expect("launch");
        let shell_generation = agent.shell_generation().cloned();
        let session_generation = agent.session_generation().clone();
        let mut switched = source_record(true);
        switched.seats[0].context.attachment_generation = id(0x52);
        let update = agent.apply_input_sources_event(Counter(2), switched);
        assert_eq!(update.published, Some(2));
        assert_eq!(agent.shell_generation().cloned(), shell_generation);
        assert_eq!(agent.session_generation(), &session_generation);
        assert_eq!(launcher.calls, 1);
        assert_eq!(
            agent.startup_snapshot().unwrap().seats[0]
                .context
                .attachment_generation,
            id(0x52)
        );
    }

    #[test]
    fn empty_full_source_invalidates_launch_context_until_new_seat_attaches() {
        let mut agent = ready_agent();
        let caller = CallerAudience {
            login: agent.origin(),
            kind: CallerKind::Shell,
            instance_generation: id(0x21),
        };
        let request = LaunchRequest {
            origin: agent.origin(),
            request_id: id(0x01),
            app_id: "org.luwe.Terminal".into(),
            arguments: vec![],
            location: None,
            install_identity_revision: "rev-1".into(),
            working_directory: None,
            requested_location: None,
        };
        assert!(matches!(
            agent.submit_launch(&caller, request.clone(), None, 0),
            SubmitOutcome::Accepted(_)
        ));
        let old_key = LaunchKey::new(&caller, &agent.origin(), &id(0x01));
        let mut control = FakeControl::ok();

        let empty = InputSourcesSnapshot {
            cursor: id(0x92),
            sequence: Counter(2),
            record: InputSourcesRecord {
                login: login_ref(0x11, 0x12),
                seats: vec![],
            },
        };
        let update = agent.apply_input_sources_read(empty);
        assert!(!update.resync_required);
        assert!(agent.launch().context().is_none());
        assert!(agent.environment().is_none());
        assert_eq!(
            agent.dispatch_launch(&old_key, &mut control),
            DispatchOutcome::Rejected(LaunchReject::NotReady)
        );
        let new_request = LaunchRequest {
            request_id: id(0x02),
            ..request.clone()
        };
        assert_eq!(
            agent.submit_launch(&caller, new_request.clone(), None, 0),
            SubmitOutcome::Rejected(LaunchReject::NotReady)
        );
        assert_eq!(control.reserve_calls, 0);
        assert_eq!(control.prepare_calls, 0);

        let mut reattached = snapshot(3, true);
        reattached.cursor = id(0x93);
        reattached.record.seats[0].context.attachment_generation = id(0x52);
        let update = agent.apply_input_sources_read(reattached);
        assert!(!update.resync_required);
        assert!(agent.launch().context().is_none());
        assert!(agent.environment().is_none());
        let outcome = agent
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .expect("fresh seat gate after reattach");
        assert!(outcome.published().is_some());
        let context = agent.launch().context().expect("context restored");
        assert_eq!(context.seat.attachment_generation, id(0x52));
        assert_eq!(
            agent.dispatch_launch(&old_key, &mut control),
            DispatchOutcome::Existing(agent.launch().view(&old_key).unwrap())
        );
        assert_eq!(control.reserve_calls, 0);
        assert_eq!(control.prepare_calls, 0);

        assert!(matches!(
            agent.submit_launch(&caller, new_request, None, 0),
            SubmitOutcome::Accepted(_)
        ));
        let new_key = LaunchKey::new(&caller, &agent.origin(), &id(0x02));
        assert!(matches!(
            agent.dispatch_launch(&new_key, &mut control),
            DispatchOutcome::Registered(_)
        ));
        assert_eq!(control.reserve_calls, 1);
        assert_eq!(control.prepare_calls, 1);
    }

    #[test]
    fn app_launch_and_readback_keep_shell_receipts_out_of_new_ui() {
        let mut agent = ready_agent();
        let shell_caller = CallerAudience {
            login: agent.origin(),
            kind: CallerKind::Shell,
            instance_generation: id(0x21),
        };
        let request = LaunchRequest {
            origin: agent.origin(),
            request_id: id(0x01),
            app_id: "org.luwe.Terminal".into(),
            arguments: vec!["--new-tab".into()],
            location: None,
            install_identity_revision: "rev-1".into(),
            working_directory: None,
            requested_location: None,
        };
        assert!(matches!(
            agent.submit_launch(&shell_caller, request, None, 0),
            SubmitOutcome::Accepted(_)
        ));
        let key = LaunchKey::new(&shell_caller, &agent.origin(), &id(0x01));
        let mut control = FakeControl::ok();
        let outcome = agent.dispatch_launch(&key, &mut control);
        assert!(matches!(outcome, DispatchOutcome::Registered(_)));
        let view = agent
            .launch_query(&shell_caller, &agent.origin(), &id(0x01))
            .expect("query");
        assert_eq!(view.status, LaunchStatus::Registered);
        assert!(view.first_window.is_none());

        // Close the old Shell audience as on rebuild; the app continues.
        agent.launch_mut().close_caller(&shell_caller);
        assert_eq!(
            agent.launch_query(&shell_caller, &agent.origin(), &id(0x01)),
            Err(LaunchReject::NotAvailable)
        );
        assert_eq!(
            agent.launch().view(&key).unwrap().status,
            LaunchStatus::Registered
        );
    }

    #[test]
    fn dispatch_after_registration_loss_is_rejected_until_reverified() {
        let mut agent = ready_agent();
        let caller = CallerAudience {
            login: agent.origin(),
            kind: CallerKind::Shell,
            instance_generation: id(0x21),
        };
        assert!(matches!(
            agent.submit_launch(
                &caller,
                LaunchRequest {
                    origin: agent.origin(),
                    request_id: id(0x01),
                    app_id: "org.luwe.Terminal".into(),
                    arguments: vec![],
                    location: None,
                    install_identity_revision: "rev-1".into(),
                    working_directory: None,
                    requested_location: None,
                },
                None,
                0
            ),
            SubmitOutcome::Accepted(_)
        ));
        agent.lose_registration();
        let key = LaunchKey::new(&caller, &agent.origin(), &id(0x01));
        let mut control = FakeControl::ok();
        assert_eq!(
            agent.dispatch_launch(&key, &mut control),
            DispatchOutcome::Rejected(LaunchReject::NotReady)
        );
        assert_eq!(control.prepare_calls, 0);
    }

    #[test]
    fn launch_startup_channel_protocol_matches_the_shell_consumer() {
        let mut agent = ready_agent();
        let now = Instant::now();
        let mut launcher = FakeLauncher::new(nid(0x2001));
        let mut authority = FakeAuthority::new(nid(0x2001));
        agent
            .launch_shell(
                &mut launcher,
                &mut authority,
                Box::new(SequenceIds::starting_at(0x500)),
                now,
            )
            .expect("launch");
        let client = launcher.socket.take().expect("socket");
        client_call(
            &client,
            1,
            "negotiate",
            json!({"schema": SCHEMA_NAME, "major": SCHEMA_MAJOR, "minor": SCHEMA_MINOR}),
        );
        agent.poll_startup(now);
        assert!(matches!(
            client_packet(&client),
            Packet::Reply { result: Ok(_), .. }
        ));
        client_call(
            &client,
            2,
            "subscribe_startup",
            json!({"cursor": nid(0xdead)}),
        );
        agent.poll_startup(now);
        assert!(matches!(
            client_packet(&client),
            Packet::Reply {
                result: Err(Reason::ResyncRequired),
                ..
            }
        ));
        let startup = agent.startup_snapshot().unwrap();
        let wire = serde_json::to_value(&startup).expect("json");
        assert_eq!(wire["shell_generation"], nid(0x2001).to_string());
        assert_eq!(wire["session_generation"], id(0x13).to_string());

        // Collapse the channel with a protocol error and confirm rebuild policy.
        client.send(b"{bad").expect("bad packet");
        let poll = agent.poll_startup(now);
        assert_eq!(poll.close_reason, Some(ChannelCloseReason::MalformedPacket));
        assert_eq!(poll.recovery, Some(ShellRecovery::RebuildAllowed));
        assert!(agent.shell_generation().is_none());
    }
}
