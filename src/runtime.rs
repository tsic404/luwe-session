use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::agent::{AgentConfig, AgentError, SessionAgent, ShellRecovery};
use crate::authority::{AuthorityApi, AuthorityError, AuthorityWire, LauncherWire, SourceEvent};
use crate::control::{ControlError, DomainControl, SeatloomControlClient};
use crate::ids::{Id, RandomIds};
use crate::schema::{Reason, Ref, RefKind};

const DEFAULT_CONTROL_SOCKET: &str = "/run/seatloom/runtime/control.sock";
const DEFAULT_AUTHORITY_SOCKET: &str = "/run/luwe/shell-input/authority.sock";
const DEFAULT_LAUNCHER_SOCKET: &str = "/run/luwe/shell-input/launcher.sock";
const WAIT_SLICE: Duration = Duration::from_millis(100);
const SOURCE_LIVENESS_LIMIT: Duration = Duration::from_secs(30);

static LOGOUT_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn request_logout(_signal: libc::c_int) {
    LOGOUT_REQUESTED.store(true, Ordering::SeqCst);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeConfig {
    pub login: Ref,
    pub domain: Ref,
    pub seat: Ref,
    pub session_generation: Id,
    pub uid: u32,
    /// Protected Seatloom C-R2/C-R8-Q control socket used for endpoint readback.
    pub control_socket: PathBuf,
    pub authority_socket: PathBuf,
    pub launcher_socket: PathBuf,
    pub rebuild_dir: Option<PathBuf>,
    /// Expected UID of the Seatloom control service.
    pub control_uid: u32,
    pub authority_uid: u32,
    pub launcher_uid: u32,
    pub credential_fd: Option<i32>,
}

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("invalid environment: {0}")]
    Environment(String),
    #[error("session agent failed: {0}")]
    Agent(#[from] AgentError),
    #[error("authority failed: {0}")]
    Authority(#[from] AuthorityError),
    #[error("I/O failed: {0}")]
    Io(String),
}

impl RuntimeConfig {
    pub fn from_env() -> Result<Self, RuntimeError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, RuntimeError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let uid = unsafe { libc::getuid() };
        let login_id = optional(&lookup, "LUWE_SESSION_LOGIN_ID")
            .or_else(|| optional(&lookup, "SEATLOOM_LOGIN_INSTANCE"))
            .ok_or_else(|| {
                RuntimeError::Environment("SEATLOOM_LOGIN_INSTANCE is required".into())
            })?;
        let login_generation = optional(&lookup, "LUWE_SESSION_LOGIN_GENERATION")
            .or_else(|| optional(&lookup, "SEATLOOM_LOGIN_GENERATION"))
            .ok_or_else(|| {
                RuntimeError::Environment("SEATLOOM_LOGIN_GENERATION is required".into())
            })?;
        let login = Ref::new(
            RefKind::Login,
            parse_id(&login_id)?,
            parse_id(&login_generation)?,
        );

        let domain_id = optional(&lookup, "LUWE_SESSION_DOMAIN_ID")
            .or_else(|| optional(&lookup, "SEATLOOM_DOMAIN"))
            .ok_or_else(|| RuntimeError::Environment("SEATLOOM_DOMAIN is required".into()))?;
        let domain_generation = optional(&lookup, "LUWE_SESSION_DOMAIN_GENERATION")
            .unwrap_or_else(|| domain_id.clone());
        let domain = Ref::new(
            RefKind::Domain,
            parse_id(&domain_id)?,
            parse_id(&domain_generation)?,
        );

        let seat_id = optional(&lookup, "LUWE_SESSION_SEAT_ID")
            .or_else(|| optional(&lookup, "SEATLOOM_SEAT"))
            .ok_or_else(|| RuntimeError::Environment("SEATLOOM_SEAT is required".into()))?;
        let seat_generation = optional(&lookup, "LUWE_SESSION_SEAT_GENERATION")
            .or_else(|| optional(&lookup, "SEATLOOM_SEAT_GENERATION"))
            .ok_or_else(|| {
                RuntimeError::Environment("SEATLOOM_SEAT_GENERATION is required".into())
            })?;
        let seat = Ref::new(
            RefKind::Seat,
            parse_id(&seat_id)?,
            parse_id(&seat_generation)?,
        );

        let session_generation = match optional(&lookup, "LUWE_SESSION_SESSION_GENERATION")
            .or_else(|| optional(&lookup, "LUWE_SESSION_GENERATION"))
        {
            Some(value) => parse_id(&value)?,
            None => Id::generate(),
        };

        let control_socket = optional(&lookup, "LUWE_SESSION_CONTROL_SOCKET")
            .or_else(|| optional(&lookup, "SEATLOOM_CONTROL_SOCKET"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCKET));
        let authority_socket = optional(&lookup, "LUWE_SESSION_AUTHORITY_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_AUTHORITY_SOCKET));
        let launcher_socket = optional(&lookup, "LUWE_SESSION_LAUNCHER_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_LAUNCHER_SOCKET));
        let rebuild_dir = optional(&lookup, "LUWE_SESSION_REBUILD_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                optional(&lookup, "XDG_RUNTIME_DIR")
                    .map(|dir| PathBuf::from(dir).join("luwe-session"))
            })
            .or_else(|| Some(PathBuf::from(format!("/run/user/{uid}/luwe-session"))));

        let control_uid = parse_uid(
            optional(&lookup, "LUWE_SESSION_CONTROL_UID")
                .or_else(|| optional(&lookup, "SEATLOOM_CONTROL_UID"))
                .as_deref(),
            "LUWE_SESSION_CONTROL_UID",
            0,
        )?;
        let authority_uid = parse_uid(
            optional(&lookup, "LUWE_SESSION_AUTHORITY_UID").as_deref(),
            "LUWE_SESSION_AUTHORITY_UID",
            0,
        )?;
        let launcher_uid = parse_uid(
            optional(&lookup, "LUWE_SESSION_LAUNCHER_UID").as_deref(),
            "LUWE_SESSION_LAUNCHER_UID",
            0,
        )?;
        let credential_fd = match optional(&lookup, "SEATLOOM_CREDENTIAL_FD") {
            Some(value) => Some(value.parse::<i32>().map_err(|_| {
                RuntimeError::Environment("SEATLOOM_CREDENTIAL_FD must be an integer".into())
            })?),
            None => None,
        };
        if credential_fd.is_some_and(|fd| fd < 0) {
            return Err(RuntimeError::Environment(
                "SEATLOOM_CREDENTIAL_FD must not be negative".into(),
            ));
        }

        Ok(Self {
            login,
            domain,
            seat,
            session_generation,
            uid,
            control_socket,
            authority_socket,
            launcher_socket,
            rebuild_dir,
            control_uid,
            authority_uid,
            launcher_uid,
            credential_fd,
        })
    }
}

fn optional<F>(lookup: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key).filter(|value| !value.is_empty())
}

fn parse_uid(value: Option<&str>, name: &str, default: u32) -> Result<u32, RuntimeError> {
    match value {
        Some(value) => value
            .parse::<u32>()
            .map_err(|_| RuntimeError::Environment(format!("{name} must be a UID"))),
        None => Ok(default),
    }
}

fn parse_id(value: &str) -> Result<Id, RuntimeError> {
    if value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Id::parse(value)
            .map_err(|_| RuntimeError::Environment(format!("invalid opaque id {value:?}")));
    }
    let number = value.parse::<u64>().map_err(|_| {
        RuntimeError::Environment(format!(
            "opaque id must be 32 lowercase hex characters or a u64: {value:?}"
        ))
    })?;
    Ok(Id::from_u64(number))
}

pub fn run() -> Result<(), RuntimeError> {
    let config = RuntimeConfig::from_env()?;
    run_config(config)
}

pub fn run_config(config: RuntimeConfig) -> Result<(), RuntimeError> {
    let mut launcher = LauncherWire::connect(&config.launcher_socket, Some(config.launcher_uid))?;

    let mut agent = SessionAgent::new(
        AgentConfig {
            login: config.login.clone(),
            domain: config.domain.clone(),
            session_generation: config.session_generation.clone(),
            uid: config.uid,
            rebuild_dir: config.rebuild_dir.clone(),
        },
        Box::new(RandomIds),
        Box::new(RandomIds),
    )?;
    let registration_generation = Id::generate();
    agent.reverify(registration_generation.clone(), None, None)?;
    install_logout_handlers();

    let mut control = ControlState::new();
    let mut authority: Option<AuthorityWire> = None;
    let initial_now = Instant::now();
    let mut source_state = SourceState::new(initial_now);
    poll_sources(
        &mut agent,
        &mut authority,
        &mut source_state,
        &config.authority_socket,
        config.authority_uid,
        initial_now,
    )?;
    poll_control(&mut agent, &mut control, &config, &registration_generation)?;

    loop {
        if LOGOUT_REQUESTED.load(Ordering::SeqCst) {
            agent.on_logout();
            return Ok(());
        }
        let now = Instant::now();

        if matches!(
            agent.poll_startup(now).recovery,
            Some(ShellRecovery::LoggedOut)
        ) {
            return Ok(());
        }

        poll_sources(
            &mut agent,
            &mut authority,
            &mut source_state,
            &config.authority_socket,
            config.authority_uid,
            now,
        )?;
        poll_control(&mut agent, &mut control, &config, &registration_generation)?;

        ensure_shell(&mut agent, &mut launcher, &mut authority)?;

        let startup_fd = agent.poll_startup(Instant::now()).channel_fd;
        let authority_fd = authority
            .as_ref()
            .map(AuthorityWire::as_raw_fd)
            .unwrap_or(-1);
        let mut descriptors = [
            libc::pollfd {
                fd: authority_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: startup_fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let timeout = WAIT_SLICE.as_millis() as i32;
        let result = unsafe { libc::poll(descriptors.as_mut_ptr(), 2, timeout) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(RuntimeError::Io(error.to_string()));
            }
        }
    }
}

fn install_logout_handlers() {
    let handler = request_logout as extern "C" fn(libc::c_int) as usize;
    unsafe {
        libc::signal(libc::SIGTERM, handler as libc::sighandler_t);
        libc::signal(libc::SIGINT, handler as libc::sighandler_t);
    }
}

struct SourceClock {
    last_activity: Instant,
}

impl SourceClock {
    fn new(now: Instant) -> Self {
        Self { last_activity: now }
    }

    fn refresh_at(&mut self, now: Instant) {
        self.last_activity = now;
    }

    fn is_lost(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_activity) >= SOURCE_LIVENESS_LIMIT
    }
}

struct SourceState {
    clock: SourceClock,
    subscribed: bool,
}

struct ControlState {
    client: Option<SeatloomControlClient>,
}

impl ControlState {
    fn new() -> Self {
        Self { client: None }
    }
}

fn poll_control(
    agent: &mut SessionAgent,
    control: &mut ControlState,
    config: &RuntimeConfig,
    registration_generation: &Id,
) -> Result<(), RuntimeError> {
    let Some(seat) = agent.current_seat_context() else {
        agent.invalidate_environment();
        return Ok(());
    };
    if control.client.is_none() {
        match SeatloomControlClient::connect(&config.control_socket, config.control_uid) {
            Ok(client) => control.client = Some(client),
            Err(_) => {
                agent.invalidate_environment();
                return Ok(());
            }
        }
    }
    let Some(client) = control.client.as_mut() else {
        agent.invalidate_environment();
        return Ok(());
    };
    let endpoints = match client.get_endpoints(&config.login, &config.domain) {
        Ok(endpoints) => endpoints,
        Err(error) => {
            agent.invalidate_environment();
            if !matches!(error, ControlError::Rejected(Reason::NotReady)) {
                control.client = None;
            }
            return Ok(());
        }
    };
    let seat_gate = match client.get_session_seat_gate(
        &config.login,
        &config.domain,
        &seat.seat,
        &seat.seat.generation,
    ) {
        Ok(gate) => gate,
        Err(error) => {
            agent.invalidate_environment();
            if !matches!(error, ControlError::Rejected(Reason::NotReady)) {
                control.client = None;
            }
            return Ok(());
        }
    };
    let _ = agent.observe_endpoints(true, registration_generation, Ok(endpoints), seat_gate)?;
    Ok(())
}

impl SourceState {
    fn new(now: Instant) -> Self {
        Self {
            clock: SourceClock::new(now),
            subscribed: false,
        }
    }
}

fn poll_sources(
    agent: &mut SessionAgent,
    authority: &mut Option<AuthorityWire>,
    source_state: &mut SourceState,
    socket_path: &Path,
    expected_uid: u32,
    now: Instant,
) -> Result<(), RuntimeError> {
    if source_state.subscribed {
        let Some(wire) = authority.as_mut() else {
            source_state.subscribed = false;
            return Ok(());
        };
        match drain_source_events(agent, wire, &mut source_state.clock, now) {
            Ok(true) => return Ok(()),
            Ok(false) => {
                source_state.subscribed = false;
                return Ok(());
            }
            Err(error) => {
                let _ = agent.on_source_lost();
                source_state.subscribed = false;
                *authority = None;
                return match error {
                    RuntimeError::Authority(_) => Ok(()),
                    other => Err(other),
                };
            }
        }
    }
    if authority.is_none() {
        match AuthorityWire::connect(socket_path, Some(expected_uid)) {
            Ok(wire) => *authority = Some(wire),
            Err(_) => return Ok(()),
        }
    }
    let Some(wire) = authority.as_mut() else {
        return Ok(());
    };
    match read_and_subscribe_sources(agent, wire, &mut source_state.clock, now) {
        Ok(true) => source_state.subscribed = true,
        Ok(false) => source_state.subscribed = false,
        Err(error) => {
            let _ = agent.on_source_lost();
            source_state.subscribed = false;
            *authority = None;
            return match error {
                RuntimeError::Authority(_) => Ok(()),
                other => Err(other),
            };
        }
    }
    Ok(())
}

fn read_and_subscribe_sources(
    agent: &mut SessionAgent,
    authority: &mut AuthorityWire,
    source_clock: &mut SourceClock,
    now: Instant,
) -> Result<bool, RuntimeError> {
    let snapshot = match authority.read_input_sources() {
        Ok(snapshot) => snapshot,
        Err(AuthorityError::Rejected(Reason::NotReady)) => return Ok(false),
        Err(AuthorityError::Rejected(Reason::ResyncRequired | Reason::AuthorityUnavailable)) => {
            let _ = agent.on_source_lost();
            return Ok(false);
        }
        Err(error) => return Err(error.into()),
    };
    let cursor = snapshot.cursor.clone();
    match authority.subscribe_input_sources(&cursor) {
        Ok(()) => {
            let update = agent.apply_input_sources_read(snapshot);
            if update.resync_required {
                let _ = agent.on_source_lost();
                return Ok(false);
            }
            source_clock.refresh_at(now);
            Ok(true)
        }
        Err(AuthorityError::Rejected(
            Reason::NotReady | Reason::ResyncRequired | Reason::AuthorityUnavailable,
        )) => {
            let _ = agent.on_source_lost();
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

fn drain_source_events(
    agent: &mut SessionAgent,
    authority: &mut AuthorityWire,
    source_clock: &mut SourceClock,
    now: Instant,
) -> Result<bool, RuntimeError> {
    loop {
        if source_clock.is_lost(now) {
            let _ = agent.on_source_lost();
            return Ok(false);
        }
        match authority.try_next_source_event()? {
            Some(SourceEvent::Snapshot { sequence, record }) => {
                let update = agent.apply_input_sources_event(sequence, record);
                source_clock.refresh_at(now);
                if update.resync_required {
                    return Ok(false);
                }
            }
            Some(SourceEvent::Resync) => {
                let _ = agent.on_source_lost();
                return Ok(false);
            }
            Some(SourceEvent::Heartbeat) => source_clock.refresh_at(now),
            None => return Ok(true),
        }
    }
}

fn ensure_shell(
    agent: &mut SessionAgent,
    launcher: &mut LauncherWire,
    authority: &mut Option<AuthorityWire>,
) -> Result<(), RuntimeError> {
    if agent.is_logged_out()
        || agent.is_trusted_recovery()
        || agent.shell_generation().is_some()
        || agent.environment().is_none()
    {
        return Ok(());
    }
    let Some(authority) = authority.as_mut() else {
        return Ok(());
    };
    match agent.launch_shell(launcher, authority, Box::new(RandomIds), Instant::now()) {
        Ok(_) => Ok(()),
        Err(AgentError::NotReady(_))
        | Err(AgentError::AlreadyRunning)
        | Err(AgentError::TrustedRecovery)
        | Err(AgentError::LoginEnded) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{LaunchShellReply, LauncherApi, StartupPeers};
    use crate::ids::SequenceIds;
    use crate::input_sources::InputSourcesSnapshot;
    use crate::protocol::{
        decode_strict, encode_call, encode_heartbeat, encode_reply_error, encode_reply_result,
        parse_packet, Packet, SeqPacket,
    };
    use crate::readiness::{
        EndpointEntry, EndpointProtocol, EndpointStatus, EndpointsResponse, SeatGate,
        DOMAIN_HOST_ROLE, MANAGED_PROFILE,
    };
    use crate::schema::test_support::{bound, id, login_ref, seat_with_host};
    use crate::schema::{
        Availability, Counter, Endpoint as SchemaEndpoint, InputSourcesRecord, Startup,
        SCHEMA_MAJOR, SCHEMA_MINOR, SCHEMA_NAME,
    };
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;
    use std::thread;

    fn read_control_frame(stream: &mut std::os::unix::net::UnixStream) -> Value {
        let mut length = [0u8; 4];
        stream.read_exact(&mut length).expect("length");
        let mut body = vec![0u8; u32::from_le_bytes(length) as usize];
        stream.read_exact(&mut body).expect("body");
        serde_json::from_slice(&body).expect("json")
    }

    fn write_control_frame(stream: &mut std::os::unix::net::UnixStream, value: Value) {
        let body = serde_json::to_vec(&value).expect("encode");
        stream
            .write_all(&(body.len() as u32).to_le_bytes())
            .and_then(|_| stream.write_all(&body))
            .expect("frame");
    }

    struct TestLauncher {
        shell_generation: Id,
        socket: Option<SeqPacket>,
        calls: usize,
    }

    impl LauncherApi for TestLauncher {
        fn launch_shell(
            &mut self,
            _login: &Ref,
            _session_generation: &Id,
            launch_id: &Id,
            shell_socket: OwnedFd,
        ) -> Result<LaunchShellReply, AuthorityError> {
            self.calls += 1;
            let socket = SeqPacket::from_owned(shell_socket);
            socket.set_nonblocking().expect("nonblocking shell");
            self.socket = Some(socket);
            Ok(LaunchShellReply {
                launch_id: launch_id.clone(),
                shell_generation: self.shell_generation.clone(),
            })
        }
    }

    struct TestPeers {
        shell_generation: Id,
    }

    impl AuthorityApi for TestPeers {
        fn read_startup_peers(&mut self) -> Result<StartupPeers, AuthorityError> {
            Ok(StartupPeers {
                login: login_ref(0x11, 0x12),
                launch_id: Id::from_u64(0x2001),
                session_generation: id(0x13),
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
            Err(AuthorityError::Protocol("unused".into()))
        }
    }

    fn current_pidfd() -> OwnedFd {
        let pid = std::process::id() as libc::pid_t;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(raw >= 0);
        unsafe { OwnedFd::from_raw_fd(raw as RawFd) }
    }

    fn seqpacket_listener(path: &std::path::Path) -> OwnedFd {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        assert!(bytes.len() < 108);
        let raw =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0, "socket: {}", std::io::Error::last_os_error());
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter()) {
            *slot = *byte as libc::c_char;
        }
        let length =
            (std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1) as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    &address as *const libc::sockaddr_un as *const libc::sockaddr,
                    length,
                )
            },
            0,
            "bind: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            unsafe { libc::listen(fd.as_raw_fd(), 4) },
            0,
            "listen: {}",
            std::io::Error::last_os_error()
        );
        fd
    }

    fn accept_seqpacket(listener: &OwnedFd) -> SeqPacket {
        let raw = unsafe {
            libc::accept(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert!(raw >= 0, "accept: {}", std::io::Error::last_os_error());
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        SeqPacket::from_owned(fd)
    }

    fn test_agent() -> SessionAgent {
        let mut agent = SessionAgent::new(
            AgentConfig {
                login: login_ref(0x11, 0x12),
                domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
                session_generation: id(0x13),
                uid: unsafe { libc::getuid() },
                rebuild_dir: None,
            },
            Box::new(SequenceIds::starting_at(0x1000)),
            Box::new(SequenceIds::starting_at(0x2000)),
        )
        .expect("agent");
        agent
            .reverify(id(0x14), Some(id(0x15)), Some(id(0x16)))
            .expect("reverify");
        agent
    }

    fn initial_record() -> InputSourcesRecord {
        let login = login_ref(0x11, 0x12);
        let mut seat = seat_with_host(login.clone(), id(0x15));
        seat.recorder = bound(SchemaEndpoint {
            socket_path: "/run/user/1000/recorder.sock".into(),
            generation: id(0x73),
        });
        InputSourcesRecord {
            login,
            seats: vec![seat],
        }
    }

    fn recovered_record() -> InputSourcesRecord {
        let login = login_ref(0x11, 0x12);
        let mut seat = seat_with_host(login.clone(), id(0x16));
        seat.context.attachment_generation = id(0x52);
        if let Availability::Bound { value: host } = &mut seat.host {
            host.control.socket_path = "/run/luwe/host2/control.sock".into();
            host.control.generation = id(0x64);
            host.panel_wayland = bound(crate::schema::Endpoint {
                socket_path: "/run/luwe/host2/panel.sock".into(),
                generation: id(0x65),
            });
        }
        seat.recorder = bound(SchemaEndpoint {
            socket_path: "/run/user/1000/recorder2.sock".into(),
            generation: id(0x74),
        });
        InputSourcesRecord {
            login,
            seats: vec![seat],
        }
    }

    fn endpoint_response(revision: u64) -> EndpointsResponse {
        EndpointsResponse {
            publisher: Some("seatloomd".into()),
            version: Some("0.1.0".into()),
            profile: MANAGED_PROFILE.into(),
            role: DOMAIN_HOST_ROLE.into(),
            login: login_ref(0x11, 0x12),
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            host_generation: id(0x15),
            endpoints: vec![EndpointEntry {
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

    fn client_call(client: &SeqPacket, id_byte: u8, op: &str, args: Value) {
        client
            .send(&encode_call(&id(id_byte), op, args))
            .expect("client call");
    }

    fn client_packet(client: &SeqPacket) -> Packet {
        let received = client.recv().expect("recv").expect("packet");
        parse_packet(&decode_strict(&received.bytes).expect("json")).expect("packet")
    }

    fn launch_and_subscribe_channel(
        agent: &mut SessionAgent,
        now: Instant,
    ) -> (SeqPacket, TestLauncher) {
        let mut launcher = TestLauncher {
            shell_generation: Id::from_u64(0x2001),
            socket: None,
            calls: 0,
        };
        let mut peers = TestPeers {
            shell_generation: Id::from_u64(0x2001),
        };
        agent
            .launch_shell(
                &mut launcher,
                &mut peers,
                Box::new(SequenceIds::starting_at(0x500)),
                now,
            )
            .expect("launch shell");
        let client = launcher.socket.take().expect("shell channel");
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
        client_call(&client, 2, "read_startup", json!({}));
        agent.poll_startup(now);
        let cursor = match client_packet(&client) {
            Packet::Reply {
                result: Ok(value), ..
            } => {
                assert_eq!(value["sequence"], "1");
                serde_json::from_value::<Id>(value["cursor"].clone()).expect("cursor")
            }
            other => panic!("unexpected read reply: {other:?}"),
        };
        client_call(&client, 3, "subscribe_startup", json!({"cursor": cursor}));
        agent.poll_startup(now);
        assert!(matches!(
            client_packet(&client),
            Packet::Reply { result: Ok(_), .. }
        ));
        (client, launcher)
    }

    fn next_startup_event(client: &SeqPacket, expected_sequence: u64) -> (Value, Startup) {
        loop {
            match client_packet(client) {
                Packet::Heartbeat => continue,
                Packet::Event {
                    topic,
                    sequence,
                    record,
                } => {
                    assert_eq!(topic, "startup");
                    assert_eq!(sequence, Counter(expected_sequence));
                    let startup: Startup =
                        serde_json::from_value(record.clone()).expect("startup event record");
                    startup.validate().expect("valid startup event record");
                    return (record, startup);
                }
                other => panic!("unexpected packet while waiting for startup event: {other:?}"),
            }
        }
    }

    fn assert_invalidated_record(raw: &Value, startup: &Startup) {
        assert_eq!(startup.login, login_ref(0x11, 0x12));
        assert_eq!(startup.shell_generation, Id::from_u64(0x2001));
        assert_eq!(startup.session_generation, id(0x13));
        assert_eq!(startup.seats.len(), 1);
        let seat = &startup.seats[0];
        assert_eq!(seat.context.attachment_generation, id(0x51));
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
        let text = serde_json::to_string(raw).expect("serialized record");
        for stale in [
            "/run/luwe/host/control.sock".to_string(),
            "/run/luwe/host/panel.sock".to_string(),
            "/run/user/1000/bus".to_string(),
            "/run/user/1000/recorder.sock".to_string(),
            ":1.42".to_string(),
            id(0x61).to_string(),
            id(0x62).to_string(),
            id(0x71).to_string(),
            id(0x73).to_string(),
        ] {
            assert!(
                !text.contains(&stale),
                "old address or owner {stale} remained in invalidated record: {text}"
            );
        }
    }

    fn assert_recovered_record(startup: &Startup) {
        assert_eq!(startup.login, login_ref(0x11, 0x12));
        assert_eq!(startup.shell_generation, Id::from_u64(0x2001));
        assert_eq!(startup.session_generation, id(0x13));
        assert_eq!(startup.seats.len(), 1);
        let seat = &startup.seats[0];
        assert_eq!(seat.context.attachment_generation, id(0x52));
        let host = seat.host.bound().expect("recovered host");
        assert_eq!(host.host_generation, id(0x16));
        assert_eq!(host.control.socket_path, "/run/luwe/host2/control.sock");
        assert_eq!(host.control.generation, id(0x64));
        let panel = host.panel_wayland.bound().expect("recovered panel");
        assert_eq!(panel.socket_path, "/run/luwe/host2/panel.sock");
        assert_eq!(panel.generation, id(0x65));
        let screenshot = seat.screenshot.bound().expect("recovered screenshot");
        assert_eq!(screenshot.bus_socket_path, "/run/user/1000/bus");
        assert_eq!(screenshot.owner, ":1.42");
        let recorder = seat.recorder.bound().expect("recovered recorder");
        assert_eq!(recorder.socket_path, "/run/user/1000/recorder2.sock");
        assert_eq!(recorder.generation, id(0x74));
    }

    fn server_read(server: &SeqPacket) -> (Id, String, Value) {
        let received = server.recv().expect("server recv").expect("call packet");
        assert!(received.fds.is_empty());
        let Packet::Call { id, op, args } =
            parse_packet(&decode_strict(&received.bytes).expect("json")).expect("call")
        else {
            panic!("expected call");
        };
        (id, op, args)
    }

    fn server_reply(server: &SeqPacket, id: &Id, result: Value) {
        server
            .send(&encode_reply_result(id, result))
            .expect("server reply");
    }

    fn negotiate_server(server: &SeqPacket) {
        let (id, op, args) = server_read(server);
        assert_eq!(op, "negotiate");
        assert_eq!(args["schema"], SCHEMA_NAME);
        assert_eq!(args["major"], 1);
        assert_eq!(args["minor"], 0);
        server_reply(
            server,
            &id,
            json!({"schema": SCHEMA_NAME, "major": 1, "minor": 0}),
        );
    }

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn reads_the_seatloom_launch_environment_and_encodes_numeric_ids() {
        let config = RuntimeConfig::from_lookup(lookup(&[
            ("SEATLOOM_LOGIN_INSTANCE", "42"),
            ("SEATLOOM_LOGIN_GENERATION", "3"),
            ("SEATLOOM_DOMAIN", "7"),
            ("SEATLOOM_SEAT", "2"),
            ("SEATLOOM_SEAT_GENERATION", "1"),
            ("SEATLOOM_CREDENTIAL_FD", "3"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ]))
        .expect("config");
        assert_eq!(config.login.id, Id::from_u64(42));
        assert_eq!(config.login.generation, Id::from_u64(3));
        assert_eq!(config.domain.id, Id::from_u64(7));
        assert_eq!(config.seat.id, Id::from_u64(2));
        assert_eq!(config.seat.generation, Id::from_u64(1));
        assert_eq!(config.control_socket, PathBuf::from(DEFAULT_CONTROL_SOCKET));
        assert_eq!(
            config.authority_socket,
            PathBuf::from(DEFAULT_AUTHORITY_SOCKET)
        );
        assert_eq!(
            config.launcher_socket,
            PathBuf::from(DEFAULT_LAUNCHER_SOCKET)
        );
        assert_eq!(
            config.rebuild_dir,
            Some(PathBuf::from("/run/user/1000/luwe-session"))
        );
        assert_eq!(config.credential_fd, Some(3));
        assert_eq!(config.control_uid, 0);
    }

    #[test]
    fn accepts_hex_refs_and_explicit_override_paths() {
        let hex = "0123456789abcdef0123456789abcdef";
        let config = RuntimeConfig::from_lookup(lookup(&[
            ("LUWE_SESSION_LOGIN_ID", hex),
            ("LUWE_SESSION_LOGIN_GENERATION", hex),
            ("SEATLOOM_DOMAIN", "7"),
            ("LUWE_SESSION_DOMAIN_GENERATION", hex),
            ("LUWE_SESSION_SEAT_ID", hex),
            ("LUWE_SESSION_SEAT_GENERATION", hex),
            ("LUWE_SESSION_SESSION_GENERATION", hex),
            ("LUWE_SESSION_CONTROL_SOCKET", "/tmp/control.sock"),
            ("LUWE_SESSION_AUTHORITY_SOCKET", "/tmp/authority.sock"),
            ("LUWE_SESSION_LAUNCHER_SOCKET", "/tmp/launcher.sock"),
            ("LUWE_SESSION_CONTROL_UID", "900"),
            ("LUWE_SESSION_REBUILD_DIR", "/tmp/rebuild"),
        ]))
        .expect("config");
        assert_eq!(config.login.id, Id::parse(hex).unwrap());
        assert_eq!(config.domain.id, Id::from_u64(7));
        assert_eq!(config.domain.generation, Id::parse(hex).unwrap());
        assert_eq!(config.session_generation, Id::parse(hex).unwrap());
        assert_eq!(config.control_socket, PathBuf::from("/tmp/control.sock"));
        assert_eq!(
            config.authority_socket,
            PathBuf::from("/tmp/authority.sock")
        );
        assert_eq!(config.launcher_socket, PathBuf::from("/tmp/launcher.sock"));
        assert_eq!(config.control_uid, 900);
        assert_eq!(config.rebuild_dir, Some(PathBuf::from("/tmp/rebuild")));
    }

    #[test]
    fn rejects_missing_or_malformed_identity_values() {
        assert!(matches!(
            RuntimeConfig::from_lookup(lookup(&[])),
            Err(RuntimeError::Environment(_))
        ));
        assert!(matches!(
            RuntimeConfig::from_lookup(lookup(&[
                ("SEATLOOM_LOGIN_INSTANCE", "42"),
                ("SEATLOOM_LOGIN_GENERATION", "not-a-number"),
                ("SEATLOOM_DOMAIN", "7"),
                ("SEATLOOM_SEAT", "2"),
                ("SEATLOOM_SEAT_GENERATION", "1"),
            ])),
            Err(RuntimeError::Environment(_))
        ));
        assert!(matches!(
            RuntimeConfig::from_lookup(lookup(&[
                ("SEATLOOM_LOGIN_INSTANCE", "42"),
                ("SEATLOOM_LOGIN_GENERATION", "3"),
                ("SEATLOOM_DOMAIN", "7"),
                ("SEATLOOM_SEAT", "2"),
                ("SEATLOOM_SEAT_GENERATION", "1"),
                ("SEATLOOM_CREDENTIAL_FD", "bad"),
            ])),
            Err(RuntimeError::Environment(_))
        ));
    }

    #[test]
    fn source_liveness_loss_invalidates_shell_record_then_recovers_from_full_read_and_new_cursor() {
        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let (heartbeat_tx, heartbeat_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, args) = server_read(&server_socket);
            assert_eq!(op, "read_input_sources");
            assert!(args.as_object().is_some_and(|object| object.is_empty()));
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "cursor": id(0x91),
                    "sequence": "1",
                    "record": initial_record(),
                }),
            );
            let (call_id, op, args) = server_read(&server_socket);
            assert_eq!(op, "subscribe_input_sources");
            assert_eq!(args["cursor"], json!(id(0x91)));
            server_reply(&server_socket, &call_id, json!({}));
            server_socket.send(&encode_heartbeat()).expect("heartbeat");
            heartbeat_tx.send(()).expect("heartbeat signal");

            let (call_id, op, _) = server_read(&server_socket);
            assert_eq!(op, "read_input_sources");
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "cursor": id(0x92),
                    "sequence": "2",
                    "record": recovered_record(),
                }),
            );
            let (call_id, op, args) = server_read(&server_socket);
            assert_eq!(op, "subscribe_input_sources");
            assert_eq!(args["cursor"], json!(id(0x92)));
            server_reply(&server_socket, &call_id, json!({}));
        });
        let uid = unsafe { libc::getuid() };
        let mut authority =
            AuthorityWire::from_socket(client_socket, Some(uid)).expect("authority");
        let mut agent = test_agent();
        let t0 = Instant::now();
        let mut clock = SourceClock::new(t0);
        let subscribed = read_and_subscribe_sources(&mut agent, &mut authority, &mut clock, t0)
            .expect("initial source read");
        assert!(subscribed);
        agent
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .expect("observe endpoints");
        let (client, _launcher) = launch_and_subscribe_channel(&mut agent, t0);

        heartbeat_rx.recv().expect("heartbeat queued");
        let t_heartbeat = t0 + Duration::from_secs(29);
        assert!(
            drain_source_events(&mut agent, &mut authority, &mut clock, t_heartbeat)
                .expect("heartbeat drain")
        );
        assert!(!clock.is_lost(t_heartbeat));
        let t_still_alive = t0 + Duration::from_secs(58);
        assert!(!clock.is_lost(t_still_alive));
        assert!(
            drain_source_events(&mut agent, &mut authority, &mut clock, t_still_alive)
                .expect("quiet drain")
        );
        let t_lost = t0 + Duration::from_secs(60);
        assert!(
            !drain_source_events(&mut agent, &mut authority, &mut clock, t_lost)
                .expect("liveness loss")
        );
        agent.poll_startup(t_lost);
        let (raw, startup) = next_startup_event(&client, 2);
        assert_invalidated_record(&raw, &startup);

        let t_recover = t_lost + Duration::from_secs(1);
        let subscribed =
            read_and_subscribe_sources(&mut agent, &mut authority, &mut clock, t_recover)
                .expect("recovery full read");
        assert!(subscribed);
        assert_eq!(clock.last_activity, t_recover);
        agent.poll_startup(t_recover);
        let (_, startup) = next_startup_event(&client, 3);
        assert_recovered_record(&startup);
        server.join().expect("source server");
    }

    #[test]
    fn subscribe_resync_required_invalidates_and_recovers_from_full_read_and_new_cursor() {
        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, _) = server_read(&server_socket);
            assert_eq!(op, "read_input_sources");
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "cursor": id(0x91),
                    "sequence": "1",
                    "record": initial_record(),
                }),
            );
            let (call_id, op, args) = server_read(&server_socket);
            assert_eq!(op, "subscribe_input_sources");
            assert_eq!(args["cursor"], json!(id(0x91)));
            server_socket
                .send(&encode_reply_error(&call_id, Reason::ResyncRequired))
                .expect("resync error");
            let (call_id, op, _) = server_read(&server_socket);
            assert_eq!(op, "read_input_sources");
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "cursor": id(0x92),
                    "sequence": "2",
                    "record": recovered_record(),
                }),
            );
            let (call_id, op, args) = server_read(&server_socket);
            assert_eq!(op, "subscribe_input_sources");
            assert_eq!(args["cursor"], json!(id(0x92)));
            server_socket
                .send(&encode_reply_error(&call_id, Reason::ResyncRequired))
                .expect("second resync error");
            let (call_id, op, _) = server_read(&server_socket);
            assert_eq!(op, "read_input_sources");
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "cursor": id(0x93),
                    "sequence": "3",
                    "record": recovered_record(),
                }),
            );
            let (call_id, op, args) = server_read(&server_socket);
            assert_eq!(op, "subscribe_input_sources");
            assert_eq!(args["cursor"], json!(id(0x93)));
            server_reply(&server_socket, &call_id, json!({}));
        });
        let uid = unsafe { libc::getuid() };
        let mut authority =
            AuthorityWire::from_socket(client_socket, Some(uid)).expect("authority");
        let mut agent = test_agent();
        let t0 = Instant::now();
        let update = agent.apply_input_sources_read(InputSourcesSnapshot {
            cursor: id(0x91),
            sequence: Counter(1),
            record: initial_record(),
        });
        assert!(!update.resync_required);
        agent
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .expect("observe endpoints");
        let (client, _launcher) = launch_and_subscribe_channel(&mut agent, t0);
        let mut clock = SourceClock::new(t0);
        let subscribed = read_and_subscribe_sources(&mut agent, &mut authority, &mut clock, t0)
            .expect("cursor rejection must be recoverable");
        assert!(!subscribed);
        agent.poll_startup(t0);
        let (raw, startup) = next_startup_event(&client, 2);
        assert_invalidated_record(&raw, &startup);
        assert!(client.recv().expect("no unconfirmed binding").is_none());

        let t1 = t0 + Duration::from_secs(1);
        let subscribed = read_and_subscribe_sources(&mut agent, &mut authority, &mut clock, t1)
            .expect("changed full read with rejected cursor");
        assert!(!subscribed);
        agent.poll_startup(t1);
        assert!(client
            .recv()
            .expect("rejected binding must not be pushed")
            .is_none());

        let t2 = t0 + Duration::from_secs(2);
        let subscribed = read_and_subscribe_sources(&mut agent, &mut authority, &mut clock, t2)
            .expect("protected full read and confirmed resubscribe");
        assert!(subscribed);
        assert_eq!(clock.last_activity, t2);
        agent.poll_startup(t2);
        let (_, startup) = next_startup_event(&client, 3);
        assert_recovered_record(&startup);
        server.join().expect("source server");
    }

    #[test]
    fn source_disconnect_invalidates_shell_record_and_recovers_without_shell_loss() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("authority.sock");
        let listener = seqpacket_listener(&path);
        let (disconnect_tx, disconnect_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let first = accept_seqpacket(&listener);
            negotiate_server(&first);
            let (call_id, op, _) = server_read(&first);
            assert_eq!(op, "read_input_sources");
            server_reply(
                &first,
                &call_id,
                json!({
                    "cursor": id(0x91),
                    "sequence": "1",
                    "record": initial_record(),
                }),
            );
            let (call_id, op, args) = server_read(&first);
            assert_eq!(op, "subscribe_input_sources");
            assert_eq!(args["cursor"], json!(id(0x91)));
            server_reply(&first, &call_id, json!({}));
            drop(first);
            disconnect_tx.send(()).expect("signal source disconnect");

            let second = accept_seqpacket(&listener);
            negotiate_server(&second);
            let (call_id, op, _) = server_read(&second);
            assert_eq!(op, "read_input_sources");
            server_reply(
                &second,
                &call_id,
                json!({
                    "cursor": id(0x92),
                    "sequence": "2",
                    "record": recovered_record(),
                }),
            );
            let (call_id, op, args) = server_read(&second);
            assert_eq!(op, "subscribe_input_sources");
            assert_eq!(args["cursor"], json!(id(0x92)));
            server_reply(&second, &call_id, json!({}));
            drop(second);
        });

        let mut agent = test_agent();
        let uid = unsafe { libc::getuid() };
        let t0 = Instant::now();
        let mut state = SourceState::new(t0);
        let mut authority: Option<AuthorityWire> = None;
        poll_sources(&mut agent, &mut authority, &mut state, &path, uid, t0)
            .expect("initial source connection");
        assert!(state.subscribed);
        assert!(authority.is_some());
        agent
            .observe_endpoints(
                true,
                &id(0x14),
                Ok(endpoint_response(1)),
                SeatGate::authorized(),
            )
            .expect("observe endpoints");
        let (client, _launcher) = launch_and_subscribe_channel(&mut agent, t0);
        let shell_generation = agent.shell_generation().cloned();
        assert_eq!(shell_generation, Some(Id::from_u64(0x2001)));
        assert_eq!(agent.rebuilds_used(), 0);

        disconnect_rx.recv().expect("source disconnected");
        let t1 = t0 + Duration::from_secs(1);
        poll_sources(&mut agent, &mut authority, &mut state, &path, uid, t1)
            .expect("disconnect must be handled as source loss");
        assert!(!state.subscribed);
        assert!(authority.is_none());
        assert_eq!(agent.shell_generation().cloned(), shell_generation);
        assert_eq!(agent.rebuilds_used(), 0);
        assert!(!agent.is_trusted_recovery());
        let poll = agent.poll_startup(t1);
        assert_eq!(poll.close_reason, None);
        assert!(poll.recovery.is_none());
        let (raw, startup) = next_startup_event(&client, 2);
        assert_invalidated_record(&raw, &startup);

        let t2 = t1 + Duration::from_secs(1);
        poll_sources(&mut agent, &mut authority, &mut state, &path, uid, t2)
            .expect("source reconnect through protected authority entry");
        assert!(state.subscribed);
        assert!(authority.is_some());
        assert_eq!(agent.shell_generation().cloned(), shell_generation);
        assert_eq!(agent.rebuilds_used(), 0);
        assert!(!agent.is_trusted_recovery());
        let poll = agent.poll_startup(t2);
        assert!(poll.channel_fd.is_some());
        assert_eq!(poll.close_reason, None);
        assert!(poll.recovery.is_none());
        let (_, startup) = next_startup_event(&client, 3);
        assert_recovered_record(&startup);
        server.join().expect("source server");
    }

    #[test]
    fn runtime_without_frozen_control_readback_keeps_environment_closed() {
        let mut agent = test_agent();
        let update = agent.apply_input_sources_read(InputSourcesSnapshot {
            cursor: id(0x91),
            sequence: Counter(1),
            record: initial_record(),
        });
        assert!(!update.resync_required);
        assert!(agent.environment().is_none());
        let mut launcher = TestLauncher {
            shell_generation: Id::from_u64(0x2001),
            socket: None,
            calls: 0,
        };
        let mut peers = TestPeers {
            shell_generation: Id::from_u64(0x2001),
        };
        assert!(matches!(
            agent.launch_shell(
                &mut launcher,
                &mut peers,
                Box::new(SequenceIds::default()),
                Instant::now()
            ),
            Err(AgentError::NotReady(_))
        ));
        assert_eq!(launcher.calls, 0);
    }

    fn control_config(socket: PathBuf) -> RuntimeConfig {
        RuntimeConfig {
            login: login_ref(0x11, 0x12),
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            seat: Ref::new(RefKind::Seat, id(0x41), id(0x42)),
            session_generation: id(0x13),
            uid: unsafe { libc::getuid() },
            control_socket: socket,
            authority_socket: PathBuf::from("/tmp/authority.sock"),
            launcher_socket: PathBuf::from("/tmp/launcher.sock"),
            rebuild_dir: None,
            control_uid: unsafe { libc::getuid() },
            authority_uid: 0,
            launcher_uid: 0,
            credential_fd: None,
        }
    }

    fn seat_gate_json(
        revision: u64,
        state: &str,
        presentation_valid: bool,
        input_route_valid: bool,
    ) -> Value {
        json!({
            "seat_id": Ref::new(RefKind::Seat, id(0x41), id(0x42)),
            "generation": id(0x42),
            "authority_generation": id(0x16),
            "revision": revision,
            "state": state,
            "presentation_valid": presentation_valid,
            "input_route_valid": input_route_valid,
        })
    }

    #[test]
    fn control_readback_publishes_environment_with_current_seat_gate() {
        let directory = tempfile::tempdir().expect("tempdir");
        let socket = directory.path().join("control.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let negotiate = read_control_frame(&mut stream);
            assert_eq!(negotiate["op"], "negotiate");
            write_control_frame(
                &mut stream,
                json!({
                    "major": 1,
                    "minor": 0,
                    "authority_generation": id(0x16),
                }),
            );
            let endpoints = read_control_frame(&mut stream);
            assert_eq!(endpoints["op"], "get_endpoints");
            assert!(endpoints.get("meta").is_none());
            write_control_frame(
                &mut stream,
                serde_json::to_value(endpoint_response(1)).unwrap(),
            );
            let gate = read_control_frame(&mut stream);
            assert_eq!(gate["op"], "get_session_seat_gate");
            assert!(gate.get("meta").is_none());
            assert_eq!(gate["login"], json!(login_ref(0x11, 0x12)));
            assert_eq!(
                gate["domain"],
                json!(Ref::new(RefKind::Domain, id(0x31), id(0x32)))
            );
            assert_eq!(
                gate["seat_id"],
                json!(Ref::new(RefKind::Seat, id(0x41), id(0x42)))
            );
            assert_eq!(gate["generation"], json!(id(0x42)));
            write_control_frame(&mut stream, seat_gate_json(1, "desktop", true, true));
        });
        let config = control_config(socket);
        let mut agent = test_agent();
        let update = agent.apply_input_sources_read(InputSourcesSnapshot {
            cursor: id(0x91),
            sequence: Counter(1),
            record: initial_record(),
        });
        assert!(!update.resync_required);
        let mut state = ControlState::new();
        poll_control(&mut agent, &mut state, &config, &id(0x14)).expect("control readback");
        assert!(state.client.is_some());
        let environment = agent.environment().expect("environment");
        assert_eq!(environment.wayland_display(), Some("wayland-0"));
        server.join().expect("control server");
    }

    #[test]
    fn seat_gate_loss_closes_environment_until_fresh_readback() {
        let directory = tempfile::tempdir().expect("tempdir");
        let socket = directory.path().join("control.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            assert_eq!(read_control_frame(&mut stream)["op"], "negotiate");
            write_control_frame(
                &mut stream,
                json!({
                    "major": 1,
                    "minor": 0,
                    "authority_generation": id(0x16),
                }),
            );
            for (endpoint_revision, gate) in [
                (1, seat_gate_json(1, "desktop", true, true)),
                (2, seat_gate_json(2, "paused", false, false)),
                (2, seat_gate_json(3, "desktop", true, true)),
            ] {
                let endpoints = read_control_frame(&mut stream);
                assert_eq!(endpoints["op"], "get_endpoints");
                write_control_frame(
                    &mut stream,
                    serde_json::to_value(endpoint_response(endpoint_revision)).unwrap(),
                );
                let gate_frame = read_control_frame(&mut stream);
                assert_eq!(gate_frame["op"], "get_session_seat_gate");
                write_control_frame(&mut stream, gate);
            }
        });
        let config = control_config(socket);
        let mut agent = test_agent();
        let update = agent.apply_input_sources_read(InputSourcesSnapshot {
            cursor: id(0x91),
            sequence: Counter(1),
            record: initial_record(),
        });
        assert!(!update.resync_required);
        let mut state = ControlState::new();
        poll_control(&mut agent, &mut state, &config, &id(0x14)).expect("initial readback");
        assert!(agent.environment().is_some());
        assert!(state.client.is_some());

        poll_control(&mut agent, &mut state, &config, &id(0x14)).expect("paused seat gate");
        assert!(agent.environment().is_none());
        assert!(state.client.is_some());

        poll_control(&mut agent, &mut state, &config, &id(0x14)).expect("recovered seat gate");
        assert!(agent.environment().is_some());
        server.join().expect("control server");
    }

    #[test]
    fn missing_seat_binding_and_control_failures_keep_environment_closed() {
        let directory = tempfile::tempdir().expect("tempdir");
        let socket = directory.path().join("control.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            assert_eq!(read_control_frame(&mut stream)["op"], "negotiate");
            write_control_frame(
                &mut stream,
                json!({
                    "major": 1,
                    "minor": 0,
                    "authority_generation": id(0x16),
                }),
            );
            let endpoints = read_control_frame(&mut stream);
            assert_eq!(endpoints["op"], "get_endpoints");
            write_control_frame(
                &mut stream,
                serde_json::to_value(endpoint_response(1)).unwrap(),
            );
            let gate = read_control_frame(&mut stream);
            assert_eq!(gate["op"], "get_session_seat_gate");
            write_control_frame(&mut stream, json!({"error": "not_available"}));
        });
        let config = control_config(socket);
        let mut agent = test_agent();
        let mut state = ControlState::new();
        poll_control(&mut agent, &mut state, &config, &id(0x14)).expect("no seat binding");
        assert!(state.client.is_none());
        assert!(agent.environment().is_none());

        agent.apply_input_sources_read(InputSourcesSnapshot {
            cursor: id(0x91),
            sequence: Counter(1),
            record: initial_record(),
        });
        poll_control(&mut agent, &mut state, &config, &id(0x14)).expect("gate rejection");
        assert!(agent.environment().is_none());
        assert!(state.client.is_none());
        server.join().expect("control server");
    }
}
