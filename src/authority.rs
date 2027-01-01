use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::ids::Id;
use crate::input_sources::InputSourcesSnapshot;
use crate::protocol::{
    encode_call, parse_packet, pidfd_is_alive, pidfd_pid, verify_stable_credentials, wait_readable,
    Packet, PeerCred, ProtocolError, SeqPacket,
};
use crate::schema::{
    Counter, InputSourcesRecord, Reason, Ref, RefKind, SCHEMA_MAJOR, SCHEMA_MINOR, SCHEMA_NAME,
};
use crate::startup::ShellIdentity;

const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const WAIT_SLICE_MS: i32 = 50;

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthorityError {
    #[error("authority is unavailable: {0}")]
    Unavailable(String),
    #[error("authority protocol error: {0}")]
    Protocol(String),
    #[error("authority rejected the request: {0:?}")]
    Rejected(Reason),
    #[error("authority peer could not be authenticated")]
    Unauthenticated,
}

impl From<ProtocolError> for AuthorityError {
    fn from(error: ProtocolError) -> Self {
        match error {
            ProtocolError::Unauthenticated => Self::Unauthenticated,
            ProtocolError::Io(message) => Self::Unavailable(message),
            other => Self::Protocol(other.to_string()),
        }
    }
}

impl From<io::Error> for AuthorityError {
    fn from(error: io::Error) -> Self {
        Self::Unavailable(error.to_string())
    }
}

fn reply_reason(reason: Reason) -> AuthorityError {
    AuthorityError::Rejected(reason)
}

fn object_with_keys<'a>(
    value: &'a Value,
    keys: &[&str],
    context: &str,
) -> Result<&'a Map<String, Value>, AuthorityError> {
    let object = value
        .as_object()
        .ok_or_else(|| AuthorityError::Protocol(format!("{context} must be an object")))?;
    if object.len() != keys.len() || !object.keys().all(|key| keys.contains(&key.as_str())) {
        return Err(AuthorityError::Protocol(format!(
            "{context} carries unexpected fields"
        )));
    }
    Ok(object)
}

fn parse_field<T: serde::de::DeserializeOwned>(
    object: &Map<String, Value>,
    field: &str,
    context: &str,
) -> Result<T, AuthorityError> {
    let value = object
        .get(field)
        .ok_or_else(|| AuthorityError::Protocol(format!("{context} lacks {field}")))?;
    serde_json::from_value(value.clone())
        .map_err(|_| AuthorityError::Protocol(format!("{context} has invalid {field}")))
}

fn call_id(counter: u64) -> Id {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&counter.to_be_bytes());
    Id::from_bytes(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireEvent {
    Event {
        topic: String,
        sequence: Counter,
        record: Value,
    },
    Resync {
        topic: String,
    },
    Heartbeat,
}

struct WireConnection {
    socket: SeqPacket,
    stable_peer: PeerCred,
    expected_uid: Option<u32>,
    next_call: u64,
    pending: VecDeque<WireEvent>,
}

impl WireConnection {
    fn new(socket: SeqPacket, expected_uid: Option<u32>) -> Result<Self, AuthorityError> {
        let stable_peer = socket.peer_cred().map_err(AuthorityError::from)?;
        if let Some(uid) = expected_uid {
            if stable_peer.uid != uid {
                return Err(AuthorityError::Unauthenticated);
            }
        }
        socket.set_nonblocking().map_err(AuthorityError::from)?;
        socket.enable_passcred().map_err(AuthorityError::from)?;
        let mut connection = Self {
            socket,
            stable_peer,
            expected_uid,
            next_call: 0,
            pending: VecDeque::new(),
        };
        connection.negotiate()?;
        Ok(connection)
    }

    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    fn negotiate(&mut self) -> Result<(), AuthorityError> {
        let (result, fds) = self.call(
            "negotiate",
            json!({
                "schema": SCHEMA_NAME,
                "major": SCHEMA_MAJOR,
                "minor": SCHEMA_MINOR,
            }),
            &[],
            0,
        )?;
        if !fds.is_empty() {
            return Err(AuthorityError::Protocol(
                "negotiate reply must not carry descriptors".into(),
            ));
        }
        let object = object_with_keys(&result, &["schema", "major", "minor"], "negotiate reply")?;
        let schema: String = parse_field(object, "schema", "negotiate reply")?;
        let major: u32 = parse_field(object, "major", "negotiate reply")?;
        let minor: u32 = parse_field(object, "minor", "negotiate reply")?;
        if schema != SCHEMA_NAME || major != SCHEMA_MAJOR || minor != SCHEMA_MINOR {
            return Err(AuthorityError::Rejected(Reason::ProtocolMismatch));
        }
        Ok(())
    }

    fn call(
        &mut self,
        op: &str,
        args: Value,
        fds: &[RawFd],
        expected_reply_fds: usize,
    ) -> Result<(Value, Vec<OwnedFd>), AuthorityError> {
        self.next_call = self.next_call.saturating_add(1);
        let id = call_id(self.next_call);
        let bytes = encode_call(&id, op, args);
        if fds.is_empty() {
            self.socket.send(&bytes)?;
        } else {
            self.socket.send_with_fds(&bytes, fds)?;
        }
        let deadline = Instant::now() + CALL_TIMEOUT;
        loop {
            if Instant::now() >= deadline {
                return Err(AuthorityError::Unavailable(format!("{op} reply timed out")));
            }
            let Some(received) = self.next_raw(WAIT_SLICE_MS)? else {
                continue;
            };
            match parse_packet(&decode_packet_value(&received.bytes)?)? {
                Packet::Reply {
                    id: reply_id,
                    result,
                } if reply_id == id => {
                    return match result {
                        Ok(value) => {
                            if received.fds.len() != expected_reply_fds {
                                return Err(AuthorityError::Protocol(format!(
                                    "{op} reply carried {} descriptors, expected {expected_reply_fds}",
                                    received.fds.len()
                                )));
                            }
                            Ok((value, received.fds))
                        }
                        Err(reason) => {
                            if !received.fds.is_empty() {
                                return Err(AuthorityError::Protocol(format!(
                                    "{op} error reply carried descriptors"
                                )));
                            }
                            Err(reply_reason(reason))
                        }
                    };
                }
                Packet::Reply { .. } => {
                    return Err(AuthorityError::Protocol(
                        "reply id does not match the active call".into(),
                    ));
                }
                Packet::Event {
                    topic,
                    sequence,
                    record,
                } => {
                    if !received.fds.is_empty() {
                        return Err(AuthorityError::Protocol(
                            "event packet carried descriptors".into(),
                        ));
                    }
                    self.pending.push_back(WireEvent::Event {
                        topic,
                        sequence,
                        record,
                    });
                }
                Packet::Resync { topic } => {
                    if !received.fds.is_empty() {
                        return Err(AuthorityError::Protocol(
                            "resync packet carried descriptors".into(),
                        ));
                    }
                    self.pending.push_back(WireEvent::Resync { topic });
                }
                Packet::Heartbeat => {
                    if !received.fds.is_empty() {
                        return Err(AuthorityError::Protocol(
                            "heartbeat packet carried descriptors".into(),
                        ));
                    }
                }
                Packet::Call { .. } => {
                    return Err(AuthorityError::Protocol(
                        "authority sent a call on the client channel".into(),
                    ));
                }
            }
        }
    }

    fn next_raw(
        &mut self,
        wait_ms: i32,
    ) -> Result<Option<crate::protocol::Received>, AuthorityError> {
        if !wait_readable(self.socket.as_raw_fd(), wait_ms)? {
            return Ok(None);
        }
        let received = match self.socket.recv() {
            Ok(Some(received)) => received,
            Ok(None) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(AuthorityError::from(error)),
        };
        verify_stable_credentials(self.stable_peer, received.creds, self.expected_uid)
            .map_err(AuthorityError::from)?;
        Ok(Some(received))
    }

    fn try_next_event(&mut self) -> Result<Option<WireEvent>, AuthorityError> {
        if let Some(event) = self.pending.pop_front() {
            return Ok(Some(event));
        }
        let received = match self.socket.recv() {
            Ok(Some(received)) => received,
            Ok(None) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(AuthorityError::from(error)),
        };
        verify_stable_credentials(self.stable_peer, received.creds, self.expected_uid)
            .map_err(AuthorityError::from)?;
        if !received.fds.is_empty() {
            return Err(AuthorityError::Protocol(
                "event packet carried descriptors".into(),
            ));
        }
        match parse_packet(&decode_strict_value(&received.bytes)?)? {
            Packet::Event {
                topic,
                sequence,
                record,
            } => Ok(Some(WireEvent::Event {
                topic,
                sequence,
                record,
            })),
            Packet::Resync { topic } => Ok(Some(WireEvent::Resync { topic })),
            Packet::Heartbeat => Ok(Some(WireEvent::Heartbeat)),
            Packet::Reply { .. } => Err(AuthorityError::Protocol(
                "authority sent an unmatched reply".into(),
            )),
            Packet::Call { .. } => Err(AuthorityError::Protocol(
                "authority sent a call on the client channel".into(),
            )),
        }
    }
}

fn decode_packet_value(bytes: &[u8]) -> Result<Value, AuthorityError> {
    decode_strict_value(bytes)
}

fn decode_strict_value(bytes: &[u8]) -> Result<Value, AuthorityError> {
    crate::protocol::decode_strict(bytes).map_err(AuthorityError::from)
}

#[derive(Debug)]
pub struct StartupPeers {
    pub login: Ref,
    pub launch_id: Id,
    pub session_generation: Id,
    pub shell_generation: Id,
    pub session_pidfd: OwnedFd,
    pub shell_pidfd: OwnedFd,
    pub session_pid: u32,
    pub shell_pid: u32,
}

impl StartupPeers {
    pub fn validate_binding(
        &self,
        login: &Ref,
        session_generation: &Id,
        launch_id: &Id,
        shell_generation: &Id,
    ) -> Result<(), AuthorityError> {
        if &self.login != login
            || &self.session_generation != session_generation
            || &self.launch_id != launch_id
            || &self.shell_generation != shell_generation
        {
            return Err(AuthorityError::Protocol(
                "startup peers do not match the verified launch".into(),
            ));
        }
        Ok(())
    }

    pub fn into_shell_identity(self, expected_uid: u32) -> io::Result<ShellIdentity> {
        ShellIdentity::from_pidfd(self.shell_pidfd, expected_uid)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchShellReply {
    pub launch_id: Id,
    pub shell_generation: Id,
}

pub trait AuthorityApi {
    fn read_startup_peers(&mut self) -> Result<StartupPeers, AuthorityError>;
    fn read_input_sources(&mut self) -> Result<InputSourcesSnapshot, AuthorityError>;
    fn subscribe_input_sources(&mut self, cursor: &Id) -> Result<(), AuthorityError>;
}

pub trait LauncherApi {
    fn launch_shell(
        &mut self,
        login: &Ref,
        session_generation: &Id,
        launch_id: &Id,
        shell_socket: OwnedFd,
    ) -> Result<LaunchShellReply, AuthorityError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceEvent {
    Snapshot {
        sequence: Counter,
        record: InputSourcesRecord,
    },
    Resync,
    Heartbeat,
}

pub struct AuthorityWire {
    wire: WireConnection,
}

impl AuthorityWire {
    pub fn connect(path: &Path, expected_uid: Option<u32>) -> Result<Self, AuthorityError> {
        let socket = SeqPacket::connect(path)?;
        Self::from_socket(socket, expected_uid)
    }

    pub fn from_socket(
        socket: SeqPacket,
        expected_uid: Option<u32>,
    ) -> Result<Self, AuthorityError> {
        Ok(Self {
            wire: WireConnection::new(socket, expected_uid)?,
        })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.wire.as_raw_fd()
    }

    pub fn try_next_source_event(&mut self) -> Result<Option<SourceEvent>, AuthorityError> {
        let Some(event) = self.wire.try_next_event()? else {
            return Ok(None);
        };
        match event {
            WireEvent::Event {
                topic,
                sequence,
                record,
            } => {
                if topic != "input_sources" {
                    return Err(AuthorityError::Protocol(format!(
                        "unexpected source topic {topic}"
                    )));
                }
                let record: InputSourcesRecord =
                    serde_json::from_value(record).map_err(|error| {
                        AuthorityError::Protocol(format!("invalid input sources record: {error}"))
                    })?;
                record.validate().map_err(|error| {
                    AuthorityError::Protocol(format!("invalid input sources record: {error}"))
                })?;
                Ok(Some(SourceEvent::Snapshot { sequence, record }))
            }
            WireEvent::Resync { topic } => {
                if topic != "input_sources" {
                    return Err(AuthorityError::Protocol(format!(
                        "unexpected resync topic {topic}"
                    )));
                }
                Ok(Some(SourceEvent::Resync))
            }
            WireEvent::Heartbeat => Ok(Some(SourceEvent::Heartbeat)),
        }
    }
}

impl AuthorityApi for AuthorityWire {
    fn read_startup_peers(&mut self) -> Result<StartupPeers, AuthorityError> {
        let (result, fds) = self.wire.call("read_startup_peers", json!({}), &[], 2)?;
        let object = object_with_keys(
            &result,
            &[
                "login",
                "launch_id",
                "session_generation",
                "shell_generation",
                "handle_kind",
            ],
            "read_startup_peers reply",
        )?;
        let login: Ref = parse_field(object, "login", "read_startup_peers reply")?;
        let launch_id: Id = parse_field(object, "launch_id", "read_startup_peers reply")?;
        let session_generation: Id =
            parse_field(object, "session_generation", "read_startup_peers reply")?;
        let shell_generation: Id =
            parse_field(object, "shell_generation", "read_startup_peers reply")?;
        let handle_kind: String = parse_field(object, "handle_kind", "read_startup_peers reply")?;
        if login.kind != RefKind::Login {
            return Err(AuthorityError::Protocol(
                "startup login must be kind login".into(),
            ));
        }
        if handle_kind != "startup_peers" {
            return Err(AuthorityError::Protocol(
                "read_startup_peers reply has the wrong handle kind".into(),
            ));
        }
        if fds.len() != 2 {
            return Err(AuthorityError::Protocol(
                "read_startup_peers requires Session and Shell pidfds".into(),
            ));
        }
        let mut fds = fds.into_iter();
        let session_pidfd = fds.next().expect("checked length");
        let shell_pidfd = fds.next().expect("checked length");
        let session_pid = pidfd_pid(session_pidfd.as_raw_fd())
            .map_err(|error| AuthorityError::Protocol(error.to_string()))?;
        let shell_pid = pidfd_pid(shell_pidfd.as_raw_fd())
            .map_err(|error| AuthorityError::Protocol(error.to_string()))?;
        if session_pid != std::process::id() {
            return Err(AuthorityError::Protocol(
                "Session pidfd does not match this process".into(),
            ));
        }
        if !pidfd_is_alive(session_pidfd.as_raw_fd()) || !pidfd_is_alive(shell_pidfd.as_raw_fd()) {
            return Err(AuthorityError::Protocol("startup peer is not alive".into()));
        }
        Ok(StartupPeers {
            login,
            launch_id,
            session_generation,
            shell_generation,
            session_pidfd,
            shell_pidfd,
            session_pid,
            shell_pid,
        })
    }

    fn read_input_sources(&mut self) -> Result<InputSourcesSnapshot, AuthorityError> {
        let (result, fds) = self.wire.call("read_input_sources", json!({}), &[], 0)?;
        if !fds.is_empty() {
            return Err(AuthorityError::Protocol(
                "read_input_sources reply carried descriptors".into(),
            ));
        }
        let object = object_with_keys(
            &result,
            &["cursor", "sequence", "record"],
            "read_input_sources reply",
        )?;
        let cursor: Id = parse_field(object, "cursor", "read_input_sources reply")?;
        let sequence: Counter = parse_field(object, "sequence", "read_input_sources reply")?;
        let record: InputSourcesRecord = parse_field(object, "record", "read_input_sources reply")?;
        record.validate().map_err(|error| {
            AuthorityError::Protocol(format!("invalid input sources record: {error}"))
        })?;
        Ok(InputSourcesSnapshot {
            cursor,
            sequence,
            record,
        })
    }

    fn subscribe_input_sources(&mut self, cursor: &Id) -> Result<(), AuthorityError> {
        let (result, fds) =
            self.wire
                .call("subscribe_input_sources", json!({"cursor": cursor}), &[], 0)?;
        if !fds.is_empty() {
            return Err(AuthorityError::Protocol(
                "subscribe_input_sources reply carried descriptors".into(),
            ));
        }
        let object = object_with_keys(&result, &[], "subscribe_input_sources reply")?;
        if !object.is_empty() {
            return Err(AuthorityError::Protocol(
                "subscribe_input_sources reply must be empty".into(),
            ));
        }
        Ok(())
    }
}

pub struct LauncherWire {
    wire: WireConnection,
}

impl LauncherWire {
    pub fn connect(path: &Path, expected_uid: Option<u32>) -> Result<Self, AuthorityError> {
        let socket = SeqPacket::connect(path)?;
        Self::from_socket(socket, expected_uid)
    }

    pub fn from_socket(
        socket: SeqPacket,
        expected_uid: Option<u32>,
    ) -> Result<Self, AuthorityError> {
        Ok(Self {
            wire: WireConnection::new(socket, expected_uid)?,
        })
    }
}

impl LauncherApi for LauncherWire {
    fn launch_shell(
        &mut self,
        login: &Ref,
        session_generation: &Id,
        launch_id: &Id,
        shell_socket: OwnedFd,
    ) -> Result<LaunchShellReply, AuthorityError> {
        if login.kind != RefKind::Login {
            return Err(AuthorityError::Protocol(
                "launch_shell login must be kind login".into(),
            ));
        }
        let args = json!({
            "login": login,
            "session_generation": session_generation,
            "launch_id": launch_id,
            "handle_kind": "shell_bootstrap",
        });
        let (result, fds) = self
            .wire
            .call("launch_shell", args, &[shell_socket.as_raw_fd()], 0)?;
        if !fds.is_empty() {
            return Err(AuthorityError::Protocol(
                "launch_shell reply carried descriptors".into(),
            ));
        }
        let object = object_with_keys(
            &result,
            &["launch_id", "shell_generation"],
            "launch_shell reply",
        )?;
        let echoed_launch: Id = parse_field(object, "launch_id", "launch_shell reply")?;
        let shell_generation: Id = parse_field(object, "shell_generation", "launch_shell reply")?;
        if &echoed_launch != launch_id {
            return Err(AuthorityError::Protocol(
                "launch_shell reply does not echo launch_id".into(),
            ));
        }
        Ok(LaunchShellReply {
            launch_id: echoed_launch,
            shell_generation,
        })
    }
}

pub fn read_input_sources_record(value: &Value) -> Result<InputSourcesRecord, AuthorityError> {
    let record: InputSourcesRecord = serde_json::from_value(value.clone())
        .map_err(|error| AuthorityError::Protocol(error.to_string()))?;
    record
        .validate()
        .map_err(|error| AuthorityError::Protocol(error.to_string()))?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        args_are_empty, args_only_object_with_keys, encode_event, encode_heartbeat,
        encode_reply_error, encode_reply_result, encode_resync,
    };
    use crate::schema::test_support::{id, login_ref, seat_with_host};
    use std::os::fd::FromRawFd;
    use std::thread;

    fn server_read(server: &SeqPacket) -> (Id, String, Value, Vec<OwnedFd>) {
        loop {
            let Some(received) = server.recv().expect("server recv") else {
                thread::yield_now();
                continue;
            };
            let Packet::Call { id, op, args } =
                parse_packet(&decode_strict_value(&received.bytes).unwrap()).unwrap()
            else {
                panic!("expected call");
            };
            return (id, op, args, received.fds);
        }
    }

    fn server_reply(server: &SeqPacket, id: &Id, result: Value, fds: &[RawFd]) {
        let bytes = encode_reply_result(id, result);
        if fds.is_empty() {
            server.send(&bytes).expect("send reply");
        } else {
            server
                .send_with_fds(&bytes, fds)
                .expect("send reply with fds");
        }
    }

    fn current_pidfd() -> OwnedFd {
        let pid = std::process::id() as libc::pid_t;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(raw >= 0);
        unsafe { OwnedFd::from_raw_fd(raw as RawFd) }
    }

    fn negotiate_server(server: &SeqPacket) {
        let (call_id, op, args, fds) = server_read(server);
        assert_eq!(op, "negotiate");
        assert_eq!(args["schema"], SCHEMA_NAME);
        assert_eq!(args["major"], 1);
        assert_eq!(args["minor"], 0);
        assert!(fds.is_empty());
        server_reply(
            server,
            &call_id,
            json!({"schema": SCHEMA_NAME, "major": 1, "minor": 0}),
            &[],
        );
    }

    fn source_record() -> InputSourcesRecord {
        let login = login_ref(0x11, 0x12);
        InputSourcesRecord {
            login: login.clone(),
            seats: vec![seat_with_host(login, id(0x15))],
        }
    }

    #[test]
    fn authority_wire_reads_peers_with_two_pidfds_and_streams_sources() {
        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let uid = unsafe { libc::getuid() };
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, args, fds) = server_read(&server_socket);
            assert_eq!(op, "read_startup_peers");
            assert!(args_are_empty(&args));
            assert!(fds.is_empty());
            let session = current_pidfd();
            let shell = current_pidfd();
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "login": login_ref(0x11, 0x12),
                    "launch_id": id(0x81),
                    "session_generation": id(0x13),
                    "shell_generation": id(0x14),
                    "handle_kind": "startup_peers",
                }),
                &[session.as_raw_fd(), shell.as_raw_fd()],
            );
            let (call_id, op, _, fds) = server_read(&server_socket);
            assert_eq!(op, "read_input_sources");
            assert!(fds.is_empty());
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "cursor": id(0x91),
                    "sequence": "5",
                    "record": source_record(),
                }),
                &[],
            );
            let (call_id, op, args, _) = server_read(&server_socket);
            assert_eq!(op, "subscribe_input_sources");
            assert!(args_only_object_with_keys(&args, &["cursor"]));
            server_reply(&server_socket, &call_id, json!({}), &[]);
            server_socket
                .send(&encode_event(
                    "input_sources",
                    Counter(6),
                    serde_json::to_value(source_record()).unwrap(),
                ))
                .unwrap();
            server_socket.send(&encode_resync("input_sources")).unwrap();
            server_socket.send(&encode_heartbeat()).unwrap();
        });

        let mut wire = AuthorityWire::from_socket(client_socket, Some(uid)).expect("authority");
        let peers = wire.read_startup_peers().expect("peers");
        assert_eq!(peers.login, login_ref(0x11, 0x12));
        assert_eq!(peers.shell_generation, id(0x14));
        assert_eq!(peers.session_pid, std::process::id());
        assert_eq!(peers.shell_pid, std::process::id());
        peers
            .validate_binding(&login_ref(0x11, 0x12), &id(0x13), &id(0x81), &id(0x14))
            .expect("binding");

        let snapshot = wire.read_input_sources().expect("sources");
        assert_eq!(snapshot.sequence, Counter(5));
        assert_eq!(snapshot.record, source_record());
        wire.subscribe_input_sources(&id(0x91)).expect("subscribe");

        let mut events = Vec::new();
        while events.len() < 3 {
            if let Some(event) = wire.try_next_source_event().expect("event") {
                events.push(event);
            } else {
                assert!(wait_readable(wire.as_raw_fd(), 100).unwrap());
            }
        }
        assert!(matches!(
            events[0],
            SourceEvent::Snapshot {
                sequence: Counter(6),
                ..
            }
        ));
        assert_eq!(events[1], SourceEvent::Resync);
        assert_eq!(events[2], SourceEvent::Heartbeat);
        server.join().expect("server");
    }

    #[test]
    fn authority_wire_rejects_bad_fd_counts_handle_kinds_and_uid() {
        let uid = unsafe { libc::getuid() };
        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, _, _) = server_read(&server_socket);
            assert_eq!(op, "read_startup_peers");
            let one = current_pidfd();
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "login": login_ref(0x11, 0x12),
                    "launch_id": id(0x81),
                    "session_generation": id(0x13),
                    "shell_generation": id(0x14),
                    "handle_kind": "startup_peers",
                }),
                &[one.as_raw_fd()],
            );
        });
        let mut wire = AuthorityWire::from_socket(client_socket, Some(uid)).expect("authority");
        assert!(matches!(
            wire.read_startup_peers(),
            Err(AuthorityError::Protocol(_))
        ));
        server.join().expect("server");

        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, _, _) = server_read(&server_socket);
            assert_eq!(op, "read_startup_peers");
            let first = current_pidfd();
            let second = current_pidfd();
            server_reply(
                &server_socket,
                &call_id,
                json!({
                    "login": login_ref(0x11, 0x12),
                    "launch_id": id(0x81),
                    "session_generation": id(0x13),
                    "shell_generation": id(0x14),
                    "handle_kind": "process",
                }),
                &[first.as_raw_fd(), second.as_raw_fd()],
            );
        });
        let mut wire = AuthorityWire::from_socket(client_socket, Some(uid)).expect("authority");
        assert!(matches!(
            wire.read_startup_peers(),
            Err(AuthorityError::Protocol(_))
        ));
        server.join().expect("server");

        let (_server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        assert!(matches!(
            AuthorityWire::from_socket(client_socket, Some(uid.wrapping_add(1))),
            Err(AuthorityError::Unauthenticated)
        ));
    }

    #[test]
    fn authority_wire_maps_rejections_and_foreign_login_events() {
        let uid = unsafe { libc::getuid() };
        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, _, _) = server_read(&server_socket);
            assert_eq!(op, "read_startup_peers");
            server_socket
                .send(&encode_reply_error(&call_id, Reason::NotReady))
                .unwrap();
            let (call_id, op, _, _) = server_read(&server_socket);
            assert_eq!(op, "read_input_sources");
            let foreign = InputSourcesRecord {
                login: login_ref(0x21, 0x22),
                seats: vec![seat_with_host(login_ref(0x21, 0x22), id(0x15))],
            };
            server_reply(
                &server_socket,
                &call_id,
                json!({"cursor": id(0x91), "sequence": "1", "record": foreign}),
                &[],
            );
        });
        let mut wire = AuthorityWire::from_socket(client_socket, Some(uid)).expect("authority");
        assert_eq!(
            wire.read_startup_peers().unwrap_err(),
            AuthorityError::Rejected(Reason::NotReady)
        );
        let snapshot = wire.read_input_sources().expect("read");
        let mut tracker = crate::input_sources::SourceTracker::new(login_ref(0x11, 0x12), id(0x13));
        assert_eq!(
            tracker.apply_read(snapshot),
            Err(crate::input_sources::SourceError::ForeignLogin)
        );
        server.join().expect("server");
    }

    #[test]
    fn launcher_wire_sends_one_socket_and_checks_echoed_launch() {
        let uid = unsafe { libc::getuid() };
        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, args, fds) = server_read(&server_socket);
            assert_eq!(op, "launch_shell");
            assert_eq!(args["handle_kind"], "shell_bootstrap");
            assert_eq!(args["launch_id"], id(0x81).to_string());
            assert_eq!(fds.len(), 1);
            server_reply(
                &server_socket,
                &call_id,
                json!({"launch_id": id(0x81), "shell_generation": id(0x14)}),
                &[],
            );
        });
        let mut launcher = LauncherWire::from_socket(client_socket, Some(uid)).expect("launcher");
        let (passed, _peer) = SeqPacket::socketpair().expect("shell pair");
        let reply = launcher
            .launch_shell(
                &login_ref(0x11, 0x12),
                &id(0x13),
                &id(0x81),
                passed.into_owned(),
            )
            .expect("launch_shell");
        assert_eq!(
            reply,
            LaunchShellReply {
                launch_id: id(0x81),
                shell_generation: id(0x14),
            }
        );
        server.join().expect("server");
    }

    #[test]
    fn launcher_wire_maps_rejections_and_mismatched_replies() {
        let uid = unsafe { libc::getuid() };
        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, _, _) = server_read(&server_socket);
            assert_eq!(op, "launch_shell");
            server_socket
                .send(&encode_reply_error(&call_id, Reason::NotReady))
                .unwrap();
        });
        let mut launcher = LauncherWire::from_socket(client_socket, Some(uid)).expect("launcher");
        let outcome = launcher.launch_shell(
            &login_ref(0x11, 0x12),
            &id(0x13),
            &id(0x81),
            current_pidfd(),
        );
        assert_eq!(outcome, Err(AuthorityError::Rejected(Reason::NotReady)));
        server.join().expect("server");

        let (server_socket, client_socket) = SeqPacket::socketpair().expect("pair");
        let server = thread::spawn(move || {
            negotiate_server(&server_socket);
            let (call_id, op, _, _) = server_read(&server_socket);
            assert_eq!(op, "launch_shell");
            server_reply(
                &server_socket,
                &call_id,
                json!({"launch_id": id(0x82), "shell_generation": id(0x14)}),
                &[],
            );
        });
        let mut launcher = LauncherWire::from_socket(client_socket, Some(uid)).expect("launcher");
        let (passed, _peer) = SeqPacket::socketpair().expect("shell pair");
        assert!(matches!(
            launcher.launch_shell(
                &login_ref(0x11, 0x12),
                &id(0x13),
                &id(0x81),
                passed.into_owned()
            ),
            Err(AuthorityError::Protocol(_))
        ));
        server.join().expect("server");
    }
}
