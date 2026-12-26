use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::ids::{Id, IdGenerator};
use crate::protocol::{
    args_are_empty, args_only_object_with_keys, decode_strict, encode_event, encode_heartbeat,
    encode_reply_error, encode_reply_result, encode_resync, parse_packet, pidfd_is_alive,
    pidfd_pid, Packet, ProtocolError, SeqPacket,
};
use crate::schema::{
    Counter, Reason, Startup, MAX_PACKET, SCHEMA_MAJOR, SCHEMA_MINOR, SCHEMA_NAME,
};

pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
pub const DEFAULT_HISTORY_LIMIT: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Unchanged,
    Published(u64),
}

pub struct StartupStore {
    next_sequence: u64,
    current: Option<(u64, Startup)>,
    history: VecDeque<(u64, Startup)>,
    limit: usize,
}

impl Default for StartupStore {
    fn default() -> Self {
        Self::new()
    }
}

impl StartupStore {
    pub fn new() -> Self {
        Self::new_with_limit(DEFAULT_HISTORY_LIMIT)
    }

    pub fn new_with_limit(limit: usize) -> Self {
        Self {
            next_sequence: 1,
            current: None,
            history: VecDeque::new(),
            limit: limit.max(1),
        }
    }

    pub fn publish(&mut self, startup: Startup) -> Result<PublishOutcome, ProtocolError> {
        startup
            .validate()
            .map_err(|error| ProtocolError::Malformed(format!("invalid startup: {error}")))?;
        if self
            .current
            .as_ref()
            .is_some_and(|(_, current)| current == &startup)
        {
            return Ok(PublishOutcome::Unchanged);
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.history.push_back((sequence, startup.clone()));
        while self.history.len() > self.limit {
            self.history.pop_front();
        }
        self.current = Some((sequence, startup));
        Ok(PublishOutcome::Published(sequence))
    }

    pub fn current(&self) -> Option<(u64, &Startup)> {
        self.current
            .as_ref()
            .map(|(sequence, startup)| (*sequence, startup))
    }

    pub fn sequence(&self) -> Option<u64> {
        self.current.as_ref().map(|(sequence, _)| *sequence)
    }

    /// Returns the continuous range after `sequence`, or `None` when the
    /// caller's cursor can no longer be replayed from retained history.
    pub fn events_after(&self, sequence: u64) -> Option<Vec<(u64, Startup)>> {
        let (current_sequence, _) = self.current.as_ref()?;
        if *current_sequence < sequence {
            return None;
        }
        if *current_sequence == sequence {
            return Some(Vec::new());
        }
        let mut events = Vec::new();
        for (event_sequence, startup) in &self.history {
            if *event_sequence > sequence {
                events.push((*event_sequence, startup.clone()));
            }
        }
        if events.is_empty() || events[0].0 != sequence.saturating_add(1) {
            return None;
        }
        for pair in events.windows(2) {
            if pair[1].0 != pair[0].0.saturating_add(1) {
                return None;
            }
        }
        Some(events)
    }
}

pub struct ShellIdentity {
    pub pid: u32,
    pub uid: u32,
    pidfd: OwnedFd,
}

impl ShellIdentity {
    pub fn from_pidfd(pidfd: OwnedFd, expected_uid: u32) -> io::Result<Self> {
        let pid = pidfd_pid(pidfd.as_raw_fd())?;
        if !pidfd_is_alive(pidfd.as_raw_fd()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "shell pidfd is not alive",
            ));
        }
        Ok(Self {
            pid,
            uid: expected_uid,
            pidfd,
        })
    }

    pub fn is_alive(&self) -> bool {
        pidfd_is_alive(self.pidfd.as_raw_fd())
            && pidfd_pid(self.pidfd.as_raw_fd()).is_ok_and(|pid| pid == self.pid)
    }

    pub fn pidfd(&self) -> RawFd {
        self.pidfd.as_raw_fd()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelCloseReason {
    PeerCredentials,
    PeerExited,
    UnexpectedControl,
    MalformedPacket,
    UnexpectedPacket,
    NotNegotiated,
    ProtocolMismatch,
    PeerClosed,
    WriteFailed,
}

pub struct StartupChannelServer {
    socket: Option<SeqPacket>,
    shell: ShellIdentity,
    ids: Box<dyn IdGenerator>,
    negotiated: bool,
    cursor: Option<(Id, u64)>,
    subscribed: bool,
    last_sent: Option<u64>,
    last_heartbeat: Instant,
    closed: Option<ChannelCloseReason>,
}

impl StartupChannelServer {
    pub fn new(
        socket: SeqPacket,
        shell: ShellIdentity,
        ids: Box<dyn IdGenerator>,
        now: Instant,
    ) -> io::Result<Self> {
        socket.set_nonblocking()?;
        socket.enable_passcred()?;
        Ok(Self {
            socket: Some(socket),
            shell,
            ids,
            negotiated: false,
            cursor: None,
            subscribed: false,
            last_sent: None,
            last_heartbeat: now,
            closed: None,
        })
    }

    pub fn as_raw_fd(&self) -> Option<RawFd> {
        self.socket.as_ref().map(SeqPacket::as_raw_fd)
    }

    pub fn is_negotiated(&self) -> bool {
        self.negotiated
    }

    pub fn is_subscribed(&self) -> bool {
        self.subscribed
    }

    pub fn closed_reason(&self) -> Option<ChannelCloseReason> {
        self.closed
    }

    pub fn shell_pid(&self) -> u32 {
        self.shell.pid
    }

    pub fn handle_readable(
        &mut self,
        store: &StartupStore,
        now: Instant,
    ) -> Option<ChannelCloseReason> {
        if self.closed.is_some() {
            return self.closed;
        }
        loop {
            let received = match self.socket.as_ref() {
                Some(socket) => match socket.recv() {
                    Ok(Some(received)) => received,
                    Ok(None) => break,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                        return self.close(ChannelCloseReason::MalformedPacket);
                    }
                    Err(_) => return self.close(ChannelCloseReason::PeerClosed),
                },
                None => return self.closed,
            };
            if !self.verify_sender(received.creds) {
                return self.close(ChannelCloseReason::PeerCredentials);
            }
            if !received.fds.is_empty() {
                return self.close(ChannelCloseReason::UnexpectedControl);
            }
            let value = match decode_strict(&received.bytes) {
                Ok(value) => value,
                Err(_) => return self.close(ChannelCloseReason::MalformedPacket),
            };
            let packet = match parse_packet(&value) {
                Ok(packet) => packet,
                Err(_) => return self.close(ChannelCloseReason::MalformedPacket),
            };
            let Packet::Call { id, op, args } = packet else {
                return self.close(ChannelCloseReason::UnexpectedPacket);
            };
            if let Some(reason) = self.handle_call(&id, &op, &args, store, now) {
                return Some(reason);
            }
            if let Some(reason) = self.flush_events(store) {
                return Some(reason);
            }
        }
        self.closed
    }

    pub fn tick(&mut self, store: &StartupStore, now: Instant) -> Option<ChannelCloseReason> {
        if self.closed.is_some() {
            return self.closed;
        }
        if let Some(reason) = self.flush_events(store) {
            return Some(reason);
        }
        if self.negotiated
            && now.saturating_duration_since(self.last_heartbeat) >= HEARTBEAT_INTERVAL
            && self.send(&encode_heartbeat()).is_err()
        {
            return self.close(ChannelCloseReason::WriteFailed);
        }
        if self.negotiated
            && now.saturating_duration_since(self.last_heartbeat) >= HEARTBEAT_INTERVAL
        {
            self.last_heartbeat = now;
        }
        None
    }

    fn verify_sender(&self, creds: Option<crate::protocol::PeerCred>) -> bool {
        let Some(creds) = creds else {
            return false;
        };
        if creds.uid != self.shell.uid || creds.pid != self.shell.pid {
            return false;
        }
        self.shell.is_alive()
    }

    fn handle_call(
        &mut self,
        id: &Id,
        op: &str,
        args: &Value,
        store: &StartupStore,
        now: Instant,
    ) -> Option<ChannelCloseReason> {
        if op == "negotiate" {
            if self.negotiated {
                return self
                    .reply_error(id, Reason::InvalidArgument)
                    .err()
                    .map(|_| ChannelCloseReason::WriteFailed);
            }
            let Some(object) = args.as_object() else {
                let _ = self.reply_error(id, Reason::InvalidArgument);
                return self.close(ChannelCloseReason::ProtocolMismatch);
            };
            let schema = object.get("schema").and_then(Value::as_str);
            let major = object.get("major").and_then(Value::as_u64);
            let minor = object.get("minor").and_then(Value::as_u64);
            if object.len() != 3 || schema.is_none() || major.is_none() || minor.is_none() {
                let _ = self.reply_error(id, Reason::InvalidArgument);
                return self.close(ChannelCloseReason::ProtocolMismatch);
            }
            if schema != Some(SCHEMA_NAME)
                || major != Some(u64::from(SCHEMA_MAJOR))
                || minor != Some(u64::from(SCHEMA_MINOR))
            {
                let _ = self.reply_error(id, Reason::ProtocolMismatch);
                return self.close(ChannelCloseReason::ProtocolMismatch);
            }
            if self
                .reply(
                    id,
                    json!({
                        "schema": SCHEMA_NAME,
                        "major": SCHEMA_MAJOR,
                        "minor": SCHEMA_MINOR,
                    }),
                )
                .is_err()
            {
                return self.close(ChannelCloseReason::WriteFailed);
            }
            self.negotiated = true;
            self.last_heartbeat = now;
            return None;
        }
        if !self.negotiated {
            let _ = self.reply_error(id, Reason::ProtocolMismatch);
            return self.close(ChannelCloseReason::NotNegotiated);
        }
        match op {
            "read_startup" => {
                if !args_are_empty(args) {
                    return self
                        .reply_error(id, Reason::InvalidArgument)
                        .err()
                        .map(|_| ChannelCloseReason::WriteFailed);
                }
                let Some((sequence, startup)) = store.current() else {
                    return self
                        .reply_error(id, Reason::NotReady)
                        .err()
                        .map(|_| ChannelCloseReason::WriteFailed);
                };
                let cursor = self.ids.next_id();
                let reply = encode_reply_result(
                    id,
                    json!({
                        "cursor": cursor,
                        "sequence": Counter(sequence),
                        "record": startup,
                    }),
                );
                if reply.len() > MAX_PACKET {
                    self.invalidate_subscription();
                    if self.reply_error(id, Reason::ResourceLimit).is_err() {
                        return self.close(ChannelCloseReason::WriteFailed);
                    }
                    return None;
                }
                self.cursor = Some((cursor, sequence));
                self.subscribed = false;
                self.last_sent = None;
                if self.send(&reply).is_err() {
                    return self.close(ChannelCloseReason::WriteFailed);
                }
                None
            }
            "subscribe_startup" => {
                if !args_only_object_with_keys(args, &["cursor"]) {
                    return self
                        .reply_error(id, Reason::InvalidArgument)
                        .err()
                        .map(|_| ChannelCloseReason::WriteFailed);
                }
                let requested: Id = match serde_json::from_value(args["cursor"].clone()) {
                    Ok(cursor) => cursor,
                    Err(_) => {
                        return self
                            .reply_error(id, Reason::InvalidArgument)
                            .err()
                            .map(|_| ChannelCloseReason::WriteFailed);
                    }
                };
                let Some((cursor, sequence)) = self.cursor.clone() else {
                    return self
                        .reply_error(id, Reason::ResyncRequired)
                        .err()
                        .map(|_| ChannelCloseReason::WriteFailed);
                };
                if cursor != requested {
                    return self
                        .reply_error(id, Reason::ResyncRequired)
                        .err()
                        .map(|_| ChannelCloseReason::WriteFailed);
                }
                let Some(events) = store.events_after(sequence) else {
                    return self
                        .reply_error(id, Reason::ResyncRequired)
                        .err()
                        .map(|_| ChannelCloseReason::WriteFailed);
                };
                for (event_sequence, startup) in &events {
                    let Some(event) = encode_startup_event(*event_sequence, startup) else {
                        return self.close(ChannelCloseReason::MalformedPacket);
                    };
                    if event.len() > MAX_PACKET {
                        self.invalidate_subscription();
                        if self.reply_error(id, Reason::ResourceLimit).is_err() {
                            return self.close(ChannelCloseReason::WriteFailed);
                        }
                        return None;
                    }
                }
                if self.reply(id, json!({})).is_err() {
                    return self.close(ChannelCloseReason::WriteFailed);
                }
                self.subscribed = true;
                self.last_sent = Some(sequence);
                None
            }
            _ => self
                .reply_error(id, Reason::Unsupported)
                .err()
                .map(|_| ChannelCloseReason::WriteFailed),
        }
    }

    fn flush_events(&mut self, store: &StartupStore) -> Option<ChannelCloseReason> {
        if !self.subscribed {
            return None;
        }
        let last_sent = self.last_sent?;
        let Some(events) = store.events_after(last_sent) else {
            if self.send(&encode_resync("startup")).is_err() {
                return self.close(ChannelCloseReason::WriteFailed);
            }
            self.invalidate_subscription();
            return None;
        };
        for (sequence, startup) in events {
            let Some(event) = encode_startup_event(sequence, &startup) else {
                return self.close(ChannelCloseReason::MalformedPacket);
            };
            if event.len() > MAX_PACKET {
                self.invalidate_subscription();
                if self.send(&encode_resync("startup")).is_err() {
                    return self.close(ChannelCloseReason::WriteFailed);
                }
                return None;
            }
            if self.send(&event).is_err() {
                return self.close(ChannelCloseReason::WriteFailed);
            }
            self.last_sent = Some(sequence);
        }
        None
    }

    fn reply(&mut self, id: &Id, result: Value) -> Result<(), ProtocolError> {
        self.send(&encode_reply_result(id, result))
    }

    fn reply_error(&mut self, id: &Id, reason: Reason) -> Result<(), ProtocolError> {
        self.send(&encode_reply_error(id, reason))
    }

    fn send(&mut self, bytes: &[u8]) -> Result<(), ProtocolError> {
        if bytes.len() > MAX_PACKET {
            return Err(ProtocolError::TooLarge);
        }
        let Some(socket) = self.socket.as_ref() else {
            return Err(ProtocolError::Io("channel is closed".into()));
        };
        socket.send(bytes).map_err(ProtocolError::from)
    }

    fn invalidate_subscription(&mut self) {
        self.subscribed = false;
        self.cursor = None;
        self.last_sent = None;
    }

    fn close(&mut self, reason: ChannelCloseReason) -> Option<ChannelCloseReason> {
        self.socket = None;
        self.closed = Some(reason);
        Some(reason)
    }
}

fn encode_startup_event(sequence: u64, startup: &Startup) -> Option<Vec<u8>> {
    let record = serde_json::to_value(startup).ok()?;
    Some(encode_event("startup", Counter(sequence), record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{Id, SequenceIds};
    use crate::protocol::{encode_call, encode_reply_error, Packet};
    use crate::schema::test_support::{id, login_ref, seat_with_host};
    use crate::schema::{Ref, RefKind};
    use std::os::fd::FromRawFd;

    fn shell_identity() -> ShellIdentity {
        let pid = std::process::id() as libc::pid_t;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(raw >= 0);
        let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as RawFd) };
        ShellIdentity::from_pidfd(pidfd, unsafe { libc::getuid() }).expect("shell identity")
    }

    fn sample_startup(shell_byte: u8, host_byte: u8) -> Startup {
        let login = login_ref(0x11, 0x12);
        Startup {
            login: login.clone(),
            shell_generation: id(shell_byte),
            session_generation: id(0x13),
            seats: vec![seat_with_host(login, id(host_byte))],
        }
    }

    fn oversized_startup() -> Startup {
        let login = login_ref(0x11, 0x12);
        let mut seats = Vec::new();
        for index in 1..=128u16 {
            let mut seat = seat_with_host(login.clone(), id(0x15));
            let mut bytes = [0u8; 16];
            bytes[14..].copy_from_slice(&index.to_be_bytes());
            seat.context.seat = Ref::new(RefKind::Seat, Id::from_bytes(bytes), id(0x42));
            seats.push(seat);
        }
        let startup = Startup {
            login,
            shell_generation: id(0x14),
            session_generation: id(0x13),
            seats,
        };
        assert!(serde_json::to_vec(&startup).expect("json").len() > MAX_PACKET);
        startup
    }

    fn pair(store: &StartupStore) -> (StartupChannelServer, SeqPacket, Instant) {
        let (server_sock, client) = SeqPacket::socketpair().expect("socketpair");
        client.set_nonblocking().expect("nonblocking");
        let now = Instant::now();
        let server = StartupChannelServer::new(
            server_sock,
            shell_identity(),
            Box::new(SequenceIds::starting_at(100)),
            now,
        )
        .expect("server");
        let _ = store;
        (server, client, now)
    }

    fn send_call(client: &SeqPacket, id_byte: u8, op: &str, args: Value) {
        client
            .send(&encode_call(&id(id_byte), op, args))
            .expect("send call");
    }

    fn recv_packet(client: &SeqPacket) -> Packet {
        let received = client.recv().expect("recv").expect("packet");
        parse_packet(&decode_strict(&received.bytes).expect("json")).expect("parsed")
    }

    fn negotiate(
        server: &mut StartupChannelServer,
        client: &SeqPacket,
        store: &StartupStore,
        now: Instant,
    ) {
        send_call(
            client,
            1,
            "negotiate",
            json!({"schema": SCHEMA_NAME, "major": 1, "minor": 0}),
        );
        assert!(server.handle_readable(store, now).is_none());
        assert!(matches!(
            recv_packet(client),
            Packet::Reply {
                id: reply_id,
                result: Ok(value)
            } if reply_id == id(1) && value["major"] == 1
        ));
    }

    #[test]
    fn negotiates_reads_and_replays_continuous_full_snapshots() {
        let mut store = StartupStore::new();
        store.publish(sample_startup(0x14, 0x15)).expect("publish");
        let (mut server, client, now) = pair(&store);
        negotiate(&mut server, &client, &store, now);

        send_call(&client, 2, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        let cursor: Id = match recv_packet(&client) {
            Packet::Reply {
                id: reply_id,
                result: Ok(value),
            } if reply_id == id(2) => {
                assert_eq!(value["sequence"], "1");
                assert_eq!(value["record"]["shell_generation"], id(0x14).to_string());
                let cursor: Id = serde_json::from_value(value["cursor"].clone()).expect("cursor");
                cursor
            }
            other => panic!("unexpected read reply: {other:?}"),
        };

        // A new snapshot lands between read_startup and subscribe_startup.
        store.publish(sample_startup(0x14, 0x16)).expect("publish");
        send_call(&client, 3, "subscribe_startup", json!({"cursor": cursor}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(3),
                result: Ok(json!({})),
            }
        );
        let event = recv_packet(&client);
        assert!(matches!(
            event,
            Packet::Event { ref topic, sequence, .. } if topic == "startup" && sequence == Counter(2)
        ));
        assert!(server.is_subscribed());

        store.publish(sample_startup(0x14, 0x17)).expect("publish");
        assert!(server.tick(&store, now).is_none());
        assert!(matches!(
            recv_packet(&client),
            Packet::Event {
                sequence: Counter(3),
                ..
            }
        ));
    }

    #[test]
    fn protocol_mismatch_fuses_the_channel() {
        let store = StartupStore::new();
        let (mut server, client, now) = pair(&store);
        send_call(
            &client,
            1,
            "negotiate",
            json!({"schema": SCHEMA_NAME, "major": 2, "minor": 0}),
        );
        assert_eq!(
            server.handle_readable(&store, now),
            Some(ChannelCloseReason::ProtocolMismatch)
        );
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(1),
                result: Err(Reason::ProtocolMismatch),
            }
        );
        assert!(server.as_raw_fd().is_none());
    }

    #[test]
    fn read_before_negotiate_and_bad_args_are_rejected() {
        let mut store = StartupStore::new();
        store.publish(sample_startup(0x14, 0x15)).expect("publish");
        let (mut server, client, now) = pair(&store);
        send_call(&client, 1, "read_startup", json!({}));
        assert_eq!(
            server.handle_readable(&store, now),
            Some(ChannelCloseReason::NotNegotiated)
        );
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(1),
                result: Err(Reason::ProtocolMismatch),
            }
        );

        let (mut server, client, now) = pair(&store);
        negotiate(&mut server, &client, &store, now);
        send_call(&client, 2, "read_startup", json!({"extra": true}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(2),
                result: Err(Reason::InvalidArgument),
            }
        );
    }

    #[test]
    fn malformed_packets_and_unexpected_descriptors_close_the_channel() {
        let store = StartupStore::new();
        let (mut server, client, now) = pair(&store);
        client.send(b"{not json").expect("send");
        assert_eq!(
            server.handle_readable(&store, now),
            Some(ChannelCloseReason::MalformedPacket)
        );

        let (mut server, client, now) = pair(&store);
        client.send(b"{\"type\":\"heartbeat\"}").expect("send");
        assert_eq!(
            server.handle_readable(&store, now),
            Some(ChannelCloseReason::UnexpectedPacket)
        );

        let (mut server, client, now) = pair(&store);
        let (extra, _extra_peer) = SeqPacket::socketpair().expect("extra pair");
        client
            .send_with_fds(
                &encode_call(
                    &id(1),
                    "negotiate",
                    json!({"schema": SCHEMA_NAME, "major": 1, "minor": 0}),
                ),
                &[extra.as_raw_fd()],
            )
            .expect("send with fd");
        assert_eq!(
            server.handle_readable(&store, now),
            Some(ChannelCloseReason::UnexpectedControl)
        );
    }

    #[test]
    fn wrong_sender_credentials_are_rejected_before_any_reply() {
        let store = StartupStore::new();
        let (server_sock, client) = SeqPacket::socketpair().expect("pair");
        client.set_nonblocking().expect("nonblocking");
        let pid = std::process::id() as libc::pid_t;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as RawFd) };
        let shell = ShellIdentity {
            pid: std::process::id() + 1000,
            uid: unsafe { libc::getuid() },
            pidfd,
        };
        let now = Instant::now();
        let mut server =
            StartupChannelServer::new(server_sock, shell, Box::new(SequenceIds::default()), now)
                .expect("server");
        send_call(
            &client,
            1,
            "negotiate",
            json!({"schema": SCHEMA_NAME, "major": 1, "minor": 0}),
        );
        assert_eq!(
            server.handle_readable(&store, now),
            Some(ChannelCloseReason::PeerCredentials)
        );
        match client.recv() {
            Ok(None) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
            other => panic!("unexpected channel result: {other:?}"),
        }
    }

    #[test]
    fn unknown_cursor_and_history_overflow_require_resync() {
        let mut store = StartupStore::new_with_limit(1);
        store.publish(sample_startup(0x14, 0x15)).expect("publish");
        let (mut server, client, now) = pair(&store);
        negotiate(&mut server, &client, &store, now);
        send_call(&client, 2, "subscribe_startup", json!({"cursor": id(0xaa)}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(2),
                result: Err(Reason::ResyncRequired),
            }
        );

        send_call(&client, 3, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        let cursor: Id = match recv_packet(&client) {
            Packet::Reply {
                result: Ok(value), ..
            } => serde_json::from_value(value["cursor"].clone()).expect("cursor"),
            other => panic!("{other:?}"),
        };
        send_call(&client, 4, "subscribe_startup", json!({"cursor": cursor}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(4),
                result: Ok(json!({})),
            }
        );
        // Advance past the retained history before the next event flush.
        store.publish(sample_startup(0x14, 0x16)).expect("publish");
        store.publish(sample_startup(0x14, 0x17)).expect("publish");
        assert!(server.tick(&store, now).is_none());
        let resync = client.recv().expect("resync").expect("packet");
        assert_eq!(
            parse_packet(&decode_strict(&resync.bytes).unwrap()).unwrap(),
            Packet::Resync {
                topic: "startup".into()
            }
        );
        assert!(!server.is_subscribed());
    }

    #[test]
    fn heartbeats_use_ten_second_intervals_without_consuming_sequence() {
        let mut store = StartupStore::new();
        store.publish(sample_startup(0x14, 0x15)).expect("publish");
        let (mut server, client, now) = pair(&store);
        negotiate(&mut server, &client, &store, now);
        assert!(server.tick(&store, now + Duration::from_secs(9)).is_none());
        assert!(client.recv().expect("nothing yet").is_none());
        assert!(server.tick(&store, now + Duration::from_secs(10)).is_none());
        assert_eq!(recv_packet(&client), Packet::Heartbeat);
        assert_eq!(store.sequence(), Some(1));
    }

    #[test]
    fn read_startup_before_any_snapshot_returns_not_ready() {
        let store = StartupStore::new();
        let (mut server, client, now) = pair(&store);
        negotiate(&mut server, &client, &store, now);
        send_call(&client, 2, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(2),
                result: Err(Reason::NotReady),
            }
        );
    }

    #[test]
    fn oversized_read_reply_reports_resource_limit_and_allows_later_resubscription() {
        let mut store = StartupStore::new();
        store.publish(sample_startup(0x14, 0x15)).expect("publish");
        let (mut server, client, now) = pair(&store);
        negotiate(&mut server, &client, &store, now);
        send_call(&client, 2, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        let cursor: Id = match recv_packet(&client) {
            Packet::Reply {
                result: Ok(value), ..
            } => serde_json::from_value(value["cursor"].clone()).expect("cursor"),
            other => panic!("unexpected read reply: {other:?}"),
        };
        send_call(&client, 3, "subscribe_startup", json!({"cursor": cursor}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(3),
                result: Ok(json!({})),
            }
        );
        assert!(server.is_subscribed());

        store
            .publish(oversized_startup())
            .expect("oversized publish");
        send_call(&client, 4, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(server.closed_reason(), None);
        assert!(server.as_raw_fd().is_some());
        assert!(!server.is_subscribed());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(4),
                result: Err(Reason::ResourceLimit),
            }
        );
        assert!(client.recv().expect("no partial event").is_none());

        send_call(&client, 5, "subscribe_startup", json!({"cursor": cursor}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(5),
                result: Err(Reason::ResyncRequired),
            }
        );

        store
            .publish(sample_startup(0x14, 0x16))
            .expect("small publish");
        send_call(&client, 6, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        let next_cursor: Id = match recv_packet(&client) {
            Packet::Reply {
                id: reply_id,
                result: Ok(value),
            } if reply_id == id(6) => {
                assert_eq!(value["sequence"], "3");
                assert_eq!(
                    value["record"]["seats"][0]["host"]["value"]["host_generation"],
                    id(0x16).to_string()
                );
                serde_json::from_value(value["cursor"].clone()).expect("cursor")
            }
            other => panic!("unexpected read reply: {other:?}"),
        };
        send_call(
            &client,
            7,
            "subscribe_startup",
            json!({"cursor": next_cursor}),
        );
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(7),
                result: Ok(json!({})),
            }
        );
        store.publish(sample_startup(0x14, 0x17)).expect("publish");
        assert!(server.tick(&store, now).is_none());
        let event = recv_packet(&client);
        assert!(matches!(
            event,
            Packet::Event {
                ref topic,
                sequence: Counter(4),
                ref record,
            } if topic == "startup"
                && record["seats"][0]["host"]["value"]["host_generation"]
                    == id(0x17).to_string()
        ));
    }

    #[test]
    fn replay_overflow_reports_resource_limit_to_subscribe_before_any_replay() {
        let mut store = StartupStore::new();
        store.publish(sample_startup(0x14, 0x15)).expect("publish");
        let (mut server, client, now) = pair(&store);
        negotiate(&mut server, &client, &store, now);
        send_call(&client, 2, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        let cursor: Id = match recv_packet(&client) {
            Packet::Reply {
                result: Ok(value), ..
            } => serde_json::from_value(value["cursor"].clone()).expect("cursor"),
            other => panic!("unexpected read reply: {other:?}"),
        };

        store
            .publish(oversized_startup())
            .expect("oversized publish");
        store
            .publish(sample_startup(0x14, 0x17))
            .expect("small publish");
        send_call(&client, 3, "subscribe_startup", json!({"cursor": cursor}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(server.closed_reason(), None);
        assert!(server.as_raw_fd().is_some());
        assert!(!server.is_subscribed());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(3),
                result: Err(Reason::ResourceLimit),
            }
        );
        assert!(client.recv().expect("no partial replay").is_none());

        send_call(&client, 4, "subscribe_startup", json!({"cursor": cursor}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(4),
                result: Err(Reason::ResyncRequired),
            }
        );

        send_call(&client, 5, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        let next_cursor: Id = match recv_packet(&client) {
            Packet::Reply {
                id: reply_id,
                result: Ok(value),
            } if reply_id == id(5) => {
                assert_eq!(value["sequence"], "3");
                serde_json::from_value(value["cursor"].clone()).expect("cursor")
            }
            other => panic!("unexpected read reply: {other:?}"),
        };
        send_call(
            &client,
            6,
            "subscribe_startup",
            json!({"cursor": next_cursor}),
        );
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(6),
                result: Ok(json!({})),
            }
        );
        store.publish(sample_startup(0x14, 0x19)).expect("publish");
        assert!(server.tick(&store, now).is_none());
        assert!(matches!(
            recv_packet(&client),
            Packet::Event {
                sequence: Counter(4),
                ..
            }
        ));
    }

    #[test]
    fn oversized_push_invalidates_subscription_until_a_later_snapshot_fits() {
        let mut store = StartupStore::new();
        store.publish(sample_startup(0x14, 0x15)).expect("publish");
        let (mut server, client, now) = pair(&store);
        negotiate(&mut server, &client, &store, now);
        send_call(&client, 2, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        let cursor: Id = match recv_packet(&client) {
            Packet::Reply {
                result: Ok(value), ..
            } => serde_json::from_value(value["cursor"].clone()).expect("cursor"),
            other => panic!("unexpected read reply: {other:?}"),
        };
        send_call(&client, 3, "subscribe_startup", json!({"cursor": cursor}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(3),
                result: Ok(json!({})),
            }
        );
        assert!(server.is_subscribed());

        store
            .publish(oversized_startup())
            .expect("oversized publish");
        assert!(server.tick(&store, now).is_none());
        assert_eq!(server.closed_reason(), None);
        assert!(server.as_raw_fd().is_some());
        assert!(!server.is_subscribed());
        assert_eq!(
            recv_packet(&client),
            Packet::Resync {
                topic: "startup".into(),
            }
        );
        assert!(client.recv().expect("no oversized event").is_none());

        send_call(&client, 4, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(4),
                result: Err(Reason::ResourceLimit),
            }
        );
        assert_eq!(server.closed_reason(), None);
        assert!(!server.is_subscribed());

        store
            .publish(sample_startup(0x14, 0x16))
            .expect("small publish");
        send_call(&client, 5, "read_startup", json!({}));
        assert!(server.handle_readable(&store, now).is_none());
        let next_cursor: Id = match recv_packet(&client) {
            Packet::Reply {
                id: reply_id,
                result: Ok(value),
            } if reply_id == id(5) => {
                assert_eq!(value["sequence"], "3");
                serde_json::from_value(value["cursor"].clone()).expect("cursor")
            }
            other => panic!("unexpected read reply: {other:?}"),
        };
        send_call(
            &client,
            6,
            "subscribe_startup",
            json!({"cursor": next_cursor}),
        );
        assert!(server.handle_readable(&store, now).is_none());
        assert_eq!(
            recv_packet(&client),
            Packet::Reply {
                id: id(6),
                result: Ok(json!({})),
            }
        );
        store.publish(sample_startup(0x14, 0x17)).expect("publish");
        assert!(server.tick(&store, now).is_none());
        assert!(matches!(
            recv_packet(&client),
            Packet::Event {
                sequence: Counter(4),
                ..
            }
        ));
    }

    #[test]
    fn store_deduplicates_identical_startups_and_reports_sequence() {
        let mut store = StartupStore::new();
        let startup = sample_startup(0x14, 0x15);
        assert_eq!(
            store.publish(startup.clone()).unwrap(),
            PublishOutcome::Published(1)
        );
        assert_eq!(store.publish(startup).unwrap(), PublishOutcome::Unchanged);
        assert_eq!(
            store.publish(sample_startup(0x14, 0x16)).unwrap(),
            PublishOutcome::Published(2)
        );
    }

    #[test]
    fn encode_reply_error_shape_matches_reason_names() {
        let bytes = encode_reply_error(&id(1), Reason::NotReady);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"],
            "not_ready"
        );
    }
}
