use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Value};

use crate::ids::Id;
use crate::schema::{Counter, Reason, MAX_PACKET};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    Call {
        id: Id,
        op: String,
        args: Value,
    },
    Reply {
        id: Id,
        result: Result<Value, Reason>,
    },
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

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("packet is not valid UTF-8 JSON")]
    InvalidUtf8,
    #[error("duplicate JSON object key")]
    DuplicateKey,
    #[error("packet exceeds the 65536-byte limit")]
    TooLarge,
    #[error("malformed packet: {0}")]
    Malformed(String),
    #[error("unexpected file descriptor count: expected {expected}, got {actual}")]
    FdCount { expected: usize, actual: usize },
    #[error("peer credentials missing or inconsistent")]
    Unauthenticated,
    #[error("I/O error: {0}")]
    Io(String),
}

impl From<io::Error> for ProtocolError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

struct StrictJson(Value);

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = StrictJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictJson(Value::Bool(value)))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(StrictJson(Value::Number(value.into())))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(StrictJson(Value::Number(value.into())))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(value)
            .map(|number| StrictJson(Value::Number(number)))
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(StrictJson(Value::String(value.to_string())))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictJson(Value::String(value)))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(StrictJson(Value::Null))
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(StrictJson(Value::Null))
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        StrictJson::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(StrictJson(value)) = sequence.next_element()? {
            values.push(value);
        }
        Ok(StrictJson(Value::Array(values)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let StrictJson(value) = map.next_value()?;
            values.insert(key, value);
        }
        Ok(StrictJson(Value::Object(values)))
    }
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

pub fn decode_strict(bytes: &[u8]) -> Result<Value, ProtocolError> {
    if bytes.len() > MAX_PACKET {
        return Err(ProtocolError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ProtocolError::InvalidUtf8)?;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let StrictJson(value) = StrictJson::deserialize(&mut deserializer)
        .map_err(|error| ProtocolError::Malformed(error.to_string()))?;
    deserializer
        .end()
        .map_err(|_| ProtocolError::Malformed("trailing data".into()))?;
    Ok(value)
}

fn exact_keys(object: &Map<String, Value>, keys: &[&str]) -> bool {
    object.len() == keys.len() && object.keys().all(|key| keys.contains(&key.as_str()))
}

fn has_only_keys(object: &Map<String, Value>, keys: &[&str]) -> bool {
    object.keys().all(|key| keys.contains(&key.as_str()))
}

pub fn parse_packet(value: &Value) -> Result<Packet, ProtocolError> {
    let object = value
        .as_object()
        .ok_or_else(|| ProtocolError::Malformed("packet is not an object".into()))?;
    let packet_type = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::Malformed("missing packet type".into()))?;
    match packet_type {
        "call" => {
            if !exact_keys(object, &["type", "id", "op", "args"]) {
                return Err(ProtocolError::Malformed("call shape".into()));
            }
            let id = serde_json::from_value(object["id"].clone())
                .map_err(|_| ProtocolError::Malformed("call id".into()))?;
            let op = object["op"]
                .as_str()
                .filter(|op| !op.is_empty())
                .ok_or_else(|| ProtocolError::Malformed("call op".into()))?;
            if !object["args"].is_object() {
                return Err(ProtocolError::Malformed(
                    "call args must be an object".into(),
                ));
            }
            Ok(Packet::Call {
                id,
                op: op.to_string(),
                args: object["args"].clone(),
            })
        }
        "reply" => {
            if object.len() != 3 || !has_only_keys(object, &["type", "id", "result", "error"]) {
                return Err(ProtocolError::Malformed("reply shape".into()));
            }
            let id = serde_json::from_value(object["id"].clone())
                .map_err(|_| ProtocolError::Malformed("reply id".into()))?;
            let result = match (object.get("result"), object.get("error")) {
                (Some(value), None) if !value.is_null() => Ok(value.clone()),
                (None, Some(error)) if !error.is_null() => {
                    let reason: Reason = serde_json::from_value(error.clone())
                        .map_err(|_| ProtocolError::Malformed("reply error".into()))?;
                    Err(reason)
                }
                _ => return Err(ProtocolError::Malformed("reply outcome".into())),
            };
            Ok(Packet::Reply { id, result })
        }
        "event" => {
            if !exact_keys(object, &["type", "topic", "sequence", "record"]) {
                return Err(ProtocolError::Malformed("event shape".into()));
            }
            let topic = object["topic"]
                .as_str()
                .filter(|topic| !topic.is_empty())
                .ok_or_else(|| ProtocolError::Malformed("event topic".into()))?;
            let sequence: Counter = serde_json::from_value(object["sequence"].clone())
                .map_err(|_| ProtocolError::Malformed("event sequence".into()))?;
            if sequence.get() == 0 {
                return Err(ProtocolError::Malformed(
                    "event sequence starts at 1".into(),
                ));
            }
            if !object["record"].is_object() {
                return Err(ProtocolError::Malformed(
                    "event record must be an object".into(),
                ));
            }
            Ok(Packet::Event {
                topic: topic.to_string(),
                sequence,
                record: object["record"].clone(),
            })
        }
        "resync" => {
            if !exact_keys(object, &["type", "topic", "error"]) {
                return Err(ProtocolError::Malformed("resync shape".into()));
            }
            let topic = object["topic"]
                .as_str()
                .filter(|topic| !topic.is_empty())
                .ok_or_else(|| ProtocolError::Malformed("resync topic".into()))?;
            if object["error"].as_str() != Some("resync_required") {
                return Err(ProtocolError::Malformed("resync error".into()));
            }
            Ok(Packet::Resync {
                topic: topic.to_string(),
            })
        }
        "heartbeat" => {
            if !exact_keys(object, &["type"]) {
                return Err(ProtocolError::Malformed("heartbeat shape".into()));
            }
            Ok(Packet::Heartbeat)
        }
        other => Err(ProtocolError::Malformed(format!(
            "unknown packet type {other}"
        ))),
    }
}

pub fn decode_packet(bytes: &[u8]) -> Result<Packet, ProtocolError> {
    parse_packet(&decode_strict(bytes)?)
}

pub fn encode_call(id: &Id, op: &str, args: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "call",
        "id": id,
        "op": op,
        "args": args,
    }))
    .expect("call serialization")
}

pub fn encode_reply_result(id: &Id, result: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "reply",
        "id": id,
        "result": result,
    }))
    .expect("reply serialization")
}

pub fn encode_reply_error(id: &Id, reason: Reason) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "reply",
        "id": id,
        "error": reason,
    }))
    .expect("error reply serialization")
}

pub fn encode_event(topic: &str, sequence: Counter, record: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "event",
        "topic": topic,
        "sequence": sequence,
        "record": record,
    }))
    .expect("event serialization")
}

pub fn encode_resync(topic: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "resync",
        "topic": topic,
        "error": "resync_required",
    }))
    .expect("resync serialization")
}

pub fn encode_heartbeat() -> Vec<u8> {
    br#"{"type":"heartbeat"}"#.to_vec()
}

pub fn args_are_empty(args: &Value) -> bool {
    args.as_object().is_some_and(Map::is_empty)
}

pub fn args_only_object_with_keys(args: &Value, keys: &[&str]) -> bool {
    args.as_object().is_some_and(|object| {
        object.len() == keys.len() && object.keys().all(|k| keys.contains(&k.as_str()))
    })
}

pub fn unexpected_fds(actual: &[OwnedFd], expected: usize) -> Result<(), ProtocolError> {
    if actual.len() == expected {
        Ok(())
    } else {
        Err(ProtocolError::FdCount {
            expected,
            actual: actual.len(),
        })
    }
}

pub fn ensure_no_unknown_keys(values: &BTreeSet<String>, expected: &[&str]) -> bool {
    values.len() == expected.len() && values.iter().all(|key| expected.contains(&key.as_str()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

impl PeerCred {
    fn from_ucred(cred: libc::ucred) -> Self {
        Self {
            pid: cred.pid.max(0) as u32,
            uid: cred.uid,
            gid: cred.gid,
        }
    }
}

pub type ByteVec = Vec<u8>;

#[derive(Debug)]
pub struct Received {
    pub bytes: ByteVec,
    pub fds: Vec<OwnedFd>,
    pub creds: Option<PeerCred>,
}

pub struct SeqPacket {
    fd: OwnedFd,
}

impl SeqPacket {
    pub fn socketpair() -> io::Result<(Self, Self)> {
        let mut fds = [0 as libc::c_int; 2];
        let result = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        let first = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let second = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        Ok((Self { fd: first }, Self { fd: second }))
    }

    pub fn connect(path: &Path) -> io::Result<Self> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() >= 108 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket path too long",
            ));
        }
        let raw =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter()) {
            *slot = *byte as libc::c_char;
        }
        let length = (size_of::<libc::sa_family_t>() + bytes.len() + 1) as libc::socklen_t;
        let result = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                &address as *const libc::sockaddr_un as *const libc::sockaddr,
                length,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    pub fn from_owned(fd: OwnedFd) -> Self {
        Self { fd }
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn into_owned(self) -> OwnedFd {
        self.fd
    }

    pub fn set_nonblocking(&self) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(self.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        let result =
            unsafe { libc::fcntl(self.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn enable_passcred(&self) -> io::Result<()> {
        let enabled: libc::c_int = 1;
        let result = unsafe {
            libc::setsockopt(
                self.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&enabled as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn peer_cred(&self) -> io::Result<PeerCred> {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                self.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PeerCred::from_ucred(cred))
    }

    pub fn send(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds the 65536-byte limit",
            ));
        }
        let sent = unsafe {
            libc::send(
                self.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short packet write",
            ));
        }
        Ok(())
    }

    pub fn send_with_fds(&self, bytes: &[u8], fds: &[RawFd]) -> io::Result<()> {
        if bytes.len() > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds the 65536-byte limit",
            ));
        }
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr() as *mut libc::c_void,
            iov_len: bytes.len(),
        };
        let control_bytes = unsafe {
            if fds.is_empty() {
                0
            } else {
                libc::CMSG_SPACE(size_of_val(fds) as u32) as usize
            }
        };
        let mut control =
            vec![0 as libc::c_long; control_bytes.div_ceil(size_of::<libc::c_long>())];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        if !fds.is_empty() {
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = control_bytes;
        }
        let sent = unsafe {
            if !fds.is_empty() {
                let cmsg = libc::CMSG_FIRSTHDR(&message);
                if cmsg.is_null() {
                    return Err(io::Error::other("missing control header"));
                }
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(size_of_val(fds) as u32) as libc::size_t;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    size_of_val(fds),
                );
            }
            libc::sendmsg(self.as_raw_fd(), &message, libc::MSG_NOSIGNAL)
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short packet write with descriptors",
            ));
        }
        Ok(())
    }

    pub fn recv(&self) -> io::Result<Option<Received>> {
        let mut buffer = vec![0u8; MAX_PACKET + 1];
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut control = [-1 as libc::c_long; 128];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control);
        let received =
            unsafe { libc::recvmsg(self.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
        if received < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                return Ok(None);
            }
            return Err(error);
        }
        let mut fds = Vec::new();
        let mut creds = None;
        let mut control_invalid = message.msg_flags & libc::MSG_CTRUNC != 0;
        let control_start = control.as_ptr() as usize;
        let control_len = message.msg_controllen.min(size_of_val(&control));
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&message) };
        while !cmsg.is_null() {
            let level = unsafe { (*cmsg).cmsg_level };
            let kind = unsafe { (*cmsg).cmsg_type };
            let length = unsafe { (*cmsg).cmsg_len as usize };
            let header = unsafe { libc::CMSG_LEN(0) as usize };
            let offset = (cmsg as usize).saturating_sub(control_start);
            let available = control_len.saturating_sub(offset);
            if offset >= control_len || available < header {
                control_invalid = true;
                break;
            }
            match (level, kind) {
                (libc::SOL_SOCKET, libc::SCM_RIGHTS) => {
                    if length < header {
                        control_invalid = true;
                        break;
                    }
                    let complete = length <= available;
                    if !complete {
                        control_invalid = true;
                    }
                    let usable = length.min(available);
                    let count = (usable - header) / size_of::<RawFd>();
                    let data = unsafe { libc::CMSG_DATA(cmsg) };
                    for index in 0..count {
                        let mut raw: RawFd = -1;
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                data.add(index * size_of::<RawFd>()),
                                (&mut raw as *mut RawFd).cast::<u8>(),
                                size_of::<RawFd>(),
                            );
                        }
                        if raw >= 0 {
                            fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                        }
                    }
                    if !complete {
                        break;
                    }
                }
                (libc::SOL_SOCKET, libc::SCM_CREDENTIALS) => {
                    if length < header + size_of::<libc::ucred>() || length > available {
                        control_invalid = true;
                        break;
                    }
                    let data = unsafe { libc::CMSG_DATA(cmsg) };
                    let cred = unsafe { std::ptr::read_unaligned(data.cast::<libc::ucred>()) };
                    creds = Some(PeerCred::from_ucred(cred));
                }
                _ => {
                    control_invalid = true;
                    if length < header || length > available {
                        break;
                    }
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&message, cmsg) };
        }
        if received == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed the channel",
            ));
        }
        if message.msg_flags & libc::MSG_TRUNC != 0 || received as usize > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "packet exceeds the 65536-byte limit",
            ));
        }
        if control_invalid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control data was truncated or malformed",
            ));
        }
        buffer.truncate(received as usize);
        Ok(Some(Received {
            bytes: buffer,
            fds,
            creds,
        }))
    }
}

impl AsRawFd for SeqPacket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

pub fn verify_stable_credentials(
    stable: PeerCred,
    message: Option<PeerCred>,
    expected_uid: Option<u32>,
) -> Result<(), ProtocolError> {
    if let Some(uid) = expected_uid {
        if stable.uid != uid {
            return Err(ProtocolError::Unauthenticated);
        }
    }
    match message {
        Some(message) if message == stable => Ok(()),
        _ => Err(ProtocolError::Unauthenticated),
    }
}

/// Reads the target PID of a pidfd from `/proc/self/fdinfo`.
pub fn pidfd_pid(fd: RawFd) -> io::Result<u32> {
    let content = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
    for line in content.lines() {
        if let Some(value) = line.strip_prefix("Pid:") {
            return value
                .trim()
                .parse::<u32>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pidfd pid"));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "descriptor is not a pidfd",
    ))
}

/// A pidfd becomes readable when its target process exits.
pub fn pidfd_is_alive(fd: RawFd) -> bool {
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if result < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        return result == 0;
    }
}

pub fn wait_readable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut descriptor = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let result = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Ok(result > 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;

    fn test_id(byte: u8) -> Id {
        Id::from_bytes([byte; 16])
    }

    fn send_raw_with_fds(socket: &SeqPacket, bytes: &[u8], fds: &[RawFd]) -> io::Result<()> {
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr() as *mut libc::c_void,
            iov_len: bytes.len(),
        };
        let control_bytes = unsafe { libc::CMSG_SPACE(size_of_val(fds) as u32) as usize };
        let mut control =
            vec![0 as libc::c_long; control_bytes.div_ceil(size_of::<libc::c_long>())];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = control_bytes;
        let sent = unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&message);
            if cmsg.is_null() {
                return Err(io::Error::other("missing control header"));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of_val(fds) as u32) as usize;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                size_of_val(fds),
            );
            libc::sendmsg(socket.as_raw_fd(), &message, libc::MSG_NOSIGNAL)
        };
        if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn count_open_links(target: &std::path::Path) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("proc fd")
            .filter_map(Result::ok)
            .filter(|entry| std::fs::read_link(entry.path()).is_ok_and(|path| path == target))
            .count()
    }

    #[test]
    fn strict_decoder_rejects_duplicate_keys_trailing_data_and_invalid_utf8() {
        assert!(decode_strict(br#"{"a":1,"a":2}"#).is_err());
        assert!(decode_strict(br#"{"a":{"b":1,"b":2}}"#).is_err());
        assert!(decode_strict(br#"{"type":"heartbeat"} trailing"#).is_err());
        assert!(decode_strict(&[b'{', 0xff, b'}']).is_err());
        assert!(decode_strict(br#"{"type":"heartbeat"}"#).is_ok());
        assert_eq!(
            decode_strict(&vec![b' '; MAX_PACKET + 1]),
            Err(ProtocolError::TooLarge)
        );
    }

    #[test]
    fn packet_parser_enforces_exact_shapes_and_reasons() {
        let id = test_id(0x01);
        let heartbeat = parse_packet(&json!({"type":"heartbeat"})).expect("heartbeat");
        assert_eq!(heartbeat, Packet::Heartbeat);
        assert!(parse_packet(&json!({"type":"heartbeat","extra":true})).is_err());
        assert!(
            parse_packet(&json!({"type":"reply","id":id,"result":{},"error":"conflict"})).is_err()
        );
        assert!(parse_packet(&json!({"type":"reply","id":id,"result":null})).is_err());
        assert!(parse_packet(
            &json!({"type":"event","topic":"startup","sequence":"0","record":{}})
        )
        .is_err());
        assert!(
            parse_packet(&json!({"type":"resync","topic":"startup","error":"conflict"})).is_err()
        );
        assert!(parse_packet(&json!({"type":"call","id":id,"op":"negotiate","args":[]})).is_err());
        let event = parse_packet(&json!({
            "type":"event","topic":"startup","sequence":"1","record":{"ok":true}
        }))
        .expect("event");
        assert_eq!(
            event,
            Packet::Event {
                topic: "startup".into(),
                sequence: Counter(1),
                record: json!({"ok": true}),
            }
        );
    }

    #[test]
    fn encoded_round_trip_preserves_call_reply_and_resync() {
        let id = test_id(0x02);
        let call = decode_packet(&encode_call(&id, "negotiate", json!({}))).expect("call");
        assert_eq!(
            call,
            Packet::Call {
                id: id.clone(),
                op: "negotiate".into(),
                args: json!({}),
            }
        );
        let error = decode_packet(&encode_reply_error(&id, Reason::NotReady)).expect("error");
        assert_eq!(
            error,
            Packet::Reply {
                id: id.clone(),
                result: Err(Reason::NotReady),
            }
        );
        let resync = decode_packet(&encode_resync("startup")).expect("resync");
        assert_eq!(
            resync,
            Packet::Resync {
                topic: "startup".into(),
            }
        );
    }

    #[test]
    fn seqpacket_moves_packets_and_descriptors_between_ends() {
        let (left, right) = SeqPacket::socketpair().expect("socketpair");
        left.set_nonblocking().expect("nonblocking");
        right.set_nonblocking().expect("nonblocking");
        left.send(b"plain").expect("send");
        let received = right.recv().expect("recv").expect("packet");
        assert_eq!(received.bytes, b"plain");
        assert!(received.fds.is_empty());

        let (a, b) = SeqPacket::socketpair().expect("fd pair");
        let (x, _y) = SeqPacket::socketpair().expect("passed fd pair");
        let raw = x.as_raw_fd();
        b.send_with_fds(b"with-fd", &[raw]).expect("send fd");
        let received = a.recv().expect("recv").expect("packet");
        assert_eq!(received.bytes, b"with-fd");
        assert_eq!(received.fds.len(), 1);
    }

    #[test]
    fn rejected_packets_release_received_descriptors() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("fd-lifecycle-target");
        let target = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("target file");
        let canonical = std::fs::canonicalize(&path).expect("canonical path");
        let (sender, receiver) = SeqPacket::socketpair().expect("pair");
        assert_eq!(count_open_links(&canonical), 1);
        send_raw_with_fds(&sender, &vec![b'x'; MAX_PACKET + 1], &[target.as_raw_fd()])
            .expect("raw send with fd");
        let error = receiver
            .recv()
            .expect_err("oversized packet with descriptor must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            count_open_links(&canonical),
            1,
            "received descriptor leaked on oversized rejection"
        );

        let (truncating_sender, truncating_receiver) = SeqPacket::socketpair().expect("pair");
        send_raw_with_fds(
            &truncating_sender,
            b"truncated-control",
            &vec![target.as_raw_fd(); 253],
        )
        .expect("raw send with truncated control");
        let error = truncating_receiver
            .recv()
            .expect_err("truncated control message must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            count_open_links(&canonical),
            1,
            "received descriptors leaked on truncated control rejection"
        );

        let (left, right) = SeqPacket::socketpair().expect("normal pair");
        left.send_with_fds(b"one-fd", &[target.as_raw_fd()])
            .expect("send one fd");
        let received = right.recv().expect("recv").expect("packet");
        assert_eq!(received.bytes, b"one-fd");
        assert_eq!(received.fds.len(), 1);
        drop(received);
        assert_eq!(
            count_open_links(&canonical),
            1,
            "normal one-descriptor transfer must close on drop"
        );
    }

    #[test]
    fn passcred_reports_the_sending_process_credentials() {
        let (left, right) = SeqPacket::socketpair().expect("socketpair");
        left.set_nonblocking().expect("nonblocking");
        left.enable_passcred().expect("passcred");
        right.send(b"first").expect("send");
        let received = left.recv().expect("recv").expect("packet");
        let creds = received.creds.expect("credentials");
        assert_eq!(creds.pid, std::process::id());
        assert_eq!(creds.uid, unsafe { libc::getuid() });
    }

    #[test]
    fn pidfd_identity_and_liveness_use_the_kernel_process_handle() {
        let pid = std::process::id() as libc::pid_t;
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(raw >= 0, "pidfd_open: {}", io::Error::last_os_error());
        let fd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
        assert_eq!(pidfd_pid(fd.as_raw_fd()).expect("pid"), std::process::id());
        assert!(pidfd_is_alive(fd.as_raw_fd()));
    }

    #[test]
    fn stable_peer_verification_rejects_missing_or_changed_identity() {
        let stable = PeerCred {
            pid: 10,
            uid: 1000,
            gid: 1000,
        };
        assert!(verify_stable_credentials(stable, Some(stable), Some(1000)).is_ok());
        assert!(verify_stable_credentials(stable, None, Some(1000)).is_err());
        assert!(verify_stable_credentials(
            stable,
            Some(PeerCred { pid: 11, ..stable }),
            Some(1000)
        )
        .is_err());
        assert!(verify_stable_credentials(stable, Some(stable), Some(1001)).is_err());
    }
}
