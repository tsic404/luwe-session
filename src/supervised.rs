use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;

use serde_json::{json, Map, Value};

use crate::ids::Id;
use crate::protocol::{wait_readable, SeqPacket};
use crate::schema::{Reason, Ref, RefKind};

pub const MAX_RECORD: usize = 16 * 1024;
pub const MAX_STRING: usize = 256;
pub const MAX_ARGV_ITEM: usize = 4096;
pub const MAX_LOCATION_STRING: usize = 4096;
pub const MAX_LOCATION_DEPTH: u8 = 8;

type Bytes = Vec<u8>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionBinding {
    pub login: Ref,
    pub session_instance: Ref,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupervisorReceipt {
    pub target_supervisor: Ref,
    pub supervisor_instance: Ref,
    pub login: Ref,
    pub session_instance: Ref,
    pub supervisor_generation: Id,
    pub expires_at_monotonic_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchApp {
    pub stable_app_id: String,
    pub install_identity_revision: String,
    pub argv: Vec<String>,
    pub working_directory: Option<String>,
    pub requested_location: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchContext {
    pub launch_id: Id,
    pub login: Ref,
    pub domain: Ref,
    pub host_generation: Id,
    pub allowed_endpoints: Vec<Ref>,
    pub app: LaunchApp,
    pub request_id: Id,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetLaunchSupervisorRequest {
    pub request_id: Id,
    pub deadline_monotonic_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegateLaunchRequest {
    pub request_id: Id,
    pub launch_slot: Id,
    pub launch_revision: u64,
    pub target_supervisor: Ref,
    pub supervisor_instance: Ref,
    pub supervisor_generation: Id,
    pub launch_context: LaunchContext,
    pub deadline_monotonic_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegateAccepted {
    pub handoff_id: Id,
    pub supervisor_instance: Ref,
    pub deadline_monotonic_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupervisedError {
    pub reason: Reason,
    pub connection_closed: bool,
}

impl SupervisedError {
    pub fn business_error(reason: Reason) -> Self {
        Self::business(reason)
    }

    fn business(reason: Reason) -> Self {
        Self {
            reason,
            connection_closed: false,
        }
    }

    fn closed(reason: Reason) -> Self {
        Self {
            reason,
            connection_closed: true,
        }
    }

    fn invalid(reason: Reason) -> Self {
        Self::business(reason)
    }
}

impl SessionBinding {
    fn validate(&self) -> Result<(), SupervisedError> {
        if self.login.kind != RefKind::Login
            || self.session_instance.kind != RefKind::SessionInstance
        {
            return Err(SupervisedError::closed(Reason::Unauthenticated));
        }
        Ok(())
    }
}

impl fmt::Display for SupervisedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.reason.as_str())
    }
}

impl std::error::Error for SupervisedError {}

pub fn monotonic_now_ns() -> u64 {
    let mut timestamp: libc::timespec = unsafe { std::mem::zeroed() };
    let result = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut timestamp) };
    assert_eq!(result, 0, "monotonic clock unavailable");
    (timestamp.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(timestamp.tv_nsec as u64)
}

pub fn encode_get_supervisor_request(request: &GetLaunchSupervisorRequest) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "version": 1,
        "operation": "get_launch_supervisor",
        "request_id": request.request_id,
        "deadline_monotonic_ns": request.deadline_monotonic_ns,
    }))
    .expect("get_launch_supervisor serialization")
}

pub fn encode_delegate_launch_request(
    request: &DelegateLaunchRequest,
) -> Result<Bytes, SupervisedError> {
    request.validate()?;
    let bytes = serde_json::to_vec(&json!({
        "version": 1,
        "operation": "delegate_launch",
        "request_id": request.request_id,
        "launch_slot": request.launch_slot,
        "launch_revision": request.launch_revision,
        "target_supervisor": request.target_supervisor,
        "supervisor_instance": request.supervisor_instance,
        "supervisor_generation": request.supervisor_generation,
        "launch_context": launch_context_json(&request.launch_context),
        "deadline_monotonic_ns": request.deadline_monotonic_ns,
    }))
    .map_err(|_| SupervisedError::invalid(Reason::InvalidArgument))?;
    if bytes.len() > MAX_RECORD {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    }
    Ok(bytes)
}

fn launch_context_json(context: &LaunchContext) -> Value {
    let mut app = Map::new();
    app.insert("stable_app_id".into(), json!(context.app.stable_app_id));
    app.insert(
        "install_identity_revision".into(),
        json!(context.app.install_identity_revision),
    );
    app.insert("argv".into(), json!(context.app.argv));
    if let Some(working_directory) = &context.app.working_directory {
        app.insert("working_directory".into(), json!(working_directory));
    }
    if let Some(requested_location) = &context.app.requested_location {
        app.insert("requested_location".into(), requested_location.clone());
    }
    json!({
        "launch_id": context.launch_id,
        "login": context.login,
        "domain": context.domain,
        "host_generation": context.host_generation,
        "allowed_endpoints": context.allowed_endpoints,
        "app": Value::Object(app),
        "request_id": context.request_id,
    })
}

impl DelegateLaunchRequest {
    pub fn validate(&self) -> Result<(), SupervisedError> {
        if self.launch_revision == 0 {
            return Err(SupervisedError::invalid(Reason::InvalidArgument));
        }
        validate_ref_kind(&self.target_supervisor, RefKind::TargetSupervisor)?;
        validate_ref_kind(&self.supervisor_instance, RefKind::SupervisorInstance)?;
        if self.launch_context.request_id != self.request_id {
            return Err(SupervisedError::invalid(Reason::InvalidArgument));
        }
        self.launch_context.validate()
    }
}

impl LaunchContext {
    pub fn validate(&self) -> Result<(), SupervisedError> {
        validate_ref_kind(&self.login, RefKind::Login)?;
        validate_ref_kind(&self.domain, RefKind::Domain)?;
        if self.allowed_endpoints.is_empty() {
            return Err(SupervisedError::invalid(Reason::InvalidArgument));
        }
        let mut endpoints = BTreeSet::new();
        for endpoint in &self.allowed_endpoints {
            validate_ref_kind(endpoint, RefKind::Endpoint)?;
            if !endpoints.insert(endpoint) {
                return Err(SupervisedError::invalid(Reason::InvalidArgument));
            }
        }
        validate_ordinary_string(&self.app.stable_app_id)?;
        validate_ordinary_string(&self.app.install_identity_revision)?;
        for argument in &self.app.argv {
            if argument.len() > MAX_ARGV_ITEM || argument.contains('\0') {
                return Err(SupervisedError::invalid(Reason::InvalidArgument));
            }
        }
        if let Some(working_directory) = &self.app.working_directory {
            if working_directory.is_empty()
                || working_directory.len() > MAX_ARGV_ITEM
                || !working_directory.starts_with('/')
                || working_directory.contains('\0')
            {
                return Err(SupervisedError::invalid(Reason::InvalidArgument));
            }
        }
        if let Some(requested_location) = &self.app.requested_location {
            if !validate_requested_location(requested_location) {
                return Err(SupervisedError::invalid(Reason::InvalidArgument));
            }
        }
        Ok(())
    }
}

pub fn validate_requested_location(value: &Value) -> bool {
    value.is_object() && validate_location_value(value, 1)
}

fn validate_location_value(value: &Value, depth: u8) -> bool {
    match value {
        Value::Object(object) => {
            if depth > MAX_LOCATION_DEPTH {
                return false;
            }
            object.iter().all(|(key, value)| {
                !key.is_empty()
                    && key.len() <= MAX_STRING
                    && validate_location_value(value, depth + 1)
            })
        }
        Value::Array(items) => {
            if depth > MAX_LOCATION_DEPTH {
                return false;
            }
            items
                .iter()
                .all(|item| validate_location_value(item, depth + 1))
        }
        Value::String(text) => text.len() <= MAX_LOCATION_STRING,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        Value::Null | Value::Bool(_) => true,
    }
}

fn validate_ordinary_string(value: &str) -> Result<(), SupervisedError> {
    if value.is_empty() || value.len() > MAX_STRING {
        Err(SupervisedError::invalid(Reason::InvalidArgument))
    } else {
        Ok(())
    }
}

fn validate_ref_kind(value: &Ref, kind: RefKind) -> Result<(), SupervisedError> {
    if value.kind == kind {
        Ok(())
    } else {
        Err(SupervisedError::invalid(Reason::InvalidArgument))
    }
}

enum RawValue {
    Null,
    Bool,
    Number(String),
    String(String),
    Array,
    Object(BTreeMap<String, RawValue>),
    OpaqueObject,
}

struct RawParser<'a> {
    bytes: &'a [u8],
    index: usize,
}

impl<'a> RawParser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, index: 0 }
    }

    fn parse(mut self) -> Result<RawValue, ()> {
        enum Frame {
            Array,
            Object(BTreeMap<String, RawValue>, String),
        }
        let mut stack: Vec<Frame> = Vec::new();
        let mut completed = None;
        loop {
            if completed.is_none() {
                self.skip_whitespace();
                match self.bytes.get(self.index).copied() {
                    Some(b'[') => {
                        self.index += 1;
                        self.skip_whitespace();
                        if self.bytes.get(self.index) == Some(&b']') {
                            self.index += 1;
                            completed = Some(RawValue::Array);
                        } else {
                            stack.push(Frame::Array);
                            continue;
                        }
                    }
                    Some(b'{') => {
                        self.index += 1;
                        self.skip_whitespace();
                        if self.bytes.get(self.index) == Some(&b'}') {
                            self.index += 1;
                            completed = Some(RawValue::Object(BTreeMap::new()));
                        } else {
                            let key = self.parse_object_key()?;
                            stack.push(Frame::Object(BTreeMap::new(), key));
                            continue;
                        }
                    }
                    Some(b'"') => completed = Some(RawValue::String(self.parse_string()?)),
                    Some(b'-' | b'0'..=b'9') => {
                        completed = Some(RawValue::Number(self.parse_number()?));
                    }
                    Some(b't') if self.consume_literal(b"true") => {
                        completed = Some(RawValue::Bool);
                    }
                    Some(b'f') if self.consume_literal(b"false") => {
                        completed = Some(RawValue::Bool);
                    }
                    Some(b'n') if self.consume_literal(b"null") => {
                        completed = Some(RawValue::Null);
                    }
                    _ => return Err(()),
                }
            }
            let value = completed.take().ok_or(())?;
            let Some(frame) = stack.last_mut() else {
                self.skip_whitespace();
                return if self.index == self.bytes.len() {
                    Ok(value)
                } else {
                    Err(())
                };
            };
            match frame {
                Frame::Array => {
                    self.skip_whitespace();
                    match self.bytes.get(self.index).copied() {
                        Some(b',') => self.index += 1,
                        Some(b']') => {
                            self.index += 1;
                            stack.pop();
                            completed = Some(RawValue::Array);
                        }
                        _ => return Err(()),
                    }
                }
                Frame::Object(members, pending_key) => {
                    let key = std::mem::take(pending_key);
                    if members.insert(key, value).is_some() {
                        return Err(());
                    }
                    self.skip_whitespace();
                    match self.bytes.get(self.index).copied() {
                        Some(b'}') => {
                            self.index += 1;
                            let depth = stack.len();
                            let Some(Frame::Object(members, _)) = stack.pop() else {
                                return Err(());
                            };
                            completed = Some(if depth <= 2 {
                                RawValue::Object(members)
                            } else {
                                RawValue::OpaqueObject
                            });
                        }
                        Some(b',') => {
                            self.index += 1;
                            let key = self.parse_object_key()?;
                            let Some(Frame::Object(_, pending_key)) = stack.last_mut() else {
                                return Err(());
                            };
                            *pending_key = key;
                        }
                        _ => return Err(()),
                    }
                }
            }
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(
            self.bytes.get(self.index),
            Some(b' ' | b'\t' | b'\n' | b'\r')
        ) {
            self.index += 1;
        }
    }

    fn parse_object_key(&mut self) -> Result<String, ()> {
        self.skip_whitespace();
        if self.bytes.get(self.index) != Some(&b'"') {
            return Err(());
        }
        let key = self.parse_string()?;
        self.skip_whitespace();
        if self.bytes.get(self.index) != Some(&b':') {
            return Err(());
        }
        self.index += 1;
        Ok(key)
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        let start = self.index;
        self.index += 1;
        loop {
            let byte = *self.bytes.get(self.index).ok_or(())?;
            match byte {
                b'"' => {
                    self.index += 1;
                    break;
                }
                b'\\' => {
                    self.index += 2;
                    if self.index > self.bytes.len() {
                        return Err(());
                    }
                }
                0x20.. => self.index += 1,
                _ => return Err(()),
            }
        }
        serde_json::from_slice(&self.bytes[start..self.index]).map_err(|_| ())
    }

    fn parse_number(&mut self) -> Result<String, ()> {
        let start = self.index;
        if self.bytes[self.index] == b'-' {
            self.index += 1;
        }
        match self.bytes.get(self.index) {
            Some(b'0') => {
                self.index += 1;
                if matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                    return Err(());
                }
            }
            Some(b'1'..=b'9') => {
                self.index += 1;
                while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                    self.index += 1;
                }
            }
            _ => return Err(()),
        }
        if self.bytes.get(self.index) == Some(&b'.') {
            self.index += 1;
            if !matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                self.index += 1;
            }
        }
        if matches!(self.bytes.get(self.index), Some(b'e' | b'E')) {
            self.index += 1;
            if matches!(self.bytes.get(self.index), Some(b'+' | b'-')) {
                self.index += 1;
            }
            if !matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.bytes.get(self.index), Some(b'0'..=b'9')) {
                self.index += 1;
            }
        }
        String::from_utf8(self.bytes[start..self.index].to_vec()).map_err(|_| ())
    }

    fn consume_literal(&mut self, literal: &[u8]) -> bool {
        if self.bytes.get(self.index..self.index + literal.len()) == Some(literal) {
            self.index += literal.len();
            true
        } else {
            false
        }
    }
}

fn parse_record(bytes: &[u8]) -> Result<BTreeMap<String, RawValue>, SupervisedError> {
    if bytes.len() > MAX_RECORD || std::str::from_utf8(bytes).is_err() {
        return Err(SupervisedError::closed(Reason::ProtocolMismatch));
    }
    match RawParser::new(bytes)
        .parse()
        .map_err(|_| SupervisedError::closed(Reason::ProtocolMismatch))?
    {
        RawValue::Object(object) => Ok(object),
        _ => Err(SupervisedError::closed(Reason::ProtocolMismatch)),
    }
}

fn exact_keys(object: &BTreeMap<String, RawValue>, keys: &[&str]) -> bool {
    object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
}

fn validate_version(object: &BTreeMap<String, RawValue>) -> Result<(), SupervisedError> {
    let value = object
        .get("version")
        .ok_or_else(|| SupervisedError::closed(Reason::ProtocolMismatch))?;
    let RawValue::Number(token) = value else {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    };
    if token.contains(['.', 'e', 'E']) {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    }
    if token == "1" {
        Ok(())
    } else {
        Err(SupervisedError::closed(Reason::ProtocolMismatch))
    }
}

fn parse_string<'a>(
    object: &'a BTreeMap<String, RawValue>,
    key: &str,
    max_len: usize,
    allow_empty: bool,
) -> Result<&'a str, SupervisedError> {
    let value = object
        .get(key)
        .ok_or_else(|| SupervisedError::closed(Reason::ProtocolMismatch))?;
    let RawValue::String(value) = value else {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    };
    if (!allow_empty && value.is_empty()) || value.len() > max_len {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    }
    Ok(value)
}

fn parse_id(object: &BTreeMap<String, RawValue>, key: &str) -> Result<Id, SupervisedError> {
    let text = parse_string(object, key, 32, false)?;
    Id::parse(text).map_err(|_| SupervisedError::invalid(Reason::InvalidArgument))
}

fn parse_u64(object: &BTreeMap<String, RawValue>, key: &str) -> Result<u64, SupervisedError> {
    let value = object
        .get(key)
        .ok_or_else(|| SupervisedError::closed(Reason::ProtocolMismatch))?;
    let RawValue::Number(token) = value else {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    };
    if token.contains(['.', 'e', 'E']) {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    }
    token
        .parse::<u64>()
        .map_err(|_| SupervisedError::invalid(Reason::InvalidArgument))
}

fn parse_ref(
    object: &BTreeMap<String, RawValue>,
    key: &str,
    allowed_kinds: &[RefKind],
) -> Result<Ref, SupervisedError> {
    let value = object
        .get(key)
        .ok_or_else(|| SupervisedError::closed(Reason::ProtocolMismatch))?;
    let RawValue::Object(reference) = value else {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    };
    if !exact_keys(reference, &["kind", "id", "generation"]) {
        return Err(SupervisedError::closed(Reason::ProtocolMismatch));
    }
    let kind = match reference.get("kind") {
        Some(RawValue::String(kind)) => kind.as_str(),
        Some(_) => return Err(SupervisedError::invalid(Reason::InvalidArgument)),
        None => return Err(SupervisedError::closed(Reason::ProtocolMismatch)),
    };
    let kind = match kind {
        "login" => RefKind::Login,
        "domain" => RefKind::Domain,
        "endpoint" => RefKind::Endpoint,
        "target_supervisor" => RefKind::TargetSupervisor,
        "supervisor_instance" => RefKind::SupervisorInstance,
        "service_manager_instance" => RefKind::ServiceManagerInstance,
        "session_instance" => RefKind::SessionInstance,
        _ => return Err(SupervisedError::invalid(Reason::InvalidArgument)),
    };
    if !allowed_kinds.contains(&kind) {
        return Err(SupervisedError::invalid(Reason::InvalidArgument));
    }
    let id = parse_id(reference, "id")?;
    let generation = parse_id(reference, "generation")?;
    Ok(Ref::new(kind, id, generation))
}

fn preflight_ref_structure(
    object: &BTreeMap<String, RawValue>,
    keys: &[&str],
) -> Result<(), SupervisedError> {
    for key in keys {
        if let Some(RawValue::Object(reference)) = object.get(*key) {
            if !exact_keys(reference, &["kind", "id", "generation"]) {
                return Err(SupervisedError::closed(Reason::ProtocolMismatch));
            }
        }
    }
    Ok(())
}

pub fn parse_get_supervisor_reply(
    bytes: &[u8],
    binding: &SessionBinding,
    request_id: &Id,
    now_ns: u64,
) -> Result<SupervisorReceipt, SupervisedError> {
    binding.validate()?;
    let object = parse_record(bytes)?;
    let found_keys = [
        "version",
        "request_id",
        "result",
        "target_supervisor",
        "supervisor_instance",
        "login",
        "session_instance",
        "supervisor_generation",
        "expires_at_monotonic_ns",
    ];
    if exact_keys(&object, &found_keys) {
        preflight_ref_structure(
            &object,
            &[
                "target_supervisor",
                "supervisor_instance",
                "login",
                "session_instance",
            ],
        )?;
        validate_version(&object)?;
        if parse_id(&object, "request_id")? != *request_id {
            return Err(SupervisedError::closed(Reason::Unauthenticated));
        }
        let result = parse_string(&object, "result", MAX_STRING, false)?;
        if result != "found" {
            return Err(SupervisedError::closed(Reason::ProtocolMismatch));
        }
        let target_supervisor =
            parse_ref(&object, "target_supervisor", &[RefKind::TargetSupervisor])?;
        let supervisor_instance = parse_ref(
            &object,
            "supervisor_instance",
            &[RefKind::SupervisorInstance],
        )?;
        let login = parse_ref(&object, "login", &[RefKind::Login])?;
        let session_instance = parse_ref(&object, "session_instance", &[RefKind::SessionInstance])?;
        let supervisor_generation = parse_id(&object, "supervisor_generation")?;
        let expires_at_monotonic_ns = parse_u64(&object, "expires_at_monotonic_ns")?;
        if login != binding.login || session_instance != binding.session_instance {
            return Err(SupervisedError::closed(Reason::Unauthenticated));
        }
        if expires_at_monotonic_ns <= now_ns {
            return Err(SupervisedError::business(Reason::Expired));
        }
        return Ok(SupervisorReceipt {
            target_supervisor,
            supervisor_instance,
            login,
            session_instance,
            supervisor_generation,
            expires_at_monotonic_ns,
        });
    }
    if !exact_keys(&object, &["version", "request_id", "result", "error"]) {
        return Err(SupervisedError::closed(Reason::ProtocolMismatch));
    }
    validate_version(&object)?;
    if parse_id(&object, "request_id")? != *request_id {
        return Err(SupervisedError::closed(Reason::Unauthenticated));
    }
    let result = parse_string(&object, "result", MAX_STRING, false)?;
    match result {
        "not_found" => {
            let error = parse_string(&object, "error", MAX_STRING, false)?;
            if error != "not_available" {
                return Err(SupervisedError::closed(Reason::ProtocolMismatch));
            }
            Err(SupervisedError::business(Reason::NotAvailable))
        }
        "error" => {
            let allowed = [
                "invalid_argument",
                "unauthenticated",
                "not_authorized",
                "authority_unavailable",
                "expired",
                "internal",
            ];
            let error = parse_string(&object, "error", MAX_STRING, false)?;
            if !allowed.contains(&error) {
                return Err(SupervisedError::closed(Reason::ProtocolMismatch));
            }
            let reason = manager_error_reason(error)
                .ok_or_else(|| SupervisedError::closed(Reason::ProtocolMismatch))?;
            Err(SupervisedError::business(reason))
        }
        _ => Err(SupervisedError::closed(Reason::ProtocolMismatch)),
    }
}

fn manager_error_reason(error: &str) -> Option<Reason> {
    match error {
        "invalid_argument" => Some(Reason::InvalidArgument),
        "unauthenticated" => Some(Reason::Unauthenticated),
        "not_authorized" => Some(Reason::NotAuthorized),
        "not_available" => Some(Reason::NotAvailable),
        "stale_generation" => Some(Reason::StaleGeneration),
        "authority_unavailable" => Some(Reason::AuthorityUnavailable),
        "expired" => Some(Reason::Expired),
        "busy" => Some(Reason::Busy),
        "internal" => Some(Reason::Internal),
        _ => None,
    }
}

pub fn parse_delegate_launch_reply(
    bytes: &[u8],
    request_id: &Id,
    expected_supervisor_instance: &Ref,
    request_deadline_ns: u64,
    discovery_expiry_ns: u64,
    now_ns: u64,
) -> Result<DelegateAccepted, SupervisedError> {
    if expected_supervisor_instance.kind != RefKind::SupervisorInstance {
        return Err(SupervisedError::closed(Reason::ProtocolMismatch));
    }
    let object = parse_record(bytes)?;
    let accepted_keys = [
        "version",
        "request_id",
        "result",
        "handoff_id",
        "supervisor_instance",
        "deadline_monotonic_ns",
    ];
    if exact_keys(&object, &accepted_keys) {
        preflight_ref_structure(&object, &["supervisor_instance"])?;
        validate_version(&object)?;
        if parse_id(&object, "request_id")? != *request_id {
            return Err(SupervisedError::closed(Reason::Unauthenticated));
        }
        let result = parse_string(&object, "result", MAX_STRING, false)?;
        if result != "accepted" {
            return Err(SupervisedError::closed(Reason::ProtocolMismatch));
        }
        let handoff_id = parse_id(&object, "handoff_id")?;
        let supervisor_instance = parse_ref(
            &object,
            "supervisor_instance",
            &[RefKind::SupervisorInstance],
        )?;
        if supervisor_instance != *expected_supervisor_instance {
            return Err(SupervisedError::closed(Reason::Unauthenticated));
        }
        let deadline_monotonic_ns = parse_u64(&object, "deadline_monotonic_ns")?;
        if deadline_monotonic_ns <= now_ns
            || deadline_monotonic_ns > request_deadline_ns
            || deadline_monotonic_ns > discovery_expiry_ns
        {
            return Err(SupervisedError::closed(Reason::ProtocolMismatch));
        }
        return Ok(DelegateAccepted {
            handoff_id,
            supervisor_instance,
            deadline_monotonic_ns,
        });
    }
    if !exact_keys(&object, &["version", "request_id", "result", "error"]) {
        return Err(SupervisedError::closed(Reason::ProtocolMismatch));
    }
    validate_version(&object)?;
    if parse_id(&object, "request_id")? != *request_id {
        return Err(SupervisedError::closed(Reason::Unauthenticated));
    }
    let result = parse_string(&object, "result", MAX_STRING, false)?;
    match result {
        "rejected" => {
            let allowed = [
                "invalid_argument",
                "unauthenticated",
                "not_authorized",
                "not_available",
                "stale_generation",
                "authority_unavailable",
                "expired",
                "busy",
                "internal",
            ];
            let error = parse_string(&object, "error", MAX_STRING, false)?;
            if !allowed.contains(&error) {
                return Err(SupervisedError::closed(Reason::ProtocolMismatch));
            }
            let reason = manager_error_reason(error)
                .ok_or_else(|| SupervisedError::closed(Reason::ProtocolMismatch))?;
            Err(SupervisedError::business(reason))
        }
        _ => Err(SupervisedError::closed(Reason::ProtocolMismatch)),
    }
}

pub struct SupervisedLaunchClient {
    connection: Option<SeqPacket>,
    binding: SessionBinding,
}

impl SupervisedLaunchClient {
    pub fn new(connection: SeqPacket, binding: SessionBinding) -> Self {
        Self {
            connection: Some(connection),
            binding,
        }
    }

    pub fn binding(&self) -> &SessionBinding {
        &self.binding
    }

    pub fn is_closed(&self) -> bool {
        self.connection.is_none()
    }

    pub fn get_launch_supervisor(
        &mut self,
        request: &GetLaunchSupervisorRequest,
    ) -> Result<SupervisorReceipt, SupervisedError> {
        if let Err(error) = self.binding.validate() {
            return Err(self.fail_closed(error.reason));
        }
        let now = monotonic_now_ns();
        if request.deadline_monotonic_ns <= now {
            return Err(SupervisedError::business(Reason::Expired));
        }
        let bytes = encode_get_supervisor_request(request);
        let received = self.exchange(&bytes, request.deadline_monotonic_ns)?;
        let received_at = monotonic_now_ns();
        if received_at >= request.deadline_monotonic_ns {
            return Err(self.fail_closed(Reason::Expired));
        }
        let result =
            parse_get_supervisor_reply(&received, &self.binding, &request.request_id, received_at);
        self.finish(result)
    }

    pub fn delegate_launch(
        &mut self,
        request: &DelegateLaunchRequest,
        discovery_expiry_ns: u64,
    ) -> Result<DelegateAccepted, SupervisedError> {
        if let Err(error) = self.binding.validate() {
            return Err(self.fail_closed(error.reason));
        }
        request.validate()?;
        let now = monotonic_now_ns();
        if request.deadline_monotonic_ns <= now {
            return Err(SupervisedError::business(Reason::Expired));
        }
        if discovery_expiry_ns <= now {
            return Err(SupervisedError::business(Reason::Expired));
        }
        let bytes = encode_delegate_launch_request(request)?;
        let received = self.exchange(&bytes, request.deadline_monotonic_ns)?;
        let received_at = monotonic_now_ns();
        if received_at >= request.deadline_monotonic_ns {
            return Err(self.fail_closed(Reason::Expired));
        }
        let result = parse_delegate_launch_reply(
            &received,
            &request.request_id,
            &request.supervisor_instance,
            request.deadline_monotonic_ns,
            discovery_expiry_ns,
            received_at,
        );
        self.finish(result)
    }

    fn exchange(&mut self, bytes: &[u8], deadline_ns: u64) -> Result<Bytes, SupervisedError> {
        if bytes.len() > MAX_RECORD {
            return Err(SupervisedError::business(Reason::InvalidArgument));
        }
        let fd = match self.connection.as_ref() {
            Some(connection) => {
                let fd = connection.as_raw_fd();
                if connection.send(bytes).is_err() {
                    return Err(self.fail_closed(Reason::Unauthenticated));
                }
                fd
            }
            None => return Err(SupervisedError::closed(Reason::Unauthenticated)),
        };
        loop {
            let now = monotonic_now_ns();
            if now >= deadline_ns {
                return Err(self.fail_closed(Reason::Expired));
            }
            let remaining_ms = ((deadline_ns - now).saturating_add(999_999) / 1_000_000)
                .clamp(1, i32::MAX as u64) as i32;
            match wait_readable(fd, remaining_ms) {
                Ok(false) => continue,
                Ok(true) => {
                    let received = match self.connection.as_ref().expect("connection open").recv() {
                        Ok(Some(received)) => received,
                        Ok(None) => continue,
                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                            return Err(self.fail_closed(Reason::Unauthenticated));
                        }
                        Err(_) => return Err(self.fail_closed(Reason::AuthorityUnavailable)),
                    };
                    if !received.fds.is_empty() {
                        return Err(self.fail_closed(Reason::ProtocolMismatch));
                    }
                    if monotonic_now_ns() >= deadline_ns {
                        return Err(self.fail_closed(Reason::Expired));
                    }
                    return Ok(received.bytes);
                }
                Err(_) => return Err(self.fail_closed(Reason::AuthorityUnavailable)),
            }
        }
    }

    fn finish<T>(&mut self, result: Result<T, SupervisedError>) -> Result<T, SupervisedError> {
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                if error.connection_closed {
                    self.connection = None;
                }
                Err(error)
            }
        }
    }

    fn fail_closed(&mut self, reason: Reason) -> SupervisedError {
        self.connection = None;
        SupervisedError::closed(reason)
    }
}

pub trait LaunchDelegate {
    fn get_launch_supervisor(
        &mut self,
        request: &GetLaunchSupervisorRequest,
    ) -> Result<SupervisorReceipt, SupervisedError>;

    fn delegate_launch(
        &mut self,
        request: &DelegateLaunchRequest,
        discovery_expiry_ns: u64,
    ) -> Result<DelegateAccepted, SupervisedError>;
}

impl LaunchDelegate for SupervisedLaunchClient {
    fn get_launch_supervisor(
        &mut self,
        request: &GetLaunchSupervisorRequest,
    ) -> Result<SupervisorReceipt, SupervisedError> {
        SupervisedLaunchClient::get_launch_supervisor(self, request)
    }

    fn delegate_launch(
        &mut self,
        request: &DelegateLaunchRequest,
        discovery_expiry_ns: u64,
    ) -> Result<DelegateAccepted, SupervisedError> {
        SupervisedLaunchClient::delegate_launch(self, request, discovery_expiry_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::test_support::{id, login_ref};
    use std::thread;
    use std::time::Duration;

    fn login() -> Ref {
        login_ref(0x11, 0x12)
    }

    fn session_instance() -> Ref {
        Ref::new(RefKind::SessionInstance, id(0x66), id(0x67))
    }

    fn binding() -> SessionBinding {
        SessionBinding {
            login: login(),
            session_instance: session_instance(),
        }
    }

    fn target_supervisor() -> Ref {
        Ref::new(RefKind::TargetSupervisor, id(0x64), id(0x65))
    }

    fn supervisor_instance() -> Ref {
        Ref::new(RefKind::SupervisorInstance, id(0x62), id(0x63))
    }

    fn endpoint() -> Ref {
        Ref::new(RefKind::Endpoint, id(0x71), id(0x72))
    }

    fn request(now: u64) -> DelegateLaunchRequest {
        let request_id = id(0x21);
        DelegateLaunchRequest {
            request_id: request_id.clone(),
            launch_slot: id(0x52),
            launch_revision: 3,
            target_supervisor: target_supervisor(),
            supervisor_instance: supervisor_instance(),
            supervisor_generation: id(0x68),
            launch_context: LaunchContext {
                launch_id: id(0x41),
                login: login(),
                domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
                host_generation: id(0x15),
                allowed_endpoints: vec![endpoint()],
                app: LaunchApp {
                    stable_app_id: "org.luwe.Terminal".into(),
                    install_identity_revision: "rev-1".into(),
                    argv: vec!["--new-tab".into(), String::new()],
                    working_directory: Some("/home/user".into()),
                    requested_location: Some(json!({"path": "/home/user", "line": 1})),
                },
                request_id: request_id.clone(),
            },
            deadline_monotonic_ns: now + 30_000_000,
        }
    }

    fn found_value(request_id: &Id, now: u64) -> Value {
        json!({
            "version": 1,
            "request_id": request_id,
            "result": "found",
            "target_supervisor": target_supervisor(),
            "supervisor_instance": supervisor_instance(),
            "login": login(),
            "session_instance": session_instance(),
            "supervisor_generation": id(0x68),
            "expires_at_monotonic_ns": now + 20_000_000,
        })
    }

    fn accepted_value(request_id: &Id, now: u64) -> Value {
        json!({
            "version": 1,
            "request_id": request_id,
            "result": "accepted",
            "handoff_id": id(0x61),
            "supervisor_instance": supervisor_instance(),
            "deadline_monotonic_ns": now + 10_000_000,
        })
    }

    fn server_once(reply: Vec<u8>) -> (SupervisedLaunchClient, thread::JoinHandle<()>) {
        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let handle = thread::spawn(move || {
            let received = server.recv().expect("recv").expect("request");
            assert!(!received.bytes.is_empty());
            server.send(&reply).expect("reply");
        });
        (SupervisedLaunchClient::new(client, binding()), handle)
    }

    fn raw_found_record(
        version: &str,
        request_id: &Id,
        login_json: &str,
        target_supervisor_json: &str,
        expiry: &str,
    ) -> Vec<u8> {
        format!(
            concat!(
                "{{\"version\":{},\"request_id\":\"{}\",\"result\":\"found\",",
                "\"target_supervisor\":{},\"supervisor_instance\":{},",
                "\"login\":{},\"session_instance\":{},",
                "\"supervisor_generation\":\"{}\",",
                "\"expires_at_monotonic_ns\":{}}}"
            ),
            version,
            request_id.as_str(),
            target_supervisor_json,
            serde_json::to_string(&supervisor_instance()).unwrap(),
            login_json,
            serde_json::to_string(&session_instance()).unwrap(),
            id(0x68).as_str(),
            expiry,
        )
        .into_bytes()
    }

    fn raw_accepted_record(
        version: &str,
        request_id: &Id,
        supervisor_instance_json: &str,
        deadline: &str,
    ) -> Vec<u8> {
        format!(
            concat!(
                "{{\"version\":{},\"request_id\":\"{}\",\"result\":\"accepted\",",
                "\"handoff_id\":\"{}\",\"supervisor_instance\":{},",
                "\"deadline_monotonic_ns\":{}}}"
            ),
            version,
            request_id.as_str(),
            id(0x61).as_str(),
            supervisor_instance_json,
            deadline,
        )
        .into_bytes()
    }

    fn raw_ref_without_generation(value: &Ref) -> String {
        format!(
            r#"{{"kind":"{}","id":"{}"}}"#,
            serde_json::to_string(&value.kind)
                .unwrap()
                .trim_matches('"'),
            value.id.as_str(),
        )
    }

    fn raw_ref_with_extra_key(value: &Ref) -> String {
        format!(
            r#"{{"kind":"{}","id":"{}","generation":"{}","extra":1}}"#,
            serde_json::to_string(&value.kind)
                .unwrap()
                .trim_matches('"'),
            value.id.as_str(),
            value.generation.as_str(),
        )
    }

    fn raw_ref_with_kind(value: &Ref, kind: &str) -> String {
        format!(
            r#"{{"kind":"{kind}","id":"{}","generation":"{}"}}"#,
            value.id.as_str(),
            value.generation.as_str(),
        )
    }

    #[test]
    fn raw_discovery_tokens_and_structural_key_sets_are_classified_first() {
        let now = 100_000u64;
        let request_id = id(0x20);
        let login_json = serde_json::to_string(&login()).unwrap();
        let target_json = serde_json::to_string(&target_supervisor()).unwrap();
        let login_missing_generation = raw_ref_without_generation(&login());
        let target_extra_key = raw_ref_with_extra_key(&target_supervisor());
        let login_wrong_kind = raw_ref_with_kind(&login(), "domain");
        let expiry = "100020000";

        let cases = [
            (
                raw_found_record(
                    "18446744073709551616",
                    &request_id,
                    &login_json,
                    &target_json,
                    expiry,
                ),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                raw_found_record("1e309", &request_id, &login_json, &target_json, expiry),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_found_record("1e-9999", &request_id, &login_json, &target_json, expiry),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_found_record("1.0", &request_id, &login_json, &target_json, expiry),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_found_record(
                    "1",
                    &request_id,
                    &login_missing_generation,
                    &target_json,
                    expiry,
                ),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                raw_found_record(
                    "1e309",
                    &request_id,
                    &login_missing_generation,
                    &target_json,
                    expiry,
                ),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                raw_found_record("\"1\"", &request_id, &login_json, &target_extra_key, expiry),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                raw_found_record(
                    "\"1\"",
                    &request_id,
                    &login_wrong_kind,
                    &target_json,
                    expiry,
                ),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_found_record(
                    "1",
                    &request_id,
                    &login_json,
                    &target_json,
                    "18446744073709551616",
                ),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_found_record("1", &request_id, &login_json, &target_json, "1e3"),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_found_record("1", &request_id, &login_json, &target_json, "10000000.0"),
                Reason::InvalidArgument,
                false,
            ),
        ];
        for (bytes, reason, closed) in cases {
            let error =
                parse_get_supervisor_reply(&bytes, &binding(), &request_id, now + 1).unwrap_err();
            let rendered = String::from_utf8_lossy(&bytes);
            assert_eq!(error.reason, reason, "{rendered}");
            assert_eq!(error.connection_closed, closed, "{rendered}");
        }

        let receipt = parse_get_supervisor_reply(
            &raw_found_record("1", &request_id, &login_json, &target_json, expiry),
            &binding(),
            &request_id,
            now + 1,
        )
        .expect("baseline raw receipt");
        assert_eq!(receipt.target_supervisor, target_supervisor());
    }

    #[test]
    fn raw_delegate_tokens_and_structural_key_sets_are_classified_first() {
        let now = 100_000u64;
        let request = request(now);
        let request_id = request.request_id.clone();
        let discovery_expiry = now + 20_000_000;
        let supervisor_json = serde_json::to_string(&supervisor_instance()).unwrap();
        let supervisor_missing_generation = raw_ref_without_generation(&supervisor_instance());
        let supervisor_extra_key = raw_ref_with_extra_key(&supervisor_instance());
        let supervisor_wrong_kind = raw_ref_with_kind(&supervisor_instance(), "target_supervisor");
        let deadline = (now + 10_000_000).to_string();

        let cases = [
            (
                raw_accepted_record(
                    "18446744073709551616",
                    &request_id,
                    &supervisor_json,
                    &deadline,
                ),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                raw_accepted_record("1e309", &request_id, &supervisor_json, &deadline),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_accepted_record("1.0", &request_id, &supervisor_json, &deadline),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_accepted_record(
                    "\"1\"",
                    &request_id,
                    &supervisor_missing_generation,
                    &deadline,
                ),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                raw_accepted_record("1e309", &request_id, &supervisor_extra_key, &deadline),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                raw_accepted_record("\"1\"", &request_id, &supervisor_wrong_kind, &deadline),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_accepted_record("1", &request_id, &supervisor_json, "1e3"),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_accepted_record("1", &request_id, &supervisor_json, "18446744073709551616"),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_accepted_record("1", &request_id, &supervisor_json, "10000000.0"),
                Reason::InvalidArgument,
                false,
            ),
            (
                raw_accepted_record("1", &request_id, &supervisor_json, "-1"),
                Reason::InvalidArgument,
                false,
            ),
        ];
        for (bytes, reason, closed) in cases {
            let error = parse_delegate_launch_reply(
                &bytes,
                &request_id,
                &supervisor_instance(),
                request.deadline_monotonic_ns,
                discovery_expiry,
                now + 1,
            )
            .unwrap_err();
            let rendered = String::from_utf8_lossy(&bytes);
            assert_eq!(error.reason, reason, "{rendered}");
            assert_eq!(error.connection_closed, closed, "{rendered}");
        }

        let accepted = parse_delegate_launch_reply(
            &raw_accepted_record("1", &request_id, &supervisor_json, &deadline),
            &request_id,
            &supervisor_instance(),
            request.deadline_monotonic_ns,
            discovery_expiry,
            now + 1,
        )
        .expect("baseline raw acceptance");
        assert_eq!(accepted.handoff_id, id(0x61));
    }

    #[test]
    fn encodes_exact_get_supervisor_and_delegate_launch_requests() {
        let now = 1_000_000_000u64;
        let request_id = id(0x20);
        let discovery = encode_get_supervisor_request(&GetLaunchSupervisorRequest {
            request_id: request_id.clone(),
            deadline_monotonic_ns: now + 20,
        });
        let value: Value = serde_json::from_slice(&discovery).expect("json");
        assert_eq!(
            value,
            json!({
                "version": 1,
                "operation": "get_launch_supervisor",
                "request_id": request_id,
                "deadline_monotonic_ns": now + 20,
            })
        );

        let delegate = request(now);
        let bytes = encode_delegate_launch_request(&delegate).expect("encode");
        let value: Value = serde_json::from_slice(&bytes).expect("json");
        let object = value.as_object().expect("object");
        assert_eq!(object.len(), 10);
        assert_eq!(object["version"], 1);
        assert_eq!(object["operation"], "delegate_launch");
        assert_eq!(object["request_id"], json!(delegate.request_id));
        assert_eq!(object["launch_slot"], json!(id(0x52)));
        assert_eq!(object["launch_revision"], 3);
        let context = object["launch_context"].as_object().expect("context");
        assert_eq!(context.len(), 7);
        assert_eq!(context["request_id"], json!(delegate.request_id));
        assert_eq!(context["allowed_endpoints"], json!(vec![endpoint()]));
        let app = context["app"].as_object().expect("app");
        assert_eq!(app.len(), 5);
        assert_eq!(app["argv"], json!(["--new-tab", ""]));
        assert_eq!(app["working_directory"], "/home/user");
        assert_eq!(
            app["requested_location"],
            json!({"path": "/home/user", "line": 1})
        );
        for forbidden in [
            "executable",
            "environment",
            "credentials",
            "slot",
            "pid",
            "proof",
        ] {
            assert!(!app.contains_key(forbidden));
            assert!(!context.contains_key(forbidden));
        }
    }

    #[test]
    fn parses_discovery_receipt_and_accepts_strict_identity_and_expiry() {
        let now = 100_000u64;
        let request_id = id(0x20);
        let receipt = parse_get_supervisor_reply(
            &serde_json::to_vec(&found_value(&request_id, now)).unwrap(),
            &binding(),
            &request_id,
            now + 1,
        )
        .expect("receipt");
        assert_eq!(receipt.target_supervisor, target_supervisor());
        assert_eq!(receipt.supervisor_instance, supervisor_instance());
        assert_eq!(receipt.login, login());
        assert_eq!(receipt.session_instance, session_instance());
        assert_eq!(receipt.supervisor_generation, id(0x68));
        assert_eq!(receipt.expires_at_monotonic_ns, now + 20_000_000);

        let expired = parse_get_supervisor_reply(
            &serde_json::to_vec(&found_value(&request_id, now)).unwrap(),
            &binding(),
            &request_id,
            now + 20_000_000,
        )
        .expect_err("expired receipt");
        assert_eq!(expired.reason, Reason::Expired);
        assert!(!expired.connection_closed);
    }

    #[test]
    fn rejects_malformed_discovery_envelopes_and_closes() {
        let now = 100_000u64;
        let request_id = id(0x20);
        let cases = [
            (
                json!({"version": "1", "request_id": request_id, "result": "not_found", "error": "not_available"}),
                Reason::InvalidArgument,
                false,
            ),
            (
                json!({"version": true, "request_id": request_id, "result": "not_found", "error": "not_available"}),
                Reason::InvalidArgument,
                false,
            ),
            (
                json!({"version": null, "request_id": request_id, "result": "not_found", "error": "not_available"}),
                Reason::InvalidArgument,
                false,
            ),
            (
                json!({"version": 1.0, "request_id": request_id, "result": "not_found", "error": "not_available"}),
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = json!({"version": 1, "request_id": request_id, "result": "not_found", "error": "not_available"});
                    value["version"] = serde_json::from_str("1e0").unwrap();
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                json!({"version": 2, "request_id": request_id, "result": "not_found", "error": "not_available"}),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                json!({"version": 0, "request_id": request_id, "result": "not_found", "error": "not_available"}),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                json!({"version": 1, "request_id": id(0x21), "result": "not_found", "error": "not_available"}),
                Reason::Unauthenticated,
                true,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "not_found", "error": "busy"}),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "error", "error": "stale_generation"}),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value
                        .as_object_mut()
                        .unwrap()
                        .insert("extra".into(), json!(true));
                    value
                },
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value.as_object_mut().unwrap().remove("result");
                    value
                },
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["login"] = json!(Ref::new(RefKind::Domain, id(0x11), id(0x12)));
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["target_supervisor"]["kind"] = json!("unknown");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["target_supervisor"] = json!(7);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["target_supervisor"]
                        .as_object_mut()
                        .unwrap()
                        .remove("generation");
                    value
                },
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["request_id"] = json!(7);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["request_id"] = json!(id(0x2a).as_str().to_uppercase());
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["request_id"] = json!("");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["request_id"] = json!("a".repeat(33));
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["login"]["id"] = json!("");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["version"] = json!(-1);
                    value
                },
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["expires_at_monotonic_ns"] = json!("later");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["expires_at_monotonic_ns"] = json!(-1);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["expires_at_monotonic_ns"] = json!(1.5);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["expires_at_monotonic_ns"] =
                        serde_json::from_str("18446744073709551616").unwrap();
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["result"] = json!(true);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "error", "error": 7}),
                Reason::InvalidArgument,
                false,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "unknown", "error": "not_available"}),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = found_value(&request_id, now);
                    value["session_instance"] =
                        json!(Ref::new(RefKind::SessionInstance, id(0x99), id(0x99)));
                    value
                },
                Reason::Unauthenticated,
                true,
            ),
        ];
        for (value, reason, closed) in cases {
            let error = parse_get_supervisor_reply(
                &serde_json::to_vec(&value).unwrap(),
                &binding(),
                &request_id,
                now,
            )
            .expect_err("must reject");
            assert_eq!(error.reason, reason);
            assert_eq!(error.connection_closed, closed);
        }

        let oversized = vec![b' '; MAX_RECORD + 1];
        let error =
            parse_get_supervisor_reply(&oversized, &binding(), &request_id, now).unwrap_err();
        assert!(error.connection_closed);
    }

    #[test]
    fn keeps_connection_usable_after_complete_business_errors() {
        let now = monotonic_now_ns();
        let request_id = id(0x20);
        for (value, expected) in [
            (
                json!({"version": 1, "request_id": request_id, "result": "not_found", "error": "not_available"}),
                Reason::NotAvailable,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "error", "error": "not_authorized"}),
                Reason::NotAuthorized,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "error", "error": "authority_unavailable"}),
                Reason::AuthorityUnavailable,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "error", "error": "expired"}),
                Reason::Expired,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "error", "error": "internal"}),
                Reason::Internal,
            ),
        ] {
            let error = parse_get_supervisor_reply(
                &serde_json::to_vec(&value).unwrap(),
                &binding(),
                &request_id,
                now,
            )
            .unwrap_err();
            assert_eq!(error.reason, expected);
            assert!(!error.connection_closed);
        }

        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let handle = thread::spawn(move || {
            let first = server.recv().unwrap().expect("first");
            assert!(!first.bytes.is_empty());
            server
                .send(
                    serde_json::to_vec(&json!({
                        "version": 1,
                        "request_id": id(0x20),
                        "result": "error",
                        "error": "not_authorized",
                    }))
                    .unwrap()
                    .as_slice(),
                )
                .unwrap();
            let second = server.recv().unwrap().expect("second");
            assert!(!second.bytes.is_empty());
            server
                .send(
                    serde_json::to_vec(&found_value(&id(0x22), monotonic_now_ns()))
                        .unwrap()
                        .as_slice(),
                )
                .unwrap();
        });
        let mut client = SupervisedLaunchClient::new(client, binding());
        let first = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x20),
                deadline_monotonic_ns: monotonic_now_ns() + 50_000_000,
            })
            .unwrap_err();
        assert_eq!(first.reason, Reason::NotAuthorized);
        assert!(!first.connection_closed);
        assert!(!client.is_closed());
        let receipt = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x22),
                deadline_monotonic_ns: monotonic_now_ns() + 50_000_000,
            })
            .expect("reuse connection");
        assert_eq!(receipt.target_supervisor, target_supervisor());
        handle.join().unwrap();
    }

    #[test]
    fn rejects_malformed_delegate_replies_and_enforces_deadline_bounds() {
        let now = 100_000u64;
        let request = request(now);
        let request_id = request.request_id.clone();
        let discovery_expiry = now + 20_000_000;
        let accepted = parse_delegate_launch_reply(
            &serde_json::to_vec(&accepted_value(&request_id, now)).unwrap(),
            &request_id,
            &supervisor_instance(),
            request.deadline_monotonic_ns,
            discovery_expiry,
            now + 1,
        )
        .expect("accepted");
        assert_eq!(accepted.handoff_id, id(0x61));
        assert_eq!(accepted.deadline_monotonic_ns, now + 10_000_000);

        for deadline in [
            now,
            now - 1,
            request.deadline_monotonic_ns + 1,
            discovery_expiry + 1,
        ] {
            let mut value = accepted_value(&request_id, now);
            value["deadline_monotonic_ns"] = json!(deadline);
            let error = parse_delegate_launch_reply(
                &serde_json::to_vec(&value).unwrap(),
                &request_id,
                &supervisor_instance(),
                request.deadline_monotonic_ns,
                discovery_expiry,
                now + 1,
            )
            .unwrap_err();
            assert!(error.connection_closed);
        }

        let cases = [
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["request_id"] = json!(id(0x22));
                    value
                },
                Reason::Unauthenticated,
                true,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["supervisor_instance"] =
                        json!(Ref::new(RefKind::SupervisorInstance, id(0x90), id(0x91)));
                    value
                },
                Reason::Unauthenticated,
                true,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["version"] = json!(true);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["version"] = json!("1");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["version"] = json!(1.0);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["version"] = json!(2);
                    value
                },
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["request_id"] = json!(7);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["handoff_id"] = json!(id(0x6a).as_str().to_uppercase());
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["handoff_id"] = json!("");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["handoff_id"] = json!(7);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["supervisor_instance"]["kind"] = json!("unknown");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["supervisor_instance"] = json!("bad");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["deadline_monotonic_ns"] = json!("later");
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["deadline_monotonic_ns"] = json!(-1);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["deadline_monotonic_ns"] = json!(1.5);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["deadline_monotonic_ns"] =
                        serde_json::from_str("18446744073709551616").unwrap();
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["deadline_monotonic_ns"] = serde_json::from_str("1e3").unwrap();
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["result"] = json!(true);
                    value
                },
                Reason::InvalidArgument,
                false,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value["result"] = json!("unknown");
                    value
                },
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value
                        .as_object_mut()
                        .unwrap()
                        .insert("extra".into(), json!(1));
                    value
                },
                Reason::ProtocolMismatch,
                true,
            ),
            (
                {
                    let mut value = accepted_value(&request_id, now);
                    value.as_object_mut().unwrap().remove("handoff_id");
                    value
                },
                Reason::ProtocolMismatch,
                true,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "rejected", "error": "not_a_code"}),
                Reason::ProtocolMismatch,
                true,
            ),
            (
                json!({"version": 1, "request_id": request_id, "result": "rejected", "error": 7}),
                Reason::InvalidArgument,
                false,
            ),
        ];
        for (value, reason, closed) in cases {
            let error = parse_delegate_launch_reply(
                &serde_json::to_vec(&value).unwrap(),
                &request_id,
                &supervisor_instance(),
                request.deadline_monotonic_ns,
                discovery_expiry,
                now + 1,
            )
            .unwrap_err();
            assert_eq!(error.reason, reason);
            assert_eq!(error.connection_closed, closed);
        }

        for error_code in [
            "invalid_argument",
            "unauthenticated",
            "not_authorized",
            "not_available",
            "stale_generation",
            "authority_unavailable",
            "expired",
            "busy",
            "internal",
        ] {
            let value = json!({
                "version": 1,
                "request_id": request_id,
                "result": "rejected",
                "error": error_code,
            });
            let error = parse_delegate_launch_reply(
                &serde_json::to_vec(&value).unwrap(),
                &request_id,
                &supervisor_instance(),
                request.deadline_monotonic_ns,
                discovery_expiry,
                now + 1,
            )
            .unwrap_err();
            assert!(!error.connection_closed);
        }
    }

    #[test]
    fn validates_delegate_request_context_and_location_limits() {
        let now = 1_000_000u64;
        let valid = request(now);
        assert!(valid.validate().is_ok());

        let mut invalid = valid.clone();
        invalid.launch_revision = 0;
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.target_supervisor = Ref::new(RefKind::SupervisorInstance, id(0x64), id(0x65));
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.request_id = id(0x22);
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.allowed_endpoints.clear();
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.allowed_endpoints = vec![endpoint(), endpoint()];
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.allowed_endpoints =
            vec![Ref::new(RefKind::Domain, id(0x71), id(0x72))];
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.app.stable_app_id.clear();
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.app.install_identity_revision = "x".repeat(257);
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.app.argv = vec!["x".repeat(4097)];
        assert!(invalid.validate().is_err());

        for directory in [
            String::new(),
            "relative".into(),
            "x".repeat(4097),
            "/tmp\0x".into(),
        ] {
            let mut invalid = valid.clone();
            invalid.launch_context.app.working_directory = Some(directory);
            assert!(invalid.validate().is_err());
        }

        let mut invalid = valid.clone();
        invalid.launch_context.app.requested_location = Some(json!("not-an-object"));
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.app.requested_location = Some(
            json!({"nested": {"nested": {"nested": {"nested": {"nested": {"nested": {"nested": {"nested": {"nested": 1}}}}}}}}}),
        );
        assert!(invalid.validate().is_err());

        let mut invalid = valid.clone();
        invalid.launch_context.app.requested_location = Some(serde_json::from_str("1e3").unwrap());
        assert!(invalid.validate().is_err());

        let mut accepted = valid.clone();
        accepted.launch_context.app.requested_location = Some(json!({
            "value": serde_json::from_str::<Value>("-9223372036854775808").unwrap()
        }));
        assert!(accepted.validate().is_ok());
        accepted.launch_context.app.requested_location = Some(json!({
            "value": serde_json::from_str::<Value>("18446744073709551615").unwrap()
        }));
        assert!(accepted.validate().is_ok());

        let mut oversized = valid.clone();
        oversized.launch_context.app.argv = vec!["x".repeat(4096); 5];
        assert_eq!(
            encode_delegate_launch_request(&oversized)
                .unwrap_err()
                .reason,
            Reason::InvalidArgument
        );
    }

    #[test]
    fn invalid_argument_is_a_business_rejection_and_keeps_connection_usable() {
        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let now = monotonic_now_ns();
        let discovery_one = GetLaunchSupervisorRequest {
            request_id: id(0x20),
            deadline_monotonic_ns: now + 500_000_000,
        };
        let discovery_two = GetLaunchSupervisorRequest {
            request_id: id(0x22),
            deadline_monotonic_ns: now + 500_000_000,
        };
        let mut delegate_one = request(now);
        delegate_one.deadline_monotonic_ns = now + 500_000_000;
        let mut delegate_two = delegate_one.clone();
        delegate_two.request_id = id(0x23);
        delegate_two.launch_context.request_id = id(0x23);
        let handle = thread::spawn(move || {
            let first = server.recv().unwrap().expect("first discovery");
            let first_value: Value = serde_json::from_slice(&first.bytes).unwrap();
            let first_request_id = first_value["request_id"].clone();
            let invalid_version = json!({
                "version": "1",
                "request_id": first_request_id,
                "result": "not_found",
                "error": "not_available",
            });
            server
                .send(&serde_json::to_vec(&invalid_version).unwrap())
                .unwrap();

            let second = server.recv().unwrap().expect("second discovery");
            let second_value: Value = serde_json::from_slice(&second.bytes).unwrap();
            let second_request_id = second_value["request_id"].clone();
            let found = json!({
                "version": 1,
                "request_id": second_request_id,
                "result": "found",
                "target_supervisor": target_supervisor(),
                "supervisor_instance": supervisor_instance(),
                "login": login(),
                "session_instance": session_instance(),
                "supervisor_generation": id(0x68),
                "expires_at_monotonic_ns": now + 400_000_000,
            });
            server.send(&serde_json::to_vec(&found).unwrap()).unwrap();

            let third = server.recv().unwrap().expect("first delegate");
            let third_value: Value = serde_json::from_slice(&third.bytes).unwrap();
            let third_request_id = third_value["request_id"].clone();
            let invalid_argument = json!({
                "version": 1,
                "request_id": third_request_id,
                "result": "rejected",
                "error": "invalid_argument",
            });
            server
                .send(&serde_json::to_vec(&invalid_argument).unwrap())
                .unwrap();

            let fourth = server.recv().unwrap().expect("second delegate");
            let fourth_value: Value = serde_json::from_slice(&fourth.bytes).unwrap();
            let fourth_request_id = fourth_value["request_id"].clone();
            let accepted = json!({
                "version": 1,
                "request_id": fourth_request_id,
                "result": "accepted",
                "handoff_id": id(0x61),
                "supervisor_instance": supervisor_instance(),
                "deadline_monotonic_ns": now + 100_000_000,
            });
            server
                .send(&serde_json::to_vec(&accepted).unwrap())
                .unwrap();
        });

        let mut client = SupervisedLaunchClient::new(client, binding());
        let first = client.get_launch_supervisor(&discovery_one).unwrap_err();
        assert_eq!(first.reason, Reason::InvalidArgument);
        assert!(!first.connection_closed);
        assert!(!client.is_closed());

        let receipt = client
            .get_launch_supervisor(&discovery_two)
            .expect("connection remains reusable after invalid_argument");
        assert_eq!(receipt.login, login());

        let third = client
            .delegate_launch(&delegate_one, receipt.expires_at_monotonic_ns)
            .unwrap_err();
        assert_eq!(third.reason, Reason::InvalidArgument);
        assert!(!third.connection_closed);
        assert!(!client.is_closed());

        let accepted = client
            .delegate_launch(&delegate_two, receipt.expires_at_monotonic_ns)
            .expect("delegate connection remains reusable after invalid_argument");
        assert_eq!(accepted.handoff_id, id(0x61));
        handle.join().unwrap();
    }

    #[test]
    fn client_delegates_and_handles_busy_rejection_without_closing() {
        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let request_now = monotonic_now_ns();
        let discovery_id = id(0x20);
        let delegate = request(request_now);
        let delegate_request_id = delegate.request_id.clone();
        let discovery_id_for_server = discovery_id.clone();
        let delegate_for_server = delegate.clone();
        let handle = thread::spawn(move || {
            let first = server.recv().unwrap().expect("discovery");
            let value: Value = serde_json::from_slice(&first.bytes).unwrap();
            assert_eq!(
                value,
                json!({
                    "version": 1,
                    "operation": "get_launch_supervisor",
                "request_id": discovery_id_for_server,
                "deadline_monotonic_ns": delegate_for_server.deadline_monotonic_ns,
                })
            );
            let found = json!({
                "version": 1,
                "request_id": discovery_id_for_server,
                "result": "found",
                "target_supervisor": target_supervisor(),
                "supervisor_instance": supervisor_instance(),
                "login": login(),
                "session_instance": session_instance(),
                "supervisor_generation": id(0x68),
                "expires_at_monotonic_ns": delegate_for_server.deadline_monotonic_ns.min(monotonic_now_ns() + 20_000_000),
            });
            server.send(&serde_json::to_vec(&found).unwrap()).unwrap();
            let second = server.recv().unwrap().expect("delegate");
            let value: Value = serde_json::from_slice(&second.bytes).unwrap();
            assert_eq!(value["operation"], "delegate_launch");
            assert_eq!(value["launch_slot"], json!(id(0x52)));
            assert_eq!(
                value["launch_context"]["request_id"],
                json!(delegate_request_id)
            );
            let rejected = json!({
                "version": 1,
                "request_id": delegate_request_id,
                "result": "rejected",
                "error": "busy",
            });
            server
                .send(&serde_json::to_vec(&rejected).unwrap())
                .unwrap();
            let third = server.recv().unwrap().expect("retry discovery");
            let value: Value = serde_json::from_slice(&third.bytes).unwrap();
            assert_eq!(value["operation"], "get_launch_supervisor");
            let found = json!({
                "version": 1,
                "request_id": value["request_id"],
                "result": "found",
                "target_supervisor": target_supervisor(),
                "supervisor_instance": supervisor_instance(),
                "login": login(),
                "session_instance": session_instance(),
                "supervisor_generation": id(0x68),
                "expires_at_monotonic_ns": monotonic_now_ns() + 20_000_000,
            });
            server.send(&serde_json::to_vec(&found).unwrap()).unwrap();
        });
        let mut client = SupervisedLaunchClient::new(client, binding());
        let receipt = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: discovery_id,
                deadline_monotonic_ns: delegate.deadline_monotonic_ns,
            })
            .expect("receipt");
        let error = client
            .delegate_launch(&delegate, receipt.expires_at_monotonic_ns)
            .expect_err("busy rejection");
        assert_eq!(error.reason, Reason::Busy);
        assert!(!error.connection_closed);
        assert!(!client.is_closed());
        let second = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x22),
                deadline_monotonic_ns: monotonic_now_ns() + 50_000_000,
            })
            .expect("connection still usable");
        assert_eq!(second.login, login());
        handle.join().unwrap();
    }

    #[test]
    fn times_out_at_request_deadline_and_closes_connection() {
        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let handle = thread::spawn(move || {
            let _received = server.recv().unwrap();
            thread::sleep(Duration::from_millis(80));
            let _ = server.send(b"{}");
        });
        let mut client = SupervisedLaunchClient::new(client, binding());
        let started = monotonic_now_ns();
        let error = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x20),
                deadline_monotonic_ns: started + 20_000_000,
            })
            .expect_err("timeout");
        assert_eq!(error.reason, Reason::Expired);
        assert!(error.connection_closed);
        assert!(client.is_closed());
        handle.join().unwrap();
    }

    #[test]
    fn peer_disconnect_while_waiting_reports_unauthenticated_and_closes() {
        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let handle = thread::spawn(move || {
            let _received = server.recv().unwrap();
            drop(server);
        });
        let mut client = SupervisedLaunchClient::new(client, binding());
        let error = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x20),
                deadline_monotonic_ns: monotonic_now_ns() + 500_000_000,
            })
            .expect_err("disconnect");
        assert_eq!(error.reason, Reason::Unauthenticated);
        assert!(error.connection_closed);
        assert!(client.is_closed());
        handle.join().unwrap();
    }

    #[test]
    fn raw_record_tokens_keep_connection_usable_or_close_actual_connections() {
        let base = monotonic_now_ns();
        let discovery_expiry = base + 400_000_000;
        let request_deadline = base + 500_000_000;
        let accepted_deadline = base + 300_000_000;
        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let handle = thread::spawn(move || {
            let first = server.recv().expect("recv").expect("first discovery");
            let first_value: Value = serde_json::from_slice(&first.bytes).unwrap();
            let first_id = first_value["request_id"].as_str().unwrap();
            let exponent_error = format!(
                r#"{{"version":1e309,"request_id":"{first_id}","result":"not_found","error":"not_available"}}"#
            );
            server.send(exponent_error.as_bytes()).unwrap();

            let second = server.recv().expect("recv").expect("second discovery");
            let second_value: Value = serde_json::from_slice(&second.bytes).unwrap();
            let second_id = Id::parse(second_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_found_record(
                    "1",
                    &second_id,
                    &serde_json::to_string(&login()).unwrap(),
                    &serde_json::to_string(&target_supervisor()).unwrap(),
                    &discovery_expiry.to_string(),
                ))
                .unwrap();

            let third = server.recv().expect("recv").expect("first delegate");
            let third_value: Value = serde_json::from_slice(&third.bytes).unwrap();
            let third_id = Id::parse(third_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_accepted_record(
                    "1e309",
                    &third_id,
                    &serde_json::to_string(&supervisor_instance()).unwrap(),
                    &accepted_deadline.to_string(),
                ))
                .unwrap();

            let fourth = server.recv().expect("recv").expect("second delegate");
            let fourth_value: Value = serde_json::from_slice(&fourth.bytes).unwrap();
            let fourth_id = Id::parse(fourth_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_accepted_record(
                    "1",
                    &fourth_id,
                    &serde_json::to_string(&supervisor_instance()).unwrap(),
                    &accepted_deadline.to_string(),
                ))
                .unwrap();
        });
        let mut client = SupervisedLaunchClient::new(client, binding());
        let first = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x20),
                deadline_monotonic_ns: request_deadline,
            })
            .unwrap_err();
        assert_eq!(first.reason, Reason::InvalidArgument);
        assert!(!first.connection_closed);
        assert!(!client.is_closed());
        let receipt = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x22),
                deadline_monotonic_ns: request_deadline,
            })
            .expect("reuse after exponent version");
        assert_eq!(receipt.target_supervisor, target_supervisor());

        let mut delegate_one = request(base);
        delegate_one.deadline_monotonic_ns = request_deadline;
        let first_delegate = client
            .delegate_launch(&delegate_one, discovery_expiry)
            .unwrap_err();
        assert_eq!(first_delegate.reason, Reason::InvalidArgument);
        assert!(!first_delegate.connection_closed);
        assert!(!client.is_closed());
        let mut delegate_two = delegate_one.clone();
        delegate_two.request_id = id(0x23);
        delegate_two.launch_context.request_id = id(0x23);
        let accepted = client
            .delegate_launch(&delegate_two, discovery_expiry)
            .expect("reuse after exponent version on delegate");
        assert_eq!(accepted.handoff_id, id(0x61));
        assert!(!client.is_closed());
        handle.join().unwrap();

        let now = monotonic_now_ns();
        let request_id = id(0x20);
        let login_json = serde_json::to_string(&login()).unwrap();
        let target_json = serde_json::to_string(&target_supervisor()).unwrap();
        let expiry = (now + 20_000_000).to_string();
        let login_missing = raw_ref_without_generation(&login());
        for reply in [
            raw_found_record("\"1\"", &request_id, &login_missing, &target_json, &expiry),
            raw_found_record(
                "18446744073709551616",
                &request_id,
                &login_json,
                &target_json,
                &expiry,
            ),
        ] {
            let (mut client, handle) = server_once(reply);
            let error = client
                .get_launch_supervisor(&GetLaunchSupervisorRequest {
                    request_id: request_id.clone(),
                    deadline_monotonic_ns: now + 500_000_000,
                })
                .unwrap_err();
            assert_eq!(error.reason, Reason::ProtocolMismatch);
            assert!(error.connection_closed);
            assert!(client.is_closed());
            handle.join().unwrap();
        }

        let delegate_request = request(now);
        let supervisor_json = serde_json::to_string(&supervisor_instance()).unwrap();
        let supervisor_missing = raw_ref_without_generation(&supervisor_instance());
        let accepted_deadline = (now + 10_000_000).to_string();
        for reply in [
            raw_accepted_record(
                "\"1\"",
                &delegate_request.request_id,
                &supervisor_missing,
                &accepted_deadline,
            ),
            raw_accepted_record(
                "18446744073709551616",
                &delegate_request.request_id,
                &supervisor_json,
                &accepted_deadline,
            ),
        ] {
            let (mut client, handle) = server_once(reply);
            let error = client
                .delegate_launch(&delegate_request, now + 20_000_000)
                .unwrap_err();
            assert_eq!(error.reason, Reason::ProtocolMismatch);
            assert!(error.connection_closed);
            assert!(client.is_closed());
            handle.join().unwrap();
        }
    }

    #[test]
    fn duplicate_keys_in_found_error_and_accepted_envelopes_close_connection() {
        let now = 100_000u64;
        let binding = binding();
        let request_id = id(0x20);
        let found = serde_json::to_string(&found_value(&request_id, now)).unwrap();
        let duplicate_found = found.replacen(
            "\"result\"",
            &format!("\"request_id\":\"{request_id}\",\"result\""),
            1,
        );
        let duplicate_found_ref = found.replacen(
            "\"kind\":\"login\"",
            "\"kind\":\"login\",\"kind\":\"login\"",
            1,
        );
        let duplicate_found_version =
            found.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
        let duplicate_error = format!(
            "{{\"version\":1,\"request_id\":\"{request_id}\",\"result\":\"error\",\"error\":\"not_authorized\",\"error\":\"internal\"}}"
        );
        let duplicate_error_version = format!(
            "{{\"version\":1,\"version\":1,\"request_id\":\"{request_id}\",\"result\":\"error\",\"error\":\"not_authorized\"}}"
        );
        let delegate = request(now);
        let accepted = serde_json::to_string(&accepted_value(&delegate.request_id, now)).unwrap();
        let duplicate_accepted = accepted.replacen(
            "\"result\"",
            &format!(
                "\"deadline_monotonic_ns\":{},\"result\"",
                delegate.deadline_monotonic_ns
            ),
            1,
        );

        for bytes in [
            &duplicate_found,
            &duplicate_found_ref,
            &duplicate_found_version,
            &duplicate_error,
            &duplicate_error_version,
        ] {
            let error = parse_get_supervisor_reply(bytes.as_bytes(), &binding, &request_id, now)
                .unwrap_err();
            assert_eq!(error.reason, Reason::ProtocolMismatch);
            assert!(error.connection_closed);
        }
        let error = parse_delegate_launch_reply(
            duplicate_accepted.as_bytes(),
            &delegate.request_id,
            &supervisor_instance(),
            delegate.deadline_monotonic_ns,
            now + 20_000_000,
            now + 1,
        )
        .unwrap_err();
        assert_eq!(error.reason, Reason::ProtocolMismatch);
        assert!(error.connection_closed);

        let live_now = monotonic_now_ns();
        let live_request_id = id(0x20);
        let live_found = serde_json::to_string(&found_value(&live_request_id, live_now)).unwrap();
        let live_duplicate_found = live_found.replacen(
            "\"result\"",
            &format!("\"request_id\":\"{live_request_id}\",\"result\""),
            1,
        );
        let (mut client, handle) = server_once(live_duplicate_found.into_bytes());
        let error = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: live_request_id.clone(),
                deadline_monotonic_ns: live_now + 500_000_000,
            })
            .unwrap_err();
        assert_eq!(error.reason, Reason::ProtocolMismatch);
        assert!(error.connection_closed);
        assert!(client.is_closed());
        handle.join().unwrap();

        let duplicate_error = format!(
            "{{\"version\":1,\"request_id\":\"{live_request_id}\",\"result\":\"error\",\"error\":\"not_authorized\",\"error\":\"internal\"}}"
        );
        let (mut client, handle) = server_once(duplicate_error.into_bytes());
        let error = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: live_request_id.clone(),
                deadline_monotonic_ns: live_now + 500_000_000,
            })
            .unwrap_err();
        assert_eq!(error.reason, Reason::ProtocolMismatch);
        assert!(error.connection_closed);
        assert!(client.is_closed());
        handle.join().unwrap();

        let live_request = request(live_now);
        let live_accepted =
            serde_json::to_string(&accepted_value(&live_request.request_id, live_now)).unwrap();
        let live_duplicate_accepted = live_accepted.replacen(
            "\"result\"",
            &format!(
                "\"deadline_monotonic_ns\":{},\"result\"",
                live_request.deadline_monotonic_ns
            ),
            1,
        );
        let (mut client, handle) = server_once(live_duplicate_accepted.into_bytes());
        let error = client
            .delegate_launch(&live_request, live_now + 20_000_000)
            .unwrap_err();
        assert_eq!(error.reason, Reason::ProtocolMismatch);
        assert!(error.connection_closed);
        assert!(client.is_closed());
        handle.join().unwrap();
    }

    #[test]
    fn deep_nested_improper_type_stays_reusable_and_invalid_json_or_duplicates_close() {
        let base = monotonic_now_ns();
        let discovery_expiry = base + 400_000_000;
        let request_deadline = base + 500_000_000;
        let accepted_deadline = base + 300_000_000;
        let deep_array = format!("{}{}", "[".repeat(65), "]".repeat(65));
        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let deep_array_for_server = deep_array.clone();
        let handle = thread::spawn(move || {
            let first = server.recv().expect("recv").expect("first discovery");
            let first_value: Value = serde_json::from_slice(&first.bytes).unwrap();
            let first_id = Id::parse(first_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_found_record(
                    &deep_array_for_server,
                    &first_id,
                    &serde_json::to_string(&login()).unwrap(),
                    &serde_json::to_string(&target_supervisor()).unwrap(),
                    &discovery_expiry.to_string(),
                ))
                .unwrap();

            let second = server.recv().expect("recv").expect("second discovery");
            let second_value: Value = serde_json::from_slice(&second.bytes).unwrap();
            let second_id = Id::parse(second_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_found_record(
                    "1",
                    &second_id,
                    &serde_json::to_string(&login()).unwrap(),
                    &serde_json::to_string(&target_supervisor()).unwrap(),
                    &discovery_expiry.to_string(),
                ))
                .unwrap();

            let third = server.recv().expect("recv").expect("first delegate");
            let third_value: Value = serde_json::from_slice(&third.bytes).unwrap();
            let third_id = Id::parse(third_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_accepted_record(
                    &deep_array_for_server,
                    &third_id,
                    &serde_json::to_string(&supervisor_instance()).unwrap(),
                    &accepted_deadline.to_string(),
                ))
                .unwrap();

            let fourth = server.recv().expect("recv").expect("second delegate");
            let fourth_value: Value = serde_json::from_slice(&fourth.bytes).unwrap();
            let fourth_id = Id::parse(fourth_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_accepted_record(
                    "1",
                    &fourth_id,
                    &serde_json::to_string(&supervisor_instance()).unwrap(),
                    &accepted_deadline.to_string(),
                ))
                .unwrap();
        });
        let mut client = SupervisedLaunchClient::new(client, binding());
        let first = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x20),
                deadline_monotonic_ns: request_deadline,
            })
            .unwrap_err();
        assert_eq!(first.reason, Reason::InvalidArgument);
        assert!(!first.connection_closed);
        assert!(!client.is_closed());
        let receipt = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x22),
                deadline_monotonic_ns: request_deadline,
            })
            .expect("reuse after deep wrong-type discovery version");
        assert_eq!(receipt.login, login());

        let mut delegate_one = request(base);
        delegate_one.deadline_monotonic_ns = request_deadline;
        let first_delegate = client
            .delegate_launch(&delegate_one, discovery_expiry)
            .unwrap_err();
        assert_eq!(first_delegate.reason, Reason::InvalidArgument);
        assert!(!first_delegate.connection_closed);
        assert!(!client.is_closed());
        let mut delegate_two = delegate_one.clone();
        delegate_two.request_id = id(0x23);
        delegate_two.launch_context.request_id = id(0x23);
        let accepted = client
            .delegate_launch(&delegate_two, discovery_expiry)
            .expect("reuse after deep wrong-type delegate version");
        assert_eq!(accepted.handoff_id, id(0x61));
        assert!(!client.is_closed());
        handle.join().unwrap();

        let now = monotonic_now_ns();
        let request_id = id(0x20);
        let login_json = serde_json::to_string(&login()).unwrap();
        let target_json = serde_json::to_string(&target_supervisor()).unwrap();
        let expiry = (now + 20_000_000).to_string();
        let parsed = parse_get_supervisor_reply(
            &raw_found_record(&deep_array, &request_id, &login_json, &target_json, &expiry),
            &binding(),
            &request_id,
            now + 1,
        )
        .unwrap_err();
        assert_eq!(parsed.reason, Reason::InvalidArgument);
        assert!(!parsed.connection_closed);
        let large_array = format!("{}{}", "[".repeat(4000), "]".repeat(4000));
        let large_bytes = raw_found_record(
            &large_array,
            &request_id,
            &login_json,
            &target_json,
            &expiry,
        );
        assert!(large_bytes.len() < MAX_RECORD);
        let large_parsed =
            parse_get_supervisor_reply(&large_bytes, &binding(), &request_id, now + 1).unwrap_err();
        assert_eq!(large_parsed.reason, Reason::InvalidArgument);
        assert!(!large_parsed.connection_closed);
        let deep_object = format!("{}1{}", "{\"v\":".repeat(65), "}".repeat(65));
        let object_parsed = parse_get_supervisor_reply(
            &raw_found_record(
                &deep_object,
                &request_id,
                &login_json,
                &target_json,
                &expiry,
            ),
            &binding(),
            &request_id,
            now + 1,
        )
        .unwrap_err();
        assert_eq!(object_parsed.reason, Reason::InvalidArgument);
        assert!(!object_parsed.connection_closed);

        let found = serde_json::to_string(&found_value(&request_id, now)).unwrap();
        let duplicate = found.replacen(
            "\"result\"",
            &format!("\"request_id\":\"{request_id}\",\"result\""),
            1,
        );
        for reply in [b"{\"version\":1".to_vec(), duplicate.into_bytes()] {
            let (mut client, handle) = server_once(reply);
            let error = client
                .get_launch_supervisor(&GetLaunchSupervisorRequest {
                    request_id: request_id.clone(),
                    deadline_monotonic_ns: monotonic_now_ns() + 500_000_000,
                })
                .unwrap_err();
            assert_eq!(error.reason, Reason::ProtocolMismatch);
            assert!(error.connection_closed);
            assert!(client.is_closed());
            handle.join().unwrap();
        }
    }

    #[test]
    fn near_record_limit_nested_object_stays_reusable_and_parse_failures_close() {
        let now = monotonic_now_ns();
        let request_id = id(0x20);
        let login_json = serde_json::to_string(&login()).unwrap();
        let target_json = serde_json::to_string(&target_supervisor()).unwrap();
        let expiry = (now + 5_000_000_000).to_string();
        let base_len = raw_found_record("1", &request_id, &login_json, &target_json, &expiry).len();
        let levels = (MAX_RECORD - base_len) / 6;
        assert!(levels > 2000);
        let deep_object = format!("{}1{}", "{\"v\":".repeat(levels), "}".repeat(levels));
        let near_limit = raw_found_record(
            &deep_object,
            &request_id,
            &login_json,
            &target_json,
            &expiry,
        );
        assert!(near_limit.len() <= MAX_RECORD);
        assert!(near_limit.len() > MAX_RECORD - 6);

        let parsed =
            parse_get_supervisor_reply(&near_limit, &binding(), &request_id, now + 1).unwrap_err();
        assert_eq!(parsed.reason, Reason::InvalidArgument);
        assert!(!parsed.connection_closed);

        let mut truncated = near_limit.clone();
        truncated.pop();
        let parse_error =
            parse_get_supervisor_reply(&truncated, &binding(), &request_id, now + 1).unwrap_err();
        assert_eq!(parse_error.reason, Reason::ProtocolMismatch);
        assert!(parse_error.connection_closed);

        let duplicate_outer = levels - 2;
        let duplicate_deep = format!(
            "{}{{\"v\":1,\"v\":2}}{}",
            "{\"v\":".repeat(duplicate_outer),
            "}".repeat(duplicate_outer)
        );
        let duplicate_record = raw_found_record(
            &duplicate_deep,
            &request_id,
            &login_json,
            &target_json,
            &expiry,
        );
        assert!(duplicate_record.len() <= MAX_RECORD);
        assert!(duplicate_record.len() > MAX_RECORD - 12);
        let duplicate_error =
            parse_get_supervisor_reply(&duplicate_record, &binding(), &request_id, now + 1)
                .unwrap_err();
        assert_eq!(duplicate_error.reason, Reason::ProtocolMismatch);
        assert!(duplicate_error.connection_closed);

        let deadline = now + 6_000_000_000;
        let (server, client) = SeqPacket::socketpair().expect("socketpair");
        let deep_for_server = deep_object.clone();
        let login_for_server = login_json.clone();
        let target_for_server = target_json.clone();
        let expiry_for_server = expiry.clone();
        let handle = thread::spawn(move || {
            let first = server.recv().expect("recv").expect("first discovery");
            let first_value: Value = serde_json::from_slice(&first.bytes).unwrap();
            let first_id = Id::parse(first_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_found_record(
                    &deep_for_server,
                    &first_id,
                    &login_for_server,
                    &target_for_server,
                    &expiry_for_server,
                ))
                .unwrap();
            let second = server.recv().expect("recv").expect("second discovery");
            let second_value: Value = serde_json::from_slice(&second.bytes).unwrap();
            let second_id = Id::parse(second_value["request_id"].as_str().unwrap()).unwrap();
            server
                .send(&raw_found_record(
                    "1",
                    &second_id,
                    &login_for_server,
                    &target_for_server,
                    &expiry_for_server,
                ))
                .unwrap();
        });
        let mut client = SupervisedLaunchClient::new(client, binding());
        let error = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x30),
                deadline_monotonic_ns: deadline,
            })
            .unwrap_err();
        assert_eq!(error.reason, Reason::InvalidArgument);
        assert!(!error.connection_closed);
        assert!(!client.is_closed());
        let receipt = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x31),
                deadline_monotonic_ns: deadline,
            })
            .expect("reuse after near-limit deep wrong-type version");
        assert_eq!(receipt.login, login());
        handle.join().unwrap();

        let (mut client, handle) = server_once(truncated);
        let error = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x32),
                deadline_monotonic_ns: deadline,
            })
            .unwrap_err();
        assert_eq!(error.reason, Reason::ProtocolMismatch);
        assert!(error.connection_closed);
        assert!(client.is_closed());
        handle.join().unwrap();
    }

    #[test]
    fn malformed_reply_closes_actual_client_connection() {
        let (mut client, handle) = server_once(b"{\"version\":1}".to_vec());
        let error = client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id: id(0x20),
                deadline_monotonic_ns: monotonic_now_ns() + 500_000_000,
            })
            .expect_err("malformed");
        assert!(error.connection_closed);
        assert!(client.is_closed());
        handle.join().unwrap();
        let request_id = id(0x20);
        let found = serde_json::to_vec(&found_value(&request_id, monotonic_now_ns())).unwrap();
        let (mut client, handle) = server_once(found);
        assert!(client
            .get_launch_supervisor(&GetLaunchSupervisorRequest {
                request_id,
                deadline_monotonic_ns: monotonic_now_ns() + 500_000_000,
            })
            .is_ok());
        assert!(!client.is_closed());
        handle.join().unwrap();
    }
}
