use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ids::Id;
use crate::protocol::{decode_strict, ByteVec};
use crate::readiness::{EndpointProtocol, EndpointsResponse, EnvReject, SeatGate};
use crate::schema::{Context, Reason, Ref, RefKind};

const MAX_CONTROL_FRAME: usize = 262_144;

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum ControlError {
    #[error("control authority is unavailable: {0}")]
    Unavailable(String),
    #[error("control protocol error: {0}")]
    Protocol(String),
    #[error("control request was rejected: {0:?}")]
    Rejected(Reason),
}

impl ControlError {
    pub fn from_reason(reason: Reason) -> Self {
        Self::Rejected(reason)
    }

    pub fn from_error_text(text: &str) -> Self {
        let reason = match text {
            "protocol_mismatch" => Reason::ProtocolMismatch,
            "invalid_argument" => Reason::InvalidArgument,
            "unsupported" => Reason::Unsupported,
            "unauthenticated" => Reason::Unauthenticated,
            "authority_unavailable" => Reason::AuthorityUnavailable,
            "not_available" => Reason::NotAvailable,
            "not_authorized" => Reason::NotAuthorized,
            "not_ready" => Reason::NotReady,
            "stale_generation" => Reason::StaleGeneration,
            "stale_revision" => Reason::StaleRevision,
            "request_expired" => Reason::RequestExpired,
            "revoked" => Reason::Revoked,
            "conflict" => Reason::Conflict,
            "resource_limit" => Reason::ResourceLimit,
            "resync_required" => Reason::ResyncRequired,
            _ => return Self::Protocol(format!("unknown reason {text}")),
        };
        Self::Rejected(reason)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchMeta {
    pub request_id: Id,
    pub authority_generation: Id,
    pub context: Context,
    pub expected_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareLaunchRequest {
    pub meta: LaunchMeta,
    pub domain: Ref,
    pub launch_id: Id,
    pub host_generation: Id,
    pub endpoint: Option<Ref>,
}

impl PrepareLaunchRequest {
    pub fn validate(&self) -> Result<(), ControlError> {
        self.meta
            .context
            .validate()
            .map_err(|error| ControlError::Protocol(format!("invalid launch context: {error}")))?;
        if self.domain.kind != RefKind::Domain {
            return Err(ControlError::Protocol(
                "launch domain must be kind domain".into(),
            ));
        }
        if let Some(endpoint) = &self.endpoint {
            if endpoint.kind != RefKind::Endpoint {
                return Err(ControlError::Protocol(
                    "launch endpoint must be kind endpoint".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareLaunchReply {
    pub launch_slot: Id,
    pub launch_id: Id,
    pub host_generation: Id,
    pub launch_revision: u64,
    #[serde(default)]
    pub expires_at_mono_ns: u64,
    #[serde(default)]
    pub already_registered: bool,
}

impl PrepareLaunchReply {
    pub fn validate(&self, request: &PrepareLaunchRequest) -> Result<(), ControlError> {
        if self.launch_id != request.launch_id || self.host_generation != request.host_generation {
            return Err(ControlError::Protocol(
                "prepared launch does not echo the request".into(),
            ));
        }
        if self.launch_slot.as_str() == "00000000000000000000000000000000" {
            return Err(ControlError::Protocol(
                "prepared launch slot must be non-zero".into(),
            ));
        }
        if self.launch_revision == 0 {
            return Err(ControlError::Protocol(
                "prepared launch must carry a launch revision".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchPhase {
    Registered,
    Dispatched,
    Presented,
    Interactive,
    Failed,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetLaunchResult {
    pub login: Ref,
    pub domain: Ref,
    pub launch_id: Id,
    pub host_generation: Id,
    pub launch_revision: u64,
    pub phase: LaunchPhase,
    #[serde(default)]
    pub endpoint: Option<Ref>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub window: Option<Ref>,
    #[serde(default)]
    pub view: Option<Ref>,
    #[serde(default)]
    pub layout_generation: Option<Id>,
    #[serde(default)]
    pub frame_id: Option<u64>,
    #[serde(default)]
    pub presented_at_ns: Option<u64>,
    #[serde(default)]
    pub interactive: bool,
    #[serde(default)]
    pub failure: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstWindow {
    pub endpoint: Ref,
    pub protocol: EndpointProtocol,
    pub window: Ref,
    pub view: Ref,
    pub layout_generation: Id,
    pub frame_id: u64,
    pub presented_at_ns: u64,
    pub interactive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatedLaunch {
    Registered,
    Dispatched,
    Presented(FirstWindow),
    Interactive(FirstWindow),
    Failed(String),
    Unknown,
}

impl GetLaunchResult {
    pub fn validate(&self) -> Result<ValidatedLaunch, ControlError> {
        if self.login.kind != RefKind::Login || self.domain.kind != RefKind::Domain {
            return Err(ControlError::Protocol(
                "launch result login/domain refs are invalid".into(),
            ));
        }
        if self.launch_revision == 0 {
            return Err(ControlError::Protocol(
                "launch result must carry a launch revision".into(),
            ));
        }
        let first_window_present = self.endpoint.is_some()
            || self.protocol.is_some()
            || self.window.is_some()
            || self.view.is_some()
            || self.layout_generation.is_some()
            || self.frame_id.is_some()
            || self.presented_at_ns.is_some();
        match self.phase {
            LaunchPhase::Registered | LaunchPhase::Dispatched => {
                if first_window_present || self.failure.is_some() || self.interactive {
                    return Err(ControlError::Protocol(
                        "non-presented launch carries first-window or failure facts".into(),
                    ));
                }
                Ok(if self.phase == LaunchPhase::Registered {
                    ValidatedLaunch::Registered
                } else {
                    ValidatedLaunch::Dispatched
                })
            }
            LaunchPhase::Presented | LaunchPhase::Interactive => {
                if self.failure.is_some() {
                    return Err(ControlError::Protocol(
                        "presented launch must not carry a failure".into(),
                    ));
                }
                let window = self.first_window()?;
                let interactive = self.phase == LaunchPhase::Interactive;
                if interactive != self.interactive {
                    return Err(ControlError::Protocol(
                        "interactive flag must match the launch phase".into(),
                    ));
                }
                if interactive {
                    Ok(ValidatedLaunch::Interactive(window))
                } else {
                    Ok(ValidatedLaunch::Presented(window))
                }
            }
            LaunchPhase::Failed => {
                if first_window_present || self.interactive {
                    return Err(ControlError::Protocol(
                        "failed launch must not carry first-window facts".into(),
                    ));
                }
                let reason = self
                    .failure
                    .as_deref()
                    .filter(|reason| !reason.is_empty())
                    .ok_or_else(|| {
                        ControlError::Protocol("failed launch requires a reason".into())
                    })?;
                Ok(ValidatedLaunch::Failed(reason.to_string()))
            }
            LaunchPhase::Unknown => {
                if first_window_present || self.interactive {
                    return Err(ControlError::Protocol(
                        "unknown launch must not carry first-window facts".into(),
                    ));
                }
                Ok(ValidatedLaunch::Unknown)
            }
        }
    }

    fn first_window(&self) -> Result<FirstWindow, ControlError> {
        let endpoint = self
            .endpoint
            .clone()
            .filter(|endpoint| endpoint.kind == RefKind::Endpoint)
            .ok_or_else(|| ControlError::Protocol("presented launch lacks endpoint".into()))?;
        let window = self
            .window
            .clone()
            .filter(|window| window.kind == RefKind::Window)
            .ok_or_else(|| ControlError::Protocol("presented launch lacks window".into()))?;
        let view = self
            .view
            .clone()
            .filter(|view| view.kind == RefKind::View)
            .ok_or_else(|| ControlError::Protocol("presented launch lacks view".into()))?;
        let protocol = match self.protocol.as_deref() {
            Some("wayland") => EndpointProtocol::Wayland,
            Some("x11") => EndpointProtocol::X11,
            _ => {
                return Err(ControlError::Protocol(
                    "presented launch lacks a valid protocol".into(),
                ));
            }
        };
        let layout_generation = self.layout_generation.clone().ok_or_else(|| {
            ControlError::Protocol("presented launch lacks layout generation".into())
        })?;
        let frame_id = self
            .frame_id
            .filter(|frame| *frame > 0)
            .ok_or_else(|| ControlError::Protocol("presented launch lacks a frame id".into()))?;
        let presented_at_ns = self
            .presented_at_ns
            .filter(|timestamp| *timestamp > 0)
            .ok_or_else(|| {
                ControlError::Protocol("presented launch lacks presentation time".into())
            })?;
        Ok(FirstWindow {
            endpoint,
            protocol,
            window,
            view,
            layout_generation,
            frame_id,
            presented_at_ns,
            interactive: self.interactive,
        })
    }
}

pub trait DomainControl {
    fn reserve_request_id(&mut self) -> Result<Id, ControlError>;
    fn get_endpoints(
        &mut self,
        login: &Ref,
        domain: &Ref,
    ) -> Result<EndpointsResponse, ControlError>;
    fn get_session_seat_gate(
        &mut self,
        login: &Ref,
        domain: &Ref,
        seat_id: &Ref,
        generation: &Id,
    ) -> Result<SeatGate, ControlError>;
    fn prepare_launch(
        &mut self,
        request: &PrepareLaunchRequest,
    ) -> Result<PrepareLaunchReply, ControlError>;
    fn get_launch(
        &mut self,
        login: &Ref,
        domain: &Ref,
        launch_id: &Id,
    ) -> Result<GetLaunchResult, ControlError>;
}

/// C-R2 negotiated client for Seatloom's C-R8-Q operations.
///
/// The 4-byte little-endian length-prefix JSON frames are an internal
/// encoding adapter; the operation objects carry the frozen C-R2 read versus
/// mutation distinction, one-time request IDs, references and stable errors.
pub struct SeatloomControlClient {
    stream: UnixStream,
    authority_generation: Id,
}

impl SeatloomControlClient {
    pub fn connect(path: &Path, expected_uid: u32) -> Result<Self, ControlError> {
        let stream = UnixStream::connect(path)
            .map_err(|error| ControlError::Unavailable(error.to_string()))?;
        let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if result != 0 {
            return Err(ControlError::Unavailable(
                io::Error::last_os_error().to_string(),
            ));
        }
        if peer.uid != expected_uid {
            return Err(ControlError::Rejected(Reason::Unauthenticated));
        }
        let mut client = Self {
            stream,
            authority_generation: Id::from_bytes([0; 16]),
        };
        client.negotiate()?;
        Ok(client)
    }

    pub fn authority_generation(&self) -> &Id {
        &self.authority_generation
    }

    fn negotiate(&mut self) -> Result<(), ControlError> {
        let response = self.exchange(json!({"op": "negotiate", "major": 1}))?;
        let major = response
            .get("major")
            .and_then(Value::as_u64)
            .ok_or_else(|| ControlError::Protocol("negotiate lacks major".into()))?;
        if major != 1 {
            return Err(ControlError::Rejected(Reason::ProtocolMismatch));
        }
        let minor = response
            .get("minor")
            .and_then(Value::as_u64)
            .ok_or_else(|| ControlError::Protocol("negotiate lacks minor".into()))?;
        if minor > u16::MAX as u64 {
            return Err(ControlError::Protocol(
                "negotiate minor is out of range".into(),
            ));
        }
        let authority: Id = serde_json::from_value(
            response
                .get("authority_generation")
                .cloned()
                .ok_or_else(|| ControlError::Protocol("negotiate lacks authority".into()))?,
        )
        .map_err(|_| ControlError::Protocol("invalid authority generation".into()))?;
        self.authority_generation = authority;
        Ok(())
    }

    fn exchange(&mut self, request: Value) -> Result<Value, ControlError> {
        let body = serde_json::to_vec(&request)
            .map_err(|error| ControlError::Protocol(error.to_string()))?;
        write_frame(&mut self.stream, &body)?;
        let body = read_frame(&mut self.stream)?;
        let value: Value =
            decode_strict(&body).map_err(|error| ControlError::Protocol(error.to_string()))?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            return Err(ControlError::from_error_text(error));
        }
        Ok(value)
    }
}

impl DomainControl for SeatloomControlClient {
    fn reserve_request_id(&mut self) -> Result<Id, ControlError> {
        let response = self.exchange(json!({"op": "reserve_request_id"}))?;
        let request_id: Id = response
            .get("request_id")
            .cloned()
            .ok_or_else(|| ControlError::Protocol("reserve lacks request_id".into()))
            .and_then(|value| {
                serde_json::from_value(value)
                    .map_err(|_| ControlError::Protocol("invalid request_id".into()))
            })?;
        if request_id.as_str() == "00000000000000000000000000000000" {
            return Err(ControlError::Protocol(
                "reserved request_id must be non-zero".into(),
            ));
        }
        Ok(request_id)
    }

    fn get_endpoints(
        &mut self,
        login: &Ref,
        domain: &Ref,
    ) -> Result<EndpointsResponse, ControlError> {
        let response = self.exchange(json!({
            "op": "get_endpoints",
            "login": login,
            "domain": domain,
        }))?;
        let endpoints: EndpointsResponse = serde_json::from_value(response)
            .map_err(|error| ControlError::Protocol(error.to_string()))?;
        if endpoints.login != *login || endpoints.domain != *domain {
            return Err(ControlError::Protocol(
                "endpoints reply does not match the request".into(),
            ));
        }
        if endpoints.authority_generation != self.authority_generation {
            return Err(ControlError::Rejected(Reason::StaleGeneration));
        }
        Ok(endpoints)
    }

    fn get_session_seat_gate(
        &mut self,
        login: &Ref,
        domain: &Ref,
        seat_id: &Ref,
        generation: &Id,
    ) -> Result<SeatGate, ControlError> {
        let response = self.exchange(json!({
            "op": "get_session_seat_gate",
            "login": login,
            "domain": domain,
            "seat_id": seat_id,
            "generation": generation,
        }))?;
        let gate: SeatGate = serde_json::from_value(response)
            .map_err(|error| ControlError::Protocol(error.to_string()))?;
        if gate.seat_id != *seat_id || gate.generation != *generation {
            return Err(ControlError::Protocol(
                "seat gate reply does not match the request".into(),
            ));
        }
        if gate.authority_generation != self.authority_generation {
            return Err(ControlError::Rejected(Reason::StaleGeneration));
        }
        gate.validate().map_err(|error| match error {
            EnvReject::Malformed(message) => ControlError::Protocol(message),
            other => ControlError::Protocol(format!("invalid seat gate: {other:?}")),
        })?;
        Ok(gate)
    }

    fn prepare_launch(
        &mut self,
        request: &PrepareLaunchRequest,
    ) -> Result<PrepareLaunchReply, ControlError> {
        request.validate()?;
        let response = self.exchange(json!({
            "op": "prepare_launch",
            "meta": request.meta,
            "domain": request.domain,
            "launch_id": request.launch_id,
            "host_generation": request.host_generation,
            "endpoint": request.endpoint,
        }))?;
        let reply: PrepareLaunchReply = serde_json::from_value(response)
            .map_err(|error| ControlError::Protocol(error.to_string()))?;
        reply.validate(request)?;
        Ok(reply)
    }

    fn get_launch(
        &mut self,
        login: &Ref,
        domain: &Ref,
        launch_id: &Id,
    ) -> Result<GetLaunchResult, ControlError> {
        let response = self.exchange(json!({
            "op": "get_launch",
            "login": login,
            "domain": domain,
            "launch_id": launch_id,
        }))?;
        serde_json::from_value(response).map_err(|error| ControlError::Protocol(error.to_string()))
    }
}

fn read_frame(stream: &mut UnixStream) -> Result<ByteVec, ControlError> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|error| ControlError::Unavailable(error.to_string()))?;
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_CONTROL_FRAME {
        return Err(ControlError::Protocol("control frame too large".into()));
    }
    let mut body = vec![0u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|error| ControlError::Unavailable(error.to_string()))?;
    Ok(body)
}

fn write_frame(stream: &mut UnixStream, body: &[u8]) -> Result<(), ControlError> {
    if body.len() > MAX_CONTROL_FRAME {
        return Err(ControlError::Protocol("control frame too large".into()));
    }
    stream
        .write_all(&(body.len() as u32).to_le_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|error| ControlError::Unavailable(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::test_support::{id, login_ref};
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn domain() -> Ref {
        Ref::new(RefKind::Domain, id(0x31), id(0x32))
    }

    fn first_window_result(phase: LaunchPhase, interactive: bool) -> GetLaunchResult {
        GetLaunchResult {
            login: login_ref(0x11, 0x12),
            domain: domain(),
            launch_id: id(0x81),
            host_generation: id(0x15),
            launch_revision: 2,
            phase,
            endpoint: Some(Ref::new(RefKind::Endpoint, id(0x82), id(0x83))),
            protocol: Some("wayland".into()),
            window: Some(Ref::new(RefKind::Window, id(0x84), id(0x85))),
            view: Some(Ref::new(RefKind::View, id(0x86), id(0x87))),
            layout_generation: Some(id(0x88)),
            frame_id: Some(42),
            presented_at_ns: Some(999),
            interactive,
            failure: None,
        }
    }

    #[test]
    fn validated_launch_separates_process_and_first_window_evidence() {
        let mut registered = first_window_result(LaunchPhase::Registered, false);
        registered.endpoint = None;
        registered.protocol = None;
        registered.window = None;
        registered.view = None;
        registered.layout_generation = None;
        registered.frame_id = None;
        registered.presented_at_ns = None;
        assert_eq!(registered.validate().unwrap(), ValidatedLaunch::Registered);

        let mut dispatched = registered.clone();
        dispatched.phase = LaunchPhase::Dispatched;
        assert_eq!(dispatched.validate().unwrap(), ValidatedLaunch::Dispatched);

        let presented = first_window_result(LaunchPhase::Presented, false)
            .validate()
            .unwrap();
        assert!(matches!(presented, ValidatedLaunch::Presented(_)));

        let interactive = first_window_result(LaunchPhase::Interactive, true)
            .validate()
            .unwrap();
        assert!(matches!(interactive, ValidatedLaunch::Interactive(_)));
    }

    #[test]
    fn malformed_first_window_facts_are_rejected() {
        let mut missing_window = first_window_result(LaunchPhase::Presented, false);
        missing_window.window = None;
        assert!(matches!(
            missing_window.validate(),
            Err(ControlError::Protocol(_))
        ));

        let mut wrong_protocol = first_window_result(LaunchPhase::Presented, false);
        wrong_protocol.protocol = Some("xwayland".into());
        assert!(wrong_protocol.validate().is_err());

        let wrong_interactive = first_window_result(LaunchPhase::Presented, true);
        assert!(wrong_interactive.validate().is_err());

        let dispatched_with_window = first_window_result(LaunchPhase::Dispatched, false);
        assert!(dispatched_with_window.validate().is_err());

        let mut failed_without_reason = first_window_result(LaunchPhase::Failed, false);
        failed_without_reason.endpoint = None;
        failed_without_reason.protocol = None;
        failed_without_reason.window = None;
        failed_without_reason.view = None;
        failed_without_reason.layout_generation = None;
        failed_without_reason.frame_id = None;
        failed_without_reason.presented_at_ns = None;
        assert!(failed_without_reason.validate().is_err());
    }

    #[test]
    fn prepare_launch_request_and_reply_echo_fields() {
        let request = PrepareLaunchRequest {
            meta: LaunchMeta {
                request_id: id(0x90),
                authority_generation: id(0x91),
                context: crate::schema::test_support::context(login_ref(0x11, 0x12)),
                expected_revision: 4,
            },
            domain: domain(),
            launch_id: id(0x81),
            host_generation: id(0x15),
            endpoint: None,
        };
        request.validate().expect("valid request");
        let reply = PrepareLaunchReply {
            launch_slot: id(0x92),
            launch_id: id(0x81),
            host_generation: id(0x15),
            launch_revision: 1,
            expires_at_mono_ns: 10,
            already_registered: false,
        };
        reply.validate(&request).expect("valid reply");
        let mut wrong = reply.clone();
        wrong.launch_id = id(0x93);
        assert!(wrong.validate(&request).is_err());
        let mut zero_revision = reply;
        zero_revision.launch_revision = 0;
        assert!(zero_revision.validate(&request).is_err());
    }

    #[test]
    fn control_client_frames_negotiate_get_endpoints_and_launch() {
        let directory = tempfile::tempdir().expect("tempdir");
        let socket = directory.path().join("control.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let uid = unsafe { libc::getuid() };
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let negotiate =
                serde_json::from_slice::<Value>(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(negotiate["op"], "negotiate");
            assert_eq!(negotiate["major"], 1);
            assert!(negotiate.get("request_id").is_none());
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "major": 1,
                    "minor": 0,
                    "authority_generation": id(0x90),
                }))
                .unwrap(),
            )
            .unwrap();

            let endpoints =
                serde_json::from_slice::<Value>(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(endpoints["op"], "get_endpoints");
            assert!(endpoints.get("meta").is_none());
            assert!(endpoints.get("request_id").is_none());
            let view = json!({
                "publisher": null,
                "version": null,
                "profile": "luwe_managed",
                "role": "seatloom_domain",
                "login": login_ref(0x11, 0x12),
                "domain": domain(),
                "host_generation": id(0x15),
                "authority_generation": id(0x90),
                "revision": 3,
                "endpoints": [],
            });
            write_frame(&mut stream, &serde_json::to_vec(&view).unwrap()).unwrap();

            let reserve =
                serde_json::from_slice::<Value>(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(reserve["op"], "reserve_request_id");
            assert!(reserve.get("request_id").is_none());
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({"request_id": id(0x93)})).unwrap(),
            )
            .unwrap();

            let prepare =
                serde_json::from_slice::<Value>(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(prepare["op"], "prepare_launch");
            assert_eq!(prepare["meta"]["request_id"], json!(id(0x93)));
            assert!(prepare.get("request_id").is_none());
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "launch_slot": id(0x92),
                    "launch_id": id(0x81),
                    "host_generation": id(0x15),
                    "launch_revision": 1,
                    "expires_at_mono_ns": 500,
                }))
                .unwrap(),
            )
            .unwrap();

            let launch =
                serde_json::from_slice::<Value>(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(launch["op"], "get_launch");
            assert!(launch.get("meta").is_none());
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({"error": "not_ready"})).unwrap(),
            )
            .unwrap();
        });

        let mut client = SeatloomControlClient::connect(&socket, uid).expect("connect");
        let endpoints = client
            .get_endpoints(&login_ref(0x11, 0x12), &domain())
            .expect("endpoints");
        assert_eq!(endpoints.revision, 3);
        let request = PrepareLaunchRequest {
            meta: LaunchMeta {
                request_id: client.reserve_request_id().expect("reserve"),
                authority_generation: id(0x90),
                context: crate::schema::test_support::context(login_ref(0x11, 0x12)),
                expected_revision: 3,
            },
            domain: domain(),
            launch_id: id(0x81),
            host_generation: id(0x15),
            endpoint: None,
        };
        let reply = client.prepare_launch(&request).expect("prepare");
        assert_eq!(reply.launch_slot, id(0x92));
        assert_eq!(reply.launch_revision, 1);
        assert_eq!(
            client.get_launch(&login_ref(0x11, 0x12), &domain(), &id(0x81)),
            Err(ControlError::Rejected(Reason::NotReady))
        );
        server.join().expect("control server");
    }

    #[test]
    fn control_client_rejects_negotiate_mismatch_and_authority_drift() {
        let directory = tempfile::tempdir().expect("tempdir");
        let socket = directory.path().join("control.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let uid = unsafe { libc::getuid() };
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_frame(&mut stream).unwrap();
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "error": "protocol_mismatch",
                    "supported_majors": [1],
                }))
                .unwrap(),
            )
            .unwrap();
        });
        assert!(matches!(
            SeatloomControlClient::connect(&socket, uid),
            Err(ControlError::Rejected(Reason::ProtocolMismatch))
        ));
        server.join().expect("server");

        let socket = directory.path().join("drift.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_frame(&mut stream).unwrap();
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "major": 1,
                    "minor": 0,
                    "authority_generation": id(0x90),
                }))
                .unwrap(),
            )
            .unwrap();
            let _ = read_frame(&mut stream).unwrap();
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "publisher": null,
                    "version": null,
                    "profile": "luwe_managed",
                    "role": "seatloom_domain",
                    "login": login_ref(0x11, 0x12),
                    "domain": domain(),
                    "host_generation": id(0x15),
                    "authority_generation": id(0x99),
                    "revision": 3,
                    "endpoints": [],
                }))
                .unwrap(),
            )
            .unwrap();
        });
        let mut client = SeatloomControlClient::connect(&socket, uid).expect("connect");
        assert_eq!(
            client.get_endpoints(&login_ref(0x11, 0x12), &domain()),
            Err(ControlError::Rejected(Reason::StaleGeneration))
        );
        server.join().expect("server");
    }

    #[test]
    fn control_client_frames_seat_gate_and_validates_echo_authority_and_state() {
        let directory = tempfile::tempdir().expect("tempdir");
        let socket = directory.path().join("seat-gate.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let uid = unsafe { libc::getuid() };
        let seat = Ref::new(RefKind::Seat, id(0x41), id(0x42));
        let generation = id(0x42);
        let server_seat = seat.clone();
        let server_generation = generation.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let _ = read_frame(&mut stream).unwrap();
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "major": 1,
                    "minor": 0,
                    "authority_generation": id(0x90),
                }))
                .unwrap(),
            )
            .unwrap();
            let request =
                serde_json::from_slice::<Value>(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(request["op"], "get_session_seat_gate");
            assert_eq!(request["login"], json!(login_ref(0x11, 0x12)));
            assert_eq!(request["domain"], json!(domain()));
            assert_eq!(request["seat_id"], json!(server_seat));
            assert_eq!(request["generation"], json!(server_generation));
            for forbidden in ["meta", "request_id", "role", "uid", "login_generation"] {
                assert!(request.get(forbidden).is_none(), "unexpected {forbidden}");
            }
            let valid = json!({
                "seat_id": server_seat,
                "generation": server_generation,
                "authority_generation": id(0x90),
                "revision": 4,
                "state": "desktop",
                "presentation_valid": true,
                "input_route_valid": true,
            });
            write_frame(&mut stream, &serde_json::to_vec(&valid).unwrap()).unwrap();

            let mut wrong_seat = valid.clone();
            wrong_seat["seat_id"] = json!(Ref::new(RefKind::Seat, id(0x43), id(0x42)));
            let mut wrong_authority = valid.clone();
            wrong_authority["authority_generation"] = json!(id(0x99));
            let mut zero_revision = valid.clone();
            zero_revision["revision"] = json!(0);
            let mut non_desktop_true = valid;
            non_desktop_true["state"] = json!("paused");
            let replies = [
                wrong_seat,
                wrong_authority,
                json!({"error": "invalid_argument"}),
                json!({"error": "unauthenticated"}),
                json!({"error": "not_authorized"}),
                json!({"error": "not_available"}),
                json!({"error": "authority_unavailable"}),
                zero_revision,
                non_desktop_true,
            ];
            for reply in replies {
                let _ = read_frame(&mut stream).unwrap();
                write_frame(&mut stream, &serde_json::to_vec(&reply).unwrap()).unwrap();
            }
        });

        let mut client = SeatloomControlClient::connect(&socket, uid).expect("connect");
        let gate = client
            .get_session_seat_gate(&login_ref(0x11, 0x12), &domain(), &seat, &generation)
            .expect("seat gate");
        assert_eq!(gate.seat_id, seat);
        assert_eq!(gate.generation, generation);
        assert_eq!(gate.revision, 4);
        assert!(gate.presentation_valid && gate.input_route_valid);
        assert!(matches!(
            client.get_session_seat_gate(&login_ref(0x11, 0x12), &domain(), &seat, &generation),
            Err(ControlError::Protocol(_))
        ));
        assert_eq!(
            client.get_session_seat_gate(&login_ref(0x11, 0x12), &domain(), &seat, &generation),
            Err(ControlError::Rejected(Reason::StaleGeneration))
        );
        for reason in [
            Reason::InvalidArgument,
            Reason::Unauthenticated,
            Reason::NotAuthorized,
            Reason::NotAvailable,
            Reason::AuthorityUnavailable,
        ] {
            assert_eq!(
                client
                    .get_session_seat_gate(&login_ref(0x11, 0x12), &domain(), &seat, &generation,),
                Err(ControlError::Rejected(reason))
            );
        }
        for _ in 0..2 {
            assert!(matches!(
                client
                    .get_session_seat_gate(&login_ref(0x11, 0x12), &domain(), &seat, &generation,),
                Err(ControlError::Protocol(_))
            ));
        }
        server.join().expect("server");
    }
}
