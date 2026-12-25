use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ids::Id;
use crate::protocol::{decode_strict, ByteVec};
use crate::readiness::{EndpointProtocol, EndpointsResponse};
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
        if self.expires_at_mono_ns == 0 {
            return Err(ControlError::Protocol(
                "prepared launch must carry an expiry".into(),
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

/// Provisional client for Seatloom's C-R8-Q logical operations.
///
/// The frozen design anchor defines identity and operation semantics but not
/// this control wire. The runtime must not connect or send control handshake,
/// negotiation or read requests through this client until the wire and its
/// upstream implementation are frozen.
pub struct SeatloomControlClient {
    stream: UnixStream,
    next_request: u64,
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
            next_request: 1,
        };
        client.negotiate()?;
        Ok(client)
    }

    fn negotiate(&mut self) -> Result<(), ControlError> {
        let response = self.exchange(json!({"op": "negotiate", "major": 1}))?;
        if response.get("status").and_then(Value::as_str) != Some("ok") {
            return Err(ControlError::Protocol("negotiate was not accepted".into()));
        }
        if response.get("major").and_then(Value::as_u64) != Some(1) {
            return Err(ControlError::Rejected(Reason::ProtocolMismatch));
        }
        let _authority: Id = serde_json::from_value(
            response
                .get("authority_generation")
                .cloned()
                .ok_or_else(|| ControlError::Protocol("negotiate lacks authority".into()))?,
        )
        .map_err(|_| ControlError::Protocol("invalid authority generation".into()))?;
        Ok(())
    }

    fn exchange(&mut self, request: Value) -> Result<Value, ControlError> {
        let mut request = request;
        if let Some(object) = request.as_object_mut() {
            object.insert("request_id".into(), json!(self.next_request));
        }
        self.next_request = self.next_request.saturating_add(1);
        let body = serde_json::to_vec(&request)
            .map_err(|error| ControlError::Protocol(error.to_string()))?;
        write_frame(&mut self.stream, &body)?;
        let body = read_frame(&mut self.stream)?;
        decode_strict(&body).map_err(|error| ControlError::Protocol(error.to_string()))
    }

    fn json_result(&self, response: Value, expected_status: &str) -> Result<Value, ControlError> {
        match response.get("status").and_then(Value::as_str) {
            Some("err") => {
                let error = response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("invalid_argument");
                Err(ControlError::from_error_text(error))
            }
            Some(status) if status == expected_status => {
                let json = response
                    .get("json")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ControlError::Protocol("response lacks json body".into()))?;
                decode_strict(json.as_bytes())
                    .map_err(|error| ControlError::Protocol(error.to_string()))
            }
            _ => Err(ControlError::Protocol(format!(
                "unexpected control status for {expected_status}"
            ))),
        }
    }
}

impl DomainControl for SeatloomControlClient {
    fn reserve_request_id(&mut self) -> Result<Id, ControlError> {
        let response = self.exchange(json!({"op": "reserve_request_id"}))?;
        match response.get("status").and_then(Value::as_str) {
            Some("err") => {
                let error = response
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("invalid_argument");
                Err(ControlError::from_error_text(error))
            }
            Some("ok") => {
                let request_id = response
                    .get("request_id")
                    .cloned()
                    .ok_or_else(|| ControlError::Protocol("reserve lacks request_id".into()))?;
                serde_json::from_value(request_id)
                    .map_err(|_| ControlError::Protocol("invalid request_id".into()))
            }
            _ => Err(ControlError::Protocol(
                "unexpected control status for reserve_request_id".into(),
            )),
        }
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
        let body = self.json_result(response, "endpoints")?;
        serde_json::from_value(body).map_err(|error| ControlError::Protocol(error.to_string()))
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
        let body = self.json_result(response, "launch")?;
        let reply: PrepareLaunchReply = serde_json::from_value(body)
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
        let body = self.json_result(response, "launch")?;
        serde_json::from_value(body).map_err(|error| ControlError::Protocol(error.to_string()))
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
            expires_at_mono_ns: 10,
            already_registered: false,
        };
        reply.validate(&request).expect("valid reply");
        let mut wrong = reply.clone();
        wrong.launch_id = id(0x93);
        assert!(wrong.validate(&request).is_err());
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
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "status": "ok",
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
            let view = json!({
                "profile": "luwe_managed",
                "role": "seatloom_domain",
                "login": login_ref(0x11, 0x12),
                "domain": domain(),
                "host_generation": id(0x15),
                "authority_generation": id(0x90),
                "revision": 3,
                "endpoints": [],
            });
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "status": "endpoints",
                    "json": view.to_string(),
                }))
                .unwrap(),
            )
            .unwrap();

            let prepare =
                serde_json::from_slice::<Value>(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(prepare["op"], "prepare_launch");
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "status": "launch",
                    "json": json!({
                        "launch_slot": id(0x92),
                        "launch_id": id(0x81),
                        "host_generation": id(0x15),
                        "expires_at_mono_ns": 500,
                    })
                    .to_string(),
                }))
                .unwrap(),
            )
            .unwrap();

            let launch =
                serde_json::from_slice::<Value>(&read_frame(&mut stream).unwrap()).unwrap();
            assert_eq!(launch["op"], "get_launch");
            write_frame(
                &mut stream,
                &serde_json::to_vec(&json!({
                    "status": "err",
                    "error": "not_ready",
                }))
                .unwrap(),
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
                request_id: id(0x93),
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
        assert_eq!(
            client.get_launch(&login_ref(0x11, 0x12), &domain(), &id(0x81)),
            Err(ControlError::Rejected(Reason::NotReady))
        );
        server.join().expect("control server");
    }
}
