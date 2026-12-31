use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::control::{
    ControlError, DomainControl, GetLaunchResult, LaunchMeta, PrepareLaunchRequest, ValidatedLaunch,
};
use crate::ids::{Id, IdGenerator};
use crate::readiness::{
    EndpointGeneration, EndpointStatus, EnvReject, LaunchEnvironment, RegistrationAnchor,
};
use crate::schema::{Context, Reason, Ref, RefKind};
use crate::supervised::monotonic_now_ns;
pub use crate::supervised::{
    DelegateAccepted, DelegateLaunchRequest, GetLaunchSupervisorRequest, LaunchApp, LaunchContext,
    LaunchDelegate, SupervisedError, SupervisorReceipt,
};

pub const DELEGATE_TIMEOUT_NS: u64 = 5_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallerKind {
    Shell,
    Files,
    Agent,
}

impl CallerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::Files => "files",
            Self::Agent => "agent",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OriginLogin {
    pub login: Ref,
    pub login_generation: Id,
}

impl OriginLogin {
    pub fn validate(&self) -> Result<(), LaunchReject> {
        if self.login.kind == RefKind::Login {
            Ok(())
        } else {
            Err(LaunchReject::NotAuthorized)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallerAudience {
    pub login: OriginLogin,
    pub kind: CallerKind,
    pub instance_generation: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocationKind {
    LocalDirectory,
    LocalFile,
    Uri,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchLocation {
    pub kind: LocationKind,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub grant_id: Id,
    pub grantee: CallerAudience,
    pub target: OriginLogin,
    pub expires_at_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchRequest {
    pub origin: OriginLogin,
    pub request_id: Id,
    pub app_id: String,
    pub arguments: Vec<String>,
    pub location: Option<LaunchLocation>,
    pub install_identity_revision: String,
    pub working_directory: Option<String>,
    pub requested_location: Option<Value>,
}

impl LaunchRequest {
    pub fn validate(&self) -> Result<(), LaunchReject> {
        self.origin.validate()?;
        if !valid_app_id(&self.app_id) {
            return Err(LaunchReject::InvalidApp);
        }
        if self
            .arguments
            .iter()
            .any(|argument| argument.len() > 4096 || argument.contains('\0'))
        {
            return Err(LaunchReject::InvalidRequest);
        }
        if let Some(location) = &self.location {
            validate_location(location)?;
        }
        if self.install_identity_revision.is_empty()
            || self.install_identity_revision.len() > 256
            || self.install_identity_revision.contains('\0')
        {
            return Err(LaunchReject::InvalidApp);
        }
        if let Some(working_directory) = &self.working_directory {
            if working_directory.is_empty()
                || working_directory.len() > 4096
                || !working_directory.starts_with('/')
                || working_directory.contains('\0')
            {
                return Err(LaunchReject::InvalidLocation);
            }
        }
        if let Some(requested_location) = &self.requested_location {
            if !crate::supervised::validate_requested_location(requested_location) {
                return Err(LaunchReject::InvalidLocation);
            }
        }
        Ok(())
    }
}

fn valid_app_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_location(location: &LaunchLocation) -> Result<(), LaunchReject> {
    if location.value.is_empty() || location.value.len() > 4096 || location.value.contains('\0') {
        return Err(LaunchReject::InvalidLocation);
    }
    match location.kind {
        LocationKind::LocalDirectory | LocationKind::LocalFile => {
            if !location.value.starts_with('/') {
                return Err(LaunchReject::InvalidLocation);
            }
        }
        LocationKind::Uri => {
            if !location.value.contains("://") {
                return Err(LaunchReject::InvalidLocation);
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LaunchKey {
    pub caller_login: Ref,
    pub caller_login_generation: Id,
    pub caller_kind: CallerKind,
    pub caller_instance: Id,
    pub origin_generation: Id,
    pub request_id: Id,
}

impl LaunchKey {
    pub fn new(caller: &CallerAudience, origin: &OriginLogin, request_id: &Id) -> Self {
        Self {
            caller_login: caller.login.login.clone(),
            caller_login_generation: caller.login.login_generation.clone(),
            caller_kind: caller.kind,
            caller_instance: caller.instance_generation.clone(),
            origin_generation: origin.login_generation.clone(),
            request_id: request_id.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LaunchFingerprint {
    app_id: String,
    arguments: Vec<String>,
    location: Option<LaunchLocation>,
    delegation: Option<Id>,
    install_identity_revision: String,
    working_directory: Option<String>,
    requested_location: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchContext {
    pub login: Ref,
    pub session_generation: Id,
    pub registration_generation: Id,
    pub domain: Ref,
    pub host_generation: Id,
    pub authority_generation: Id,
    pub revision: u64,
    pub seat: Context,
    pub endpoint_generations: Vec<EndpointGeneration>,
    pub environment: BTreeMap<String, String>,
}

impl DispatchContext {
    pub fn from_environment(
        anchor: &RegistrationAnchor,
        environment: &LaunchEnvironment,
        seat: Context,
    ) -> Result<Self, LaunchReject> {
        seat.validate().map_err(|_| LaunchReject::NotReady)?;
        if seat.login != anchor.login || seat.domain != anchor.domain {
            return Err(LaunchReject::NotReady);
        }
        if environment.registration_generation != anchor.registration_generation {
            return Err(LaunchReject::NotReady);
        }
        Ok(Self {
            login: anchor.login.clone(),
            session_generation: anchor.session_generation.clone(),
            registration_generation: anchor.registration_generation.clone(),
            domain: anchor.domain.clone(),
            host_generation: environment.host_generation.clone(),
            authority_generation: environment.authority_generation.clone(),
            revision: environment.revision,
            seat,
            endpoint_generations: environment.endpoints.clone(),
            environment: environment.vars.clone(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchReject {
    NotReady,
    RegistrationLost,
    LoginNotCurrent,
    LoginEnded,
    NotAuthorized,
    NotAvailable,
    InvalidApp,
    InvalidLocation,
    InvalidRequest,
    Conflict,
    DelegationInvalid,
    CannotOpenInSession,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessEvidence {
    NotStarted,
    Started { detail: String },
    Failed { reason: String },
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstWindowEvidence {
    NotObserved,
    Presented(crate::control::FirstWindow),
    Interactive(crate::control::FirstWindow),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchStatus {
    Pending,
    Registered,
    Dispatched,
    Presented,
    Interactive,
    Failed,
    Unknown,
    CancelledBeforeDispatch,
    NotDispatched,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchView {
    pub request_id: Id,
    pub launch_id: Option<Id>,
    pub app_id: String,
    pub status: LaunchStatus,
    pub launch_revision: Option<u64>,
    pub handoff_id: Option<Id>,
    pub handoff_supervisor: Option<Ref>,
    pub handoff_deadline_ns: Option<u64>,
    pub parameter_digest: Id,
    pub process_started: bool,
    pub process_detail: Option<String>,
    pub first_window: Option<crate::control::FirstWindow>,
    pub failure: Option<String>,
    pub rejection: Option<Reason>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    Accepted(LaunchView),
    Existing(LaunchView),
    Conflict,
    Rejected(LaunchReject),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchOutcome {
    Registered(LaunchView),
    Dispatched(LaunchView),
    Existing(LaunchView),
    Rejected(LaunchReject),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelegateOutcome {
    Accepted(LaunchView),
    Rejected(Reason),
    Unavailable(LaunchView),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CancelOutcome {
    Cancelled(LaunchView),
    TooLate(LaunchView),
    NotAvailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadbackOutcome {
    Updated(Box<LaunchView>),
    Unchanged,
    Stale,
    Invalid(ControlError),
}

struct LaunchRecord {
    key: LaunchKey,
    fingerprint: LaunchFingerprint,
    request: LaunchRequest,
    operation_id: Id,
    original_caller: CallerAudience,
    session_instance: Option<Ref>,
    launch_id: Id,
    parameter_digest: Id,
    accepted_context: DispatchContext,
    status: LaunchStatus,
    process: ProcessEvidence,
    first_window: FirstWindowEvidence,
    slot: Option<Id>,
    launch_revision: Option<u64>,
    handoff_id: Option<Id>,
    handoff_supervisor: Option<Ref>,
    handoff_deadline_ns: Option<u64>,
    failure: Option<String>,
    rejection: Option<Reason>,
    dispatch_attempted: bool,
}

impl LaunchRecord {
    fn view(&self) -> LaunchView {
        LaunchView {
            request_id: self.key.request_id.clone(),
            launch_id: Some(self.launch_id.clone()),
            app_id: self.request.app_id.clone(),
            status: self.status,
            launch_revision: self.launch_revision,
            handoff_id: self.handoff_id.clone(),
            handoff_supervisor: self.handoff_supervisor.clone(),
            handoff_deadline_ns: self.handoff_deadline_ns,
            parameter_digest: self.parameter_digest.clone(),
            process_started: matches!(self.process, ProcessEvidence::Started { .. }),
            process_detail: match &self.process {
                ProcessEvidence::Started { detail } => Some(detail.clone()),
                ProcessEvidence::Failed { reason } => Some(reason.clone()),
                _ => None,
            },
            first_window: match &self.first_window {
                FirstWindowEvidence::Presented(window)
                | FirstWindowEvidence::Interactive(window) => Some(window.clone()),
                FirstWindowEvidence::NotObserved => None,
            },
            failure: self.failure.clone(),
            rejection: self.rejection,
        }
    }
}

pub struct LaunchService {
    login: Ref,
    session_generation: Id,
    context: Option<DispatchContext>,
    registration_lost: bool,
    logged_out: bool,
    records: BTreeMap<LaunchKey, LaunchRecord>,
    by_launch_id: BTreeMap<Id, LaunchKey>,
    closed_callers: BTreeSet<CallerAudience>,
    ids: Box<dyn IdGenerator>,
}

impl LaunchService {
    pub fn new(login: Ref, session_generation: Id, ids: Box<dyn IdGenerator>) -> Self {
        Self {
            login,
            session_generation,
            context: None,
            registration_lost: false,
            logged_out: false,
            records: BTreeMap::new(),
            by_launch_id: BTreeMap::new(),
            closed_callers: BTreeSet::new(),
            ids,
        }
    }

    pub fn context(&self) -> Option<&DispatchContext> {
        self.context.as_ref()
    }

    pub fn is_registration_lost(&self) -> bool {
        self.registration_lost
    }

    pub fn is_logged_out(&self) -> bool {
        self.logged_out
    }

    pub fn set_context(&mut self, context: DispatchContext) -> Result<(), LaunchReject> {
        if self.logged_out {
            return Err(LaunchReject::LoginEnded);
        }
        if context.login != self.login || context.session_generation != self.session_generation {
            return Err(LaunchReject::NotAuthorized);
        }
        self.context = Some(context);
        self.registration_lost = false;
        Ok(())
    }

    /// Invalidates the current registration. Pending work is proved never
    /// dispatched; already handed-off work without first-window evidence
    /// becomes unknown and is never redispatched.
    pub fn lose_registration(&mut self) {
        if self.logged_out {
            return;
        }
        self.context = None;
        self.registration_lost = true;
        for record in self.records.values_mut() {
            match record.status {
                LaunchStatus::Pending => {
                    record.status = LaunchStatus::NotDispatched;
                }
                LaunchStatus::Registered | LaunchStatus::Dispatched
                    if matches!(record.first_window, FirstWindowEvidence::NotObserved) =>
                {
                    if record.dispatch_attempted {
                        record.status = LaunchStatus::Unknown;
                        if matches!(record.process, ProcessEvidence::NotStarted) {
                            record.process = ProcessEvidence::Unknown;
                        }
                    } else {
                        record.status = LaunchStatus::NotDispatched;
                    }
                }
                _ => {}
            }
        }
    }

    pub fn recover_context(&mut self, context: DispatchContext) -> Result<(), LaunchReject> {
        if context.login != self.login || context.session_generation != self.session_generation {
            return Err(LaunchReject::NotAuthorized);
        }
        self.set_context(context)
    }

    /// Drops the current dispatch context without declaring the registration
    /// lost. Pending work is proved never dispatched; running apps stay intact.
    pub fn invalidate_context(&mut self) {
        if self.logged_out {
            return;
        }
        self.context = None;
        for record in self.records.values_mut() {
            if record.status == LaunchStatus::Pending {
                record.status = LaunchStatus::NotDispatched;
            }
        }
    }

    pub fn close_caller(&mut self, caller: &CallerAudience) {
        self.closed_callers.insert(caller.clone());
    }

    pub fn on_logout(&mut self) {
        self.logged_out = true;
        self.context = None;
        for record in self.records.values_mut() {
            match record.status {
                LaunchStatus::Pending => record.status = LaunchStatus::NotDispatched,
                LaunchStatus::Registered | LaunchStatus::Dispatched
                    if matches!(record.first_window, FirstWindowEvidence::NotObserved) =>
                {
                    record.status = LaunchStatus::Unknown;
                }
                _ => {}
            }
        }
    }

    pub fn submit(
        &mut self,
        caller: &CallerAudience,
        request: LaunchRequest,
        delegation: Option<&Delegation>,
        now_ns: u64,
    ) -> SubmitOutcome {
        if self.logged_out {
            return SubmitOutcome::Rejected(LaunchReject::LoginEnded);
        }
        if request.origin.login != self.login
            || request.origin.login_generation != self.session_generation
        {
            return SubmitOutcome::Rejected(LaunchReject::LoginNotCurrent);
        }
        if caller.login != request.origin || caller.login.validate().is_err() {
            return SubmitOutcome::Rejected(LaunchReject::NotAuthorized);
        }
        if self.closed_callers.contains(caller) {
            return SubmitOutcome::Rejected(LaunchReject::NotAuthorized);
        }
        if let Err(reason) = request.validate() {
            return SubmitOutcome::Rejected(reason);
        }
        if let Some(delegation) = delegation {
            if let Err(reason) = validate_delegation(delegation, caller, &request.origin, now_ns) {
                return SubmitOutcome::Rejected(reason);
            }
        }
        let key = LaunchKey::new(caller, &request.origin, &request.request_id);
        let fingerprint = LaunchFingerprint {
            app_id: request.app_id.clone(),
            arguments: request.arguments.clone(),
            location: request.location.clone(),
            delegation: delegation.map(|grant| grant.grant_id.clone()),
            install_identity_revision: request.install_identity_revision.clone(),
            working_directory: request.working_directory.clone(),
            requested_location: request.requested_location.as_ref().map(Value::to_string),
        };
        let parameter_digest = parameter_digest(&fingerprint);
        if let Some(existing) = self.records.get(&key) {
            if existing.fingerprint == fingerprint {
                return SubmitOutcome::Existing(existing.view());
            }
            return SubmitOutcome::Conflict;
        }
        let Some(context) = self.context.clone() else {
            return SubmitOutcome::Rejected(if self.registration_lost {
                LaunchReject::RegistrationLost
            } else {
                LaunchReject::NotReady
            });
        };
        let launch_id = self.unique_launch_id();
        let record = LaunchRecord {
            key: key.clone(),
            fingerprint,
            operation_id: request.request_id.clone(),
            original_caller: caller.clone(),
            session_instance: None,
            request,
            launch_id: launch_id.clone(),
            parameter_digest,
            accepted_context: context,
            status: LaunchStatus::Pending,
            process: ProcessEvidence::NotStarted,
            first_window: FirstWindowEvidence::NotObserved,
            slot: None,
            launch_revision: None,
            handoff_id: None,
            handoff_supervisor: None,
            handoff_deadline_ns: None,
            failure: None,
            rejection: None,
            dispatch_attempted: false,
        };
        let view = record.view();
        self.by_launch_id.insert(launch_id, key.clone());
        self.records.insert(key, record);
        SubmitOutcome::Accepted(view)
    }

    pub fn dispatch(
        &mut self,
        key: &LaunchKey,
        control: &mut dyn DomainControl,
    ) -> DispatchOutcome {
        let Some(record) = self.records.get(key) else {
            return DispatchOutcome::Rejected(LaunchReject::NotAvailable);
        };
        let caller = CallerAudience {
            login: OriginLogin {
                login: key.caller_login.clone(),
                login_generation: key.caller_login_generation.clone(),
            },
            kind: key.caller_kind,
            instance_generation: key.caller_instance.clone(),
        };
        let caller_closed = self.closed_callers.contains(&caller);
        if record.status == LaunchStatus::NotDispatched {
            if self.logged_out {
                return DispatchOutcome::Rejected(LaunchReject::LoginEnded);
            }
            if caller_closed {
                return DispatchOutcome::Rejected(LaunchReject::NotAuthorized);
            }
            if self.registration_lost || self.context.is_none() {
                return DispatchOutcome::Rejected(LaunchReject::NotReady);
            }
            return DispatchOutcome::Existing(record.view());
        }
        if record.status != LaunchStatus::Pending {
            return DispatchOutcome::Existing(record.view());
        }
        if self.logged_out {
            let record = self.records.get_mut(key).expect("record exists");
            record.status = LaunchStatus::NotDispatched;
            return DispatchOutcome::Rejected(LaunchReject::LoginEnded);
        }
        if caller_closed {
            let record = self.records.get_mut(key).expect("record exists");
            record.status = LaunchStatus::NotDispatched;
            return DispatchOutcome::Rejected(LaunchReject::NotAuthorized);
        }
        if self.context.as_ref() != Some(&record.accepted_context) {
            let record = self.records.get_mut(key).expect("record exists");
            record.status = LaunchStatus::NotDispatched;
            return DispatchOutcome::Rejected(LaunchReject::NotReady);
        }
        let context = record.accepted_context.clone();
        let launch_id = record.launch_id.clone();
        let endpoints = match control.get_endpoints(&context.login, &context.domain) {
            Ok(endpoints) => endpoints,
            Err(error) => return self.handle_prepare_failure(key, error),
        };
        if endpoints.login != context.login
            || endpoints.domain != context.domain
            || endpoints.host_generation != context.host_generation
        {
            return self
                .handle_prepare_failure(key, ControlError::Rejected(Reason::StaleGeneration));
        }
        if let Err(reject) = endpoints.validate() {
            return self.handle_prepare_failure(
                key,
                ControlError::Rejected(reason_for_endpoint_validation(reject)),
            );
        }
        let allowed_endpoints = endpoints
            .endpoints
            .iter()
            .filter(|entry| entry.state == EndpointStatus::Ready)
            .map(|entry| EndpointGeneration {
                protocol: entry.protocol,
                endpoint: entry.endpoint.clone(),
            })
            .collect::<Vec<_>>();
        let fresh_authority = endpoints.authority_generation.clone();
        let fresh_revision = endpoints.revision;
        let authority_request_id = match control.reserve_request_id() {
            Ok(id) => id,
            Err(error) => return self.handle_prepare_failure(key, error),
        };
        let prepare = PrepareLaunchRequest {
            meta: LaunchMeta {
                request_id: authority_request_id,
                authority_generation: endpoints.authority_generation.clone(),
                context: context.seat.clone(),
                expected_revision: endpoints.revision,
            },
            domain: context.domain.clone(),
            launch_id: launch_id.clone(),
            host_generation: context.host_generation.clone(),
            endpoint: None,
        };
        let reply = match control.prepare_launch(&prepare) {
            Ok(reply) => reply,
            Err(error) => return self.handle_prepare_failure(key, error),
        };
        if reply.launch_slot.as_str() == "00000000000000000000000000000000" {
            return self.handle_prepare_failure(
                key,
                ControlError::Protocol("launch slot must be non-zero".into()),
            );
        }
        let slot = reply.launch_slot;
        {
            let record = self.records.get_mut(key).expect("record exists");
            record.dispatch_attempted = true;
            record.slot = Some(slot.clone());
            record.launch_revision = Some(reply.launch_revision);
            record.accepted_context.endpoint_generations = allowed_endpoints;
            record.accepted_context.authority_generation = fresh_authority;
            record.accepted_context.revision = fresh_revision;
            record.status = LaunchStatus::Registered;
        }
        DispatchOutcome::Registered(self.records.get(key).expect("record exists").view())
    }

    fn handle_prepare_failure(&mut self, key: &LaunchKey, error: ControlError) -> DispatchOutcome {
        let record = self.records.get_mut(key).expect("record exists");
        match error {
            ControlError::Rejected(reason) => {
                record.rejection = Some(reason);
                DispatchOutcome::Rejected(LaunchReject::CannotOpenInSession)
            }
            ControlError::Unavailable(_) | ControlError::Protocol(_) => {
                record.dispatch_attempted = true;
                record.status = LaunchStatus::Unknown;
                record.process = ProcessEvidence::Unknown;
                DispatchOutcome::Existing(record.view())
            }
        }
    }

    pub fn delegate_launch(
        &mut self,
        key: &LaunchKey,
        delegate: &mut dyn LaunchDelegate,
    ) -> DelegateOutcome {
        let deadline_ns = monotonic_now_ns().saturating_add(DELEGATE_TIMEOUT_NS);
        self.delegate_launch_with_deadline(key, delegate, deadline_ns)
    }

    pub fn delegate_launch_with_deadline(
        &mut self,
        key: &LaunchKey,
        delegate: &mut dyn LaunchDelegate,
        deadline_monotonic_ns: u64,
    ) -> DelegateOutcome {
        let Some(record) = self.records.get(key) else {
            return DelegateOutcome::Rejected(Reason::NotAvailable);
        };
        if record.status != LaunchStatus::Registered {
            return DelegateOutcome::Rejected(Reason::NotAvailable);
        }
        if record.handoff_id.is_some() {
            return DelegateOutcome::Accepted(record.view());
        }
        let (Some(slot), Some(launch_revision)) = (record.slot.clone(), record.launch_revision)
        else {
            return DelegateOutcome::Rejected(Reason::NotAvailable);
        };
        if deadline_monotonic_ns <= monotonic_now_ns() {
            return self.delegate_failure(key, Reason::Expired);
        }
        let discovery_request_id = self.ids.next_id();
        let discovery_request = GetLaunchSupervisorRequest {
            request_id: discovery_request_id,
            deadline_monotonic_ns,
        };
        let receipt = match delegate.get_launch_supervisor(&discovery_request) {
            Ok(receipt) => receipt,
            Err(error) => return self.delegate_failure(key, error.reason),
        };
        if receipt.target_supervisor.kind != RefKind::TargetSupervisor
            || receipt.supervisor_instance.kind != RefKind::SupervisorInstance
            || receipt.session_instance.kind != RefKind::SessionInstance
            || receipt.login.kind != RefKind::Login
        {
            return self.delegate_failure(key, Reason::ProtocolMismatch);
        }
        if receipt.login != self.login {
            return self.delegate_failure(key, Reason::Unauthenticated);
        }
        if receipt.expires_at_monotonic_ns <= monotonic_now_ns() {
            return self.delegate_failure(key, Reason::Expired);
        }
        let delegate_request_id = self.ids.next_id();
        let context = {
            let record = self.records.get(key).expect("record exists");
            let accepted = &record.accepted_context;
            let allowed_endpoints = accepted
                .endpoint_generations
                .iter()
                .map(|generation| generation.endpoint.clone())
                .collect::<Vec<_>>();
            LaunchContext {
                launch_id: record.launch_id.clone(),
                login: accepted.login.clone(),
                domain: accepted.domain.clone(),
                host_generation: accepted.host_generation.clone(),
                allowed_endpoints,
                app: LaunchApp {
                    stable_app_id: record.request.app_id.clone(),
                    install_identity_revision: record.request.install_identity_revision.clone(),
                    argv: record.request.arguments.clone(),
                    working_directory: record.request.working_directory.clone(),
                    requested_location: record.request.requested_location.clone(),
                },
                request_id: delegate_request_id.clone(),
            }
        };
        let request = DelegateLaunchRequest {
            request_id: delegate_request_id,
            launch_slot: slot,
            launch_revision,
            target_supervisor: receipt.target_supervisor.clone(),
            supervisor_instance: receipt.supervisor_instance.clone(),
            supervisor_generation: receipt.supervisor_generation.clone(),
            launch_context: context,
            deadline_monotonic_ns,
        };
        if let Err(error) = request.validate() {
            return self.delegate_failure(key, error.reason);
        }
        if receipt.expires_at_monotonic_ns <= monotonic_now_ns() {
            return self.delegate_failure(key, Reason::Expired);
        }
        {
            let record = self.records.get_mut(key).expect("record exists");
            record.session_instance = Some(receipt.session_instance.clone());
        }
        match delegate.delegate_launch(&request, receipt.expires_at_monotonic_ns) {
            Ok(accepted) => {
                let now = monotonic_now_ns();
                if accepted.handoff_id.as_str() == "00000000000000000000000000000000"
                    || accepted.supervisor_instance != receipt.supervisor_instance
                    || accepted.deadline_monotonic_ns <= now
                    || accepted.deadline_monotonic_ns > deadline_monotonic_ns
                    || accepted.deadline_monotonic_ns > receipt.expires_at_monotonic_ns
                {
                    return self.delegate_failure(key, Reason::ProtocolMismatch);
                }
                let record = self.records.get_mut(key).expect("record exists");
                record.handoff_id = Some(accepted.handoff_id);
                record.handoff_supervisor = Some(accepted.supervisor_instance);
                record.handoff_deadline_ns = Some(accepted.deadline_monotonic_ns);
                record.rejection = None;
                DelegateOutcome::Accepted(record.view())
            }
            Err(error) => self.delegate_failure(key, error.reason),
        }
    }

    fn delegate_failure(&mut self, key: &LaunchKey, reason: Reason) -> DelegateOutcome {
        let record = self.records.get_mut(key).expect("record exists");
        record.rejection = Some(reason);
        DelegateOutcome::Rejected(reason)
    }

    pub fn cancel(&mut self, caller: &CallerAudience, key: &LaunchKey) -> CancelOutcome {
        if self.logged_out || self.closed_callers.contains(caller) {
            return CancelOutcome::NotAvailable;
        }
        let Some(record) = self.records.get_mut(key) else {
            return CancelOutcome::NotAvailable;
        };
        if record.key.caller_kind != caller.kind
            || record.key.caller_instance != caller.instance_generation
        {
            return CancelOutcome::NotAvailable;
        }
        if record.status == LaunchStatus::Pending && !record.dispatch_attempted {
            record.status = LaunchStatus::CancelledBeforeDispatch;
            return CancelOutcome::Cancelled(record.view());
        }
        CancelOutcome::TooLate(record.view())
    }

    pub fn query(
        &self,
        caller: &CallerAudience,
        origin: &OriginLogin,
        request_id: &Id,
    ) -> Result<LaunchView, LaunchReject> {
        if self.logged_out {
            return Err(LaunchReject::LoginEnded);
        }
        if caller.login != *origin
            || origin.login != self.login
            || origin.login_generation != self.session_generation
            || self.closed_callers.contains(caller)
        {
            return Err(LaunchReject::NotAvailable);
        }
        let key = LaunchKey::new(caller, origin, request_id);
        self.records
            .get(&key)
            .map(LaunchRecord::view)
            .ok_or(LaunchReject::NotAvailable)
    }

    pub fn apply_readback(&mut self, result: &GetLaunchResult) -> ReadbackOutcome {
        let Some(key) = self.by_launch_id.get(&result.launch_id).cloned() else {
            return ReadbackOutcome::Stale;
        };
        let Some(record) = self.records.get_mut(&key) else {
            return ReadbackOutcome::Stale;
        };
        if result.login != record.accepted_context.login
            || result.domain != record.accepted_context.domain
            || result.host_generation != record.accepted_context.host_generation
        {
            return ReadbackOutcome::Stale;
        }
        if record
            .launch_revision
            .is_some_and(|revision| result.launch_revision < revision)
        {
            return ReadbackOutcome::Stale;
        }
        if matches!(
            record.status,
            LaunchStatus::CancelledBeforeDispatch | LaunchStatus::NotDispatched
        ) {
            return ReadbackOutcome::Stale;
        }
        let validated = match result.validate() {
            Ok(validated) => validated,
            Err(error) => return ReadbackOutcome::Invalid(error),
        };
        if let ValidatedLaunch::Presented(window) | ValidatedLaunch::Interactive(window) =
            &validated
        {
            if !record.accepted_context.endpoint_generations.is_empty()
                && !record
                    .accepted_context
                    .endpoint_generations
                    .iter()
                    .any(|endpoint| endpoint.endpoint == window.endpoint)
            {
                return ReadbackOutcome::Stale;
            }
        }
        let terminal_success = matches!(
            record.status,
            LaunchStatus::Presented | LaunchStatus::Interactive
        );
        let terminal_negative =
            matches!(record.status, LaunchStatus::Failed | LaunchStatus::Unknown);
        if terminal_negative {
            return ReadbackOutcome::Unchanged;
        }
        let previous = record.view();
        if record
            .launch_revision
            .is_none_or(|revision| result.launch_revision > revision)
        {
            record.launch_revision = Some(result.launch_revision);
        }
        match validated {
            ValidatedLaunch::Registered => {
                if record.status == LaunchStatus::Pending {
                    record.status = LaunchStatus::Registered;
                }
            }
            ValidatedLaunch::Dispatched => {
                if !terminal_success && !terminal_negative {
                    if matches!(record.process, ProcessEvidence::NotStarted) {
                        record.process = ProcessEvidence::Started {
                            detail: "dispatched".into(),
                        };
                    }
                    record.status = LaunchStatus::Dispatched;
                }
            }
            ValidatedLaunch::Presented(window) => {
                if !terminal_success && !terminal_negative {
                    record.process = ProcessEvidence::Started {
                        detail: "presented".into(),
                    };
                    record.first_window = FirstWindowEvidence::Presented(window);
                    record.status = LaunchStatus::Presented;
                }
            }
            ValidatedLaunch::Interactive(window) => {
                if !terminal_negative {
                    record.process = ProcessEvidence::Started {
                        detail: "interactive".into(),
                    };
                    record.first_window = FirstWindowEvidence::Interactive(window);
                    record.status = LaunchStatus::Interactive;
                }
            }
            ValidatedLaunch::Failed(reason) => {
                if !terminal_success && !terminal_negative {
                    record.process = ProcessEvidence::Failed {
                        reason: reason.clone(),
                    };
                    record.failure = Some(reason);
                    record.status = LaunchStatus::Failed;
                }
            }
            ValidatedLaunch::Unknown => {
                if !terminal_success && !terminal_negative {
                    if matches!(record.process, ProcessEvidence::NotStarted) {
                        record.process = ProcessEvidence::Unknown;
                    }
                    record.status = LaunchStatus::Unknown;
                }
            }
        }
        let current = record.view();
        if current == previous {
            ReadbackOutcome::Unchanged
        } else {
            ReadbackOutcome::Updated(Box::new(current))
        }
    }

    pub fn view(&self, key: &LaunchKey) -> Option<LaunchView> {
        self.records.get(key).map(LaunchRecord::view)
    }

    pub fn operation_id(&self, key: &LaunchKey) -> Option<&Id> {
        self.records.get(key).map(|record| &record.operation_id)
    }

    pub fn original_caller(&self, key: &LaunchKey) -> Option<&CallerAudience> {
        self.records.get(key).map(|record| &record.original_caller)
    }

    /// Populated from the manager-authenticated `GetLaunchSupervisor` receipt
    /// that is bound to this Session connection and login generation.
    pub fn session_instance(&self, key: &LaunchKey) -> Option<&Ref> {
        self.records
            .get(key)
            .and_then(|record| record.session_instance.as_ref())
    }

    fn unique_launch_id(&mut self) -> Id {
        loop {
            let candidate = self.ids.next_id();
            if !self.by_launch_id.contains_key(&candidate) {
                return candidate;
            }
        }
    }
}

fn parameter_digest(fingerprint: &LaunchFingerprint) -> Id {
    const OFFSET_BASIS: u128 = 0x6c62272e07bb014262b821756295c58d;
    const PRIME: u128 = 0x0000000001000000000000000000013b;
    let mut hash = OFFSET_BASIS;
    let feed = |hash: &mut u128, bytes: &[u8]| {
        for byte in bytes {
            *hash ^= u128::from(*byte);
            *hash = hash.wrapping_mul(PRIME);
        }
    };
    feed(&mut hash, &(fingerprint.app_id.len() as u64).to_be_bytes());
    feed(&mut hash, fingerprint.app_id.as_bytes());
    feed(
        &mut hash,
        &(fingerprint.arguments.len() as u64).to_be_bytes(),
    );
    for argument in &fingerprint.arguments {
        feed(&mut hash, &(argument.len() as u64).to_be_bytes());
        feed(&mut hash, argument.as_bytes());
    }
    match &fingerprint.location {
        Some(location) => {
            feed(&mut hash, &[1]);
            let kind = match location.kind {
                LocationKind::LocalDirectory => 1,
                LocationKind::LocalFile => 2,
                LocationKind::Uri => 3,
            };
            feed(&mut hash, &[kind]);
            feed(&mut hash, &(location.value.len() as u64).to_be_bytes());
            feed(&mut hash, location.value.as_bytes());
        }
        None => feed(&mut hash, &[0]),
    }
    match &fingerprint.delegation {
        Some(delegation) => {
            feed(&mut hash, &[1]);
            feed(&mut hash, delegation.as_str().as_bytes());
        }
        None => feed(&mut hash, &[0]),
    }
    Id::from_bytes(hash.to_be_bytes())
}

fn validate_delegation(
    delegation: &Delegation,
    caller: &CallerAudience,
    origin: &OriginLogin,
    now_ns: u64,
) -> Result<(), LaunchReject> {
    if &delegation.grantee != caller
        || delegation.target != *origin
        || delegation.expires_at_ns <= now_ns
        || delegation.grant_id.as_str() == "00000000000000000000000000000000"
    {
        return Err(LaunchReject::DelegationInvalid);
    }
    Ok(())
}

pub fn dispatch_context_for(
    anchor: &RegistrationAnchor,
    environment: &LaunchEnvironment,
    seat: Context,
) -> Result<DispatchContext, LaunchReject> {
    DispatchContext::from_environment(anchor, environment, seat)
}

pub fn reason_for_rejection(reject: LaunchReject) -> Reason {
    match reject {
        LaunchReject::NotReady | LaunchReject::RegistrationLost => Reason::NotReady,
        LaunchReject::LoginNotCurrent
        | LaunchReject::LoginEnded
        | LaunchReject::NotAuthorized
        | LaunchReject::DelegationInvalid => Reason::NotAuthorized,
        LaunchReject::NotAvailable => Reason::NotAvailable,
        LaunchReject::InvalidApp | LaunchReject::InvalidLocation | LaunchReject::InvalidRequest => {
            Reason::InvalidArgument
        }
        LaunchReject::Conflict => Reason::Conflict,
        LaunchReject::CannotOpenInSession => Reason::NotAvailable,
    }
}

fn reason_for_endpoint_validation(reject: EnvReject) -> Reason {
    match reject {
        EnvReject::WrongPublisher { .. } => Reason::NotAuthorized,
        EnvReject::EndpointNotReady => Reason::NotReady,
        EnvReject::Malformed(_) => Reason::InvalidArgument,
        _ => Reason::NotAvailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{LaunchPhase, PrepareLaunchReply};
    use crate::ids::SequenceIds;
    use crate::schema::test_support::{context, id, login_ref};

    struct FakeControl {
        reserve: Vec<Result<Id, ControlError>>,
        prepare: Vec<Result<PrepareLaunchReply, ControlError>>,
        endpoints: Option<Result<crate::readiness::EndpointsResponse, ControlError>>,
        prepare_calls: usize,
        reserve_calls: usize,
        endpoints_calls: usize,
        last_prepare: Option<PrepareLaunchRequest>,
    }

    impl FakeControl {
        fn ok() -> Self {
            Self {
                reserve: vec![Ok(id(0x51))],
                prepare: vec![Ok(PrepareLaunchReply {
                    launch_slot: id(0x52),
                    launch_id: id(0x81),
                    host_generation: id(0x15),
                    launch_revision: 1,
                    expires_at_mono_ns: 100,
                    already_registered: false,
                })],
                endpoints: None,
                prepare_calls: 0,
                reserve_calls: 0,
                endpoints_calls: 0,
                last_prepare: None,
            }
        }
    }

    impl DomainControl for FakeControl {
        fn reserve_request_id(&mut self) -> Result<Id, ControlError> {
            self.reserve_calls += 1;
            self.reserve
                .get(self.reserve_calls - 1)
                .cloned()
                .unwrap_or(Err(ControlError::Protocol("unexpected reserve".into())))
        }

        fn get_endpoints(
            &mut self,
            login: &Ref,
            domain: &Ref,
        ) -> Result<crate::readiness::EndpointsResponse, ControlError> {
            self.endpoints_calls += 1;
            if let Some(result) = &self.endpoints {
                return result.clone();
            }
            Ok(crate::readiness::EndpointsResponse {
                publisher: Some("seatloomd".into()),
                version: Some("1.0".into()),
                profile: crate::readiness::MANAGED_PROFILE.into(),
                role: crate::readiness::DOMAIN_HOST_ROLE.into(),
                login: login.clone(),
                domain: domain.clone(),
                host_generation: id(0x15),
                endpoints: vec![crate::readiness::EndpointEntry {
                    endpoint: Ref::new(RefKind::Endpoint, id(0x71), id(0x72)),
                    protocol: crate::readiness::EndpointProtocol::Wayland,
                    state: crate::readiness::EndpointStatus::Ready,
                    reason: None,
                    address: Some("wayland-0".into()),
                    xauthority_path: None,
                }],
                authority_generation: id(0x17),
                revision: 7,
            })
        }

        fn prepare_launch(
            &mut self,
            request: &PrepareLaunchRequest,
        ) -> Result<PrepareLaunchReply, ControlError> {
            self.prepare_calls += 1;
            self.last_prepare = Some(request.clone());
            let mut reply = self
                .prepare
                .get(self.prepare_calls - 1)
                .cloned()
                .unwrap_or(Err(ControlError::Protocol("unexpected prepare".into())))?;
            reply.launch_id = request.launch_id.clone();
            reply.host_generation = request.host_generation.clone();
            Ok(reply)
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
        ) -> Result<crate::readiness::SeatGate, ControlError> {
            Err(ControlError::Protocol("unused".into()))
        }
    }

    struct FakeDelegate {
        discovery_error: Option<SupervisedError>,
        delegate_error: Option<SupervisedError>,
        target_supervisor: Ref,
        supervisor_instance: Ref,
        receipt_login: Ref,
        session_instance: Ref,
        receipt_expiry: Option<u64>,
        accepted_deadline: Option<u64>,
        discovery_calls: usize,
        calls: usize,
        last_request: Option<DelegateLaunchRequest>,
    }

    impl FakeDelegate {
        fn accepted() -> Self {
            Self {
                discovery_error: None,
                delegate_error: None,
                target_supervisor: Ref::new(RefKind::TargetSupervisor, id(0x64), id(0x65)),
                supervisor_instance: Ref::new(RefKind::SupervisorInstance, id(0x62), id(0x63)),
                receipt_login: origin().login,
                session_instance: Ref::new(RefKind::SessionInstance, id(0x66), id(0x67)),
                receipt_expiry: None,
                accepted_deadline: None,
                discovery_calls: 0,
                calls: 0,
                last_request: None,
            }
        }

        fn receipt(&self, now: u64) -> SupervisorReceipt {
            SupervisorReceipt {
                target_supervisor: self.target_supervisor.clone(),
                supervisor_instance: self.supervisor_instance.clone(),
                login: self.receipt_login.clone(),
                session_instance: self.session_instance.clone(),
                supervisor_generation: id(0x68),
                expires_at_monotonic_ns: self.receipt_expiry.unwrap_or(now + 20_000_000),
            }
        }
    }

    impl LaunchDelegate for FakeDelegate {
        fn get_launch_supervisor(
            &mut self,
            _request: &GetLaunchSupervisorRequest,
        ) -> Result<SupervisorReceipt, SupervisedError> {
            self.discovery_calls += 1;
            match &self.discovery_error {
                Some(error) => Err(error.clone()),
                None => Ok(self.receipt(monotonic_now_ns())),
            }
        }

        fn delegate_launch(
            &mut self,
            request: &DelegateLaunchRequest,
            _discovery_expiry_ns: u64,
        ) -> Result<DelegateAccepted, SupervisedError> {
            self.calls += 1;
            self.last_request = Some(request.clone());
            match &self.delegate_error {
                Some(error) => Err(error.clone()),
                None => Ok(DelegateAccepted {
                    handoff_id: id(0x61),
                    supervisor_instance: self.supervisor_instance.clone(),
                    deadline_monotonic_ns: self
                        .accepted_deadline
                        .unwrap_or(monotonic_now_ns() + 5_000_000),
                }),
            }
        }
    }

    fn origin() -> OriginLogin {
        OriginLogin {
            login: login_ref(0x11, 0x12),
            login_generation: id(0x13),
        }
    }

    fn shell_caller(byte: u8) -> CallerAudience {
        CallerAudience {
            login: origin(),
            kind: CallerKind::Shell,
            instance_generation: id(byte),
        }
    }

    fn files_caller(byte: u8) -> CallerAudience {
        CallerAudience {
            login: origin(),
            kind: CallerKind::Files,
            instance_generation: id(byte),
        }
    }

    fn context_for(login: &Ref) -> DispatchContext {
        context_for_session(login, id(0x13), id(0x14))
    }

    fn context_for_session(
        login: &Ref,
        session_generation: Id,
        registration_generation: Id,
    ) -> DispatchContext {
        DispatchContext {
            login: login.clone(),
            session_generation,
            registration_generation,
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            host_generation: id(0x15),
            authority_generation: id(0x16),
            revision: 4,
            seat: context(login.clone()),
            endpoint_generations: Vec::new(),
            environment: BTreeMap::new(),
        }
    }

    fn service() -> LaunchService {
        let mut service = LaunchService::new(
            login_ref(0x11, 0x12),
            id(0x13),
            Box::new(SequenceIds::starting_at(0x100)),
        );
        service
            .set_context(context_for(&login_ref(0x11, 0x12)))
            .expect("context");
        service
    }

    fn request(request_byte: u8) -> LaunchRequest {
        LaunchRequest {
            origin: origin(),
            request_id: id(request_byte),
            app_id: "org.luwe.Terminal".into(),
            arguments: vec!["--working-directory".into(), "/home/user".into()],
            location: None,
            install_identity_revision: "rev-1".into(),
            working_directory: Some("/home/user".into()),
            requested_location: None,
        }
    }

    fn key(request_byte: u8) -> LaunchKey {
        LaunchKey::new(&shell_caller(0x21), &origin(), &id(request_byte))
    }

    fn submitted(service: &mut LaunchService, request_byte: u8) -> LaunchKey {
        let caller = shell_caller(0x21);
        let outcome = service.submit(&caller, request(request_byte), None, 0);
        assert!(matches!(outcome, SubmitOutcome::Accepted(_)));
        key(request_byte)
    }

    fn ready_wayland() -> crate::readiness::EndpointEntry {
        crate::readiness::EndpointEntry {
            endpoint: Ref::new(RefKind::Endpoint, id(0x71), id(0x72)),
            protocol: crate::readiness::EndpointProtocol::Wayland,
            state: crate::readiness::EndpointStatus::Ready,
            reason: None,
            address: Some("wayland-0".into()),
            xauthority_path: None,
        }
    }

    fn valid_endpoints_response() -> crate::readiness::EndpointsResponse {
        crate::readiness::EndpointsResponse {
            publisher: Some("seatloomd".into()),
            version: Some("1.0".into()),
            profile: crate::readiness::MANAGED_PROFILE.into(),
            role: crate::readiness::DOMAIN_HOST_ROLE.into(),
            login: login_ref(0x11, 0x12),
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            host_generation: id(0x15),
            endpoints: vec![ready_wayland()],
            authority_generation: id(0x17),
            revision: 7,
        }
    }

    #[test]
    fn launches_only_in_the_originating_login_and_separates_process_from_first_window() {
        let mut service = service();
        let key = submitted(&mut service, 0x01);
        let mut control = FakeControl::ok();
        let DispatchOutcome::Registered(view) = service.dispatch(&key, &mut control) else {
            panic!("expected dispatch");
        };
        assert_eq!(view.status, LaunchStatus::Registered);
        assert!(!view.process_started);
        assert_eq!(view.launch_revision, Some(1));
        assert_eq!(view.parameter_digest.as_str().len(), 32);
        assert_ne!(view.parameter_digest, id(0));
        assert_eq!(service.operation_id(&key), Some(&id(0x01)));
        assert_eq!(service.original_caller(&key), Some(&shell_caller(0x21)));
        assert!(service.session_instance(&key).is_none());
        assert!(
            view.first_window.is_none(),
            "process start is not a first window"
        );
        assert_eq!(control.endpoints_calls, 1);
        assert_eq!(control.reserve_calls, 1);
        assert_eq!(control.prepare_calls, 1);
        let prepare = control.last_prepare.as_ref().expect("prepare request");
        assert_eq!(prepare.meta.request_id, id(0x51));
        assert_eq!(prepare.meta.authority_generation, id(0x17));
        assert_eq!(prepare.meta.expected_revision, 7);

        let foreign = LaunchRequest {
            origin: OriginLogin {
                login: login_ref(0x21, 0x22),
                login_generation: id(0x23),
            },
            ..request(0x02)
        };
        assert_eq!(
            service.submit(&shell_caller(0x21), foreign, None, 0),
            SubmitOutcome::Rejected(LaunchReject::LoginNotCurrent)
        );
    }

    #[test]
    fn invalid_or_empty_endpoint_responses_never_enter_reserve_or_prepare() {
        let mut wrong_role = valid_endpoints_response();
        wrong_role.role = "seatloomd".into();
        let mut wrong_profile = valid_endpoints_response();
        wrong_profile.profile = "other_profile".into();
        let mut zero_revision = valid_endpoints_response();
        zero_revision.revision = 0;
        let mut missing_address = valid_endpoints_response();
        missing_address.endpoints[0].address = None;
        let mut duplicate_protocol = valid_endpoints_response();
        duplicate_protocol.endpoints.push(ready_wayland());
        let mut wrong_ref_kind = valid_endpoints_response();
        wrong_ref_kind.endpoints[0].endpoint.kind = RefKind::Output;
        let cases = [
            (
                "empty endpoints",
                crate::readiness::EndpointsResponse {
                    endpoints: Vec::new(),
                    ..valid_endpoints_response()
                },
                Reason::NotReady,
            ),
            ("wrong publisher role", wrong_role, Reason::NotAuthorized),
            (
                "wrong publisher profile",
                wrong_profile,
                Reason::NotAuthorized,
            ),
            ("zero revision", zero_revision, Reason::InvalidArgument),
            (
                "missing ready address",
                missing_address,
                Reason::InvalidArgument,
            ),
            (
                "duplicate protocol",
                duplicate_protocol,
                Reason::InvalidArgument,
            ),
            (
                "wrong endpoint ref kind",
                wrong_ref_kind,
                Reason::InvalidArgument,
            ),
        ];
        for (name, response, expected_reason) in cases {
            let mut service = service();
            let key = submitted(&mut service, 0x01);
            let mut control = FakeControl::ok();
            control.endpoints = Some(Ok(response));
            assert_eq!(
                service.dispatch(&key, &mut control),
                DispatchOutcome::Rejected(LaunchReject::CannotOpenInSession),
                "{name}"
            );
            assert_eq!(control.endpoints_calls, 1, "{name}");
            assert_eq!(control.reserve_calls, 0, "{name}");
            assert_eq!(control.prepare_calls, 0, "{name}");
            assert!(control.last_prepare.is_none(), "{name}");
            let view = service
                .query(&shell_caller(0x21), &origin(), &id(0x01))
                .expect("view");
            assert_eq!(view.status, LaunchStatus::Pending, "{name}");
            assert_eq!(view.launch_revision, None, "{name}");
            assert_eq!(view.rejection, Some(expected_reason), "{name}");
        }
    }

    #[test]
    fn duplicate_requests_dispatch_once_and_changed_parameters_conflict() {
        let mut service = service();
        let caller = shell_caller(0x21);
        let first = service.submit(&caller, request(0x01), None, 0);
        assert!(matches!(first, SubmitOutcome::Accepted(_)));
        let duplicate = service.submit(&caller, request(0x01), None, 0);
        assert!(matches!(duplicate, SubmitOutcome::Existing(_)));
        let mut changed = request(0x01);
        changed.arguments.push("--extra".into());
        assert_eq!(
            service.submit(&caller, changed, None, 0),
            SubmitOutcome::Conflict
        );
        let mut changed = request(0x01);
        changed.working_directory = Some("/tmp".into());
        assert_eq!(
            service.submit(&caller, changed, None, 0),
            SubmitOutcome::Conflict
        );
        let mut changed = request(0x01);
        changed.requested_location = Some(serde_json::json!({"path": "/tmp"}));
        assert_eq!(
            service.submit(&caller, changed, None, 0),
            SubmitOutcome::Conflict
        );
        let mut control = FakeControl::ok();
        let key = key(0x01);
        service.dispatch(&key, &mut control);
        service.dispatch(&key, &mut control);
        assert_eq!(control.prepare_calls, 1);
        assert_eq!(control.endpoints_calls, 1);
    }

    #[test]
    fn cancelling_before_dispatch_produces_no_process_but_late_cancel_does_not_stop_it() {
        let mut service = service();
        let cancelled_key = submitted(&mut service, 0x01);
        let caller = shell_caller(0x21);
        let CancelOutcome::Cancelled(view) = service.cancel(&caller, &cancelled_key) else {
            panic!("expected pre-dispatch cancel");
        };
        assert_eq!(view.status, LaunchStatus::CancelledBeforeDispatch);
        assert!(!view.process_started);
        let mut control = FakeControl::ok();
        assert!(matches!(
            service.dispatch(&cancelled_key, &mut control),
            DispatchOutcome::Existing(_)
        ));
        assert_eq!(control.prepare_calls, 0);

        let running_key = submitted(&mut service, 0x02);
        service.dispatch(&running_key, &mut control);
        let CancelOutcome::TooLate(running) = service.cancel(&caller, &running_key) else {
            panic!("expected late cancel");
        };
        assert_eq!(running.status, LaunchStatus::Registered);
        assert!(!running.process_started);
    }

    #[test]
    fn first_window_requires_matching_readback_and_windowless_apps_get_no_window() {
        let mut service = service();
        let key = submitted(&mut service, 0x01);
        let mut control = FakeControl::ok();
        service.dispatch(&key, &mut control);
        let launch_id = service.view(&key).unwrap().launch_id.unwrap();
        let mut record_result = GetLaunchResult {
            login: origin().login,
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            launch_id,
            host_generation: id(0x15),
            launch_revision: 1,
            phase: LaunchPhase::Dispatched,
            endpoint: None,
            protocol: None,
            window: None,
            view: None,
            layout_generation: None,
            frame_id: None,
            presented_at_ns: None,
            interactive: false,
            failure: None,
        };
        let ReadbackOutcome::Updated(view) = service.apply_readback(&record_result) else {
            panic!("expected dispatched readback");
        };
        assert_eq!(view.status, LaunchStatus::Dispatched);
        assert!(service.view(&key).unwrap().first_window.is_none());

        let mut stale = record_result.clone();
        stale.host_generation = id(0x99);
        stale.launch_revision = 2;
        stale.phase = LaunchPhase::Presented;
        stale.endpoint = Some(Ref::new(RefKind::Endpoint, id(0x71), id(0x72)));
        stale.protocol = Some("wayland".into());
        stale.window = Some(Ref::new(RefKind::Window, id(0x73), id(0x74)));
        stale.view = Some(Ref::new(RefKind::View, id(0x75), id(0x76)));
        stale.layout_generation = Some(id(0x77));
        stale.frame_id = Some(9);
        stale.presented_at_ns = Some(1000);
        assert_eq!(service.apply_readback(&stale), ReadbackOutcome::Stale);

        record_result.phase = LaunchPhase::Presented;
        record_result.endpoint = Some(Ref::new(RefKind::Endpoint, id(0x71), id(0x72)));
        record_result.protocol = Some("wayland".into());
        record_result.window = Some(Ref::new(RefKind::Window, id(0x73), id(0x74)));
        record_result.view = Some(Ref::new(RefKind::View, id(0x75), id(0x76)));
        record_result.layout_generation = Some(id(0x77));
        record_result.frame_id = Some(9);
        record_result.presented_at_ns = Some(1000);
        record_result.launch_revision = 2;
        let ReadbackOutcome::Updated(view) = service.apply_readback(&record_result) else {
            panic!("expected first window update");
        };
        assert_eq!(view.status, LaunchStatus::Presented);
        assert!(view.first_window.is_some());

        record_result.phase = LaunchPhase::Interactive;
        record_result.interactive = true;
        record_result.launch_revision = 3;
        let ReadbackOutcome::Updated(view) = service.apply_readback(&record_result) else {
            panic!("expected interactive update");
        };
        assert_eq!(view.status, LaunchStatus::Interactive);
    }

    #[test]
    fn shell_rebuild_discards_old_ui_receipts_without_cancelling_apps() {
        let mut service = service();
        let old_caller = shell_caller(0x21);
        let key = submitted(&mut service, 0x01);
        let pending_key = submitted(&mut service, 0x03);
        let mut control = FakeControl::ok();
        service.dispatch(&key, &mut control);
        service.close_caller(&old_caller);
        let new_caller = shell_caller(0x22);
        assert_eq!(
            service.query(&old_caller, &origin(), &id(0x01)),
            Err(LaunchReject::NotAvailable)
        );
        assert_eq!(
            service.query(&new_caller, &origin(), &id(0x01)),
            Err(LaunchReject::NotAvailable)
        );
        let view = service.view(&key).unwrap();
        assert_eq!(view.status, LaunchStatus::Registered);
        assert!(!view.process_started);

        let mut pending_control = FakeControl::ok();
        assert_eq!(
            service.dispatch(&pending_key, &mut pending_control),
            DispatchOutcome::Rejected(LaunchReject::NotAuthorized)
        );
        assert_eq!(pending_control.reserve_calls, 0);
        assert_eq!(pending_control.prepare_calls, 0);
        assert_eq!(
            service.view(&pending_key).unwrap().status,
            LaunchStatus::NotDispatched
        );
        assert_eq!(
            service.dispatch(&key, &mut pending_control),
            DispatchOutcome::Existing(view.clone())
        );

        // A still-valid Files caller can query its original operation.
        let files = files_caller(0x31);
        let files_request = LaunchRequest {
            request_id: id(0x02),
            ..request(0x02)
        };
        assert!(matches!(
            service.submit(&files, files_request, None, 0),
            SubmitOutcome::Accepted(_)
        ));
        let files_key = LaunchKey::new(&files, &origin(), &id(0x02));
        service.dispatch(&files_key, &mut control);
        assert!(service.query(&files, &origin(), &id(0x02)).is_ok());
    }

    #[test]
    fn invalidated_context_keeps_old_pending_undispatched_and_blocks_new_work_until_recovered() {
        let mut service = service();
        let old_key = submitted(&mut service, 0x01);
        service.invalidate_context();
        assert!(service.context().is_none());
        let mut control = FakeControl::ok();
        assert_eq!(
            service.dispatch(&old_key, &mut control),
            DispatchOutcome::Rejected(LaunchReject::NotReady)
        );
        assert_eq!(
            service.submit(&shell_caller(0x21), request(0x02), None, 0),
            SubmitOutcome::Rejected(LaunchReject::NotReady)
        );
        assert_eq!(control.reserve_calls, 0);
        assert_eq!(control.prepare_calls, 0);

        service
            .recover_context(context_for(&login_ref(0x11, 0x12)))
            .expect("recover");
        assert_eq!(
            service.view(&old_key).unwrap().status,
            LaunchStatus::NotDispatched
        );
        assert_eq!(
            service.dispatch(&old_key, &mut control),
            DispatchOutcome::Existing(service.view(&old_key).unwrap())
        );
        assert_eq!(control.reserve_calls, 0);
        assert_eq!(control.prepare_calls, 0);
        let new_key = submitted(&mut service, 0x02);
        assert!(matches!(
            service.dispatch(&new_key, &mut control),
            DispatchOutcome::Registered(_)
        ));
        assert_eq!(control.reserve_calls, 1);
        assert_eq!(control.prepare_calls, 1);
    }

    #[test]
    fn registration_loss_settles_undispatched_as_not_dispatched_and_in_flight_as_unknown() {
        let mut service = service();
        let pending_key = submitted(&mut service, 0x01);
        let dispatched_key = submitted(&mut service, 0x02);
        let mut control = FakeControl::ok();
        service.dispatch(&dispatched_key, &mut control);
        service.lose_registration();
        assert_eq!(
            service
                .query(&shell_caller(0x21), &origin(), &id(0x01))
                .unwrap()
                .status,
            LaunchStatus::NotDispatched
        );
        assert_eq!(
            service
                .query(&shell_caller(0x21), &origin(), &id(0x02))
                .unwrap()
                .status,
            LaunchStatus::Unknown
        );
        assert_eq!(
            service.submit(&shell_caller(0x21), request(0x03), None, 0),
            SubmitOutcome::Rejected(LaunchReject::RegistrationLost)
        );
        // Recovery never redispatches the original operation.
        service
            .recover_context(context_for(&login_ref(0x11, 0x12)))
            .expect("recover");
        let mut fresh_control = FakeControl::ok();
        service.dispatch(&pending_key, &mut fresh_control);
        service.dispatch(&dispatched_key, &mut fresh_control);
        assert_eq!(fresh_control.prepare_calls, 0);
        assert!(matches!(
            service.submit(&shell_caller(0x21), request(0x04), None, 0),
            SubmitOutcome::Accepted(_)
        ));
    }

    #[test]
    fn stale_registration_context_cannot_be_recovered_or_dispatched() {
        let mut service = service();
        let _key = submitted(&mut service, 0x01);
        let mut stale = context_for(&login_ref(0x11, 0x12));
        stale.registration_generation = id(0x99);
        service.lose_registration();
        // Same login/session can recover under a new registration generation.
        service.recover_context(stale).expect("new registration");
        let mut wrong_login = context_for(&login_ref(0x21, 0x22));
        wrong_login.session_generation = id(0x13);
        assert_eq!(
            service.recover_context(wrong_login),
            Err(LaunchReject::NotAuthorized)
        );
    }

    #[test]
    fn delegation_must_match_the_verified_caller_origin_and_expiry() {
        let mut service = service();
        let caller = shell_caller(0x21);
        let valid = Delegation {
            grant_id: id(0x61),
            grantee: caller.clone(),
            target: origin(),
            expires_at_ns: 100,
        };
        let key = LaunchKey::new(&caller, &origin(), &id(0x01));
        assert!(matches!(
            service.submit(&caller, request(0x01), Some(&valid), 50),
            SubmitOutcome::Accepted(_)
        ));
        assert_eq!(service.view(&key).unwrap().status, LaunchStatus::Pending);

        let expired = Delegation {
            expires_at_ns: 50,
            ..valid.clone()
        };
        assert_eq!(
            service.submit(&caller, request(0x02), Some(&expired), 50),
            SubmitOutcome::Rejected(LaunchReject::DelegationInvalid)
        );
        let wrong_grantee = Delegation {
            grantee: files_caller(0x31),
            ..valid
        };
        assert_eq!(
            service.submit(&caller, request(0x03), Some(&wrong_grantee), 50),
            SubmitOutcome::Rejected(LaunchReject::DelegationInvalid)
        );
    }

    #[test]
    fn prepare_rejection_reports_cannot_open_without_redirecting_to_another_login() {
        let mut service = service();
        let key = submitted(&mut service, 0x01);
        let mut control = FakeControl::ok();
        control.prepare = vec![Err(ControlError::Rejected(Reason::NotReady))];
        assert_eq!(
            service.dispatch(&key, &mut control),
            DispatchOutcome::Rejected(LaunchReject::CannotOpenInSession)
        );
        assert_eq!(service.view(&key).unwrap().status, LaunchStatus::Pending);
        assert_eq!(
            service.view(&key).unwrap().rejection,
            Some(Reason::NotReady)
        );

        let mut other_service = LaunchService::new(
            login_ref(0x21, 0x22),
            id(0x23),
            Box::new(SequenceIds::starting_at(0x200)),
        );
        other_service
            .set_context(context_for_session(
                &login_ref(0x21, 0x22),
                id(0x23),
                id(0x24),
            ))
            .unwrap();
        assert_eq!(
            other_service.query(&shell_caller(0x21), &origin(), &id(0x01)),
            Err(LaunchReject::NotAvailable)
        );
    }

    #[test]
    fn unknown_prepare_outcome_is_never_redispatched() {
        let mut service = service();
        let key = submitted(&mut service, 0x01);
        let mut control = FakeControl::ok();
        control.reserve = vec![Err(ControlError::Unavailable("timed out".into()))];
        let DispatchOutcome::Existing(view) = service.dispatch(&key, &mut control) else {
            panic!("expected unknown view");
        };
        assert_eq!(view.status, LaunchStatus::Unknown);
        service.dispatch(&key, &mut control);
        assert_eq!(control.reserve_calls, 1);
        assert_eq!(control.prepare_calls, 0);
    }

    #[test]
    fn logout_ends_only_the_selected_login() {
        let mut first = service();
        let first_key = submitted(&mut first, 0x01);
        first.on_logout();
        assert_eq!(
            first.submit(&shell_caller(0x21), request(0x02), None, 0),
            SubmitOutcome::Rejected(LaunchReject::LoginEnded)
        );
        assert_eq!(
            first.view(&first_key).unwrap().status,
            LaunchStatus::NotDispatched
        );

        let mut second = LaunchService::new(
            login_ref(0x21, 0x22),
            id(0x23),
            Box::new(SequenceIds::starting_at(0x300)),
        );
        second
            .set_context(context_for_session(
                &login_ref(0x21, 0x22),
                id(0x23),
                id(0x24),
            ))
            .unwrap();
        let second_origin = OriginLogin {
            login: login_ref(0x21, 0x22),
            login_generation: id(0x23),
        };
        let second_caller = CallerAudience {
            login: second_origin.clone(),
            kind: CallerKind::Shell,
            instance_generation: id(0x41),
        };
        let second_request = LaunchRequest {
            origin: second_origin,
            request_id: id(0x03),
            ..request(0x03)
        };
        assert!(matches!(
            second.submit(&second_caller, second_request, None, 0),
            SubmitOutcome::Accepted(_)
        ));
        assert!(second.context().is_some());
    }

    #[test]
    fn app_ids_locations_and_arguments_are_structured_not_command_text() {
        let mut service = service();
        let caller = shell_caller(0x21);
        let mut bad_app = request(0x01);
        bad_app.app_id = "sh -c rm -rf /".into();
        assert_eq!(
            service.submit(&caller, bad_app, None, 0),
            SubmitOutcome::Rejected(LaunchReject::InvalidApp)
        );
        let mut bad_location = request(0x02);
        bad_location.location = Some(LaunchLocation {
            kind: LocationKind::LocalDirectory,
            value: "relative".into(),
        });
        assert_eq!(
            service.submit(&caller, bad_location, None, 0),
            SubmitOutcome::Rejected(LaunchReject::InvalidLocation)
        );
        let mut uri = request(0x03);
        uri.location = Some(LaunchLocation {
            kind: LocationKind::Uri,
            value: "file:///home/user".into(),
        });
        assert!(matches!(
            service.submit(&caller, uri, None, 0),
            SubmitOutcome::Accepted(_)
        ));
    }

    #[test]
    fn seat_switch_keeps_existing_apps_but_new_dispatch_requires_current_context() {
        let mut service = service();
        let old_key = submitted(&mut service, 0x01);
        let mut new_context = context_for(&login_ref(0x11, 0x12));
        new_context.seat.attachment_generation = id(0x52);
        service.set_context(new_context).expect("seat switch");
        let mut control = FakeControl::ok();
        assert_eq!(
            service.dispatch(&old_key, &mut control),
            DispatchOutcome::Rejected(LaunchReject::NotReady)
        );
        assert_eq!(control.prepare_calls, 0);
        assert!(matches!(
            service.submit(&shell_caller(0x21), request(0x02), None, 0),
            SubmitOutcome::Accepted(_)
        ));
        let new_key = key(0x02);
        assert!(matches!(
            service.dispatch(&new_key, &mut control),
            DispatchOutcome::Registered(_)
        ));
    }

    #[test]
    fn dispatch_context_rejects_foreign_login_or_environment() {
        let anchor = RegistrationAnchor::new(
            login_ref(0x11, 0x12),
            id(0x13),
            id(0x14),
            Ref::new(RefKind::Domain, id(0x31), id(0x32)),
        );
        let environment = LaunchEnvironment {
            vars: BTreeMap::new(),
            host_generation: id(0x15),
            authority_generation: id(0x16),
            registration_generation: id(0x14),
            revision: 4,
            endpoints: Vec::new(),
        };
        let mut seat = context(login_ref(0x11, 0x12));
        let context = DispatchContext::from_environment(&anchor, &environment, seat.clone())
            .expect("context");
        assert_eq!(context.registration_generation, id(0x14));
        seat.seat = Ref::new(RefKind::Seat, id(0x99), id(0x98));
        seat.login = login_ref(0x21, 0x22);
        assert_eq!(
            DispatchContext::from_environment(&anchor, &environment, seat),
            Err(LaunchReject::NotReady)
        );
    }

    #[test]
    fn delegated_launch_keeps_registered_phase_and_rejection_does_not_consume_slot() {
        let mut accepted_service = service();
        let key = submitted(&mut accepted_service, 0x01);
        let mut control = FakeControl::ok();
        assert!(matches!(
            accepted_service.dispatch(&key, &mut control),
            DispatchOutcome::Registered(_)
        ));
        let supervisor = Ref::new(RefKind::SupervisorInstance, id(0x62), id(0x63));
        let mut delegate = FakeDelegate::accepted();
        let deadline = monotonic_now_ns() + 30_000_000;
        let DelegateOutcome::Accepted(view) =
            accepted_service.delegate_launch_with_deadline(&key, &mut delegate, deadline)
        else {
            panic!("expected accepted delegation");
        };
        assert_eq!(view.status, LaunchStatus::Registered);
        assert_eq!(view.handoff_id, Some(id(0x61)));
        assert_eq!(view.handoff_supervisor, Some(supervisor.clone()));
        assert!(view.handoff_deadline_ns.unwrap() > monotonic_now_ns());
        let request = delegate.last_request.expect("delegate request");
        assert_eq!(request.launch_slot, id(0x52));
        assert_eq!(request.launch_revision, 1);
        assert_eq!(request.launch_context.login, origin().login);
        assert_eq!(
            request.launch_context.domain,
            Ref::new(RefKind::Domain, id(0x31), id(0x32))
        );
        assert_eq!(request.launch_context.allowed_endpoints.len(), 1);
        assert_eq!(
            request.launch_context.app.stable_app_id,
            "org.luwe.Terminal"
        );
        assert_eq!(request.launch_context.request_id, request.request_id);
        assert_eq!(request.supervisor_instance, supervisor);

        let mut rejecting_service = service();
        let rejecting_key = submitted(&mut rejecting_service, 0x02);
        let mut rejecting_control = FakeControl::ok();
        assert!(matches!(
            rejecting_service.dispatch(&rejecting_key, &mut rejecting_control),
            DispatchOutcome::Registered(_)
        ));
        let mut rejecting_delegate = FakeDelegate::accepted();
        rejecting_delegate.delegate_error =
            Some(SupervisedError::business_error(Reason::NotAuthorized));
        let deadline = monotonic_now_ns() + 30_000_000;
        assert_eq!(
            rejecting_service.delegate_launch_with_deadline(
                &rejecting_key,
                &mut rejecting_delegate,
                deadline,
            ),
            DelegateOutcome::Rejected(Reason::NotAuthorized)
        );
        let view = rejecting_service.view(&rejecting_key).unwrap();
        assert_eq!(view.status, LaunchStatus::Registered);
        assert!(view.handoff_id.is_none());
        assert_eq!(view.launch_revision, Some(1));
        assert_eq!(view.rejection, Some(Reason::NotAuthorized));
        assert!(view.handoff_id.is_none());
    }

    #[test]
    fn delegate_failures_keep_registered_slot_and_allow_retry_without_implicit_resend() {
        let mut service = service();
        let key = submitted(&mut service, 0x03);
        let mut control = FakeControl::ok();
        assert!(matches!(
            service.dispatch(&key, &mut control),
            DispatchOutcome::Registered(_)
        ));

        let mut discovery_failure = FakeDelegate::accepted();
        discovery_failure.discovery_error =
            Some(SupervisedError::business_error(Reason::NotAvailable));
        let deadline = monotonic_now_ns() + 30_000_000;
        assert_eq!(
            service.delegate_launch_with_deadline(&key, &mut discovery_failure, deadline),
            DelegateOutcome::Rejected(Reason::NotAvailable)
        );
        assert_eq!(discovery_failure.discovery_calls, 1);
        assert_eq!(discovery_failure.calls, 0);
        let view = service.view(&key).unwrap();
        assert_eq!(view.status, LaunchStatus::Registered);
        assert_eq!(view.handoff_id, None);
        assert_eq!(view.rejection, Some(Reason::NotAvailable));
        assert_eq!(view.launch_revision, Some(1));

        let mut invalid_argument = FakeDelegate::accepted();
        invalid_argument.delegate_error =
            Some(SupervisedError::business_error(Reason::InvalidArgument));
        let deadline = monotonic_now_ns() + 30_000_000;
        assert_eq!(
            service.delegate_launch_with_deadline(&key, &mut invalid_argument, deadline),
            DelegateOutcome::Rejected(Reason::InvalidArgument)
        );
        assert_eq!(invalid_argument.discovery_calls, 1);
        assert_eq!(invalid_argument.calls, 1);
        let view = service.view(&key).unwrap();
        assert_eq!(view.status, LaunchStatus::Registered);
        assert_eq!(view.handoff_id, None);
        assert_eq!(view.handoff_supervisor, None);
        assert_eq!(view.handoff_deadline_ns, None);
        assert_eq!(view.rejection, Some(Reason::InvalidArgument));
        assert_eq!(view.launch_revision, Some(1));

        let mut busy = FakeDelegate::accepted();
        busy.delegate_error = Some(SupervisedError::business_error(Reason::Busy));
        let deadline = monotonic_now_ns() + 30_000_000;
        assert_eq!(
            service.delegate_launch_with_deadline(&key, &mut busy, deadline),
            DelegateOutcome::Rejected(Reason::Busy)
        );
        assert_eq!(busy.discovery_calls, 1);
        assert_eq!(busy.calls, 1);
        let view = service.view(&key).unwrap();
        assert_eq!(view.status, LaunchStatus::Registered);
        assert_eq!(view.handoff_id, None);
        assert_eq!(view.rejection, Some(Reason::Busy));
        assert_eq!(view.launch_revision, Some(1));

        let mut mismatched_login = FakeDelegate::accepted();
        mismatched_login.receipt_login = login_ref(0x91, 0x12);
        let deadline = monotonic_now_ns() + 30_000_000;
        assert_eq!(
            service.delegate_launch_with_deadline(&key, &mut mismatched_login, deadline),
            DelegateOutcome::Rejected(Reason::Unauthenticated)
        );
        assert_eq!(mismatched_login.calls, 0);

        let mut expired_receipt = FakeDelegate::accepted();
        expired_receipt.receipt_expiry = Some(1);
        let deadline = monotonic_now_ns() + 30_000_000;
        assert_eq!(
            service.delegate_launch_with_deadline(&key, &mut expired_receipt, deadline),
            DelegateOutcome::Rejected(Reason::Expired)
        );
        assert_eq!(expired_receipt.calls, 0);

        let deadline = monotonic_now_ns() + 30_000_000;
        let mut invalid_deadline = FakeDelegate::accepted();
        invalid_deadline.accepted_deadline = Some(deadline + 1);
        assert_eq!(
            service.delegate_launch_with_deadline(&key, &mut invalid_deadline, deadline),
            DelegateOutcome::Rejected(Reason::ProtocolMismatch)
        );
        let view = service.view(&key).unwrap();
        assert_eq!(view.status, LaunchStatus::Registered);
        assert_eq!(view.handoff_id, None);
        assert_eq!(view.rejection, Some(Reason::ProtocolMismatch));

        let mut retry = FakeDelegate::accepted();
        let deadline = monotonic_now_ns() + 30_000_000;
        let DelegateOutcome::Accepted(view) =
            service.delegate_launch_with_deadline(&key, &mut retry, deadline)
        else {
            panic!("slot remains usable after rejected handoffs");
        };
        assert_eq!(retry.discovery_calls, 1);
        assert_eq!(retry.calls, 1);
        assert_eq!(view.status, LaunchStatus::Registered);
        assert_eq!(view.handoff_id, Some(id(0x61)));
        assert_eq!(view.rejection, None);
        assert_eq!(view.launch_revision, Some(1));

        let mut after_acceptance = FakeDelegate::accepted();
        let deadline = monotonic_now_ns() + 30_000_000;
        let DelegateOutcome::Accepted(view) =
            service.delegate_launch_with_deadline(&key, &mut after_acceptance, deadline)
        else {
            panic!("already accepted handoff remains accepted");
        };
        assert_eq!(after_acceptance.discovery_calls, 0);
        assert_eq!(after_acceptance.calls, 0);
        assert_eq!(view.handoff_id, Some(id(0x61)));
    }

    #[test]
    fn readback_requires_monotonic_launch_revision_and_does_not_rewrite_terminal_unknown() {
        let mut service = service();
        let key = submitted(&mut service, 0x01);
        let mut control = FakeControl::ok();
        service.dispatch(&key, &mut control);
        let launch_id = service.view(&key).unwrap().launch_id.unwrap();
        let result = GetLaunchResult {
            login: origin().login,
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            launch_id: launch_id.clone(),
            host_generation: id(0x15),
            launch_revision: 2,
            phase: LaunchPhase::Dispatched,
            endpoint: None,
            protocol: None,
            window: None,
            view: None,
            layout_generation: None,
            frame_id: None,
            presented_at_ns: None,
            interactive: false,
            failure: None,
        };
        assert!(matches!(
            service.apply_readback(&result),
            ReadbackOutcome::Updated(_)
        ));
        let mut stale = result.clone();
        stale.launch_revision = 1;
        stale.phase = LaunchPhase::Failed;
        stale.failure = Some("late failure".into());
        assert_eq!(service.apply_readback(&stale), ReadbackOutcome::Stale);
        assert_eq!(service.view(&key).unwrap().status, LaunchStatus::Dispatched);

        let mut unknown = result;
        unknown.launch_revision = 3;
        unknown.phase = LaunchPhase::Unknown;
        assert!(matches!(
            service.apply_readback(&unknown),
            ReadbackOutcome::Updated(_)
        ));
        assert_eq!(service.view(&key).unwrap().status, LaunchStatus::Unknown);
        let mut failed = unknown;
        failed.launch_revision = 4;
        failed.phase = LaunchPhase::Failed;
        failed.failure = Some("late failure".into());
        assert_eq!(service.apply_readback(&failed), ReadbackOutcome::Unchanged);
        assert_eq!(service.view(&key).unwrap().status, LaunchStatus::Unknown);
    }
}
