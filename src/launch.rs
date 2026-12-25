use std::collections::{BTreeMap, BTreeSet};

use crate::control::{
    ControlError, DomainControl, GetLaunchResult, LaunchMeta, PrepareLaunchRequest, ValidatedLaunch,
};
use crate::ids::{Id, IdGenerator};
use crate::readiness::{LaunchEnvironment, RegistrationAnchor};
use crate::schema::{Context, Reason, Ref, RefKind};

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
    Dispatched,
    Started,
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
    pub process_started: bool,
    pub process_detail: Option<String>,
    pub first_window: Option<crate::control::FirstWindow>,
    pub failure: Option<String>,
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
    Dispatched(LaunchView),
    Existing(LaunchView),
    Rejected(LaunchReject),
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessStartResult {
    Started { detail: String },
    Failed { reason: String },
    Unknown,
}

pub trait ProcessLauncher {
    fn start(
        &mut self,
        slot: &Id,
        context: &DispatchContext,
        request: &LaunchRequest,
    ) -> ProcessStartResult;
}

struct LaunchRecord {
    key: LaunchKey,
    fingerprint: LaunchFingerprint,
    request: LaunchRequest,
    launch_id: Id,
    accepted_context: DispatchContext,
    status: LaunchStatus,
    process: ProcessEvidence,
    first_window: FirstWindowEvidence,
    slot: Option<Id>,
    failure: Option<String>,
    dispatch_attempted: bool,
}

impl LaunchRecord {
    fn view(&self) -> LaunchView {
        LaunchView {
            request_id: self.key.request_id.clone(),
            launch_id: Some(self.launch_id.clone()),
            app_id: self.request.app_id.clone(),
            status: self.status,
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
                LaunchStatus::Dispatched | LaunchStatus::Started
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
                LaunchStatus::Dispatched | LaunchStatus::Started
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
        };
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
            request,
            launch_id: launch_id.clone(),
            accepted_context: context,
            status: LaunchStatus::Pending,
            process: ProcessEvidence::NotStarted,
            first_window: FirstWindowEvidence::NotObserved,
            slot: None,
            failure: None,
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
        launcher: &mut dyn ProcessLauncher,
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
        let request = record.request.clone();
        let authority_request_id = match control.reserve_request_id() {
            Ok(id) => id,
            Err(error) => return self.handle_prepare_failure(key, error),
        };
        let prepare = PrepareLaunchRequest {
            meta: LaunchMeta {
                request_id: authority_request_id,
                authority_generation: context.authority_generation.clone(),
                context: context.seat.clone(),
                expected_revision: context.revision,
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
            record.status = LaunchStatus::Dispatched;
        }
        match launcher.start(&slot, &context, &request) {
            ProcessStartResult::Started { detail } => {
                let record = self.records.get_mut(key).expect("record exists");
                record.process = ProcessEvidence::Started { detail };
                record.status = LaunchStatus::Started;
            }
            ProcessStartResult::Failed { reason } => {
                let record = self.records.get_mut(key).expect("record exists");
                record.process = ProcessEvidence::Failed {
                    reason: reason.clone(),
                };
                record.failure = Some(reason);
                record.status = LaunchStatus::Failed;
            }
            ProcessStartResult::Unknown => {
                let record = self.records.get_mut(key).expect("record exists");
                record.process = ProcessEvidence::Unknown;
                record.status = LaunchStatus::Unknown;
            }
        }
        DispatchOutcome::Dispatched(self.records.get(key).expect("record exists").view())
    }

    fn handle_prepare_failure(&mut self, key: &LaunchKey, error: ControlError) -> DispatchOutcome {
        let record = self.records.get_mut(key).expect("record exists");
        match error {
            ControlError::Rejected(reason) => {
                record.status = LaunchStatus::Failed;
                record.process = ProcessEvidence::NotStarted;
                record.failure = Some(reason.as_str().to_string());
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
        let previous = record.view();
        match validated {
            ValidatedLaunch::Registered => {}
            ValidatedLaunch::Dispatched => {
                if !matches!(
                    record.status,
                    LaunchStatus::Presented | LaunchStatus::Interactive
                ) {
                    if matches!(record.process, ProcessEvidence::NotStarted) {
                        record.process = ProcessEvidence::Started {
                            detail: "dispatched".into(),
                        };
                    }
                    record.status = LaunchStatus::Started;
                }
            }
            ValidatedLaunch::Presented(window) => {
                if matches!(
                    record.status,
                    LaunchStatus::Presented | LaunchStatus::Interactive
                ) {
                    // Never regress an already settled first window.
                } else {
                    record.process = ProcessEvidence::Started {
                        detail: "presented".into(),
                    };
                    record.first_window = FirstWindowEvidence::Presented(window);
                    record.status = LaunchStatus::Presented;
                }
            }
            ValidatedLaunch::Interactive(window) => {
                record.process = ProcessEvidence::Started {
                    detail: "interactive".into(),
                };
                record.first_window = FirstWindowEvidence::Interactive(window);
                record.status = LaunchStatus::Interactive;
            }
            ValidatedLaunch::Failed(reason) => {
                if !matches!(
                    record.status,
                    LaunchStatus::Presented | LaunchStatus::Interactive
                ) {
                    record.process = ProcessEvidence::Failed {
                        reason: reason.clone(),
                    };
                    record.failure = Some(reason);
                    record.status = LaunchStatus::Failed;
                }
            }
            ValidatedLaunch::Unknown => {
                if !matches!(
                    record.status,
                    LaunchStatus::Presented | LaunchStatus::Interactive
                ) {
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

    fn unique_launch_id(&mut self) -> Id {
        loop {
            let candidate = self.ids.next_id();
            if !self.by_launch_id.contains_key(&candidate) {
                return candidate;
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{LaunchPhase, PrepareLaunchReply};
    use crate::ids::SequenceIds;
    use crate::schema::test_support::{context, id, login_ref};

    struct FakeControl {
        reserve: Vec<Result<Id, ControlError>>,
        prepare: Vec<Result<PrepareLaunchReply, ControlError>>,
        prepare_calls: usize,
        reserve_calls: usize,
    }

    impl FakeControl {
        fn ok() -> Self {
            Self {
                reserve: vec![Ok(id(0x51))],
                prepare: vec![Ok(PrepareLaunchReply {
                    launch_slot: id(0x52),
                    launch_id: id(0x81),
                    host_generation: id(0x15),
                    expires_at_mono_ns: 100,
                    already_registered: false,
                })],
                prepare_calls: 0,
                reserve_calls: 0,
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
            _login: &Ref,
            _domain: &Ref,
        ) -> Result<crate::readiness::EndpointsResponse, ControlError> {
            Err(ControlError::Protocol("unused".into()))
        }

        fn prepare_launch(
            &mut self,
            request: &PrepareLaunchRequest,
        ) -> Result<PrepareLaunchReply, ControlError> {
            self.prepare_calls += 1;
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
    }

    #[derive(Default)]
    struct CountingLauncher {
        calls: usize,
        result: Option<ProcessStartResult>,
        last_slot: Option<Id>,
    }

    impl ProcessLauncher for CountingLauncher {
        fn start(
            &mut self,
            slot: &Id,
            _context: &DispatchContext,
            _request: &LaunchRequest,
        ) -> ProcessStartResult {
            self.calls += 1;
            self.last_slot = Some(slot.clone());
            self.result.clone().unwrap_or(ProcessStartResult::Started {
                detail: "pid".into(),
            })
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

    #[test]
    fn launches_only_in_the_originating_login_and_separates_process_from_first_window() {
        let mut service = service();
        let key = submitted(&mut service, 0x01);
        let mut control = FakeControl::ok();
        let mut launcher = CountingLauncher::default();
        let DispatchOutcome::Dispatched(view) = service.dispatch(&key, &mut control, &mut launcher)
        else {
            panic!("expected dispatch");
        };
        assert_eq!(view.status, LaunchStatus::Started);
        assert!(view.process_started);
        assert!(
            view.first_window.is_none(),
            "process start is not a first window"
        );
        assert_eq!(launcher.calls, 1);
        assert_eq!(launcher.last_slot, Some(id(0x52)));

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
        let mut control = FakeControl::ok();
        let mut launcher = CountingLauncher::default();
        let key = key(0x01);
        service.dispatch(&key, &mut control, &mut launcher);
        service.dispatch(&key, &mut control, &mut launcher);
        assert_eq!(control.prepare_calls, 1);
        assert_eq!(launcher.calls, 1);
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
        let mut launcher = CountingLauncher::default();
        assert!(matches!(
            service.dispatch(&cancelled_key, &mut control, &mut launcher),
            DispatchOutcome::Existing(_)
        ));
        assert_eq!(control.prepare_calls, 0);
        assert_eq!(launcher.calls, 0);

        let running_key = submitted(&mut service, 0x02);
        service.dispatch(&running_key, &mut control, &mut launcher);
        let CancelOutcome::TooLate(running) = service.cancel(&caller, &running_key) else {
            panic!("expected late cancel");
        };
        assert_eq!(running.status, LaunchStatus::Started);
        assert!(running.process_started);
        assert_eq!(launcher.calls, 1);
    }

    #[test]
    fn first_window_requires_matching_readback_and_windowless_apps_get_no_window() {
        let mut service = service();
        let key = submitted(&mut service, 0x01);
        let mut control = FakeControl::ok();
        let mut launcher = CountingLauncher::default();
        service.dispatch(&key, &mut control, &mut launcher);
        let launch_id = service.view(&key).unwrap().launch_id.unwrap();
        let mut record_result = GetLaunchResult {
            login: origin().login,
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            launch_id,
            host_generation: id(0x15),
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
            service.apply_readback(&record_result),
            ReadbackOutcome::Unchanged
        ));
        assert!(service.view(&key).unwrap().first_window.is_none());

        let mut stale = record_result.clone();
        stale.host_generation = id(0x99);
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
        let ReadbackOutcome::Updated(view) = service.apply_readback(&record_result) else {
            panic!("expected first window update");
        };
        assert_eq!(view.status, LaunchStatus::Presented);
        assert!(view.first_window.is_some());

        record_result.phase = LaunchPhase::Interactive;
        record_result.interactive = true;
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
        let mut launcher = CountingLauncher::default();
        service.dispatch(&key, &mut control, &mut launcher);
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
        assert_eq!(view.status, LaunchStatus::Started);
        assert!(view.process_started);
        assert_eq!(launcher.calls, 1);

        let mut pending_control = FakeControl::ok();
        let mut pending_launcher = CountingLauncher::default();
        assert_eq!(
            service.dispatch(&pending_key, &mut pending_control, &mut pending_launcher),
            DispatchOutcome::Rejected(LaunchReject::NotAuthorized)
        );
        assert_eq!(pending_control.reserve_calls, 0);
        assert_eq!(pending_control.prepare_calls, 0);
        assert_eq!(pending_launcher.calls, 0);
        assert_eq!(
            service.view(&pending_key).unwrap().status,
            LaunchStatus::NotDispatched
        );
        assert_eq!(
            service.dispatch(&key, &mut pending_control, &mut pending_launcher),
            DispatchOutcome::Existing(view.clone())
        );
        assert_eq!(pending_launcher.calls, 0);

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
        service.dispatch(&files_key, &mut control, &mut launcher);
        assert!(service.query(&files, &origin(), &id(0x02)).is_ok());
    }

    #[test]
    fn invalidated_context_keeps_old_pending_undispatched_and_blocks_new_work_until_recovered() {
        let mut service = service();
        let old_key = submitted(&mut service, 0x01);
        service.invalidate_context();
        assert!(service.context().is_none());
        let mut control = FakeControl::ok();
        let mut launcher = CountingLauncher::default();
        assert_eq!(
            service.dispatch(&old_key, &mut control, &mut launcher),
            DispatchOutcome::Rejected(LaunchReject::NotReady)
        );
        assert_eq!(
            service.submit(&shell_caller(0x21), request(0x02), None, 0),
            SubmitOutcome::Rejected(LaunchReject::NotReady)
        );
        assert_eq!(control.reserve_calls, 0);
        assert_eq!(control.prepare_calls, 0);
        assert_eq!(launcher.calls, 0);

        service
            .recover_context(context_for(&login_ref(0x11, 0x12)))
            .expect("recover");
        assert_eq!(
            service.view(&old_key).unwrap().status,
            LaunchStatus::NotDispatched
        );
        assert_eq!(
            service.dispatch(&old_key, &mut control, &mut launcher),
            DispatchOutcome::Existing(service.view(&old_key).unwrap())
        );
        assert_eq!(control.reserve_calls, 0);
        assert_eq!(control.prepare_calls, 0);
        assert_eq!(launcher.calls, 0);
        let new_key = submitted(&mut service, 0x02);
        assert!(matches!(
            service.dispatch(&new_key, &mut control, &mut launcher),
            DispatchOutcome::Dispatched(_)
        ));
        assert_eq!(control.reserve_calls, 1);
        assert_eq!(control.prepare_calls, 1);
        assert_eq!(launcher.calls, 1);
    }

    #[test]
    fn registration_loss_settles_undispatched_as_not_dispatched_and_in_flight_as_unknown() {
        let mut service = service();
        let pending_key = submitted(&mut service, 0x01);
        let dispatched_key = submitted(&mut service, 0x02);
        let mut control = FakeControl::ok();
        let mut launcher = CountingLauncher::default();
        service.dispatch(&dispatched_key, &mut control, &mut launcher);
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
        let mut fresh_launcher = CountingLauncher::default();
        service.dispatch(&pending_key, &mut fresh_control, &mut fresh_launcher);
        service.dispatch(&dispatched_key, &mut fresh_control, &mut fresh_launcher);
        assert_eq!(fresh_control.prepare_calls, 0);
        assert_eq!(fresh_launcher.calls, 0);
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
        let mut launcher = CountingLauncher::default();
        assert_eq!(
            service.dispatch(&key, &mut control, &mut launcher),
            DispatchOutcome::Rejected(LaunchReject::CannotOpenInSession)
        );
        assert_eq!(launcher.calls, 0);
        assert_eq!(service.view(&key).unwrap().status, LaunchStatus::Failed);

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
        let mut launcher = CountingLauncher::default();
        let DispatchOutcome::Existing(view) = service.dispatch(&key, &mut control, &mut launcher)
        else {
            panic!("expected unknown view");
        };
        assert_eq!(view.status, LaunchStatus::Unknown);
        assert_eq!(launcher.calls, 0);
        service.dispatch(&key, &mut control, &mut launcher);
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
        let mut launcher = CountingLauncher::default();
        assert_eq!(
            service.dispatch(&old_key, &mut control, &mut launcher),
            DispatchOutcome::Rejected(LaunchReject::NotReady)
        );
        assert_eq!(control.prepare_calls, 0);
        assert!(matches!(
            service.submit(&shell_caller(0x21), request(0x02), None, 0),
            SubmitOutcome::Accepted(_)
        ));
        let new_key = key(0x02);
        service.dispatch(&new_key, &mut control, &mut launcher);
        assert_eq!(launcher.calls, 1);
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
}
