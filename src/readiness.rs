use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ids::Id;
use crate::schema::{Reason, Ref, RefKind};

pub const MANAGED_PROFILE: &str = "luwe_managed";
pub const DOMAIN_HOST_ROLE: &str = "seatloom_domain";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointProtocol {
    Wayland,
    X11,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointStatus {
    Preparing,
    Ready,
    Unavailable,
    Retired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointEntry {
    pub endpoint: Ref,
    pub protocol: EndpointProtocol,
    pub state: EndpointStatus,
    #[serde(default)]
    pub reason: Option<Reason>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub xauthority_path: Option<String>,
}

impl EndpointEntry {
    fn validate(&self) -> Result<(), EnvReject> {
        if self.endpoint.kind != RefKind::Endpoint {
            return Err(EnvReject::Malformed(
                "endpoint ref must be kind endpoint".into(),
            ));
        }
        match self.state {
            EndpointStatus::Ready => {
                if self.reason.is_some() {
                    return Err(EnvReject::Malformed(
                        "ready endpoint must not carry a reason".into(),
                    ));
                }
                let address = self
                    .address
                    .as_deref()
                    .filter(|value| {
                        !value.is_empty() && value.len() <= 1024 && !value.contains('\0')
                    })
                    .ok_or_else(|| {
                        EnvReject::Malformed("ready endpoint requires an address".into())
                    })?;
                let _ = address;
                match self.protocol {
                    EndpointProtocol::Wayland => {
                        if self.xauthority_path.is_some() {
                            return Err(EnvReject::Malformed(
                                "Wayland endpoint must not carry an Xauthority path".into(),
                            ));
                        }
                    }
                    EndpointProtocol::X11 => {
                        let path = self.xauthority_path.as_deref().ok_or_else(|| {
                            EnvReject::Malformed(
                                "ready X11 endpoint requires an Xauthority path".into(),
                            )
                        })?;
                        validate_authority_path(path)?;
                    }
                }
            }
            EndpointStatus::Preparing | EndpointStatus::Unavailable | EndpointStatus::Retired => {
                if self.reason.is_none() {
                    return Err(EnvReject::Malformed(
                        "non-ready endpoint requires a reason".into(),
                    ));
                }
                if self.address.is_some() || self.xauthority_path.is_some() {
                    return Err(EnvReject::Malformed(
                        "non-ready endpoint must not carry an address".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn validate_authority_path(path: &str) -> Result<(), EnvReject> {
    if !path.starts_with('/')
        || path.is_empty()
        || path.len() > 4096
        || path.contains('\0')
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        return Err(EnvReject::Malformed(
            "Xauthority path must be an absolute path without dot segments".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointsResponse {
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub profile: String,
    pub role: String,
    pub login: Ref,
    pub domain: Ref,
    pub host_generation: Id,
    pub endpoints: Vec<EndpointEntry>,
    pub authority_generation: Id,
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationAnchor {
    pub login: Ref,
    pub session_generation: Id,
    pub registration_generation: Id,
    pub domain: Ref,
    pub host_generation: Option<Id>,
    pub authority_generation: Option<Id>,
}

impl RegistrationAnchor {
    pub fn new(
        login: Ref,
        session_generation: Id,
        registration_generation: Id,
        domain: Ref,
    ) -> Self {
        Self {
            login,
            session_generation,
            registration_generation,
            domain,
            host_generation: None,
            authority_generation: None,
        }
    }

    pub fn with_expected(mut self, host_generation: Id, authority_generation: Id) -> Self {
        self.host_generation = Some(host_generation);
        self.authority_generation = Some(authority_generation);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatGate {
    pub presentation_ready: bool,
    pub input_route_valid: bool,
}

impl SeatGate {
    pub fn authorized() -> Self {
        Self {
            presentation_ready: true,
            input_route_valid: true,
        }
    }

    pub fn without_presentation() -> Self {
        Self {
            presentation_ready: false,
            input_route_valid: true,
        }
    }

    pub fn without_input_route() -> Self {
        Self {
            presentation_ready: true,
            input_route_valid: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointGeneration {
    pub protocol: EndpointProtocol,
    pub endpoint: Ref,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchEnvironment {
    pub(crate) vars: BTreeMap<String, String>,
    pub host_generation: Id,
    pub authority_generation: Id,
    pub registration_generation: Id,
    pub revision: u64,
    pub endpoints: Vec<EndpointGeneration>,
}

impl LaunchEnvironment {
    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }

    pub fn vars(&self) -> &BTreeMap<String, String> {
        &self.vars
    }

    pub fn endpoint_generation(&self, protocol: EndpointProtocol) -> Option<&Id> {
        self.endpoints
            .iter()
            .find(|entry| entry.protocol == protocol)
            .map(|entry| &entry.endpoint.generation)
    }

    pub fn wayland_display(&self) -> Option<&str> {
        self.var("WAYLAND_DISPLAY")
    }

    pub fn x11_display(&self) -> Option<&str> {
        self.var("DISPLAY")
    }

    pub fn xauthority(&self) -> Option<&str> {
        self.var("XAUTHORITY")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvReject {
    LoginInvalid,
    SeatPresentationNotReady,
    SeatInputRouteInvalid,
    AuthorityError,
    WrongPublisher { profile: String, role: String },
    StaleRegistration,
    StaleGeneration,
    StaleAuthority,
    StaleRevision,
    EndpointNotReady,
    Malformed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateOutcome {
    Published(LaunchEnvironment),
    Rejected(EnvReject),
    IgnoredStale(EnvReject),
}

impl GateOutcome {
    pub fn published(&self) -> Option<&LaunchEnvironment> {
        match self {
            Self::Published(environment) => Some(environment),
            _ => None,
        }
    }

    pub fn rejection(&self) -> Option<&EnvReject> {
        match self {
            Self::Published(_) => None,
            Self::Rejected(reason) | Self::IgnoredStale(reason) => Some(reason),
        }
    }
}

pub struct EnvironmentGate {
    anchor: RegistrationAnchor,
    bound_host: Option<Id>,
    bound_authority: Option<Id>,
    last_revision: Option<u64>,
    current: Option<LaunchEnvironment>,
}

impl EnvironmentGate {
    pub fn new(anchor: RegistrationAnchor) -> Self {
        Self {
            bound_host: anchor.host_generation.clone(),
            bound_authority: anchor.authority_generation.clone(),
            anchor,
            last_revision: None,
            current: None,
        }
    }

    pub fn anchor(&self) -> &RegistrationAnchor {
        &self.anchor
    }

    pub fn current(&self) -> Option<&LaunchEnvironment> {
        self.current.as_ref()
    }

    pub fn invalidate(&mut self) {
        self.current = None;
    }

    pub fn observe(
        &mut self,
        login_valid: bool,
        registration_generation: &Id,
        response: Result<EndpointsResponse, String>,
        seat_gate: SeatGate,
    ) -> GateOutcome {
        let reject = |gate: &mut Self, reason: EnvReject| {
            gate.current = None;
            GateOutcome::Rejected(reason)
        };
        if !login_valid {
            return reject(self, EnvReject::LoginInvalid);
        }
        if registration_generation != &self.anchor.registration_generation {
            return reject(self, EnvReject::StaleRegistration);
        }
        let response = match response {
            Ok(response) => response,
            Err(_) => return reject(self, EnvReject::AuthorityError),
        };
        if response.profile != MANAGED_PROFILE || response.role != DOMAIN_HOST_ROLE {
            return reject(
                self,
                EnvReject::WrongPublisher {
                    profile: response.profile,
                    role: response.role,
                },
            );
        }
        if response.login != self.anchor.login || response.domain != self.anchor.domain {
            return reject(self, EnvReject::AuthorityError);
        }
        if let Some(host) = &self.anchor.host_generation {
            if &response.host_generation != host {
                return reject(self, EnvReject::StaleGeneration);
            }
        }
        if let Some(authority) = &self.bound_authority {
            if &response.authority_generation != authority {
                return reject(self, EnvReject::StaleAuthority);
            }
        }
        if response.revision == 0 {
            return reject(
                self,
                EnvReject::Malformed("endpoint revision starts at 1".into()),
            );
        }
        if let Some(previous) = self.last_revision {
            if response.revision < previous {
                return GateOutcome::IgnoredStale(EnvReject::StaleRevision);
            }
        }
        if !seat_gate.presentation_ready {
            return reject(self, EnvReject::SeatPresentationNotReady);
        }
        if !seat_gate.input_route_valid {
            return reject(self, EnvReject::SeatInputRouteInvalid);
        }
        let mut vars = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut endpoints = Vec::new();
        for entry in &response.endpoints {
            if let Err(reason) = entry.validate() {
                return reject(self, reason);
            }
            if !seen.insert(entry.protocol) {
                return reject(
                    self,
                    EnvReject::Malformed("duplicate endpoint protocol".into()),
                );
            }
            if entry.state != EndpointStatus::Ready {
                continue;
            }
            let address = entry.address.clone().expect("validated ready address");
            match entry.protocol {
                EndpointProtocol::Wayland => {
                    vars.insert("WAYLAND_DISPLAY".into(), address);
                }
                EndpointProtocol::X11 => {
                    vars.insert("DISPLAY".into(), address);
                    vars.insert(
                        "XAUTHORITY".into(),
                        entry
                            .xauthority_path
                            .clone()
                            .expect("validated Xauthority path"),
                    );
                }
            }
            endpoints.push(EndpointGeneration {
                protocol: entry.protocol,
                endpoint: entry.endpoint.clone(),
            });
        }
        if endpoints.is_empty() {
            return reject(self, EnvReject::EndpointNotReady);
        }
        self.bound_host = Some(response.host_generation.clone());
        self.bound_authority = Some(response.authority_generation.clone());
        self.last_revision = Some(response.revision);
        let environment = LaunchEnvironment {
            vars,
            host_generation: response.host_generation,
            authority_generation: response.authority_generation,
            registration_generation: registration_generation.clone(),
            revision: response.revision,
            endpoints,
        };
        if self.current.as_ref() == Some(&environment) {
            return GateOutcome::Published(environment);
        }
        self.current = Some(environment.clone());
        GateOutcome::Published(environment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::test_support::{id, login_ref};

    fn anchor() -> RegistrationAnchor {
        RegistrationAnchor::new(
            login_ref(0x11, 0x12),
            id(0x13),
            id(0x14),
            Ref::new(RefKind::Domain, id(0x31), id(0x32)),
        )
        .with_expected(id(0x15), id(0x16))
    }

    fn endpoint(
        protocol: EndpointProtocol,
        state: EndpointStatus,
        address: Option<&str>,
        xauthority: Option<&str>,
        reason: Option<Reason>,
    ) -> EndpointEntry {
        EndpointEntry {
            endpoint: Ref::new(RefKind::Endpoint, id(0x71), id(0x72)),
            protocol,
            state,
            reason,
            address: address.map(str::to_string),
            xauthority_path: xauthority.map(str::to_string),
        }
    }

    fn response(endpoints: Vec<EndpointEntry>, revision: u64) -> EndpointsResponse {
        EndpointsResponse {
            publisher: Some("seatloomd".into()),
            version: Some("0.1.0".into()),
            profile: MANAGED_PROFILE.into(),
            role: DOMAIN_HOST_ROLE.into(),
            login: login_ref(0x11, 0x12),
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            host_generation: id(0x15),
            endpoints,
            authority_generation: id(0x16),
            revision,
        }
    }

    fn wayland_ready() -> EndpointEntry {
        endpoint(
            EndpointProtocol::Wayland,
            EndpointStatus::Ready,
            Some("wayland-0"),
            None,
            None,
        )
    }

    fn x11_ready() -> EndpointEntry {
        endpoint(
            EndpointProtocol::X11,
            EndpointStatus::Ready,
            Some(":0"),
            Some("/run/user/1000/xauth"),
            None,
        )
    }

    #[test]
    fn publishes_only_current_wayland_and_x11_environment() {
        let mut gate = EnvironmentGate::new(anchor());
        let outcome = gate.observe(
            true,
            &id(0x14),
            Ok(response(vec![wayland_ready(), x11_ready()], 1)),
            SeatGate::authorized(),
        );
        let environment = outcome.published().expect("published");
        assert_eq!(environment.wayland_display(), Some("wayland-0"));
        assert_eq!(environment.x11_display(), Some(":0"));
        assert_eq!(environment.xauthority(), Some("/run/user/1000/xauth"));
        assert!(!environment.vars().keys().any(|key| key.contains("STARTUP")));
        assert_eq!(environment.endpoints.len(), 2);
        assert_eq!(environment.registration_generation, id(0x14));
        assert_eq!(gate.current(), Some(environment));
    }

    #[test]
    fn rejects_preparing_unavailable_retired_and_address_only_reports() {
        let cases = [
            endpoint(
                EndpointProtocol::Wayland,
                EndpointStatus::Preparing,
                None,
                None,
                Some(Reason::NotReady),
            ),
            endpoint(
                EndpointProtocol::Wayland,
                EndpointStatus::Unavailable,
                None,
                None,
                Some(Reason::NotAvailable),
            ),
            endpoint(
                EndpointProtocol::Wayland,
                EndpointStatus::Retired,
                None,
                None,
                Some(Reason::StaleGeneration),
            ),
            EndpointEntry {
                endpoint: Ref::new(RefKind::Endpoint, id(0x71), id(0x72)),
                protocol: EndpointProtocol::Wayland,
                state: EndpointStatus::Ready,
                reason: None,
                address: None,
                xauthority_path: None,
            },
        ];
        for entry in cases {
            let mut gate = EnvironmentGate::new(anchor());
            let outcome = gate.observe(
                true,
                &id(0x14),
                Ok(response(vec![entry], 1)),
                SeatGate::authorized(),
            );
            assert!(outcome.published().is_none());
            assert!(gate.current().is_none());
        }
    }

    #[test]
    fn rejects_error_types_old_registration_and_old_authority_receipts() {
        let mut gate = EnvironmentGate::new(anchor());
        let error = gate.observe(
            true,
            &id(0x14),
            Err("authority error".into()),
            SeatGate::authorized(),
        );
        assert_eq!(error.rejection(), Some(&EnvReject::AuthorityError));

        let stale_registration = gate.observe(
            true,
            &id(0x99),
            Ok(response(vec![wayland_ready()], 1)),
            SeatGate::authorized(),
        );
        assert_eq!(
            stale_registration.rejection(),
            Some(&EnvReject::StaleRegistration)
        );

        let mut old_authority = response(vec![wayland_ready()], 1);
        old_authority.authority_generation = id(0x98);
        let stale = gate.observe(true, &id(0x14), Ok(old_authority), SeatGate::authorized());
        assert_eq!(stale.rejection(), Some(&EnvReject::StaleAuthority));
        assert!(gate.current().is_none());
    }

    #[test]
    fn lower_revision_receipt_cannot_replace_a_newer_environment() {
        let mut gate = EnvironmentGate::new(anchor());
        let newer = gate.observe(
            true,
            &id(0x14),
            Ok(response(
                vec![endpoint(
                    EndpointProtocol::Wayland,
                    EndpointStatus::Ready,
                    Some("wayland-2"),
                    None,
                    None,
                )],
                2,
            )),
            SeatGate::authorized(),
        );
        assert_eq!(
            newer.published().unwrap().wayland_display(),
            Some("wayland-2")
        );

        let older = gate.observe(
            true,
            &id(0x14),
            Ok(response(vec![wayland_ready()], 1)),
            SeatGate::authorized(),
        );
        assert_eq!(older.rejection(), Some(&EnvReject::StaleRevision));
        assert_eq!(
            gate.current().and_then(LaunchEnvironment::wayland_display),
            Some("wayland-2")
        );
    }

    #[test]
    fn login_and_seat_gate_failures_clear_the_environment() {
        let mut gate = EnvironmentGate::new(anchor());
        gate.observe(
            true,
            &id(0x14),
            Ok(response(vec![wayland_ready()], 1)),
            SeatGate::authorized(),
        );
        let invalid_login = gate.observe(
            false,
            &id(0x14),
            Ok(response(vec![wayland_ready()], 2)),
            SeatGate::authorized(),
        );
        assert_eq!(invalid_login.rejection(), Some(&EnvReject::LoginInvalid));
        assert!(gate.current().is_none());

        let no_presentation = gate.observe(
            true,
            &id(0x14),
            Ok(response(vec![wayland_ready()], 2)),
            SeatGate::without_presentation(),
        );
        assert_eq!(
            no_presentation.rejection(),
            Some(&EnvReject::SeatPresentationNotReady)
        );
        let no_input = gate.observe(
            true,
            &id(0x14),
            Ok(response(vec![wayland_ready()], 2)),
            SeatGate::without_input_route(),
        );
        assert_eq!(
            no_input.rejection(),
            Some(&EnvReject::SeatInputRouteInvalid)
        );
    }

    #[test]
    fn retired_endpoint_invalidates_previous_environment() {
        let mut gate = EnvironmentGate::new(anchor());
        gate.observe(
            true,
            &id(0x14),
            Ok(response(vec![wayland_ready()], 1)),
            SeatGate::authorized(),
        );
        let retired = gate.observe(
            true,
            &id(0x14),
            Ok(response(
                vec![endpoint(
                    EndpointProtocol::Wayland,
                    EndpointStatus::Retired,
                    None,
                    None,
                    Some(Reason::StaleGeneration),
                )],
                2,
            )),
            SeatGate::authorized(),
        );
        assert_eq!(retired.rejection(), Some(&EnvReject::EndpointNotReady));
        assert!(gate.current().is_none());
    }

    #[test]
    fn wrong_publisher_and_malformed_entries_are_rejected() {
        let mut gate = EnvironmentGate::new(anchor());
        let mut wrong = response(vec![wayland_ready()], 1);
        wrong.role = "seatloomd".into();
        assert!(matches!(
            gate.observe(true, &id(0x14), Ok(wrong), SeatGate::authorized()),
            GateOutcome::Rejected(EnvReject::WrongPublisher { .. })
        ));

        let malformed = endpoint(
            EndpointProtocol::X11,
            EndpointStatus::Ready,
            Some(":0"),
            Some("relative"),
            None,
        );
        assert!(matches!(
            gate.observe(
                true,
                &id(0x14),
                Ok(response(vec![malformed], 2)),
                SeatGate::authorized()
            ),
            GateOutcome::Rejected(EnvReject::Malformed(_))
        ));

        let hidden = endpoint(
            EndpointProtocol::Wayland,
            EndpointStatus::Retired,
            Some("old-address"),
            None,
            Some(Reason::StaleGeneration),
        );
        assert!(matches!(
            gate.observe(
                true,
                &id(0x14),
                Ok(response(vec![hidden], 2)),
                SeatGate::authorized()
            ),
            GateOutcome::Rejected(EnvReject::Malformed(_))
        ));
    }

    #[test]
    fn a_second_login_cannot_use_another_registration_environment() {
        let mut first = EnvironmentGate::new(anchor());
        let mut second_anchor = anchor();
        second_anchor.login = login_ref(0x21, 0x22);
        second_anchor.registration_generation = id(0x24);
        let mut second = EnvironmentGate::new(second_anchor);

        let first_outcome = first.observe(
            true,
            &id(0x14),
            Ok(response(vec![wayland_ready()], 1)),
            SeatGate::authorized(),
        );
        assert!(first_outcome.published().is_some());

        let wrong_login = response(vec![wayland_ready()], 1);
        let second_outcome =
            second.observe(true, &id(0x24), Ok(wrong_login), SeatGate::authorized());
        assert_eq!(second_outcome.rejection(), Some(&EnvReject::AuthorityError));
        assert!(second.current().is_none());
        assert!(first.current().is_some());
    }
}
