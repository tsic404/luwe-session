use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};
use serde::{Deserialize as DeriveDeserialize, Serialize as DeriveSerialize};

use crate::ids::Id;

pub const SCHEMA_NAME: &str = "org.luwe.shell.login-input";
pub const SCHEMA_MAJOR: u32 = 1;
pub const SCHEMA_MINOR: u32 = 0;
pub const MAX_PACKET: usize = 65_536;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SchemaError {
    #[error("{0}")]
    Invalid(String),
}

impl SchemaError {
    fn new(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, DeriveSerialize, DeriveDeserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    Login,
    Domain,
    Seat,
    SessionInstance,
    TargetSupervisor,
    SupervisorInstance,
    ServiceManagerInstance,
    Output,
    PanelHost,
    Endpoint,
    Window,
    View,
    Resource,
    Binding,
}

#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, DeriveSerialize, DeriveDeserialize,
)]
#[serde(deny_unknown_fields)]
pub struct Ref {
    pub kind: RefKind,
    pub id: Id,
    pub generation: Id,
}

impl Ref {
    pub fn new(kind: RefKind, id: Id, generation: Id) -> Self {
        Self {
            kind,
            id,
            generation,
        }
    }

    pub fn validate_kind(&self, expected: RefKind, field: &str) -> Result<(), SchemaError> {
        if self.kind == expected {
            Ok(())
        } else {
            Err(SchemaError::new(format!(
                "{field} must be kind {expected:?}"
            )))
        }
    }
}

impl fmt::Display for Ref {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}/{}@{}", self.kind, self.id, self.generation)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveSerialize, DeriveDeserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub login: Ref,
    pub domain: Ref,
    pub seat: Ref,
    pub attachment_generation: Id,
}

impl Context {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.login.validate_kind(RefKind::Login, "context.login")?;
        self.domain
            .validate_kind(RefKind::Domain, "context.domain")?;
        self.seat.validate_kind(RefKind::Seat, "context.seat")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Counter(pub u64);

impl Counter {
    pub fn get(self) -> u64 {
        self.0
    }
}

impl Serialize for Counter {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for Counter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value.is_empty()
            || !value.bytes().all(|byte| byte.is_ascii_digit())
            || (value.len() > 1 && value.starts_with('0'))
        {
            return Err(de::Error::custom(
                "Counter must be a canonical unsigned decimal string",
            ));
        }
        value.parse::<u64>().map(Counter).map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, DeriveSerialize, DeriveDeserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    ProtocolMismatch,
    InvalidArgument,
    Unsupported,
    Unauthenticated,
    AuthorityUnavailable,
    NotAvailable,
    NotAuthorized,
    NotReady,
    StaleGeneration,
    StaleRevision,
    RequestExpired,
    Expired,
    Busy,
    Internal,
    Revoked,
    Conflict,
    ResourceLimit,
    ResyncRequired,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProtocolMismatch => "protocol_mismatch",
            Self::InvalidArgument => "invalid_argument",
            Self::Unsupported => "unsupported",
            Self::Unauthenticated => "unauthenticated",
            Self::AuthorityUnavailable => "authority_unavailable",
            Self::NotAvailable => "not_available",
            Self::NotAuthorized => "not_authorized",
            Self::NotReady => "not_ready",
            Self::StaleGeneration => "stale_generation",
            Self::StaleRevision => "stale_revision",
            Self::RequestExpired => "request_expired",
            Self::Expired => "expired",
            Self::Busy => "busy",
            Self::Internal => "internal",
            Self::Revoked => "revoked",
            Self::Conflict => "conflict",
            Self::ResourceLimit => "resource_limit",
            Self::ResyncRequired => "resync_required",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveSerialize, DeriveDeserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Availability<T> {
    Bound { value: T },
    Unavailable { reason: Reason },
}

impl<T> Availability<T> {
    pub fn bound(&self) -> Option<&T> {
        match self {
            Self::Bound { value } => Some(value),
            Self::Unavailable { .. } => None,
        }
    }

    pub fn is_bound(&self) -> bool {
        matches!(self, Self::Bound { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveSerialize, DeriveDeserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub socket_path: String,
    pub generation: Id,
}

impl Endpoint {
    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_path(&self.socket_path)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveSerialize, DeriveDeserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalEndpoint {
    pub bus_socket_path: String,
    pub owner: String,
    pub generation: Id,
}

impl PortalEndpoint {
    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_path(&self.bus_socket_path)?;
        validate_dbus_unique_name(&self.owner)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveSerialize, DeriveDeserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEndpoint {
    pub control: Endpoint,
    pub panel_wayland: Availability<Endpoint>,
    pub host_generation: Id,
}

impl HostEndpoint {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.control.validate()?;
        if let Availability::Bound { value } = &self.panel_wayland {
            value.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveSerialize, DeriveDeserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatBinding {
    pub context: Context,
    pub host: Availability<HostEndpoint>,
    pub screenshot: Availability<PortalEndpoint>,
    pub screencast: Availability<PortalEndpoint>,
    pub recorder: Availability<Endpoint>,
}

impl SeatBinding {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.context.validate()?;
        if let Availability::Bound { value } = &self.host {
            value.validate()?;
        }
        if let Availability::Bound { value } = &self.screenshot {
            value.validate()?;
        }
        if let Availability::Bound { value } = &self.screencast {
            value.validate()?;
        }
        if let Availability::Bound { value } = &self.recorder {
            value.validate()?;
        }
        Ok(())
    }

    pub fn invalidate(&self, reason: Reason) -> Self {
        Self {
            context: self.context.clone(),
            host: Availability::Unavailable { reason },
            screenshot: Availability::Unavailable { reason },
            screencast: Availability::Unavailable { reason },
            recorder: Availability::Unavailable { reason },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveSerialize, DeriveDeserialize)]
#[serde(deny_unknown_fields)]
pub struct Startup {
    pub login: Ref,
    pub shell_generation: Id,
    pub session_generation: Id,
    pub seats: Vec<SeatBinding>,
}

impl Startup {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.login.validate_kind(RefKind::Login, "startup.login")?;
        let mut seats = BTreeSet::new();
        for seat in &self.seats {
            seat.validate()?;
            if seat.context.login != self.login {
                return Err(SchemaError::new(
                    "seat context login must equal the startup login",
                ));
            }
            if !seats.insert(seat.context.seat.id.clone()) {
                return Err(SchemaError::new(
                    "each current seat attachment may appear at most once",
                ));
            }
        }
        Ok(())
    }

    pub fn invalidate(&self, reason: Reason, shell_generation: Id, session_generation: Id) -> Self {
        Self {
            login: self.login.clone(),
            shell_generation,
            session_generation,
            seats: self
                .seats
                .iter()
                .map(|seat| seat.invalidate(reason))
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveSerialize, DeriveDeserialize)]
#[serde(deny_unknown_fields)]
pub struct InputSourcesRecord {
    pub login: Ref,
    pub seats: Vec<SeatBinding>,
}

impl InputSourcesRecord {
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.login
            .validate_kind(RefKind::Login, "input sources login")?;
        let mut seats = BTreeSet::new();
        for seat in &self.seats {
            seat.validate()?;
            if seat.context.login != self.login {
                return Err(SchemaError::new(
                    "seat context login must equal the input sources login",
                ));
            }
            if !seats.insert(seat.context.seat.id.clone()) {
                return Err(SchemaError::new(
                    "each current seat attachment may appear at most once",
                ));
            }
        }
        Ok(())
    }
}

pub fn validate_path(path: &str) -> Result<(), SchemaError> {
    if !path.starts_with('/') || path.len() > 107 || path.contains('\0') {
        return Err(SchemaError::new(
            "socket path must be an absolute UTF-8 Unix path of at most 107 bytes",
        ));
    }
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(SchemaError::new(
            "socket path must not contain dot path segments",
        ));
    }
    Ok(())
}

pub fn validate_dbus_unique_name(name: &str) -> Result<(), SchemaError> {
    if !name.starts_with(':') || name.len() < 2 || name.len() > 255 || name.contains('\0') {
        return Err(SchemaError::new("must be a D-Bus unique name"));
    }
    let rest = &name[1..];
    if rest.starts_with('.')
        || rest.ends_with('.')
        || rest.contains("..")
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(SchemaError::new("must be a D-Bus unique name"));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub fn id(byte: u8) -> Id {
        Id::from_bytes([byte; 16])
    }

    pub fn login_ref(id_byte: u8, generation_byte: u8) -> Ref {
        Ref::new(RefKind::Login, id(id_byte), id(generation_byte))
    }

    pub fn context(login: Ref) -> Context {
        Context {
            login,
            domain: Ref::new(RefKind::Domain, id(0x31), id(0x32)),
            seat: Ref::new(RefKind::Seat, id(0x41), id(0x42)),
            attachment_generation: id(0x51),
        }
    }

    pub fn bound<T>(value: T) -> Availability<T> {
        Availability::Bound { value }
    }

    pub fn unavailable<T>(reason: Reason) -> Availability<T> {
        Availability::Unavailable { reason }
    }

    pub fn startup(
        login: Ref,
        shell_byte: u8,
        session_byte: u8,
        seats: Vec<SeatBinding>,
    ) -> Startup {
        Startup {
            login,
            shell_generation: id(shell_byte),
            session_generation: id(session_byte),
            seats,
        }
    }

    pub fn seat_with_host(login: Ref, host_generation: Id) -> SeatBinding {
        SeatBinding {
            context: context(login),
            host: bound(HostEndpoint {
                control: Endpoint {
                    socket_path: "/run/luwe/host/control.sock".into(),
                    generation: id(0x61),
                },
                panel_wayland: bound(Endpoint {
                    socket_path: "/run/luwe/host/panel.sock".into(),
                    generation: id(0x62),
                }),
                host_generation,
            }),
            screenshot: bound(PortalEndpoint {
                bus_socket_path: "/run/user/1000/bus".into(),
                owner: ":1.42".into(),
                generation: id(0x71),
            }),
            screencast: unavailable(Reason::NotReady),
            recorder: unavailable(Reason::NotReady),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn startup_round_trips_with_the_frozen_schema_shape() {
        let login = login_ref(0x11, 0x12);
        let value = startup(
            login.clone(),
            0x13,
            0x14,
            vec![seat_with_host(login, id(0x15))],
        );
        value.validate().expect("valid startup");
        let encoded = serde_json::to_value(&value).expect("serialize");
        assert_eq!(encoded["login"]["kind"], "login");
        assert_eq!(
            encoded["shell_generation"],
            "13131313131313131313131313131313"
        );
        assert_eq!(encoded["seats"][0]["host"]["state"], "bound");
        assert_eq!(encoded["seats"][0]["recorder"]["state"], "unavailable");
        let decoded: Startup = serde_json::from_value(encoded).expect("deserialize");
        assert_eq!(decoded, value);
    }

    #[test]
    fn startup_rejects_foreign_seat_login_and_duplicate_seats() {
        let login = login_ref(0x11, 0x12);
        let foreign = seat_with_host(login_ref(0x21, 0x22), id(0x15));
        let invalid = startup(login.clone(), 0x13, 0x14, vec![foreign]);
        assert!(invalid.validate().is_err());

        let seat = seat_with_host(login.clone(), id(0x15));
        let duplicate = startup(login, 0x13, 0x14, vec![seat.clone(), seat]);
        assert!(duplicate.validate().is_err());
    }

    #[test]
    fn startup_rejects_wrong_ref_kinds_and_bad_socket_paths() {
        let login = login_ref(0x11, 0x12);
        let mut context = context(login.clone());
        context.domain.kind = RefKind::Seat;
        assert!(context.validate().is_err());

        assert!(validate_path("relative.sock").is_err());
        assert!(validate_path("/run/../escape.sock").is_err());
        assert!(validate_path("/run/ok.sock").is_ok());

        let mut seat = seat_with_host(login, id(0x15));
        if let Availability::Bound { value } = &mut seat.screenshot {
            value.owner = "org.freedesktop.portal.Desktop".into();
        }
        assert!(seat.validate().is_err());
    }

    #[test]
    fn counter_accepts_only_canonical_decimal_strings() {
        assert_eq!(
            serde_json::from_str::<Counter>("\"12\"").expect("counter"),
            Counter(12)
        );
        assert!(serde_json::from_str::<Counter>("\"012\"").is_err());
        assert!(serde_json::from_str::<Counter>("12").is_err());
    }

    #[test]
    fn input_sources_record_applies_the_same_login_isolation() {
        let login = login_ref(0x11, 0x12);
        let record = InputSourcesRecord {
            login: login.clone(),
            seats: vec![seat_with_host(login.clone(), id(0x15))],
        };
        assert!(record.validate().is_ok());
        let foreign = InputSourcesRecord {
            login: login_ref(0x21, 0x22),
            seats: vec![seat_with_host(login, id(0x15))],
        };
        assert!(foreign.validate().is_err());
    }
}
