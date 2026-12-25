use std::fmt;
use std::str::FromStr;

use serde::de::{self, Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(String);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("Id must be 32 lowercase hexadecimal characters")]
pub struct IdError;

impl Id {
    pub fn parse(value: &str) -> Result<Self, IdError> {
        if value.len() == 32
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            Ok(Self(value.to_string()))
        } else {
            Err(IdError)
        }
    }

    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        fill_random(&mut bytes);
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        let mut text = String::with_capacity(32);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
        }
        Self(text)
    }

    /// Encodes a numeric system identifier as the low big-endian bytes of the
    /// opaque 128-bit value so Session and its protected peers agree on one
    /// representation without changing the numeric launcher contract.
    pub fn from_u64(value: u64) -> Self {
        let mut bytes = [0u8; 16];
        bytes[8..].copy_from_slice(&value.to_be_bytes());
        Self::from_bytes(bytes)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn fill_random(bytes: &mut [u8]) {
    let mut offset = 0;
    while offset < bytes.len() {
        let result = unsafe {
            libc::getrandom(bytes[offset..].as_mut_ptr().cast(), bytes.len() - offset, 0)
        };
        if result > 0 {
            offset += result as usize;
        } else if result < 0
            && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
        {
            panic!(
                "kernel random source unavailable: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

impl fmt::Display for Id {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for Id {
    type Err = IdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(de::Error::custom)
    }
}

pub trait IdGenerator: Send {
    fn next_id(&mut self) -> Id;
}

#[derive(Default)]
pub struct RandomIds;

impl IdGenerator for RandomIds {
    fn next_id(&mut self) -> Id {
        Id::generate()
    }
}

/// Deterministic generator for tests; never used by the production entry.
#[derive(Default)]
pub struct SequenceIds {
    next: u128,
}

impl SequenceIds {
    pub fn starting_at(next: u128) -> Self {
        Self { next }
    }
}

impl IdGenerator for SequenceIds {
    fn next_id(&mut self) -> Id {
        self.next = self.next.wrapping_add(1);
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&self.next.to_be_bytes());
        Id::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_accepts_only_lowercase_hex_of_fixed_width() {
        assert!(Id::parse("0123456789abcdef0123456789abcdef").is_ok());
        assert!(Id::parse("0123456789ABCDEF0123456789abcdef").is_err());
        assert!(Id::parse("0123456789abcdef0123456789abcde").is_err());
        assert!(Id::parse("0123456789abcdef0123456789abcdef0").is_err());
        assert!(Id::parse("g123456789abcdef0123456789abcdef").is_err());
    }

    #[test]
    fn random_ids_are_distinct_and_valid() {
        let first = Id::generate();
        let second = Id::generate();
        assert_ne!(first, second);
        assert_eq!(first.as_str().len(), 32);
    }

    #[test]
    fn sequence_ids_are_deterministic_and_distinct() {
        let mut ids = SequenceIds::starting_at(15);
        let first = ids.next_id();
        let second = ids.next_id();
        assert_eq!(first.as_str(), "00000000000000000000000000000010");
        assert_eq!(second.as_str(), "00000000000000000000000000000011");
        assert_ne!(first, second);
    }
}
