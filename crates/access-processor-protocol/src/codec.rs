//! Strict JSON metadata decoding and encoding.

use std::collections::HashSet;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::ProtocolError;
use crate::bounds::MAX_METADATA_BYTES;

/// A semantic protocol message with a fixed `type` discriminant and a
/// structural validation pass.
pub trait Message: Serialize + DeserializeOwned {
    /// The exact wire `type` value.
    const TYPE: &'static str;

    /// Validates every field bound and intra-message rule.
    ///
    /// # Errors
    ///
    /// Returns the first fixed classification that the message violates.
    fn validate(&self) -> Result<(), ProtocolError>;
}

/// A required field whose value may be JSON `null`.
///
/// Unlike `Option<T>`, an absent field is a [`ProtocolError::MissingField`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Nullable<T>(pub Option<T>);

impl<T> Nullable<T> {
    /// Returns the inner optional value.
    #[must_use]
    pub const fn as_ref(&self) -> Option<&T> {
        self.0.as_ref()
    }
}

impl<T: Serialize> Serialize for Nullable<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Nullable<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Going through a concrete value forces the field to be present: an
        // absent field never reaches `deserialize_any`.
        let value = serde_json::Value::deserialize(deserializer)?;
        if value.is_null() {
            return Ok(Self(None));
        }
        T::deserialize(value)
            .map(|inner| Self(Some(inner)))
            .map_err(serde::de::Error::custom)
    }
}

/// Deserializes an optional field that must be absent rather than `null`.
///
/// Use with `#[serde(default, deserialize_with = "optional")]`.
///
/// # Errors
///
/// Fails on JSON `null` and on any value that does not deserialize as `T`.
pub(crate) fn optional<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Decodes and validates one strict metadata message.
///
/// `max_metadata_bytes` is the negotiated metadata bound; it can only lower
/// the fixed [`MAX_METADATA_BYTES`] ceiling.
///
/// # Errors
///
/// Returns a fixed classification for oversized, malformed, duplicate-key,
/// unknown-field, mistyped, or semantically invalid metadata.
pub fn decode<T: Message>(bytes: &[u8], max_metadata_bytes: usize) -> Result<T, ProtocolError> {
    if bytes.len() > max_metadata_bytes.min(MAX_METADATA_BYTES) {
        return Err(ProtocolError::MetadataTooLarge);
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(ProtocolError::InvalidJson);
    }
    reject_duplicate_keys(bytes)?;
    let message: T = serde_json::from_slice(bytes).map_err(|error| classify(&error))?;
    message.validate()?;
    Ok(message)
}

/// Validates and encodes one metadata message.
///
/// # Errors
///
/// Returns the message's validation failure, or
/// [`ProtocolError::EncodingFailed`] when serialization fails or the output
/// exceeds the metadata bound.
pub fn encode<T: Message>(
    message: &T,
    max_metadata_bytes: usize,
) -> Result<Vec<u8>, ProtocolError> {
    message.validate()?;
    let bytes = serde_json::to_vec(message).map_err(|_| ProtocolError::EncodingFailed)?;
    if bytes.len() > max_metadata_bytes.min(MAX_METADATA_BYTES) {
        return Err(ProtocolError::EncodingFailed);
    }
    Ok(bytes)
}

fn classify(error: &serde_json::Error) -> ProtocolError {
    use serde_json::error::Category;
    match error.classify() {
        Category::Io | Category::Syntax | Category::Eof => ProtocolError::InvalidJson,
        Category::Data => {
            let text = error.to_string();
            if text.starts_with("unknown field") {
                ProtocolError::UnknownField
            } else if text.starts_with("missing field") {
                ProtocolError::MissingField
            } else if text.starts_with("unknown variant") {
                ProtocolError::UnknownDiscriminant
            } else if text.starts_with("duplicate field") {
                ProtocolError::DuplicateKey
            } else {
                ProtocolError::InvalidValue
            }
        }
    }
}

/// Rejects any JSON object that repeats a key at any depth.
pub(crate) fn reject_duplicate_keys(bytes: &[u8]) -> Result<(), ProtocolError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let probe = KeyProbe::deserialize(&mut deserializer).map_err(|error| {
        if error.classify() == serde_json::error::Category::Data {
            ProtocolError::DuplicateKey
        } else {
            ProtocolError::InvalidJson
        }
    })?;
    let KeyProbe = probe;
    deserializer.end().map_err(|_| ProtocolError::InvalidJson)
}

struct KeyProbe;

impl<'de> Deserialize<'de> for KeyProbe {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(KeyProbeVisitor(PhantomData))
    }
}

struct KeyProbeVisitor<'de>(PhantomData<&'de ()>);

impl<'de> Visitor<'de> for KeyProbeVisitor<'de> {
    type Value = KeyProbe;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<KeyProbe, E> {
        Ok(KeyProbe)
    }

    fn visit_i64<E>(self, _: i64) -> Result<KeyProbe, E> {
        Ok(KeyProbe)
    }

    fn visit_u64<E>(self, _: u64) -> Result<KeyProbe, E> {
        Ok(KeyProbe)
    }

    fn visit_f64<E>(self, _: f64) -> Result<KeyProbe, E> {
        Ok(KeyProbe)
    }

    fn visit_str<E>(self, _: &str) -> Result<KeyProbe, E> {
        Ok(KeyProbe)
    }

    fn visit_unit<E>(self) -> Result<KeyProbe, E> {
        Ok(KeyProbe)
    }

    fn visit_none<E>(self) -> Result<KeyProbe, E> {
        Ok(KeyProbe)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<KeyProbe, A::Error> {
        while seq.next_element::<KeyProbe>()?.is_some() {}
        Ok(KeyProbe)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<KeyProbe, A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(serde::de::Error::custom("duplicate key"));
            }
            map.next_value::<KeyProbe>()?;
        }
        Ok(KeyProbe)
    }
}
