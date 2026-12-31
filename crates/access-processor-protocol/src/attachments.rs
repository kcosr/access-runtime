//! Attachment descriptors, exact raw-region accounting, and sensitive
//! attachment storage.

use std::fmt::{self, Debug, Formatter};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{ProtocolError, bounds};

/// Attachment role.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    /// Unit content or a complete replacement.
    Content,
    /// A sensitive declared output value.
    SensitiveOutput,
    /// A synthetic response body or synthetic server message.
    Synthetic,
}

/// One ordered attachment descriptor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentDescriptor {
    /// Message-unique attachment identifier.
    pub id: String,
    /// Attachment role.
    pub kind: AttachmentKind,
    /// Exact raw byte length.
    pub length: u64,
}

/// Validates descriptor bounds and uniqueness and returns the exact total
/// raw-region length.
///
/// `max_count`, `max_each`, and `max_total` are the negotiated attachment
/// limits.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidIdentifier`] for a bad identifier,
/// [`ProtocolError::DuplicateEntry`] for a repeated identifier, and
/// [`ProtocolError::AttachmentLimitExceeded`] when a count or byte bound is
/// exceeded.
pub fn validate_descriptors(
    descriptors: &[AttachmentDescriptor],
    max_count: u64,
    max_each: u64,
    max_total: u64,
) -> Result<u64, ProtocolError> {
    bounds::check_list_len(descriptors)?;
    if descriptors.len() as u64 > max_count {
        return Err(ProtocolError::AttachmentLimitExceeded);
    }
    let ids: Vec<&str> = descriptors
        .iter()
        .map(|descriptor| descriptor.id.as_str())
        .collect();
    for id in &ids {
        bounds::check_identifier(id)?;
    }
    bounds::check_unique(&ids)?;
    let mut total: u64 = 0;
    for descriptor in descriptors {
        if !bounds::is_safe_integer(descriptor.length) || descriptor.length > max_each {
            return Err(ProtocolError::AttachmentLimitExceeded);
        }
        total = total
            .checked_add(descriptor.length)
            .ok_or(ProtocolError::AttachmentLimitExceeded)?;
        if total > max_total {
            return Err(ProtocolError::AttachmentLimitExceeded);
        }
    }
    Ok(total)
}

/// Collects every attachment reference a message makes and checks that each
/// descriptor is referenced exactly once with the expected kind.
#[derive(Debug, Default)]
pub struct AttachmentReferences {
    references: Vec<(String, AttachmentKind)>,
}

impl AttachmentReferences {
    /// Creates an empty reference set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one reference to attachment `id` with the expected `kind`.
    pub fn reference(&mut self, id: &str, kind: AttachmentKind) {
        self.references.push((id.to_owned(), kind));
    }

    /// Records an optional reference.
    pub fn reference_optional(&mut self, id: Option<&str>, kind: AttachmentKind) {
        if let Some(id) = id {
            self.reference(id, kind);
        }
    }

    /// Checks the references against the ordered descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidAttachment`] when a reference names an
    /// unknown descriptor, a descriptor is referenced zero or several times,
    /// or the referenced kind differs from the declared kind.
    pub fn finish(self, descriptors: &[AttachmentDescriptor]) -> Result<(), ProtocolError> {
        if self.references.len() != descriptors.len() {
            return Err(ProtocolError::InvalidAttachment);
        }
        for descriptor in descriptors {
            let matching = self
                .references
                .iter()
                .filter(|(id, _)| *id == descriptor.id)
                .count();
            if matching != 1 {
                return Err(ProtocolError::InvalidAttachment);
            }
        }
        for (id, kind) in &self.references {
            let descriptor = descriptors
                .iter()
                .find(|descriptor| descriptor.id == *id)
                .ok_or(ProtocolError::InvalidAttachment)?;
            if descriptor.kind != *kind {
                return Err(ProtocolError::InvalidAttachment);
            }
        }
        Ok(())
    }
}

/// Zeroizing, move-oriented attachment bytes with a non-revealing `Debug`.
pub struct SensitiveBytes(Zeroizing<Vec<u8>>);

impl SensitiveBytes {
    /// Takes ownership of attachment bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Returns the byte length without exposing content.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Reports whether the attachment is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Exposes the bytes to one caller-scoped operation.
    pub fn expose<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        operation(&self.0)
    }

    /// Consumes the container and returns the zeroizing bytes.
    #[must_use]
    pub fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl Debug for SensitiveBytes {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SensitiveBytes")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Ordered sensitive attachments split from one raw region.
pub struct SensitiveAttachments {
    entries: Vec<(String, AttachmentKind, SensitiveBytes)>,
}

impl SensitiveAttachments {
    /// Splits `raw` into attachments according to `descriptors`.
    ///
    /// The descriptors are consumed in order and must account for every raw
    /// byte exactly.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::AttachmentLengthMismatch`] when the declared
    /// lengths do not consume `raw` exactly.
    pub fn split(
        descriptors: &[AttachmentDescriptor],
        raw: Zeroizing<Vec<u8>>,
    ) -> Result<Self, ProtocolError> {
        let mut expected: u64 = 0;
        for descriptor in descriptors {
            expected = expected
                .checked_add(descriptor.length)
                .ok_or(ProtocolError::AttachmentLengthMismatch)?;
        }
        if expected != raw.len() as u64 {
            return Err(ProtocolError::AttachmentLengthMismatch);
        }
        // Slice by cumulative offset so the split is linear in the raw
        // length; the zeroizing raw region is dropped once at the end.
        let mut offset = 0usize;
        let mut entries = Vec::with_capacity(descriptors.len());
        for descriptor in descriptors {
            let length = usize::try_from(descriptor.length)
                .map_err(|_| ProtocolError::AttachmentLengthMismatch)?;
            let end = offset
                .checked_add(length)
                .filter(|end| *end <= raw.len())
                .ok_or(ProtocolError::AttachmentLengthMismatch)?;
            entries.push((
                descriptor.id.clone(),
                descriptor.kind,
                SensitiveBytes::new(raw[offset..end].to_vec()),
            ));
            offset = end;
        }
        drop(raw);
        Ok(Self { entries })
    }

    /// Returns the attachment count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Reports whether there are no attachments.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the length of attachment `id`.
    #[must_use]
    pub fn attachment_len(&self, id: &str) -> Option<usize> {
        self.get(id).map(SensitiveBytes::len)
    }

    /// Returns attachment `id`.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&SensitiveBytes> {
        self.entries
            .iter()
            .find(|(entry_id, _, _)| entry_id == id)
            .map(|(_, _, bytes)| bytes)
    }

    /// Exposes attachment `id` to one caller-scoped operation.
    pub fn expose<T>(&self, id: &str, operation: impl FnOnce(&[u8]) -> T) -> Option<T> {
        self.get(id).map(|bytes| bytes.expose(operation))
    }

    /// Removes and returns attachment `id`.
    pub fn take(&mut self, id: &str) -> Option<SensitiveBytes> {
        let index = self
            .entries
            .iter()
            .position(|(entry_id, _, _)| entry_id == id)?;
        Some(self.entries.remove(index).2)
    }
}

impl Debug for SensitiveAttachments {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let mut list = formatter.debug_list();
        for (id, kind, bytes) in &self.entries {
            list.entry(&(id, kind, bytes.len()));
        }
        list.finish()
    }
}
