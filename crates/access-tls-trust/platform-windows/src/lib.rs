//! Private safe facade for Windows trust-source custody and stable acquisition.
//!
//! This crate is intentionally target-specific and is not re-exported by
//! `access-tls-trust`. All Win32 calls are isolated in the private `win32` module.

#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::path::{Path, PathBuf};

mod win32;

/// Fixed, path-free Windows source failure categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceError {
    /// The authored locator is not an accepted normalized local-drive path.
    InvalidPath,
    /// A configured or observed bound was exceeded.
    ResourceLimit,
    /// Source custody, type, identity, or stability could not be established.
    Untrusted,
    /// The source is empty.
    Empty,
    /// Acquisition was cancelled at a bounded checkpoint.
    Cancelled,
}

/// A normalized Windows local-drive locator used before source I/O.
pub struct ValidatedPath {
    path: PathBuf,
    locator: Box<[u8]>,
    max_locator_bytes: usize,
    max_components: usize,
}

impl ValidatedPath {
    /// Returns the bounded authored locator bytes.
    #[must_use]
    pub fn locator(&self) -> &[u8] {
        &self.locator
    }
}

impl std::fmt::Debug for ValidatedPath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let _ = (&self.path, &self.locator);
        formatter.write_str("ValidatedPath([redacted])")
    }
}

/// A retained leaf capability and the stable identity observed at acquisition.
pub struct StableSource {
    path: PathBuf,
    canonical_locator: Box<[u8]>,
    file: win32::StableFile,
    snapshot: win32::StableIdentity,
}

impl StableSource {
    /// Returns the canonical handle-derived locator bytes.
    #[must_use]
    pub fn canonical_locator(&self) -> &[u8] {
        &self.canonical_locator
    }
}

impl std::fmt::Debug for StableSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let _ = (&self.path, &self.file);
        formatter.write_str("StableSource([redacted])")
    }
}

/// Validates and normalizes a strict absolute local-drive path without I/O.
///
/// `max_locator_bytes` bounds the resulting UTF-16LE locator representation.
///
/// # Errors
///
/// Returns a fixed invalid-path or resource-limit category.
pub fn validate_authored_path(
    path: &Path,
    max_locator_bytes: usize,
    max_components: usize,
) -> Result<ValidatedPath, SourceError> {
    win32::validate_authored_path(path, max_locator_bytes, max_components)
}

/// Acquires, validates, and reads one stable custom trust source.
///
/// `cancelled` is evaluated before each component open and read operation.
/// `buffer` is reused and receives exactly the observed file contents.
///
/// # Errors
///
/// Returns only fixed path-free failure categories.
pub fn acquire(
    path: &Path,
    max_locator_bytes: usize,
    max_components: usize,
    max_file_bytes: usize,
    buffer: &mut Vec<u8>,
    mut cancelled: impl FnMut() -> bool,
) -> Result<StableSource, SourceError> {
    let validated = validate_authored_path(path, max_locator_bytes, max_components)?;
    let opened = win32::open_validated_path(&validated, &mut cancelled)?;
    let snapshot = opened.identity;
    buffer.clear();
    win32::read_bounded(
        &opened.file,
        snapshot.length,
        max_file_bytes,
        buffer,
        &mut cancelled,
    )?;
    let post = match win32::inspect_leaf(&opened.file, max_file_bytes) {
        Ok(post) => post,
        Err(error) => {
            buffer.clear();
            return Err(revalidation_error(error));
        }
    };
    if post != snapshot {
        buffer.clear();
        return Err(SourceError::Untrusted);
    }
    let reopened = match win32::open_validated_path(&validated, &mut cancelled) {
        Ok(reopened) => reopened,
        Err(error) => {
            buffer.clear();
            return Err(revalidation_error(error));
        }
    };
    if reopened.identity != snapshot || reopened.canonical_locator != opened.canonical_locator {
        buffer.clear();
        return Err(SourceError::Untrusted);
    }
    Ok(StableSource {
        path: validated.path,
        canonical_locator: opened.canonical_locator.into_boxed_slice(),
        file: opened.file,
        snapshot,
    })
}

/// Revalidates the retained handle and a fresh reparse-safe path walk.
///
/// # Errors
///
/// Returns a fixed custody, stability, resource, or cancellation category.
pub fn revalidate(
    source: &StableSource,
    max_locator_bytes: usize,
    max_components: usize,
    max_file_bytes: usize,
    mut cancelled: impl FnMut() -> bool,
) -> Result<(), SourceError> {
    if cancelled() {
        return Err(SourceError::Cancelled);
    }
    let retained = win32::inspect_leaf(&source.file, max_file_bytes).map_err(revalidation_error)?;
    if retained != source.snapshot {
        return Err(SourceError::Untrusted);
    }
    let validated = validate_authored_path(&source.path, max_locator_bytes, max_components)?;
    let reopened =
        win32::open_validated_path(&validated, &mut cancelled).map_err(revalidation_error)?;
    if reopened.identity != source.snapshot
        || reopened.canonical_locator.as_slice() != source.canonical_locator.as_ref()
    {
        return Err(SourceError::Untrusted);
    }
    Ok(())
}

fn revalidation_error(error: SourceError) -> SourceError {
    if error == SourceError::Cancelled {
        SourceError::Cancelled
    } else {
        SourceError::Untrusted
    }
}
