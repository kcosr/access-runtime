//! Safe descriptor-relative Unix trust-source acquisition.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use access_async_contracts::AccessCancellation;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, Stat, fstat, openat, statat};
use rustix::process::geteuid;

use super::{MAX_CUSTOM_PEM_BYTES, TlsTrustLoadError, check_cancelled};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const MATERIAL_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const CANONICAL_OBJECT_DOMAIN: &[u8] = b"access-tls-trust/unix-opened-object/v1\0";

pub(super) struct StableSource {
    path: PathBuf,
    authored_locator: Box<[u8]>,
    canonical_locator: Box<[u8]>,
    file: File,
    snapshot: StableMetadata,
}

impl StableSource {
    pub(super) fn authored_locator(&self) -> &[u8] {
        &self.authored_locator
    }

    pub(super) fn canonical_locator(&self) -> &[u8] {
        &self.canonical_locator
    }
}

impl std::fmt::Debug for StableSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let _ = (&self.path, &self.file);
        formatter.write_str("StableSource([redacted])")
    }
}

pub(super) fn acquire(
    path: &Path,
    authored_locator: &[u8],
    buffer: &mut Vec<u8>,
    cancellation: &dyn AccessCancellation,
) -> Result<StableSource, TlsTrustLoadError> {
    let (parent, leaf) = walk_parent(path, cancellation)?;
    let probed = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| TlsTrustLoadError::UntrustedSource)?;
    validate_file_metadata(&probed)?;
    let file = File::from(
        openat(&parent, leaf, MATERIAL_FLAGS, Mode::empty())
            .map_err(|_| TlsTrustLoadError::UntrustedSource)?,
    );
    let opened = fstat(&file).map_err(|_| TlsTrustLoadError::UntrustedSource)?;
    validate_file_metadata(&opened)?;
    if ObjectMetadata::from_stat(&opened) != ObjectMetadata::from_stat(&probed) {
        return Err(TlsTrustLoadError::UntrustedSource);
    }
    let snapshot = StableMetadata::from_stat(&opened);
    read_bounded(&file, buffer, cancellation)?;
    let post = fstat(&file).map_err(|_| TlsTrustLoadError::UntrustedSource)?;
    let final_probe = statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| TlsTrustLoadError::UntrustedSource)?;
    validate_file_metadata(&post)?;
    validate_file_metadata(&final_probe)?;
    if StableMetadata::from_stat(&post) != snapshot
        || ObjectMetadata::from_stat(&post) != ObjectMetadata::from_stat(&opened)
        || ObjectMetadata::from_stat(&final_probe) != ObjectMetadata::from_stat(&opened)
    {
        return Err(TlsTrustLoadError::UntrustedSource);
    }
    Ok(StableSource {
        path: path.to_path_buf(),
        authored_locator: authored_locator.into(),
        canonical_locator: canonical_locator(&opened).into_boxed_slice(),
        file,
        snapshot,
    })
}

pub(super) fn revalidate(
    source: &StableSource,
    cancellation: &dyn AccessCancellation,
) -> Result<(), TlsTrustLoadError> {
    check_cancelled(cancellation)?;
    let retained = fstat(&source.file).map_err(|_| TlsTrustLoadError::UntrustedSource)?;
    validate_file_metadata(&retained)?;
    if StableMetadata::from_stat(&retained) != source.snapshot {
        return Err(TlsTrustLoadError::UntrustedSource);
    }
    let (parent, leaf) = walk_parent(&source.path, cancellation)?;
    let reopened = File::from(
        openat(&parent, leaf, MATERIAL_FLAGS, Mode::empty())
            .map_err(|_| TlsTrustLoadError::UntrustedSource)?,
    );
    let reopened = fstat(&reopened).map_err(|_| TlsTrustLoadError::UntrustedSource)?;
    validate_file_metadata(&reopened)?;
    if StableMetadata::from_stat(&reopened) != source.snapshot {
        return Err(TlsTrustLoadError::UntrustedSource);
    }
    Ok(())
}

fn walk_parent<'a>(
    path: &'a Path,
    cancellation: &dyn AccessCancellation,
) -> Result<(File, &'a OsStr), TlsTrustLoadError> {
    let names = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            Component::RootDir
            | Component::CurDir
            | Component::ParentDir
            | Component::Prefix(_) => None,
        })
        .collect::<Vec<_>>();
    let (leaf, ancestors) = names.split_last().ok_or(TlsTrustLoadError::InvalidPlan)?;
    let mut directory = File::from(
        openat(CWD, Path::new("/"), DIRECTORY_FLAGS, Mode::empty())
            .map_err(|_| TlsTrustLoadError::UntrustedSource)?,
    );
    validate_directory(&directory)?;
    for ancestor in ancestors {
        check_cancelled(cancellation)?;
        let child = File::from(
            openat(&directory, *ancestor, DIRECTORY_FLAGS, Mode::empty())
                .map_err(|_| TlsTrustLoadError::UntrustedSource)?,
        );
        validate_directory(&child)?;
        directory = child;
    }
    Ok((directory, leaf))
}

fn validate_directory(directory: &File) -> Result<(), TlsTrustLoadError> {
    let metadata = fstat(directory).map_err(|_| TlsTrustLoadError::UntrustedSource)?;
    let owner = metadata.st_uid;
    let effective = geteuid().as_raw();
    let permissions = Mode::from_raw_mode(metadata.st_mode);
    if FileType::from_raw_mode(metadata.st_mode) != FileType::Directory
        || (owner != 0 && owner != effective)
        || permissions.intersects(Mode::WGRP | Mode::WOTH)
    {
        return Err(TlsTrustLoadError::UntrustedSource);
    }
    Ok(())
}

fn validate_file_metadata(metadata: &Stat) -> Result<(), TlsTrustLoadError> {
    let owner = metadata.st_uid;
    let effective = geteuid().as_raw();
    let permissions = Mode::from_raw_mode(metadata.st_mode);
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile
        || (owner != 0 && owner != effective)
        || permissions.intersects(Mode::WGRP | Mode::WOTH)
        || metadata.st_nlink != 1
    {
        return Err(TlsTrustLoadError::UntrustedSource);
    }
    let size = usize::try_from(metadata.st_size).map_err(|_| TlsTrustLoadError::ResourceLimit)?;
    if size == 0 {
        return Err(TlsTrustLoadError::InvalidMaterial);
    }
    if size > MAX_CUSTOM_PEM_BYTES {
        return Err(TlsTrustLoadError::ResourceLimit);
    }
    Ok(())
}

fn read_bounded(
    file: &File,
    buffer: &mut Vec<u8>,
    cancellation: &dyn AccessCancellation,
) -> Result<(), TlsTrustLoadError> {
    let metadata = fstat(file).map_err(|_| TlsTrustLoadError::UntrustedSource)?;
    let expected =
        usize::try_from(metadata.st_size).map_err(|_| TlsTrustLoadError::ResourceLimit)?;
    if expected > MAX_CUSTOM_PEM_BYTES {
        return Err(TlsTrustLoadError::ResourceLimit);
    }
    if buffer.capacity() < MAX_CUSTOM_PEM_BYTES {
        return Err(TlsTrustLoadError::Internal);
    }
    buffer.resize(expected, 0);
    let mut reader = file;
    let mut length = 0_usize;
    while length < buffer.len() {
        check_cancelled(cancellation)?;
        match reader.read(&mut buffer[length..]) {
            Ok(0) => break,
            Ok(read) => {
                length = length
                    .checked_add(read)
                    .ok_or(TlsTrustLoadError::ResourceLimit)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(TlsTrustLoadError::UntrustedSource),
        }
    }
    buffer.truncate(length);
    if length != expected {
        return Err(TlsTrustLoadError::UntrustedSource);
    }
    Ok(())
}

fn canonical_locator(metadata: &Stat) -> Vec<u8> {
    let mut locator = Vec::with_capacity(CANONICAL_OBJECT_DOMAIN.len() + 32);
    locator.extend_from_slice(CANONICAL_OBJECT_DOMAIN);
    locator.extend_from_slice(&stat_device(metadata).to_be_bytes());
    locator.extend_from_slice(&u128::from(metadata.st_ino).to_be_bytes());
    locator
}

fn stat_device(metadata: &Stat) -> u128 {
    #[cfg(target_vendor = "apple")]
    {
        // Darwin exposes dev_t as a signed 32-bit value. Device identity is
        // the underlying bit pattern, so widen it through u32 rather than
        // sign-extending it into the canonical locator.
        u128::from(u32::from_ne_bytes(metadata.st_dev.to_ne_bytes()))
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        u128::from(metadata.st_dev)
    }
}

#[cfg(test)]
mod read_tests {
    use std::future::pending;
    use std::io::Write as _;

    use access_async_contracts::{AccessCancellation, BoxAccessFuture};

    use super::*;

    struct NeverCancelled;

    impl AccessCancellation for NeverCancelled {
        fn is_cancelled(&self) -> bool {
            false
        }

        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(pending())
        }
    }

    #[test]
    fn second_fstat_rejects_growth_before_resizing_the_buffer() {
        let mut file = tempfile::tempfile().expect("temporary file");
        file.write_all(&vec![b'x'; MAX_CUSTOM_PEM_BYTES + 1])
            .expect("oversized fixture");
        file.flush().expect("flush fixture");
        let mut buffer = Vec::with_capacity(MAX_CUSTOM_PEM_BYTES);

        assert_eq!(
            read_bounded(&file, &mut buffer, &NeverCancelled),
            Err(TlsTrustLoadError::ResourceLimit)
        );
        assert_eq!(buffer, [] as [u8; 0]);
        assert_eq!(buffer.capacity(), MAX_CUSTOM_PEM_BYTES);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct ObjectMetadata {
    device: u128,
    inode: u128,
    mode: u128,
    owner: u128,
    links: u128,
    size: i128,
}

impl ObjectMetadata {
    fn from_stat(metadata: &Stat) -> Self {
        Self {
            device: stat_device(metadata),
            inode: u128::from(metadata.st_ino),
            mode: u128::from(metadata.st_mode),
            owner: u128::from(metadata.st_uid),
            links: u128::from(metadata.st_nlink),
            size: i128::from(metadata.st_size),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct StableMetadata {
    object: ObjectMetadata,
    modified_seconds: i128,
    modified_nanoseconds: i128,
    changed_seconds: i128,
    changed_nanoseconds: i128,
}

impl StableMetadata {
    fn from_stat(metadata: &Stat) -> Self {
        Self {
            object: ObjectMetadata::from_stat(metadata),
            modified_seconds: i128::from(metadata.st_mtime),
            modified_nanoseconds: i128::from(metadata.st_mtime_nsec),
            changed_seconds: i128::from(metadata.st_ctime),
            changed_nanoseconds: i128::from(metadata.st_ctime_nsec),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use rustix::fs::fstat;

    use super::canonical_locator;

    #[test]
    fn canonical_locator_is_derived_from_opened_object_identity() {
        let directory = tempfile::tempdir().expect("tempdir");
        let first_path = directory.path().join("first");
        let second_path = directory.path().join("second");
        std::fs::write(&first_path, b"first").expect("first fixture");
        std::fs::write(&second_path, b"second").expect("second fixture");

        let first_a = File::open(&first_path).expect("first handle");
        let first_b = File::open(&first_path).expect("second handle");
        let second = File::open(&second_path).expect("other handle");
        let first_a = canonical_locator(&fstat(first_a).expect("first metadata"));
        let first_b = canonical_locator(&fstat(first_b).expect("second metadata"));
        let second = canonical_locator(&fstat(second).expect("other metadata"));

        assert_eq!(first_a, first_b);
        assert_ne!(first_a, second);
        assert!(first_a.starts_with(b"access-tls-trust/unix-opened-object/v1\0"));
    }
}
