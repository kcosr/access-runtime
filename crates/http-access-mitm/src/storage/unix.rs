//! Unix descriptor-relative trusted-storage implementation.

use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat};
use rustix::io::Errno;
use rustix::process::geteuid;

use super::{MAX_CERTIFICATE_CONTAINER_BYTES, MAX_PRIVATE_KEY_CONTAINER_BYTES, StorageError};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const MATERIAL_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const PRIVATE_DIRECTORY_MODE: Mode = Mode::RUSR.union(Mode::WUSR).union(Mode::XUSR);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PrivateRootBarrierTarget {
    Directory { created: bool },
    ParentDirectory { child_created: bool },
}

pub(super) trait PrivateRootCreationHooks {
    fn barrier(
        &mut self,
        target: PrivateRootBarrierTarget,
        directory: &File,
    ) -> Result<(), StorageError>;
}

struct ProductionRootCreationHooks;

impl PrivateRootCreationHooks for ProductionRootCreationHooks {
    fn barrier(
        &mut self,
        _target: PrivateRootBarrierTarget,
        directory: &File,
    ) -> Result<(), StorageError> {
        sync_directory(directory)
    }
}

#[derive(Clone, Copy)]
pub(super) enum FilePolicy {
    Certificate,
    Private,
}

impl FilePolicy {
    const fn maximum_bytes(self) -> u64 {
        match self {
            Self::Certificate => MAX_CERTIFICATE_CONTAINER_BYTES,
            Self::Private => MAX_PRIVATE_KEY_CONTAINER_BYTES,
        }
    }
}

pub(super) fn open_identity_files(
    certificate_path: &Path,
    private_key_path: &Path,
) -> Result<(File, File), StorageError> {
    let certificate = open_material_file(certificate_path, FilePolicy::Certificate)?;
    let private_key = open_material_file(private_key_path, FilePolicy::Private)?;
    Ok((certificate, private_key))
}

pub(super) fn open_or_create_private_root(path: &Path) -> Result<File, StorageError> {
    open_or_create_private_root_with_hooks(path, &mut ProductionRootCreationHooks)
}

pub(super) fn files_are_same_directory(left: &File, right: &File) -> Result<bool, StorageError> {
    let left = fstat(left).map_err(|_| StorageError::PathUnavailable)?;
    let right = fstat(right).map_err(|_| StorageError::PathUnavailable)?;
    Ok(left.st_dev == right.st_dev && left.st_ino == right.st_ino)
}

pub(super) fn open_or_create_private_root_with_hooks(
    path: &Path,
    hooks: &mut impl PrivateRootCreationHooks,
) -> Result<File, StorageError> {
    validate_absolute_path(path)?;
    let mut directory = open_filesystem_root()?;
    let mut names = normal_components(path);
    let component_count = names.clone().count();

    for (index, name) in names.by_ref().enumerate() {
        let mut created = false;
        let opened = match open_directory_at(&directory, name) {
            Ok(opened) => opened,
            Err(error) if error == Errno::NOENT => {
                match mkdirat(&directory, name, PRIVATE_DIRECTORY_MODE) {
                    Ok(()) => created = true,
                    Err(error) if error == Errno::EXIST => {}
                    Err(_) => return Err(StorageError::PathUnavailable),
                }
                open_directory_at(&directory, name).map_err(|_| StorageError::PathUnavailable)?
            }
            Err(_) => return Err(StorageError::PathUnavailable),
        };
        let opened = File::from(opened);
        if created {
            fchmod(&opened, PRIVATE_DIRECTORY_MODE).map_err(|_| StorageError::PathUnavailable)?;
            validate_private_directory(&opened)?;
        }
        if index + 1 == component_count {
            validate_private_directory(&opened)?;
        }
        hooks.barrier(PrivateRootBarrierTarget::Directory { created }, &opened)?;
        hooks.barrier(
            PrivateRootBarrierTarget::ParentDirectory {
                child_created: created,
            },
            &directory,
        )?;
        directory = opened;
    }
    Ok(directory)
}

fn sync_directory(directory: &File) -> Result<(), StorageError> {
    fsync(directory).map_err(|_| StorageError::PathUnavailable)?;
    #[cfg(target_os = "macos")]
    rustix::fs::fcntl_fullfsync(directory).map_err(|_| StorageError::PathUnavailable)?;
    Ok(())
}

fn open_material_file(path: &Path, policy: FilePolicy) -> Result<File, StorageError> {
    validate_absolute_path(path)?;
    let component_count = normal_components(path).count();
    let mut directory = open_filesystem_root()?;

    for (index, name) in normal_components(path).enumerate() {
        if index + 1 == component_count {
            let descriptor = openat(&directory, name, MATERIAL_FLAGS, Mode::empty())
                .map_err(|_| StorageError::PathUnavailable)?;
            let file = File::from(descriptor);
            validate_material_file(&file, policy)?;
            return Ok(file);
        }
        directory = File::from(
            open_directory_at(&directory, name).map_err(|_| StorageError::PathUnavailable)?,
        );
    }
    Err(StorageError::InvalidPath)
}

fn open_filesystem_root() -> Result<File, StorageError> {
    openat(CWD, Path::new("/"), DIRECTORY_FLAGS, Mode::empty())
        .map(File::from)
        .map_err(|_| StorageError::PathUnavailable)
}

fn open_directory_at(directory: &File, name: &OsStr) -> Result<std::os::fd::OwnedFd, Errno> {
    openat(directory, name, DIRECTORY_FLAGS, Mode::empty())
}

fn validate_absolute_path(path: &Path) -> Result<(), StorageError> {
    if !path.is_absolute() {
        return Err(StorageError::InvalidPath);
    }
    let mut normal_count = 0_usize;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) if !name.as_bytes().contains(&0) => {
                normal_count = normal_count
                    .checked_add(1)
                    .ok_or(StorageError::InvalidPath)?;
            }
            Component::Normal(_)
            | Component::CurDir
            | Component::ParentDir
            | Component::Prefix(_) => return Err(StorageError::InvalidPath),
        }
    }
    if normal_count == 0 {
        return Err(StorageError::InvalidPath);
    }
    Ok(())
}

fn normal_components(path: &Path) -> impl Clone + Iterator<Item = &OsStr> {
    path.components().filter_map(|component| match component {
        Component::Normal(name) => Some(name),
        Component::RootDir | Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
            None
        }
    })
}

fn validate_material_file(file: &File, policy: FilePolicy) -> Result<(), StorageError> {
    let metadata = fstat(file).map_err(|_| StorageError::PathUnavailable)?;
    let is_regular = FileType::from_raw_mode(metadata.st_mode) == FileType::RegularFile;
    let owner_matches = metadata.st_uid == geteuid().as_raw();
    let permissions = Mode::from_raw_mode(metadata.st_mode);
    let single_link = metadata.st_nlink == 1;
    if !regular_metadata_is_trusted(is_regular, owner_matches, permissions, single_link, policy) {
        return Err(StorageError::UntrustedFile);
    }
    let size = u64::try_from(metadata.st_size).map_err(|_| StorageError::UntrustedFile)?;
    if size > policy.maximum_bytes() {
        return Err(StorageError::ResourceLimit);
    }
    Ok(())
}

pub(super) fn regular_metadata_is_trusted(
    is_regular: bool,
    owner_matches: bool,
    permissions: Mode,
    single_link: bool,
    policy: FilePolicy,
) -> bool {
    if !is_regular || !owner_matches || !single_link {
        return false;
    }
    match policy {
        FilePolicy::Certificate => !permissions.intersects(Mode::WGRP | Mode::WOTH),
        FilePolicy::Private => !permissions.intersects(Mode::RWXG | Mode::RWXO),
    }
}

fn validate_private_directory(directory: &File) -> Result<(), StorageError> {
    let metadata = fstat(directory).map_err(|_| StorageError::PathUnavailable)?;
    let is_directory = FileType::from_raw_mode(metadata.st_mode) == FileType::Directory;
    let owner_matches = metadata.st_uid == geteuid().as_raw();
    let permissions = Mode::from_raw_mode(metadata.st_mode);
    if !is_directory || !owner_matches || permissions != PRIVATE_DIRECTORY_MODE {
        return Err(StorageError::UntrustedDirectory);
    }
    Ok(())
}
