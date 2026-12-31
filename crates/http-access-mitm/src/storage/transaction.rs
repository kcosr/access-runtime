//! Hardened manifest-transaction primitives for generated MITM storage.

use std::ffi::CStr;
use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::thread;
use std::time::{Duration, Instant};

use rand::TryRng as _;
use rand::rngs::SysRng;
use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, fchmod, flock, fstat, fsync, mkdirat,
    openat, renameat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::geteuid;
use thiserror::Error;
use zeroize::Zeroizing;

use super::PrivateStorageRoot;

pub(crate) const MANIFEST_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const ROOT_ENTRY_LIMIT: usize = 131_072;
pub(crate) const LOCK_RETRY: Duration = Duration::from_millis(10);
pub(crate) const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

const STORAGE_LOCK: &str = "storage.lock";
const CA_MANIFEST: &str = "ca.current";
const LEAVES_MANIFEST: &str = "leaves.current";
const HEX: &[u8; 16] = b"0123456789abcdef";
const PRIVATE_FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
const PRIVATE_DIRECTORY_MODE: Mode = Mode::RUSR.union(Mode::WUSR).union(Mode::XUSR);
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const WRITE_NEW_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const LOCK_NEW_FLAGS: OFlags = OFlags::RDWR
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const LOCK_EXISTING_FLAGS: OFlags = OFlags::RDWR
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// A sanitized failure from the private transaction layer.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub(crate) enum TransactionError {
    /// The validated lock was not acquired within the configured deadline.
    #[error("storage transaction lock timed out")]
    LockTimeout,
    /// Persistent names, metadata, or structure violated the exact contract.
    #[error("storage transaction state is invalid")]
    InvalidState,
    /// Persistent state exceeded a fixed work or byte bound.
    #[error("storage transaction violates a resource bound")]
    ResourceLimit,
    /// A descriptor-relative storage operation failed.
    #[error("storage transaction is unavailable")]
    Unavailable,
    /// A required persistence barrier failed.
    #[error("storage transaction durability barrier failed")]
    Durability,
}

/// An unpredictable 256-bit lowercase hexadecimal generation identifier.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct GenerationId(String);

impl GenerationId {
    /// Parses the exact lowercase 64-hex identifier grammar.
    pub(crate) fn parse(value: &str) -> Result<Self, TransactionError> {
        if value.len() != 64
            || !value
                .as_bytes()
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(TransactionError::InvalidState);
        }
        Ok(Self(value.to_owned()))
    }

    /// Generates an unpredictable identifier with 256 random bits.
    pub(crate) fn random() -> Result<Self, TransactionError> {
        let mut bytes = [0_u8; 32];
        SysRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| TransactionError::Unavailable)?;
        let mut id = String::with_capacity(64);
        for byte in bytes {
            id.push(char::from(HEX[usize::from(byte >> 4)]));
            id.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Ok(Self(id))
    }

    /// Returns the exact lowercase hexadecimal identifier.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GenerationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The committed generation namespace being addressed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GenerationKind {
    /// A generated certificate-authority generation.
    Ca,
    /// A persisted leaf-identity generation.
    Leaf,
}

impl GenerationKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Ca => "ca-",
            Self::Leaf => "leaf-",
        }
    }

    fn allowed_components(self) -> &'static [&'static str] {
        match self {
            Self::Ca => &["certificate.der", "private-key.der"],
            Self::Leaf => &["host", "leaf.der", "private-key.der", "chain.bin"],
        }
    }

    fn directory_name(self, id: &GenerationId) -> String {
        format!("{}{id}", self.prefix())
    }
}

/// The manifest namespace being atomically published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ManifestKind {
    /// The generated-CA manifest.
    Ca,
    /// The persisted leaf-set manifest.
    Leaves,
}

impl ManifestKind {
    fn stable_name(self) -> &'static str {
        match self {
            Self::Ca => CA_MANIFEST,
            Self::Leaves => LEAVES_MANIFEST,
        }
    }

    fn temporary_name(self, id: &GenerationId) -> String {
        format!(".{}.{}.tmp", self.stable_name(), id.as_str())
    }

    fn temporary_prefix(self) -> &'static str {
        match self {
            Self::Ca => ".ca.current.",
            Self::Leaves => ".leaves.current.",
        }
    }
}

/// One validated temporary manifest name discovered or created under the root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ManifestTemp {
    kind: ManifestKind,
    id: GenerationId,
}

impl ManifestTemp {
    fn name(&self) -> String {
        self.kind.temporary_name(&self.id)
    }
}

/// The typed result of one bounded scan while holding the storage lock.
#[derive(Debug)]
pub(crate) struct RootInventory {
    /// Whether the exact CA manifest entry exists.
    pub(crate) ca_manifest: bool,
    /// Whether the exact leaf-set manifest entry exists.
    pub(crate) leaves_manifest: bool,
    /// Validated CA generation directories present under the root.
    pub(crate) ca_generations: Vec<GenerationId>,
    /// Validated leaf generation directories present under the root.
    pub(crate) leaf_generations: Vec<GenerationId>,
    /// Validated removable CA temporary manifests.
    pub(crate) ca_temps: Vec<ManifestTemp>,
    /// Validated removable leaf-set temporary manifests.
    pub(crate) leaf_temps: Vec<ManifestTemp>,
}

/// A retained, independently opened private-root descriptor.
pub(crate) struct TransactionRoot {
    directory: File,
}

impl TransactionRoot {
    /// Derives an independently retained descriptor from a validated root.
    pub(crate) fn from_private(root: &PrivateStorageRoot) -> Result<Self, TransactionError> {
        let descriptor = openat(&root.directory, ".", DIRECTORY_FLAGS, Mode::empty())
            .map_err(|_| TransactionError::Unavailable)?;
        let directory = File::from(descriptor);
        validate_private_directory(&directory)?;
        Ok(Self { directory })
    }

    /// Acquires the exact production lock and performs one bounded inventory scan.
    pub(crate) fn begin(&self) -> Result<StorageTransaction, TransactionError> {
        self.begin_with_timing(LOCK_TIMEOUT, LOCK_RETRY)
    }

    /// Acquires the lock with injected timing for deterministic timeout tests.
    #[cfg(test)]
    pub(crate) fn begin_with_timing(
        &self,
        timeout: Duration,
        retry: Duration,
    ) -> Result<StorageTransaction, TransactionError> {
        self.begin_inner(timeout, retry)
    }

    #[cfg(not(test))]
    fn begin_with_timing(
        &self,
        timeout: Duration,
        retry: Duration,
    ) -> Result<StorageTransaction, TransactionError> {
        self.begin_inner(timeout, retry)
    }

    fn begin_inner(
        &self,
        timeout: Duration,
        retry: Duration,
    ) -> Result<StorageTransaction, TransactionError> {
        let descriptor = openat(&self.directory, ".", DIRECTORY_FLAGS, Mode::empty())
            .map_err(|_| TransactionError::Unavailable)?;
        let root = File::from(descriptor);
        validate_private_directory(&root)?;
        let lock = open_lock_file(&root)?;
        acquire_lock(&lock, timeout, retry)?;
        validate_lock_binding(&root, &lock)?;
        let inventory = scan_root(&root)?;
        Ok(StorageTransaction {
            root,
            _lock: lock,
            inventory,
        })
    }
}

/// One exclusive storage transaction with a validated bounded inventory.
pub(crate) struct StorageTransaction {
    root: File,
    _lock: File,
    inventory: RootInventory,
}

impl StorageTransaction {
    /// Returns the inventory captured after lock acquisition.
    pub(crate) fn inventory(&self) -> &RootInventory {
        &self.inventory
    }

    /// Opens and validates one inventoried private generation directory.
    pub(crate) fn open_generation(
        &self,
        kind: GenerationKind,
        id: &GenerationId,
    ) -> Result<GenerationDirectory, TransactionError> {
        GenerationDirectory::open(&self.root, kind, id)
    }

    /// Creates and opens one create-new random generation directory.
    pub(crate) fn create_generation(
        &self,
        kind: GenerationKind,
    ) -> Result<GenerationDirectory, TransactionError> {
        for _ in 0..16 {
            let id = GenerationId::random()?;
            let name = kind.directory_name(&id);
            match mkdirat(&self.root, &name, PRIVATE_DIRECTORY_MODE) {
                Ok(()) => {
                    let descriptor = openat(&self.root, &name, DIRECTORY_FLAGS, Mode::empty())
                        .map_err(|_| TransactionError::Unavailable)?;
                    let directory = File::from(descriptor);
                    fchmod(&directory, PRIVATE_DIRECTORY_MODE)
                        .map_err(|_| TransactionError::Unavailable)?;
                    validate_private_directory(&directory)?;
                    return Ok(GenerationDirectory {
                        kind,
                        id,
                        directory,
                    });
                }
                Err(error) if error == Errno::EXIST => {}
                Err(_) => return Err(TransactionError::Unavailable),
            }
        }
        Err(TransactionError::Unavailable)
    }

    /// Reads one validated bounded public manifest.
    pub(crate) fn read_manifest(&self, kind: ManifestKind) -> Result<Vec<u8>, TransactionError> {
        read_private_file(&self.root, kind.stable_name(), MANIFEST_MAX_BYTES)
    }

    /// Creates and flushes one create-new temporary manifest.
    pub(crate) fn create_manifest_temp(
        &self,
        kind: ManifestKind,
        bytes: &[u8],
    ) -> Result<ManifestTemp, TransactionError> {
        if u64::try_from(bytes.len()).map_err(|_| TransactionError::ResourceLimit)?
            > MANIFEST_MAX_BYTES
        {
            return Err(TransactionError::ResourceLimit);
        }
        for _ in 0..16 {
            let temporary = ManifestTemp {
                kind,
                id: GenerationId::random()?,
            };
            let name = temporary.name();
            match openat(&self.root, &name, WRITE_NEW_FLAGS, PRIVATE_FILE_MODE) {
                Ok(descriptor) => {
                    let mut file = File::from(descriptor);
                    fchmod(&file, PRIVATE_FILE_MODE).map_err(|_| TransactionError::Unavailable)?;
                    validate_private_file(&file, Some(MANIFEST_MAX_BYTES))?;
                    file.write_all(bytes)
                        .map_err(|_| TransactionError::Unavailable)?;
                    durable(&file)?;
                    return Ok(temporary);
                }
                Err(error) if error == Errno::EXIST => {}
                Err(_) => return Err(TransactionError::Unavailable),
            }
        }
        Err(TransactionError::Unavailable)
    }

    /// Atomically renames a flushed temporary manifest onto its stable name.
    pub(crate) fn rename_manifest(&self, temporary: &ManifestTemp) -> Result<(), TransactionError> {
        renameat(
            &self.root,
            temporary.name(),
            &self.root,
            temporary.kind.stable_name(),
        )
        .map_err(|_| TransactionError::Unavailable)
    }

    /// Flushes the storage root after publication.
    pub(crate) fn sync_root(&self) -> Result<(), TransactionError> {
        durable(&self.root)
    }

    /// Removes selected validated artifacts and durably flushes the root.
    pub(crate) fn remove_artifacts(
        &self,
        kind: GenerationKind,
        generations: &[GenerationId],
        temporaries: &[ManifestTemp],
    ) -> Result<bool, TransactionError> {
        let mut removed = false;
        for temporary in temporaries {
            let name = temporary.name();
            drop(open_private_file_handle(
                &self.root,
                &name,
                Some(MANIFEST_MAX_BYTES),
            )?);
            unlinkat(&self.root, &name, AtFlags::empty())
                .map_err(|_| TransactionError::Unavailable)?;
            removed = true;
        }
        for id in generations {
            remove_generation(&self.root, kind, id)?;
            removed = true;
        }
        if removed {
            durable(&self.root)?;
        }
        Ok(removed)
    }
}

/// One opened and metadata-validated private generation directory.
pub(crate) struct GenerationDirectory {
    kind: GenerationKind,
    id: GenerationId,
    directory: File,
}

impl GenerationDirectory {
    fn open(
        root: &File,
        kind: GenerationKind,
        id: &GenerationId,
    ) -> Result<Self, TransactionError> {
        let directory = open_private_directory(root, &kind.directory_name(id))?;
        Ok(Self {
            kind,
            id: id.clone(),
            directory,
        })
    }

    /// Returns this generation's typed identifier.
    pub(crate) fn id(&self) -> &GenerationId {
        &self.id
    }

    /// Validates that the directory contains exactly the supplied component names.
    pub(crate) fn validate_components(&self, expected: &[&str]) -> Result<(), TransactionError> {
        if expected != self.kind.allowed_components() {
            return Err(TransactionError::InvalidState);
        }
        let components = list_generation_components(&self.directory, self.kind)?;
        if components.len() != expected.len()
            || expected
                .iter()
                .any(|name| !components.iter().any(|component| component == name))
        {
            return Err(TransactionError::InvalidState);
        }
        Ok(())
    }

    /// Reads one metadata-validated bounded public component.
    pub(crate) fn read_public(
        &self,
        name: &str,
        maximum: u64,
    ) -> Result<Vec<u8>, TransactionError> {
        validate_component_name(self.kind, name)?;
        read_private_file(&self.directory, name, maximum)
    }

    /// Reads one metadata-validated bounded secret component into zeroizing storage.
    pub(crate) fn read_secret(
        &self,
        name: &str,
        maximum: u64,
    ) -> Result<Zeroizing<Vec<u8>>, TransactionError> {
        validate_component_name(self.kind, name)?;
        read_private_secret_file(&self.directory, name, maximum)
    }

    /// Creates, writes, and flushes one private component without replacement.
    pub(crate) fn create_component(
        &self,
        name: &str,
        bytes: &[u8],
        maximum: u64,
    ) -> Result<(), TransactionError> {
        validate_component_name(self.kind, name)?;
        if u64::try_from(bytes.len()).map_err(|_| TransactionError::ResourceLimit)? > maximum {
            return Err(TransactionError::ResourceLimit);
        }
        let descriptor = openat(&self.directory, name, WRITE_NEW_FLAGS, PRIVATE_FILE_MODE)
            .map_err(|_| TransactionError::Unavailable)?;
        let mut file = File::from(descriptor);
        fchmod(&file, PRIVATE_FILE_MODE).map_err(|_| TransactionError::Unavailable)?;
        validate_private_file(&file, Some(maximum))?;
        file.write_all(bytes)
            .map_err(|_| TransactionError::Unavailable)?;
        durable(&file)
    }

    /// Flushes the generation directory after all component files.
    pub(crate) fn sync(&self) -> Result<(), TransactionError> {
        durable(&self.directory)
    }
}

fn scan_root(root: &File) -> Result<RootInventory, TransactionError> {
    let mut directory = Dir::read_from(root).map_err(|_| TransactionError::Unavailable)?;
    let mut entries = 0_usize;
    let mut inventory = RootInventory {
        ca_manifest: false,
        leaves_manifest: false,
        ca_generations: Vec::new(),
        leaf_generations: Vec::new(),
        ca_temps: Vec::new(),
        leaf_temps: Vec::new(),
    };

    while let Some(entry) = directory.read() {
        let entry = entry.map_err(|_| TransactionError::Unavailable)?;
        let name = entry_name(entry.file_name())?;
        if name == "." || name == ".." {
            continue;
        }
        entries = checked_root_entry_count(entries)?;
        match name {
            STORAGE_LOCK => continue,
            CA_MANIFEST => {
                drop(open_private_file_handle(
                    root,
                    name,
                    Some(MANIFEST_MAX_BYTES),
                )?);
                inventory.ca_manifest = true;
                continue;
            }
            LEAVES_MANIFEST => {
                drop(open_private_file_handle(
                    root,
                    name,
                    Some(MANIFEST_MAX_BYTES),
                )?);
                inventory.leaves_manifest = true;
                continue;
            }
            _ => {}
        }
        if let Some(id) = parse_prefixed_generation(name, GenerationKind::Ca)? {
            drop(open_private_directory(root, name)?);
            inventory.ca_generations.push(id);
            continue;
        }
        if let Some(id) = parse_prefixed_generation(name, GenerationKind::Leaf)? {
            drop(open_private_directory(root, name)?);
            inventory.leaf_generations.push(id);
            continue;
        }
        if let Some(temporary) = parse_temporary(name, ManifestKind::Ca)? {
            drop(open_private_file_handle(
                root,
                name,
                Some(MANIFEST_MAX_BYTES),
            )?);
            inventory.ca_temps.push(temporary);
            continue;
        }
        if let Some(temporary) = parse_temporary(name, ManifestKind::Leaves)? {
            drop(open_private_file_handle(
                root,
                name,
                Some(MANIFEST_MAX_BYTES),
            )?);
            inventory.leaf_temps.push(temporary);
            continue;
        }
        return Err(TransactionError::InvalidState);
    }
    Ok(inventory)
}

fn parse_prefixed_generation(
    name: &str,
    kind: GenerationKind,
) -> Result<Option<GenerationId>, TransactionError> {
    name.strip_prefix(kind.prefix())
        .map(GenerationId::parse)
        .transpose()
}

fn parse_temporary(
    name: &str,
    kind: ManifestKind,
) -> Result<Option<ManifestTemp>, TransactionError> {
    let Some(id) = name
        .strip_prefix(kind.temporary_prefix())
        .and_then(|rest| rest.strip_suffix(".tmp"))
    else {
        return Ok(None);
    };
    Ok(Some(ManifestTemp {
        kind,
        id: GenerationId::parse(id)?,
    }))
}

fn entry_name(name: &CStr) -> Result<&str, TransactionError> {
    name.to_str().map_err(|_| TransactionError::InvalidState)
}

pub(crate) fn checked_root_entry_count(current: usize) -> Result<usize, TransactionError> {
    let next = current
        .checked_add(1)
        .ok_or(TransactionError::ResourceLimit)?;
    if next > ROOT_ENTRY_LIMIT {
        return Err(TransactionError::ResourceLimit);
    }
    Ok(next)
}

fn open_lock_file(root: &File) -> Result<File, TransactionError> {
    let (descriptor, created) = match openat(root, STORAGE_LOCK, LOCK_NEW_FLAGS, PRIVATE_FILE_MODE)
    {
        Ok(descriptor) => (descriptor, true),
        Err(error) if error == Errno::EXIST => (
            openat(root, STORAGE_LOCK, LOCK_EXISTING_FLAGS, Mode::empty())
                .map_err(|_| TransactionError::Unavailable)?,
            false,
        ),
        Err(_) => return Err(TransactionError::Unavailable),
    };
    let lock = File::from(descriptor);
    if created {
        fchmod(&lock, PRIVATE_FILE_MODE).map_err(|_| TransactionError::Unavailable)?;
    }
    validate_private_file(&lock, Some(MANIFEST_MAX_BYTES))?;
    Ok(lock)
}

fn acquire_lock(lock: &File, timeout: Duration, retry: Duration) -> Result<(), TransactionError> {
    let started = Instant::now();
    loop {
        match flock(lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(error) if error == Errno::WOULDBLOCK || error == Errno::AGAIN => {
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    return Err(TransactionError::LockTimeout);
                }
                thread::sleep(retry.min(timeout.saturating_sub(elapsed)));
            }
            Err(_) => return Err(TransactionError::Unavailable),
        }
    }
}

fn validate_lock_binding(root: &File, held_lock: &File) -> Result<(), TransactionError> {
    let current_lock = open_private_file_handle(root, STORAGE_LOCK, Some(MANIFEST_MAX_BYTES))?;
    let held = fstat(held_lock).map_err(|_| TransactionError::Unavailable)?;
    let current = fstat(&current_lock).map_err(|_| TransactionError::Unavailable)?;
    if held.st_dev != current.st_dev || held.st_ino != current.st_ino {
        return Err(TransactionError::InvalidState);
    }
    Ok(())
}

fn open_private_directory(parent: &File, name: &str) -> Result<File, TransactionError> {
    let descriptor = openat(parent, name, DIRECTORY_FLAGS, Mode::empty())
        .map_err(|_| TransactionError::InvalidState)?;
    let directory = File::from(descriptor);
    validate_private_directory(&directory)?;
    Ok(directory)
}

fn validate_private_directory(directory: &File) -> Result<(), TransactionError> {
    let metadata = fstat(directory).map_err(|_| TransactionError::Unavailable)?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::Directory
        || metadata.st_uid != geteuid().as_raw()
        || Mode::from_raw_mode(metadata.st_mode) != PRIVATE_DIRECTORY_MODE
    {
        return Err(TransactionError::InvalidState);
    }
    Ok(())
}

fn open_private_file_handle(
    parent: &File,
    name: &str,
    maximum: Option<u64>,
) -> Result<File, TransactionError> {
    let descriptor = openat(parent, name, READ_FLAGS, Mode::empty())
        .map_err(|_| TransactionError::InvalidState)?;
    let file = File::from(descriptor);
    validate_private_file(&file, maximum)?;
    Ok(file)
}

fn validate_private_file(file: &File, maximum: Option<u64>) -> Result<(), TransactionError> {
    let metadata = fstat(file).map_err(|_| TransactionError::Unavailable)?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile
        || metadata.st_uid != geteuid().as_raw()
        || Mode::from_raw_mode(metadata.st_mode) != PRIVATE_FILE_MODE
        || metadata.st_nlink != 1
    {
        return Err(TransactionError::InvalidState);
    }
    let size = u64::try_from(metadata.st_size).map_err(|_| TransactionError::InvalidState)?;
    if maximum.is_some_and(|limit| size > limit) {
        return Err(TransactionError::ResourceLimit);
    }
    Ok(())
}

fn read_private_file(parent: &File, name: &str, maximum: u64) -> Result<Vec<u8>, TransactionError> {
    let mut file = open_private_file_handle(parent, name, Some(maximum))?;
    let limit = maximum
        .checked_add(1)
        .ok_or(TransactionError::ResourceLimit)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| TransactionError::Unavailable)?;
    if u64::try_from(bytes.len()).map_err(|_| TransactionError::ResourceLimit)? > maximum {
        return Err(TransactionError::ResourceLimit);
    }
    Ok(bytes)
}

fn read_private_secret_file(
    parent: &File,
    name: &str,
    maximum: u64,
) -> Result<Zeroizing<Vec<u8>>, TransactionError> {
    let mut file = open_private_file_handle(parent, name, Some(maximum))?;
    let limit = maximum
        .checked_add(1)
        .ok_or(TransactionError::ResourceLimit)?;
    let limit = usize::try_from(limit).map_err(|_| TransactionError::ResourceLimit)?;
    let mut bytes = Zeroizing::new(vec![0_u8; limit]);
    let mut filled = 0_usize;
    while filled < limit {
        let read = file
            .read(&mut bytes[filled..])
            .map_err(|_| TransactionError::Unavailable)?;
        if read == 0 {
            break;
        }
        filled = filled
            .checked_add(read)
            .ok_or(TransactionError::ResourceLimit)?;
    }
    if u64::try_from(filled).map_err(|_| TransactionError::ResourceLimit)? > maximum {
        return Err(TransactionError::ResourceLimit);
    }
    bytes.truncate(filled);
    Ok(bytes)
}

fn validate_component_name(kind: GenerationKind, name: &str) -> Result<(), TransactionError> {
    if !kind.allowed_components().contains(&name) {
        return Err(TransactionError::InvalidState);
    }
    Ok(())
}

fn list_generation_components(
    directory: &File,
    kind: GenerationKind,
) -> Result<Vec<String>, TransactionError> {
    let mut stream = Dir::read_from(directory).map_err(|_| TransactionError::Unavailable)?;
    let mut components = Vec::new();
    while let Some(entry) = stream.read() {
        let entry = entry.map_err(|_| TransactionError::Unavailable)?;
        let name = entry_name(entry.file_name())?;
        if name == "." || name == ".." {
            continue;
        }
        if components.len() >= kind.allowed_components().len()
            || !kind.allowed_components().contains(&name)
            || components.iter().any(|component| component == name)
        {
            return Err(TransactionError::InvalidState);
        }
        components.push(name.to_owned());
    }
    Ok(components)
}

fn remove_generation(
    root: &File,
    kind: GenerationKind,
    id: &GenerationId,
) -> Result<(), TransactionError> {
    let name = kind.directory_name(id);
    let directory = open_private_directory(root, &name)?;
    for component in list_generation_components(&directory, kind)? {
        drop(open_private_file_handle(&directory, &component, None)?);
        unlinkat(&directory, &component, AtFlags::empty())
            .map_err(|_| TransactionError::Unavailable)?;
    }
    drop(directory);
    unlinkat(root, &name, AtFlags::REMOVEDIR).map_err(|_| TransactionError::Unavailable)
}

fn durable(file: &File) -> Result<(), TransactionError> {
    fsync(file).map_err(|_| TransactionError::Durability)?;
    #[cfg(target_os = "macos")]
    rustix::fs::fcntl_fullfsync(file).map_err(|_| TransactionError::Durability)?;
    Ok(())
}
