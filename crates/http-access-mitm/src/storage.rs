//! Opened-handle capabilities for trusted standalone MITM storage.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(unix)]
pub(crate) mod transaction;

#[cfg(unix)]
mod unix;
#[cfg(not(unix))]
mod windows;
#[cfg(unix)]
use unix as platform;
#[cfg(not(unix))]
use windows as platform;

/// Maximum raw size of an external certificate-chain container.
pub const MAX_CERTIFICATE_CONTAINER_BYTES: u64 = 512 * 1024;
/// Maximum raw size of an external private-key container.
pub const MAX_PRIVATE_KEY_CONTAINER_BYTES: u64 = 16 * 1024;

/// A sanitized trusted-storage construction failure.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum StorageError {
    /// The supplied path was not an absolute, traversal-free material path.
    #[error("trusted storage path is invalid")]
    InvalidPath,
    /// A required path component could not be opened or created safely.
    #[error("trusted storage path is unavailable")]
    PathUnavailable,
    /// An opened material file failed type, owner, mode, or link validation.
    #[error("trusted storage file metadata is invalid")]
    UntrustedFile,
    /// An external material container exceeded its pre-parse byte ceiling.
    #[error("trusted storage input violates a resource bound")]
    ResourceLimit,
    /// An opened mutable directory failed type, owner, or mode validation.
    #[error("trusted storage directory metadata is invalid")]
    UntrustedDirectory,
    /// Path-bearing trusted storage is not supported on this platform.
    #[error("trusted path storage is unsupported on this platform")]
    UnsupportedPlatform,
}

/// An opened and validated certificate-chain/private-key pair.
///
/// Both handles remain pinned to the validated objects even if either authored
/// path is replaced later. The certificate and key may reside under different
/// parent directories. This capability is shared by file-backed MITM CAs and
/// static data-plane TLS identities; parsing and cryptographic matching consume
/// the retained handles in later activation stages.
pub struct TrustedIdentityFiles {
    pub(crate) certificate: File,
    pub(crate) private_key: File,
}

impl TrustedIdentityFiles {
    /// Opens one external certificate chain and private key without following
    /// any parent or final symlink.
    ///
    /// On Unix, both files must be regular, owned by the effective user, and
    /// have exactly one hard link. The public certificate may be group/other
    /// readable but not writable; the private key must be owner-only.
    ///
    /// # Errors
    ///
    /// Returns a sanitized path, availability, metadata, resource, or platform
    /// error.
    pub fn open(certificate_path: &Path, private_key_path: &Path) -> Result<Self, StorageError> {
        let (certificate, private_key) =
            platform::open_identity_files(certificate_path, private_key_path)?;
        Ok(Self {
            certificate,
            private_key,
        })
    }

    pub(crate) fn read_bounded(self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), StorageError> {
        let certificate = read_bounded_file(self.certificate, MAX_CERTIFICATE_CONTAINER_BYTES)?;
        let private_key = read_bounded_file(self.private_key, MAX_PRIVATE_KEY_CONTAINER_BYTES)?;
        Ok((certificate.to_vec(), private_key))
    }
}

impl fmt::Debug for TrustedIdentityFiles {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = (&self.certificate, &self.private_key);
        formatter.write_str("TrustedIdentityFiles(..)")
    }
}

/// An opened effective-user-owned `0700` mutable storage root.
///
/// The retained directory handle is the authority for later manifest-relative
/// creation, recovery, and publication. No later operation needs to reopen the
/// authored path.
pub struct PrivateStorageRoot {
    pub(crate) directory: File,
}

impl PrivateStorageRoot {
    /// Opens or safely creates an absolute private mutable-storage directory.
    ///
    /// Missing path components are created descriptor-relative with mode `0700`.
    /// Existing components are never followed through symlinks, and the final
    /// directory must be owned by the effective user with exact mode `0700`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized path, availability, metadata, or platform error.
    pub fn open_or_create(path: &Path) -> Result<Self, StorageError> {
        platform::open_or_create_private_root(path).map(|directory| Self { directory })
    }

    /// Reports whether an already-open directory is this exact retained root.
    ///
    /// This compares filesystem object identity without reopening the authored
    /// root path. It does not expose the root descriptor or any stored material.
    ///
    /// # Errors
    ///
    /// Returns a sanitized availability error when either identity cannot be
    /// inspected.
    #[cfg(unix)]
    pub fn refers_to_same_directory_as(&self, directory: &File) -> Result<bool, StorageError> {
        platform::files_are_same_directory(&self.directory, directory)
    }
}

impl fmt::Debug for PrivateStorageRoot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = &self.directory;
        formatter.write_str("PrivateStorageRoot(..)")
    }
}

fn read_bounded_file(
    mut file: File,
    maximum_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    let read_limit = maximum_bytes
        .checked_add(1)
        .ok_or(StorageError::ResourceLimit)?;
    let read_limit = usize::try_from(read_limit).map_err(|_| StorageError::ResourceLimit)?;
    let mut bytes = Zeroizing::new(vec![0_u8; read_limit]);
    let mut filled = 0_usize;
    while filled < read_limit {
        let read = file
            .read(&mut bytes[filled..])
            .map_err(|_| StorageError::PathUnavailable)?;
        if read == 0 {
            break;
        }
        filled = filled
            .checked_add(read)
            .ok_or(StorageError::ResourceLimit)?;
    }
    if u64::try_from(filled).map_err(|_| StorageError::ResourceLimit)? > maximum_bytes {
        return Err(StorageError::ResourceLimit);
    }
    bytes.truncate(filled);
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustix::fs::Mode;
    #[cfg(target_os = "linux")]
    use rustix::fs::{CWD, mkfifoat};

    use super::*;

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory {
        path: PathBuf,
    }

    #[derive(Default)]
    struct RecordingRootCreationHooks {
        barriers: Vec<platform::PrivateRootBarrierTarget>,
        fail_once: Option<platform::PrivateRootBarrierTarget>,
    }

    impl platform::PrivateRootCreationHooks for RecordingRootCreationHooks {
        fn barrier(
            &mut self,
            target: platform::PrivateRootBarrierTarget,
            _directory: &File,
        ) -> Result<(), StorageError> {
            self.barriers.push(target);
            if self.fail_once == Some(target) {
                self.fail_once = None;
                return Err(StorageError::PathUnavailable);
            }
            Ok(())
        }
    }

    impl TestDirectory {
        fn new() -> Self {
            let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .expect("canonical test temp directory")
                .join(format!(
                    "http-access-mitm-storage-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).expect("create test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("secure test directory");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_file(path: &Path, contents: &[u8], mode: u32) {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(mode);
        let mut file = options.open(path).expect("create test material");
        file.write_all(contents).expect("write test material");
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .expect("set test material mode");
    }

    fn write_pair(directory: &Path) -> (PathBuf, PathBuf) {
        let certificate = directory.join("identity.crt");
        let private_key = directory.join("identity.key");
        write_file(&certificate, b"original certificate", 0o644);
        write_file(&private_key, b"original private key", 0o600);
        (certificate, private_key)
    }

    fn read_handle(file: &File) -> Vec<u8> {
        let mut clone = file.try_clone().expect("clone retained handle");
        let mut contents = Vec::new();
        clone
            .read_to_end(&mut contents)
            .expect("read retained handle");
        contents
    }

    #[test]
    fn trusted_storage_rejects_parent_and_final_symlinks() {
        let test = TestDirectory::new();
        let material = test.path().join("material");
        fs::create_dir(&material).expect("create material directory");
        let (certificate, private_key) = write_pair(&material);

        let parent_link = test.path().join("parent-link");
        symlink(&material, &parent_link).expect("create parent symlink");
        assert!(matches!(
            TrustedIdentityFiles::open(
                &parent_link.join("identity.crt"),
                &parent_link.join("identity.key")
            ),
            Err(StorageError::PathUnavailable)
        ));

        let certificate_link = test.path().join("certificate-link");
        symlink(&certificate, &certificate_link).expect("create final symlink");
        assert!(matches!(
            TrustedIdentityFiles::open(&certificate_link, &private_key),
            Err(StorageError::PathUnavailable)
        ));
    }

    #[test]
    fn trusted_storage_rejects_hard_links_and_non_regular_files() {
        let test = TestDirectory::new();
        let (certificate, private_key) = write_pair(test.path());
        fs::hard_link(&certificate, test.path().join("certificate-copy"))
            .expect("create certificate hard link");
        assert!(matches!(
            TrustedIdentityFiles::open(&certificate, &private_key),
            Err(StorageError::UntrustedFile)
        ));

        let directory = test.path().join("identity.directory");
        fs::create_dir(&directory).expect("create non-regular material path");
        assert!(matches!(
            TrustedIdentityFiles::open(&directory, &private_key),
            Err(StorageError::UntrustedFile)
        ));

        #[cfg(target_os = "linux")]
        {
            let fifo = test.path().join("identity.fifo");
            mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).expect("create FIFO");
            assert!(matches!(
                TrustedIdentityFiles::open(&fifo, &private_key),
                Err(StorageError::UntrustedFile)
            ));
        }
    }

    #[test]
    fn trusted_storage_rejects_foreign_owner_and_insecure_modes() {
        assert!(!platform::regular_metadata_is_trusted(
            true,
            false,
            Mode::RUSR | Mode::WUSR,
            true,
            platform::FilePolicy::Private
        ));

        let test = TestDirectory::new();
        let (certificate, private_key) = write_pair(test.path());
        fs::set_permissions(&certificate, fs::Permissions::from_mode(0o666))
            .expect("make certificate writable");
        assert!(matches!(
            TrustedIdentityFiles::open(&certificate, &private_key),
            Err(StorageError::UntrustedFile)
        ));

        fs::set_permissions(&certificate, fs::Permissions::from_mode(0o644))
            .expect("restore certificate mode");
    }

    #[test]
    fn strict_files_mitm_rejects_group_readable_private_key() {
        let test = TestDirectory::new();
        let (certificate, private_key) = write_pair(test.path());
        fs::set_permissions(&private_key, fs::Permissions::from_mode(0o640))
            .expect("make key group-readable");
        assert!(matches!(
            TrustedIdentityFiles::open(&certificate, &private_key),
            Err(StorageError::UntrustedFile)
        ));
    }

    #[test]
    fn opened_handles_survive_path_swap_without_substitution() {
        let test = TestDirectory::new();
        let (certificate, private_key) = write_pair(test.path());
        let opened = TrustedIdentityFiles::open(&certificate, &private_key)
            .expect("open trusted identity files");

        fs::rename(&certificate, test.path().join("old.crt")).expect("move certificate");
        fs::rename(&private_key, test.path().join("old.key")).expect("move private key");
        write_file(&certificate, b"replacement certificate", 0o644);
        write_file(&private_key, b"replacement private key", 0o600);

        assert_eq!(read_handle(&opened.certificate), b"original certificate");
        assert_eq!(read_handle(&opened.private_key), b"original private key");
    }

    #[test]
    fn file_backed_pair_uses_opened_handles_across_different_parents() {
        let test = TestDirectory::new();
        let certificates = test.path().join("certificates");
        let keys = test.path().join("keys");
        fs::create_dir(&certificates).expect("create certificate directory");
        fs::create_dir(&keys).expect("create key directory");
        let certificate = certificates.join("server.crt");
        let private_key = keys.join("server.key");
        write_file(&certificate, b"static certificate", 0o644);
        write_file(&private_key, b"static private key", 0o600);

        let opened = TrustedIdentityFiles::open(&certificate, &private_key)
            .expect("open static identity through shared policy");
        assert_eq!(read_handle(&opened.certificate), b"static certificate");
        assert_eq!(read_handle(&opened.private_key), b"static private key");
    }

    #[test]
    fn static_identity_uses_hardened_opened_handle_policy() {
        let test = TestDirectory::new();
        let (certificate, private_key) = write_pair(test.path());
        let opened = TrustedIdentityFiles::open(&certificate, &private_key)
            .expect("open static identity through common capability");
        assert_eq!(
            format!("{opened:?}"),
            "TrustedIdentityFiles(..)",
            "debug output must not expose either material locator"
        );
    }

    #[test]
    fn external_pem_and_key_profile_limits_fail_before_parse() {
        let test = TestDirectory::new();
        let certificate = test.path().join("large.crt");
        let private_key = test.path().join("identity.key");
        let certificate_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&certificate)
            .expect("create sparse certificate");
        certificate_file
            .set_len(MAX_CERTIFICATE_CONTAINER_BYTES + 1)
            .expect("size sparse certificate");
        write_file(&private_key, b"private key", 0o600);
        assert!(matches!(
            TrustedIdentityFiles::open(&certificate, &private_key),
            Err(StorageError::ResourceLimit)
        ));

        certificate_file
            .set_len(1)
            .expect("restore certificate below its bound");
        let private_key_file = OpenOptions::new()
            .write(true)
            .open(&private_key)
            .expect("open private key for sizing");
        private_key_file
            .set_len(MAX_PRIVATE_KEY_CONTAINER_BYTES + 1)
            .expect("size sparse private key");
        assert!(matches!(
            TrustedIdentityFiles::open(&certificate, &private_key),
            Err(StorageError::ResourceLimit)
        ));

        private_key_file
            .set_len(1)
            .expect("restore private key below its bound");
        let opened = TrustedIdentityFiles::open(&certificate, &private_key)
            .expect("open bounded material before growth");
        private_key_file
            .set_len(MAX_PRIVATE_KEY_CONTAINER_BYTES + 1)
            .expect("grow the retained private-key object after open");
        assert_eq!(
            opened.read_bounded().unwrap_err(),
            StorageError::ResourceLimit
        );
    }

    #[test]
    fn private_storage_root_creates_and_validates_private_components() {
        let test = TestDirectory::new();
        let root_path = test.path().join("one").join("two");
        let root = PrivateStorageRoot::open_or_create(&root_path).expect("create private root");
        assert_eq!(
            root.directory
                .metadata()
                .expect("root metadata")
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(test.path().join("one"))
                .expect("parent metadata")
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        let reopened_root = File::open(&root_path).expect("reopen private root");
        let different_directory = File::open(test.path()).expect("open different directory");
        assert!(
            root.refers_to_same_directory_as(&reopened_root)
                .expect("compare matching directory identity")
        );
        assert!(
            !root
                .refers_to_same_directory_as(&different_directory)
                .expect("compare different directory identity")
        );

        fs::set_permissions(&root_path, fs::Permissions::from_mode(0o750))
            .expect("make root insecure");
        assert!(matches!(
            PrivateStorageRoot::open_or_create(&root_path),
            Err(StorageError::UntrustedDirectory)
        ));

        let barrier_root = test.path().join("barrier-one").join("barrier-two");
        let mut hooks = RecordingRootCreationHooks::default();
        platform::open_or_create_private_root_with_hooks(&barrier_root, &mut hooks)
            .expect("create nested root through injected barriers");
        assert!(hooks.barriers.ends_with(&[
            platform::PrivateRootBarrierTarget::Directory { created: true },
            platform::PrivateRootBarrierTarget::ParentDirectory {
                child_created: true,
            },
            platform::PrivateRootBarrierTarget::Directory { created: true },
            platform::PrivateRootBarrierTarget::ParentDirectory {
                child_created: true,
            },
        ]));

        for (name, fail_once) in [
            (
                "rejected-child-barrier",
                platform::PrivateRootBarrierTarget::Directory { created: true },
            ),
            (
                "rejected-parent-barrier",
                platform::PrivateRootBarrierTarget::ParentDirectory {
                    child_created: true,
                },
            ),
        ] {
            let rejected_root = test.path().join(name);
            let mut failing_hooks = RecordingRootCreationHooks {
                fail_once: Some(fail_once),
                ..RecordingRootCreationHooks::default()
            };
            assert_eq!(
                platform::open_or_create_private_root_with_hooks(
                    &rejected_root,
                    &mut failing_hooks
                )
                .unwrap_err(),
                StorageError::PathUnavailable
            );
            platform::open_or_create_private_root_with_hooks(&rejected_root, &mut failing_hooks)
                .expect("retry completes prior directory durability obligation");
            assert!(failing_hooks.barriers.ends_with(&[
                platform::PrivateRootBarrierTarget::Directory { created: false },
                platform::PrivateRootBarrierTarget::ParentDirectory {
                    child_created: false,
                },
            ]));
        }
    }

    #[test]
    fn private_storage_root_rejects_symlinks_and_parent_traversal() {
        let test = TestDirectory::new();
        let real = test.path().join("real");
        fs::create_dir(&real).expect("create real directory");
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700))
            .expect("secure real directory");
        let link = test.path().join("link");
        symlink(&real, &link).expect("create directory symlink");

        assert!(matches!(
            PrivateStorageRoot::open_or_create(&link),
            Err(StorageError::PathUnavailable)
        ));
        assert_eq!(
            PrivateStorageRoot::open_or_create(Path::new("relative/root")).unwrap_err(),
            StorageError::InvalidPath
        );
        assert_eq!(
            PrivateStorageRoot::open_or_create(&test.path().join("child/../escape")).unwrap_err(),
            StorageError::InvalidPath
        );
    }
}
