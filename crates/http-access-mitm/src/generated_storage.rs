//! Manifest-committed storage for a generated standalone certificate authority.

use std::fmt;
use std::sync::Arc;

use thiserror::Error;

use crate::contracts::{CaIdentity, CaSignerHandle, MitmError};
#[cfg(unix)]
use crate::leaf_storage::{LeafStorageActivation, validate_only};
use crate::manager::{MitmIdentityManager, MitmLimits};
#[cfg(unix)]
use crate::manager::{MitmWallClock, SystemMitmWallClock};
use crate::standalone::StandaloneCaSigner;
use crate::storage::{PrivateStorageRoot, StorageError};

/// A sanitized generated-CA storage failure.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum GeneratedStorageError {
    /// Construction of the private storage-root capability failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The storage transaction lock could not be acquired within its fixed deadline.
    #[error("generated storage lock timed out")]
    LockTimeout,
    /// Persistent state violated the exact namespace, manifest, or metadata contract.
    #[error("generated storage state is invalid")]
    InvalidState,
    /// Persistent state exceeded a fixed work or byte bound.
    #[error("generated storage state violates a resource bound")]
    ResourceLimit,
    /// A required descriptor-relative storage operation failed.
    #[error("generated storage is unavailable")]
    Unavailable,
    /// A required persistence barrier failed.
    #[error("generated storage durability barrier failed")]
    Durability,
    /// Generated or recovered CA material failed cryptographic validation.
    #[error(transparent)]
    Certificate(#[from] MitmError),
}

/// A generated CA loaded from or atomically published into private storage.
///
/// The retained root descriptor and concrete signer are opaque. Callers can
/// obtain only the checked CA identity, a neutral signer handle, and a bounded
/// clone of the public CA chain.
pub struct GeneratedCertificateAuthority {
    root: PrivateStorageRoot,
    signer: Arc<StandaloneCaSigner>,
}

impl GeneratedCertificateAuthority {
    /// Loads the committed generated CA, or publishes one when none exists.
    ///
    /// `now_unix_seconds` is used only when a new CA must be generated.
    /// Concurrent callers using the same root converge on the generation
    /// committed by `ca.current`.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error when locking, bounded recovery, validation,
    /// generation, or durable manifest-last publication fails.
    pub fn open_or_generate(
        root: PrivateStorageRoot,
        now_unix_seconds: i64,
    ) -> Result<Self, GeneratedStorageError> {
        #[cfg(unix)]
        let signer = unix::open_or_generate(&root, now_unix_seconds)?;
        #[cfg(not(unix))]
        let signer = {
            let _ = now_unix_seconds;
            return Err(StorageError::UnsupportedPlatform.into());
        };
        Ok(Self { root, signer })
    }

    /// Returns the exact checked issuing-CA-to-root identity.
    #[must_use]
    pub fn ca_identity(&self) -> &CaIdentity {
        self.signer.ca_identity()
    }

    /// Returns a neutral signer handle without exposing CA private-key material.
    #[must_use]
    pub fn signer_handle(&self) -> CaSignerHandle {
        self.signer.handle()
    }

    /// Returns a bounded clone of the public issuing-CA-to-root DER chain.
    #[must_use]
    pub fn public_ca_chain_der(&self) -> Vec<Vec<u8>> {
        self.ca_identity().certificate_chain_der().to_vec()
    }

    /// Creates a standalone in-memory leaf manager after validating any
    /// committed leaf state in this generated authority's private root.
    ///
    /// Newly issued leaf identities are not persisted by this manager.
    ///
    /// # Errors
    ///
    /// Returns a sanitized platform, storage, or recovery error.
    pub fn into_identity_manager(
        self,
        limits: MitmLimits,
    ) -> Result<MitmIdentityManager, MitmError> {
        #[cfg(unix)]
        {
            validate_only(&self.root, self.ca_identity(), limits.cached_identities())?;
            Ok(MitmIdentityManager::new_managed(
                self.ca_identity().clone(),
                self.signer_handle(),
                limits,
            ))
        }
        #[cfg(not(unix))]
        {
            let _ = (self, limits);
            Err(MitmError::StorageFailed)
        }
    }

    /// Creates a standalone manager that durably persists newly issued leaf
    /// identities in this generated authority's private root.
    ///
    /// # Errors
    ///
    /// Returns a sanitized platform, storage, recovery, worker, or clock error.
    pub fn into_persisting_identity_manager(
        self,
        limits: MitmLimits,
    ) -> Result<MitmIdentityManager, MitmError> {
        #[cfg(unix)]
        {
            let clock = Arc::new(SystemMitmWallClock);
            let initial_time = clock.unix_seconds()?;
            let ca_identity = Arc::new(self.ca_identity().clone());
            let activation = LeafStorageActivation::activate(
                &self.root,
                Arc::clone(&ca_identity),
                limits.cached_identities(),
            )?;
            Ok(MitmIdentityManager::new_with_storage(
                (*ca_identity).clone(),
                self.signer_handle(),
                limits,
                clock,
                initial_time,
                activation,
            ))
        }
        #[cfg(not(unix))]
        {
            let _ = (self, limits);
            Err(MitmError::StorageFailed)
        }
    }
}

impl fmt::Debug for GeneratedCertificateAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = &self.root;
        formatter
            .debug_struct("GeneratedCertificateAuthority")
            .field("root", &"[OPAQUE]")
            .field("signer", &"[REDACTED]")
            .finish()
    }
}

#[cfg(unix)]
mod unix {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{GeneratedStorageError, PrivateStorageRoot, StandaloneCaSigner};
    use crate::contracts::MAX_CERTIFICATE_DER_BYTES;
    use crate::standalone::{GeneratedCaMaterial, generate_ca};
    use crate::storage::MAX_PRIVATE_KEY_CONTAINER_BYTES;
    use crate::storage::transaction::{
        GenerationDirectory, GenerationId, GenerationKind, LOCK_RETRY, LOCK_TIMEOUT, ManifestKind,
        StorageTransaction, TransactionError, TransactionRoot,
    };

    const CERTIFICATE_FILE: &str = "certificate.der";
    const PRIVATE_KEY_FILE: &str = "private-key.der";
    const CA_COMPONENTS: &[&str] = &[CERTIFICATE_FILE, PRIVATE_KEY_FILE];
    const CA_MANIFEST_HEADER: &[u8] = b"http-access-mitm-ca-v1\ngeneration ";

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum CrashPoint {
        GenerationDirectory,
        CertificateFile,
        PrivateKeyFile,
        GenerationDirectoryBarrier,
        TemporaryManifest,
        ManifestRename,
        RootBarrier,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum BarrierTarget {
        CertificateFile,
        PrivateKeyFile,
        GenerationDirectory,
        TemporaryManifest,
        RootDirectory,
    }

    trait Hooks {
        fn after(&mut self, _point: CrashPoint) -> Result<(), GeneratedStorageError> {
            Ok(())
        }

        fn barrier(&mut self, _target: BarrierTarget) {}
    }

    struct ProductionHooks;
    impl Hooks for ProductionHooks {}

    impl From<TransactionError> for GeneratedStorageError {
        fn from(error: TransactionError) -> Self {
            match error {
                TransactionError::LockTimeout => Self::LockTimeout,
                TransactionError::InvalidState => Self::InvalidState,
                TransactionError::ResourceLimit => Self::ResourceLimit,
                TransactionError::Unavailable => Self::Unavailable,
                TransactionError::Durability => Self::Durability,
            }
        }
    }

    pub(super) fn open_or_generate(
        root: &PrivateStorageRoot,
        now_unix_seconds: i64,
    ) -> Result<Arc<StandaloneCaSigner>, GeneratedStorageError> {
        open_or_generate_with(
            root,
            now_unix_seconds,
            LOCK_TIMEOUT,
            LOCK_RETRY,
            &mut ProductionHooks,
        )
    }

    fn open_or_generate_with(
        root: &PrivateStorageRoot,
        now_unix_seconds: i64,
        lock_timeout: Duration,
        lock_retry: Duration,
        hooks: &mut impl Hooks,
    ) -> Result<Arc<StandaloneCaSigner>, GeneratedStorageError> {
        let transaction_root = TransactionRoot::from_private(root)?;
        #[cfg(test)]
        let transaction = transaction_root.begin_with_timing(lock_timeout, lock_retry)?;
        #[cfg(not(test))]
        let transaction = {
            let _ = (lock_timeout, lock_retry);
            transaction_root.begin()?
        };

        if transaction.inventory().ca_manifest {
            let generation = parse_manifest(&transaction.read_manifest(ManifestKind::Ca)?)?;
            if !transaction.inventory().ca_generations.contains(&generation) {
                return Err(GeneratedStorageError::InvalidState);
            }
            let signer = load_generation(&transaction, &generation)?;
            cleanup_recovery_artifacts(&transaction, Some(&generation), hooks)?;
            return Ok(signer);
        }

        cleanup_recovery_artifacts(&transaction, None, hooks)?;
        publish_generation(&transaction, now_unix_seconds, hooks)
    }

    fn parse_manifest(bytes: &[u8]) -> Result<GenerationId, GeneratedStorageError> {
        let generation = bytes
            .strip_prefix(CA_MANIFEST_HEADER)
            .and_then(|rest| rest.strip_suffix(b"\n"))
            .ok_or(GeneratedStorageError::InvalidState)?;
        let generation =
            std::str::from_utf8(generation).map_err(|_| GeneratedStorageError::InvalidState)?;
        GenerationId::parse(generation).map_err(Into::into)
    }

    fn load_generation(
        transaction: &StorageTransaction,
        generation: &GenerationId,
    ) -> Result<Arc<StandaloneCaSigner>, GeneratedStorageError> {
        let directory = transaction.open_generation(GenerationKind::Ca, generation)?;
        directory.validate_components(CA_COMPONENTS)?;
        let certificate = directory.read_public(
            CERTIFICATE_FILE,
            u64::try_from(MAX_CERTIFICATE_DER_BYTES)
                .map_err(|_| GeneratedStorageError::ResourceLimit)?,
        )?;
        let private_key =
            directory.read_secret(PRIVATE_KEY_FILE, MAX_PRIVATE_KEY_CONTAINER_BYTES)?;
        StandaloneCaSigner::from_der(vec![certificate], &private_key)
            .map(Arc::new)
            .map_err(GeneratedStorageError::Certificate)
    }

    fn cleanup_recovery_artifacts(
        transaction: &StorageTransaction,
        committed: Option<&GenerationId>,
        hooks: &mut impl Hooks,
    ) -> Result<(), GeneratedStorageError> {
        let generations = transaction
            .inventory()
            .ca_generations
            .iter()
            .filter(|generation| committed != Some(*generation))
            .cloned()
            .collect::<Vec<_>>();
        let mut temporaries = transaction.inventory().ca_temps.clone();
        temporaries.extend(transaction.inventory().leaf_temps.iter().cloned());
        if transaction.remove_artifacts(GenerationKind::Ca, &generations, &temporaries)? {
            hooks.barrier(BarrierTarget::RootDirectory);
        }
        Ok(())
    }

    fn publish_generation(
        transaction: &StorageTransaction,
        now_unix_seconds: i64,
        hooks: &mut impl Hooks,
    ) -> Result<Arc<StandaloneCaSigner>, GeneratedStorageError> {
        let material = generate_ca(now_unix_seconds)?;
        validate_generated_material(&material)?;
        let signer = Arc::new(StandaloneCaSigner::from_der(
            material.certificate_chain_der.clone(),
            &material.private_key_pkcs8_der,
        )?);
        let generation = transaction.create_generation(GenerationKind::Ca)?;
        hooks.after(CrashPoint::GenerationDirectory)?;
        write_ca_components(&generation, &material, hooks)?;

        let manifest = format!("http-access-mitm-ca-v1\ngeneration {}\n", generation.id());
        let temporary = transaction.create_manifest_temp(ManifestKind::Ca, manifest.as_bytes())?;
        hooks.barrier(BarrierTarget::TemporaryManifest);
        hooks.after(CrashPoint::TemporaryManifest)?;
        transaction.rename_manifest(&temporary)?;
        hooks.after(CrashPoint::ManifestRename)?;
        transaction.sync_root()?;
        hooks.barrier(BarrierTarget::RootDirectory);
        hooks.after(CrashPoint::RootBarrier)?;
        Ok(signer)
    }

    fn write_ca_components(
        generation: &GenerationDirectory,
        material: &GeneratedCaMaterial,
        hooks: &mut impl Hooks,
    ) -> Result<(), GeneratedStorageError> {
        generation.create_component(
            CERTIFICATE_FILE,
            &material.certificate_chain_der[0],
            u64::try_from(MAX_CERTIFICATE_DER_BYTES)
                .map_err(|_| GeneratedStorageError::ResourceLimit)?,
        )?;
        hooks.barrier(BarrierTarget::CertificateFile);
        hooks.after(CrashPoint::CertificateFile)?;
        generation.create_component(
            PRIVATE_KEY_FILE,
            &material.private_key_pkcs8_der,
            MAX_PRIVATE_KEY_CONTAINER_BYTES,
        )?;
        hooks.barrier(BarrierTarget::PrivateKeyFile);
        hooks.after(CrashPoint::PrivateKeyFile)?;
        generation.sync()?;
        hooks.barrier(BarrierTarget::GenerationDirectory);
        hooks.after(CrashPoint::GenerationDirectoryBarrier)?;
        Ok(())
    }

    fn validate_generated_material(
        material: &GeneratedCaMaterial,
    ) -> Result<(), GeneratedStorageError> {
        let [certificate] = material.certificate_chain_der.as_slice() else {
            return Err(GeneratedStorageError::InvalidState);
        };
        if certificate.is_empty() || certificate.len() > MAX_CERTIFICATE_DER_BYTES {
            return Err(GeneratedStorageError::ResourceLimit);
        }
        if material.private_key_pkcs8_der.is_empty()
            || material.private_key_pkcs8_der.len()
                > usize::try_from(MAX_PRIVATE_KEY_CONTAINER_BYTES)
                    .map_err(|_| GeneratedStorageError::ResourceLimit)?
        {
            return Err(GeneratedStorageError::ResourceLimit);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use std::fs::{self, OpenOptions};
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        use std::path::{Path, PathBuf};
        use std::process::Command;
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::Instant;

        use super::*;
        use crate::GeneratedCertificateAuthority;
        use crate::MitmError;
        use crate::storage::transaction::{
            ROOT_ENTRY_LIMIT, TransactionError, checked_root_entry_count,
        };

        const NOW: i64 = 1_735_689_600;
        const CHILD_ROOT: &str = "HTTP_ACCESS_MITM_CA_CHILD_ROOT";
        const CHILD_RESULT: &str = "HTTP_ACCESS_MITM_CA_CHILD_RESULT";
        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

        struct TestDirectory {
            path: PathBuf,
            storage: PathBuf,
        }

        impl TestDirectory {
            fn new() -> Self {
                let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .canonicalize()
                    .expect("canonical test temp directory")
                    .join(format!(
                        "http-access-mitm-generated-storage-{}-{sequence}",
                        std::process::id()
                    ));
                fs::create_dir(&path).expect("create test directory");
                set_mode(&path, 0o700);
                let storage = path.join("storage");
                fs::create_dir(&storage).expect("create storage directory");
                set_mode(&storage, 0o700);
                Self { path, storage }
            }

            fn root(&self) -> PrivateStorageRoot {
                PrivateStorageRoot::open_or_create(&self.storage).expect("open private root")
            }
        }

        impl Drop for TestDirectory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.path);
            }
        }

        #[derive(Default)]
        struct RecordingHooks {
            fail_at: Option<CrashPoint>,
            barriers: Vec<BarrierTarget>,
        }

        impl Hooks for RecordingHooks {
            fn after(&mut self, point: CrashPoint) -> Result<(), GeneratedStorageError> {
                if self.fail_at == Some(point) {
                    return Err(GeneratedStorageError::Unavailable);
                }
                Ok(())
            }

            fn barrier(&mut self, target: BarrierTarget) {
                self.barriers.push(target);
            }
        }

        fn set_mode(path: &Path, mode: u32) {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set fixture mode");
        }

        fn write_private(path: &Path, bytes: &[u8]) {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .expect("create private file");
            file.write_all(bytes).expect("write private file");
            set_mode(path, 0o600);
        }

        fn replace_private(path: &Path, bytes: &[u8]) {
            let mut file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
                .expect("replace private file");
            file.write_all(bytes).expect("replace private bytes");
            set_mode(path, 0o600);
        }

        fn create_private_directory(path: &Path) {
            fs::create_dir(path).expect("create private directory");
            set_mode(path, 0o700);
        }

        fn generated_error<T>(result: Result<T, GeneratedStorageError>) -> GeneratedStorageError {
            match result {
                Ok(_) => panic!("expected generated-storage failure"),
                Err(error) => error,
            }
        }

        fn manifest_bytes(generation: &str) -> Vec<u8> {
            format!(
                "http-access-mitm-ca-v1\ngeneration {}\n",
                generation.strip_prefix("ca-").expect("generation prefix")
            )
            .into_bytes()
        }

        fn ca_generation_count(path: &Path) -> usize {
            fs::read_dir(path)
                .expect("scan storage")
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with("ca-") && name.len() == 67)
                })
                .count()
        }

        #[test]
        fn lock_file_must_be_private_regular_and_single_link() {
            let insecure = TestDirectory::new();
            write_private(&insecure.storage.join("storage.lock"), b"");
            set_mode(&insecure.storage.join("storage.lock"), 0o640);
            assert_eq!(
                generated_error(open_or_generate(&insecure.root(), NOW)),
                GeneratedStorageError::InvalidState
            );

            let linked = TestDirectory::new();
            write_private(&linked.storage.join("storage.lock"), b"");
            fs::hard_link(
                linked.storage.join("storage.lock"),
                linked.path.join("storage-lock-link"),
            )
            .expect("hard-link lock");
            assert_eq!(
                generated_error(open_or_generate(&linked.root(), NOW)),
                GeneratedStorageError::InvalidState
            );

            let wrong_type = TestDirectory::new();
            create_private_directory(&wrong_type.storage.join("storage.lock"));
            assert!(open_or_generate(&wrong_type.root(), NOW).is_err());
        }

        #[test]
        fn generated_ca_concurrent_processes_publish_one_generation() {
            if let (Ok(root_path), Ok(result_path)) =
                (std::env::var(CHILD_ROOT), std::env::var(CHILD_RESULT))
            {
                let root = PrivateStorageRoot::open_or_create(Path::new(&root_path))
                    .expect("child opens root");
                let ca = GeneratedCertificateAuthority::open_or_generate(root, NOW)
                    .expect("child opens CA");
                fs::write(result_path, ca.ca_identity().id().as_bytes())
                    .expect("record child identity");
                return;
            }
            let fixture = TestDirectory::new();
            let first_result = fixture.path.join("first-result");
            let second_result = fixture.path.join("second-result");
            let executable = std::env::current_exe().expect("locate test executable");
            let test_name = "generated_storage::unix::tests::generated_ca_concurrent_processes_publish_one_generation";
            let mut first = Command::new(&executable)
                .args(["--exact", test_name, "--nocapture"])
                .env(CHILD_ROOT, &fixture.storage)
                .env(CHILD_RESULT, &first_result)
                .spawn()
                .expect("spawn first process");
            let mut second = Command::new(executable)
                .args(["--exact", test_name, "--nocapture"])
                .env(CHILD_ROOT, &fixture.storage)
                .env(CHILD_RESULT, &second_result)
                .spawn()
                .expect("spawn second process");
            assert!(first.wait().expect("wait first").success());
            assert!(second.wait().expect("wait second").success());
            assert_eq!(
                fs::read(first_result).expect("read first identity"),
                fs::read(second_result).expect("read second identity")
            );
            assert_eq!(ca_generation_count(&fixture.storage), 1);
        }

        #[test]
        fn manifest_last_ca_generation_recovers_each_crash_point() {
            for crash_point in [
                CrashPoint::GenerationDirectory,
                CrashPoint::CertificateFile,
                CrashPoint::PrivateKeyFile,
                CrashPoint::GenerationDirectoryBarrier,
                CrashPoint::TemporaryManifest,
                CrashPoint::ManifestRename,
                CrashPoint::RootBarrier,
            ] {
                let fixture = TestDirectory::new();
                let mut hooks = RecordingHooks {
                    fail_at: Some(crash_point),
                    barriers: Vec::new(),
                };
                assert_eq!(
                    generated_error(open_or_generate_with(
                        &fixture.root(),
                        NOW,
                        LOCK_TIMEOUT,
                        LOCK_RETRY,
                        &mut hooks,
                    )),
                    GeneratedStorageError::Unavailable
                );
                let recovered = open_or_generate(&fixture.root(), NOW)
                    .unwrap_or_else(|error| panic!("recover {crash_point:?}: {error}"));
                assert_eq!(recovered.ca_identity().certificate_chain_der().len(), 1);
                assert!(fixture.storage.join("ca.current").is_file());
                assert_eq!(ca_generation_count(&fixture.storage), 1);
                assert!(
                    fs::read_dir(&fixture.storage)
                        .expect("scan recovered root")
                        .filter_map(Result::ok)
                        .all(|entry| !entry.file_name().to_string_lossy().ends_with(".tmp"))
                );
            }
        }

        #[test]
        fn committed_generation_never_stitches_files() {
            let fixture = TestDirectory::new();
            let first = open_or_generate(&fixture.root(), NOW).expect("publish first CA");
            let certificate = first.ca_identity().certificate_chain_der()[0].clone();
            let second = generate_ca(NOW + 1).expect("generate second CA");
            let generation = format!("ca-{}", "a".repeat(64));
            let directory = fixture.storage.join(&generation);
            create_private_directory(&directory);
            write_private(&directory.join(CERTIFICATE_FILE), &certificate);
            write_private(
                &directory.join(PRIVATE_KEY_FILE),
                &second.private_key_pkcs8_der,
            );
            replace_private(
                &fixture.storage.join("ca.current"),
                &manifest_bytes(&generation),
            );
            assert_eq!(
                generated_error(open_or_generate(&fixture.root(), NOW)),
                GeneratedStorageError::Certificate(crate::MitmError::InvalidPrivateKey)
            );
        }

        #[test]
        fn strict_generated_mitm_rejects_partial_existing_ca_state() {
            let fixture = TestDirectory::new();
            let generation = format!("ca-{}", "c".repeat(64));
            let directory = fixture.storage.join(&generation);
            create_private_directory(&directory);
            write_private(&directory.join(CERTIFICATE_FILE), b"partial certificate");
            write_private(
                &fixture.storage.join("ca.current"),
                &manifest_bytes(&generation),
            );

            assert_eq!(
                generated_error(open_or_generate(&fixture.root(), NOW)),
                GeneratedStorageError::InvalidState
            );
        }

        #[test]
        fn strict_generated_mitm_rejects_a_ca_bundle_on_reuse() {
            let fixture = TestDirectory::new();
            open_or_generate(&fixture.root(), NOW).expect("publish generated CA");
            let generation = fs::read_to_string(fixture.storage.join("ca.current"))
                .expect("read generated manifest")
                .lines()
                .nth(1)
                .and_then(|line| line.strip_prefix("generation "))
                .expect("parse generated manifest")
                .to_owned();
            let certificate_path = fixture
                .storage
                .join(format!("ca-{generation}"))
                .join(CERTIFICATE_FILE);
            let second = generate_ca(NOW + 1).expect("generate bundled CA");
            OpenOptions::new()
                .append(true)
                .open(certificate_path)
                .expect("open committed certificate")
                .write_all(&second.certificate_chain_der[0])
                .expect("append second certificate DER");

            assert_eq!(
                generated_error(open_or_generate(&fixture.root(), NOW)),
                GeneratedStorageError::Certificate(MitmError::MalformedCertificate)
            );
        }

        #[test]
        fn generated_storage_exposes_public_ca_only_through_bounded_api() {
            let fixture = TestDirectory::new();
            let path = fixture.storage.display().to_string();
            let generated = GeneratedCertificateAuthority::open_or_generate(fixture.root(), NOW)
                .expect("open generated CA");
            let chain = generated.public_ca_chain_der();
            assert_eq!(chain.len(), 1);
            assert!(chain.iter().all(|certificate| {
                !certificate.is_empty() && certificate.len() <= MAX_CERTIFICATE_DER_BYTES
            }));
            let _signer = generated.signer_handle();
            let debug = format!("{generated:?}");
            assert!(debug.contains("[REDACTED]"));
            assert!(debug.contains("[OPAQUE]"));
            assert!(!debug.contains(&path));
        }

        #[test]
        fn manifest_and_recovery_work_bounds_fail_closed() {
            let id = "a".repeat(64);
            for invalid in [
                Vec::new(),
                format!("http-access-mitm-ca-v1 generation {id}\n").into_bytes(),
                format!("http-access-mitm-ca-v1\ngeneration {id}").into_bytes(),
                format!("http-access-mitm-ca-v1\ngeneration {}\n", "A".repeat(64)).into_bytes(),
                format!("http-access-mitm-ca-v1\ngeneration  {id}\n").into_bytes(),
                format!("http-access-mitm-ca-v1\ngeneration {id}\n\n").into_bytes(),
            ] {
                assert_eq!(
                    parse_manifest(&invalid).expect_err("reject manifest"),
                    GeneratedStorageError::InvalidState
                );
            }
            assert_eq!(
                checked_root_entry_count(ROOT_ENTRY_LIMIT - 1),
                Ok(ROOT_ENTRY_LIMIT)
            );
            assert_eq!(
                checked_root_entry_count(ROOT_ENTRY_LIMIT),
                Err(TransactionError::ResourceLimit)
            );

            let unknown = TestDirectory::new();
            write_private(&unknown.storage.join("unexpected"), b"");
            assert_eq!(
                generated_error(open_or_generate(&unknown.root(), NOW)),
                GeneratedStorageError::InvalidState
            );

            let oversized_manifest = TestDirectory::new();
            write_private(&oversized_manifest.storage.join("ca.current"), b"");
            OpenOptions::new()
                .write(true)
                .open(oversized_manifest.storage.join("ca.current"))
                .expect("open manifest")
                .set_len(crate::storage::transaction::MANIFEST_MAX_BYTES + 1)
                .expect("extend manifest");
            assert_eq!(
                generated_error(open_or_generate(&oversized_manifest.root(), NOW)),
                GeneratedStorageError::ResourceLimit
            );

            let oversized_der = TestDirectory::new();
            let generation = format!("ca-{}", "b".repeat(64));
            let directory = oversized_der.storage.join(&generation);
            create_private_directory(&directory);
            write_private(&directory.join(CERTIFICATE_FILE), b"");
            OpenOptions::new()
                .write(true)
                .open(directory.join(CERTIFICATE_FILE))
                .expect("open certificate")
                .set_len(u64::try_from(MAX_CERTIFICATE_DER_BYTES).expect("bound fits") + 1)
                .expect("extend certificate");
            write_private(&directory.join(PRIVATE_KEY_FILE), b"invalid");
            write_private(
                &oversized_der.storage.join("ca.current"),
                &manifest_bytes(&generation),
            );
            assert_eq!(
                generated_error(open_or_generate(&oversized_der.root(), NOW)),
                GeneratedStorageError::ResourceLimit
            );
        }

        #[test]
        fn storage_lock_timeout_is_exact_and_nonblocking() {
            assert_eq!(LOCK_RETRY, Duration::from_millis(10));
            assert_eq!(LOCK_TIMEOUT, Duration::from_secs(30));
            let fixture = TestDirectory::new();
            let first = TransactionRoot::from_private(&fixture.root())
                .expect("first root")
                .begin_with_timing(Duration::from_secs(1), LOCK_RETRY)
                .expect("first transaction");
            let timeout = Duration::from_millis(45);
            let started = Instant::now();
            let second = TransactionRoot::from_private(&fixture.root())
                .expect("second root")
                .begin_with_timing(timeout, LOCK_RETRY);
            assert!(matches!(second, Err(TransactionError::LockTimeout)));
            let elapsed = started.elapsed();
            assert!(elapsed >= timeout);
            assert!(elapsed < Duration::from_millis(250));
            drop(first);
        }

        #[test]
        fn durability_protocol_uses_required_platform_barriers() {
            let fixture = TestDirectory::new();
            let mut hooks = RecordingHooks::default();
            open_or_generate_with(&fixture.root(), NOW, LOCK_TIMEOUT, LOCK_RETRY, &mut hooks)
                .expect("publish CA");
            assert_eq!(
                hooks.barriers,
                vec![
                    BarrierTarget::CertificateFile,
                    BarrierTarget::PrivateKeyFile,
                    BarrierTarget::GenerationDirectory,
                    BarrierTarget::TemporaryManifest,
                    BarrierTarget::RootDirectory,
                ]
            );
        }
    }
}
