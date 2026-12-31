//! Durable manifest-committed storage for managed MITM leaf identities.

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::TrySendError;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};

use http_access_types::CanonicalHost;
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::sync::{Notify, oneshot};
use zeroize::Zeroizing;

use crate::contracts::{
    CaIdentity, CaIdentityId, MAX_CA_CHAIN_CERTIFICATES, MAX_CA_CHAIN_DER_BYTES,
    MAX_CERTIFICATE_DER_BYTES, MitmError,
};
use crate::manager::MitmServerIdentity;
use crate::storage::PrivateStorageRoot;
use crate::storage::transaction::{
    GenerationId, GenerationKind, MANIFEST_MAX_BYTES, ManifestKind, StorageTransaction,
    TransactionError, TransactionRoot,
};

const MANIFEST_HEADER: &str = "http-access-mitm-leaves-v1";
const HOST_KEY_DOMAIN: &[u8] = b"http-access-mitm-persisted-host-v1\0";
const PRIVATE_KEY_MAX_BYTES: u64 = 16 * 1024;
const HOST_MAX_BYTES: u64 = u16::MAX as u64 + 1;
const CHAIN_MAX_BYTES: u64 =
    MAX_CA_CHAIN_DER_BYTES as u64 + (MAX_CA_CHAIN_CERTIFICATES as u64 * 4) + 4;
const WRITER_QUEUE_CAPACITY: usize = 16;

/// A sanitized persisted-leaf storage failure.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub(crate) enum LeafStorageError {
    #[error(transparent)]
    Transaction(#[from] TransactionError),
    #[error("persisted leaf state is invalid")]
    InvalidState,
    #[error("persisted leaf state violates a resource bound")]
    ResourceLimit,
    #[error("persisted leaf certificate material is invalid")]
    Certificate,
    #[error("persisted leaf writer is shutting down")]
    ShuttingDown,
    #[error("persisted leaf writer failed")]
    WorkerFailed,
}

impl From<LeafStorageError> for MitmError {
    fn from(error: LeafStorageError) -> Self {
        match error {
            LeafStorageError::ShuttingDown => Self::ShuttingDown,
            LeafStorageError::Transaction(_)
            | LeafStorageError::InvalidState
            | LeafStorageError::ResourceLimit
            | LeafStorageError::Certificate
            | LeafStorageError::WorkerFailed => Self::StorageFailed,
        }
    }
}

/// Prevents a leaf manifest from becoming visible after shutdown begins.
pub(crate) struct PublicationGate {
    state: AtomicU8,
}

impl PublicationGate {
    const OPEN: u8 = 0;
    const CLAIMED: u8 = 1;
    const CANCELLED: u8 = 2;

    pub(crate) fn new() -> Self {
        Self {
            state: AtomicU8::new(Self::OPEN),
        }
    }

    fn claim(&self) -> Result<PublicationClaim, LeafStorageError> {
        self.state
            .compare_exchange(
                Self::OPEN,
                Self::CLAIMED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| PublicationClaim(()))
            .map_err(|_| LeafStorageError::ShuttingDown)
    }

    pub(crate) fn cancel(&self) {
        let _ = self.state.compare_exchange(
            Self::OPEN,
            Self::CANCELLED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

impl fmt::Debug for PublicationGate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublicationGate")
            .field("state", &self.state.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct PublicationClaim(());

/// Recovered identities and the writer that owns all later leaf publication.
pub(crate) struct LeafStorageActivation {
    pub(crate) identities: Vec<Arc<MitmServerIdentity>>,
    pub(crate) writer: LeafStorageWriter,
}

/// A bounded handle to the dedicated persisted-leaf writer thread.
#[derive(Clone)]
pub(crate) struct LeafStorageWriter {
    inner: Arc<WriterHandle>,
}

struct WriterHandle {
    sender: Mutex<Option<mpsc::SyncSender<PublishCommand>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    accepting: Arc<AtomicBool>,
    joined: AtomicBool,
    worker_failed: AtomicBool,
    joined_notify: Notify,
}

struct PublishCommand {
    identity: Arc<MitmServerIdentity>,
    gate: Arc<PublicationGate>,
    reply: oneshot::Sender<Result<Arc<MitmServerIdentity>, LeafStorageError>>,
}

struct WriterState {
    root: TransactionRoot,
    ca_identity: Arc<CaIdentity>,
    capacity: usize,
    accepting: Arc<AtomicBool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrashPoint {
    GenerationDirectory,
    HostFile,
    LeafFile,
    PrivateKeyFile,
    ChainFile,
    GenerationBarrier,
    TemporaryManifest,
    ManifestRename,
    RootBarrier,
}

trait Hooks {
    fn after(&mut self, _point: CrashPoint) -> Result<(), LeafStorageError> {
        Ok(())
    }
}

struct ProductionHooks;

impl Hooks for ProductionHooks {}

impl LeafStorageActivation {
    /// Fully validates recovery state before starting the publication worker.
    pub(crate) fn activate(
        root: &PrivateStorageRoot,
        ca_identity: Arc<CaIdentity>,
        capacity: usize,
    ) -> Result<Self, LeafStorageError> {
        if capacity == 0 {
            return Err(LeafStorageError::ResourceLimit);
        }
        let root = TransactionRoot::from_private(root)?;
        let identities = recover(&root, &ca_identity, capacity)?;
        let (sender, receiver) = mpsc::sync_channel(WRITER_QUEUE_CAPACITY);
        let accepting = Arc::new(AtomicBool::new(true));
        let state = WriterState {
            root,
            ca_identity,
            capacity,
            accepting: Arc::clone(&accepting),
        };
        let worker = thread::Builder::new()
            .name("http-access-mitm-leaf-storage".to_owned())
            .spawn(move || writer_main(&state, &receiver))
            .map_err(|_| LeafStorageError::WorkerFailed)?;
        Ok(Self {
            identities,
            writer: LeafStorageWriter {
                inner: Arc::new(WriterHandle {
                    sender: Mutex::new(Some(sender)),
                    worker: Mutex::new(Some(worker)),
                    accepting,
                    joined: AtomicBool::new(false),
                    worker_failed: AtomicBool::new(false),
                    joined_notify: Notify::new(),
                }),
            },
        })
    }
}

/// Fully validates and recovers leaf state without enabling persistence.
pub(crate) fn validate_only(
    root: &PrivateStorageRoot,
    ca_identity: &CaIdentity,
    capacity: usize,
) -> Result<(), LeafStorageError> {
    if capacity == 0 {
        return Err(LeafStorageError::ResourceLimit);
    }
    let root = TransactionRoot::from_private(root)?;
    drop(recover(&root, ca_identity, capacity)?);
    Ok(())
}

impl LeafStorageWriter {
    /// Publishes one newly issued identity and returns it only after durable commit.
    pub(crate) async fn publish(
        &self,
        identity: Arc<MitmServerIdentity>,
        gate: Arc<PublicationGate>,
    ) -> Result<Arc<MitmServerIdentity>, LeafStorageError> {
        if !self.inner.accepting.load(Ordering::Acquire) {
            return Err(LeafStorageError::ShuttingDown);
        }
        let sender = self
            .inner
            .sender
            .lock()
            .expect("leaf writer lock poisoned")
            .clone()
            .ok_or(LeafStorageError::ShuttingDown)?;
        let (reply, response) = oneshot::channel();
        match sender.try_send(PublishCommand {
            identity,
            gate,
            reply,
        }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => return Err(LeafStorageError::ResourceLimit),
            Err(TrySendError::Disconnected(_)) => return Err(LeafStorageError::ShuttingDown),
        }
        response.await.map_err(|_| LeafStorageError::WorkerFailed)?
    }

    pub(crate) fn begin_shutdown(&self) {
        self.inner.accepting.store(false, Ordering::Release);
        self.inner
            .sender
            .lock()
            .expect("leaf writer lock poisoned")
            .take();
    }

    /// Stops publication and joins the dedicated OS thread.
    pub(crate) async fn shutdown_and_join(&self) -> Result<(), LeafStorageError> {
        self.begin_shutdown();
        loop {
            if self.inner.joined.load(Ordering::Acquire) {
                return if self.inner.worker_failed.load(Ordering::Acquire) {
                    Err(LeafStorageError::WorkerFailed)
                } else {
                    Ok(())
                };
            }
            let finished = self
                .inner
                .worker
                .lock()
                .expect("leaf writer lock poisoned")
                .as_ref()
                .is_none_or(JoinHandle::is_finished);
            if finished {
                let worker = self
                    .inner
                    .worker
                    .lock()
                    .expect("leaf writer lock poisoned")
                    .take();
                if let Some(worker) = worker {
                    let failed = worker.join().is_err();
                    self.inner.worker_failed.store(failed, Ordering::Release);
                    self.inner.joined.store(true, Ordering::Release);
                    self.inner.joined_notify.notify_waiters();
                    return if failed {
                        Err(LeafStorageError::WorkerFailed)
                    } else {
                        Ok(())
                    };
                }
            }
            let notified = self.inner.joined_notify.notified();
            tokio::select! {
                () = notified => {}
                () = tokio::task::yield_now() => {}
            }
        }
    }
}

impl fmt::Debug for LeafStorageWriter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LeafStorageWriter(..)")
    }
}

fn writer_main(state: &WriterState, receiver: &mpsc::Receiver<PublishCommand>) {
    while let Ok(command) = receiver.recv() {
        let result = publish_one_with(state, command.identity, &command.gate, &mut ProductionHooks);
        let _ = command.reply.send(result);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ManifestEntry {
    host_key: [u8; 32],
    generation: GenerationId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LeafManifest {
    ca_identity_id: [u8; 32],
    entries: Vec<ManifestEntry>,
}

fn host_key(
    ca_identity_id: CaIdentityId,
    host: &CanonicalHost,
) -> Result<[u8; 32], LeafStorageError> {
    let host_bytes = host.as_str().as_bytes();
    let host_len = u16::try_from(host_bytes.len()).map_err(|_| LeafStorageError::ResourceLimit)?;
    let mut hash = Sha256::new();
    hash.update(HOST_KEY_DOMAIN);
    hash.update(ca_identity_id.as_bytes());
    hash.update(host_len.to_be_bytes());
    hash.update(host_bytes);
    Ok(hash.finalize().into())
}

fn encode_chain(chain: &[Vec<u8>]) -> Result<Vec<u8>, LeafStorageError> {
    validate_chain_bounds(chain)?;
    let count = u32::try_from(chain.len()).map_err(|_| LeafStorageError::ResourceLimit)?;
    let mut encoded = Vec::with_capacity(
        chain
            .iter()
            .try_fold(4_usize, |size, certificate| {
                size.checked_add(4)?.checked_add(certificate.len())
            })
            .ok_or(LeafStorageError::ResourceLimit)?,
    );
    encoded.extend_from_slice(&count.to_be_bytes());
    for certificate in chain {
        let length =
            u32::try_from(certificate.len()).map_err(|_| LeafStorageError::ResourceLimit)?;
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(certificate);
    }
    Ok(encoded)
}

fn decode_chain(mut encoded: &[u8]) -> Result<Vec<Vec<u8>>, LeafStorageError> {
    if encoded.len() > usize::try_from(CHAIN_MAX_BYTES).unwrap_or(usize::MAX) {
        return Err(LeafStorageError::ResourceLimit);
    }
    let count = take_u32(&mut encoded)? as usize;
    if count == 0 || count > MAX_CA_CHAIN_CERTIFICATES {
        return Err(LeafStorageError::ResourceLimit);
    }
    let mut chain = Vec::with_capacity(count);
    for _ in 0..count {
        let length = take_u32(&mut encoded)? as usize;
        if length == 0 || length > MAX_CERTIFICATE_DER_BYTES || encoded.len() < length {
            return Err(LeafStorageError::ResourceLimit);
        }
        let (certificate, remaining) = encoded.split_at(length);
        chain.push(certificate.to_vec());
        encoded = remaining;
    }
    if !encoded.is_empty() {
        return Err(LeafStorageError::InvalidState);
    }
    validate_chain_bounds(&chain)?;
    Ok(chain)
}

fn take_u32(input: &mut &[u8]) -> Result<u32, LeafStorageError> {
    let bytes: [u8; 4] = input
        .get(..4)
        .ok_or(LeafStorageError::InvalidState)?
        .try_into()
        .map_err(|_| LeafStorageError::InvalidState)?;
    *input = &input[4..];
    Ok(u32::from_be_bytes(bytes))
}

fn validate_chain_bounds(chain: &[Vec<u8>]) -> Result<(), LeafStorageError> {
    if chain.is_empty() || chain.len() > MAX_CA_CHAIN_CERTIFICATES {
        return Err(LeafStorageError::ResourceLimit);
    }
    let mut aggregate = 0_usize;
    for certificate in chain {
        if certificate.is_empty() || certificate.len() > MAX_CERTIFICATE_DER_BYTES {
            return Err(LeafStorageError::ResourceLimit);
        }
        aggregate = aggregate
            .checked_add(certificate.len())
            .ok_or(LeafStorageError::ResourceLimit)?;
    }
    if aggregate > MAX_CA_CHAIN_DER_BYTES {
        return Err(LeafStorageError::ResourceLimit);
    }
    Ok(())
}

fn encode_manifest(manifest: &LeafManifest) -> Result<Vec<u8>, LeafStorageError> {
    let mut encoded = String::new();
    encoded.push_str(MANIFEST_HEADER);
    encoded.push('\n');
    encoded.push_str("ca ");
    push_hex(&mut encoded, &manifest.ca_identity_id);
    encoded.push('\n');
    for entry in &manifest.entries {
        encoded.push_str("entry ");
        push_hex(&mut encoded, &entry.host_key);
        encoded.push(' ');
        encoded.push_str(entry.generation.as_str());
        encoded.push('\n');
    }
    if u64::try_from(encoded.len()).map_err(|_| LeafStorageError::ResourceLimit)?
        > MANIFEST_MAX_BYTES
    {
        return Err(LeafStorageError::ResourceLimit);
    }
    Ok(encoded.into_bytes())
}

fn parse_manifest(bytes: &[u8]) -> Result<LeafManifest, LeafStorageError> {
    if u64::try_from(bytes.len()).map_err(|_| LeafStorageError::ResourceLimit)? > MANIFEST_MAX_BYTES
    {
        return Err(LeafStorageError::ResourceLimit);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| LeafStorageError::InvalidState)?;
    if !text.ends_with('\n') || text.contains('\r') {
        return Err(LeafStorageError::InvalidState);
    }
    let mut lines = text[..text.len() - 1].split('\n');
    if lines.next() != Some(MANIFEST_HEADER) {
        return Err(LeafStorageError::InvalidState);
    }
    let ca_line = lines.next().ok_or(LeafStorageError::InvalidState)?;
    let ca_hex = ca_line
        .strip_prefix("ca ")
        .filter(|value| value.len() == 64)
        .ok_or(LeafStorageError::InvalidState)?;
    let ca_bytes = decode_hex_32(ca_hex)?;
    let ca_identity_id = ca_bytes;
    let mut host_keys = HashSet::new();
    let mut generations = HashSet::new();
    let mut entries = Vec::new();
    for line in lines {
        let fields = line
            .strip_prefix("entry ")
            .ok_or(LeafStorageError::InvalidState)?;
        let (host_hex, generation_hex) = fields
            .split_once(' ')
            .ok_or(LeafStorageError::InvalidState)?;
        if host_hex.len() != 64 || generation_hex.len() != 64 || generation_hex.contains(' ') {
            return Err(LeafStorageError::InvalidState);
        }
        let host_key = decode_hex_32(host_hex)?;
        let generation =
            GenerationId::parse(generation_hex).map_err(|_| LeafStorageError::InvalidState)?;
        if !host_keys.insert(host_key) || !generations.insert(generation.clone()) {
            return Err(LeafStorageError::InvalidState);
        }
        entries.push(ManifestEntry {
            host_key,
            generation,
        });
    }
    Ok(LeafManifest {
        ca_identity_id,
        entries,
    })
}

fn push_hex(output: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], LeafStorageError> {
    let bytes = value.as_bytes();
    if bytes.len() != 64 {
        return Err(LeafStorageError::InvalidState);
    }
    let mut decoded = [0_u8; 32];
    for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let high = decode_nibble(pair[0]).ok_or(LeafStorageError::InvalidState)?;
        let low = decode_nibble(pair[1]).ok_or(LeafStorageError::InvalidState)?;
        decoded[index] = (high << 4) | low;
    }
    Ok(decoded)
}

const fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn recover(
    root: &TransactionRoot,
    ca_identity: &CaIdentity,
    capacity: usize,
) -> Result<Vec<Arc<MitmServerIdentity>>, LeafStorageError> {
    let transaction = root.begin()?;
    let inventory = transaction.inventory();
    if !inventory.leaves_manifest {
        let generations = inventory.leaf_generations.clone();
        let temporaries = inventory.leaf_temps.clone();
        transaction.remove_artifacts(GenerationKind::Leaf, &generations, &temporaries)?;
        return Ok(Vec::new());
    }
    let bytes = transaction.read_manifest(ManifestKind::Leaves)?;
    let manifest = parse_manifest(&bytes)?;
    let identities = load_manifest(&transaction, &manifest, capacity)?;
    let referenced = manifest
        .entries
        .iter()
        .map(|entry| entry.generation.clone())
        .collect::<HashSet<_>>();
    let generations = inventory
        .leaf_generations
        .iter()
        .filter(|generation| !referenced.contains(*generation))
        .cloned()
        .collect::<Vec<_>>();
    let temporaries = inventory.leaf_temps.clone();
    transaction.remove_artifacts(GenerationKind::Leaf, &generations, &temporaries)?;
    if manifest.ca_identity_id != *ca_identity.id().as_bytes() {
        publish_manifest_with(
            &transaction,
            &LeafManifest {
                ca_identity_id: *ca_identity.id().as_bytes(),
                entries: Vec::new(),
            },
            None,
            &mut ProductionHooks,
        )?;
        return Ok(Vec::new());
    }
    Ok(identities)
}

fn load_manifest(
    transaction: &StorageTransaction,
    manifest: &LeafManifest,
    retain_limit: usize,
) -> Result<Vec<Arc<MitmServerIdentity>>, LeafStorageError> {
    let mut identities = Vec::with_capacity(manifest.entries.len().min(retain_limit));
    let mut committed_ca = None;
    for entry in &manifest.entries {
        let generation = transaction.open_generation(GenerationKind::Leaf, &entry.generation)?;
        generation.validate_components(&["host", "leaf.der", "private-key.der", "chain.bin"])?;
        let host_bytes = generation.read_public("host", HOST_MAX_BYTES)?;
        let host_text = host_bytes
            .strip_suffix(b"\n")
            .ok_or(LeafStorageError::InvalidState)?;
        if host_text.contains(&b'\n') {
            return Err(LeafStorageError::InvalidState);
        }
        let host = CanonicalHost::new(
            std::str::from_utf8(host_text)
                .map_err(|_| LeafStorageError::InvalidState)?
                .to_owned(),
        )
        .map_err(|_| LeafStorageError::InvalidState)?;
        let mut expected_host_hash = Sha256::new();
        expected_host_hash.update(HOST_KEY_DOMAIN);
        expected_host_hash.update(manifest.ca_identity_id);
        let host_len =
            u16::try_from(host.as_str().len()).map_err(|_| LeafStorageError::ResourceLimit)?;
        expected_host_hash.update(host_len.to_be_bytes());
        expected_host_hash.update(host.as_str().as_bytes());
        if <[u8; 32]>::from(expected_host_hash.finalize()) != entry.host_key {
            return Err(LeafStorageError::InvalidState);
        }
        let leaf = generation.read_public("leaf.der", MAX_CERTIFICATE_DER_BYTES as u64)?;
        let private_key = generation.read_secret("private-key.der", PRIVATE_KEY_MAX_BYTES)?;
        let chain = decode_chain(&generation.read_public("chain.bin", CHAIN_MAX_BYTES)?)?;
        let generation_ca =
            CaIdentity::from_der_chain(chain.clone()).map_err(|_| LeafStorageError::Certificate)?;
        if generation_ca.id().as_bytes() != &manifest.ca_identity_id
            || committed_ca.is_some_and(|identity| identity != generation_ca.id())
        {
            return Err(LeafStorageError::InvalidState);
        }
        committed_ca = Some(generation_ca.id());
        let identity = MitmServerIdentity::from_persisted(
            &generation_ca,
            host,
            leaf,
            chain,
            copy_secret_into_zeroizing_box(&private_key),
        )
        .map_err(|_| LeafStorageError::Certificate)?;
        if let Some(identity) = identity
            && identities.len() < retain_limit
        {
            identities.push(Arc::new(identity));
        }
    }
    Ok(identities)
}

fn copy_secret_into_zeroizing_box(secret: &[u8]) -> Zeroizing<Box<[u8]>> {
    let mut boxed = Zeroizing::new(vec![0_u8; secret.len()].into_boxed_slice());
    boxed.copy_from_slice(secret);
    boxed
}

fn publish_one_with(
    state: &WriterState,
    identity: Arc<MitmServerIdentity>,
    gate: &Arc<PublicationGate>,
    hooks: &mut impl Hooks,
) -> Result<Arc<MitmServerIdentity>, LeafStorageError> {
    if identity.ca_identity_id() != state.ca_identity.id() {
        return Err(LeafStorageError::InvalidState);
    }
    let host_key = host_key(state.ca_identity.id(), identity.host())?;
    let transaction = state.root.begin()?;
    let inventory = transaction.inventory();
    let mut manifest = if inventory.leaves_manifest {
        let bytes = transaction.read_manifest(ManifestKind::Leaves)?;
        let manifest = parse_manifest(&bytes)?;
        let _ = load_manifest(&transaction, &manifest, 0)?;
        if manifest.ca_identity_id == *state.ca_identity.id().as_bytes() {
            manifest
        } else {
            LeafManifest {
                ca_identity_id: *state.ca_identity.id().as_bytes(),
                entries: Vec::new(),
            }
        }
    } else {
        LeafManifest {
            ca_identity_id: *state.ca_identity.id().as_bytes(),
            entries: Vec::new(),
        }
    };
    let referenced = manifest
        .entries
        .iter()
        .map(|entry| entry.generation.clone())
        .collect::<HashSet<_>>();
    let stale_generations = inventory
        .leaf_generations
        .iter()
        .filter(|generation| !referenced.contains(*generation))
        .cloned()
        .collect::<Vec<_>>();
    transaction.remove_artifacts(
        GenerationKind::Leaf,
        &stale_generations,
        &inventory.leaf_temps,
    )?;

    let generation = transaction.create_generation(GenerationKind::Leaf)?;
    hooks.after(CrashPoint::GenerationDirectory)?;
    let generation_id = generation.id().clone();
    let mut host = identity.host().as_str().as_bytes().to_vec();
    host.push(b'\n');
    generation.create_component("host", &host, HOST_MAX_BYTES)?;
    hooks.after(CrashPoint::HostFile)?;
    generation.create_component(
        "leaf.der",
        identity.leaf_certificate_der(),
        MAX_CERTIFICATE_DER_BYTES as u64,
    )?;
    hooks.after(CrashPoint::LeafFile)?;
    generation.create_component(
        "private-key.der",
        identity.private_key_der(),
        PRIVATE_KEY_MAX_BYTES,
    )?;
    hooks.after(CrashPoint::PrivateKeyFile)?;
    let chain = encode_chain(identity.ca_certificate_chain_der())?;
    generation.create_component("chain.bin", &chain, CHAIN_MAX_BYTES)?;
    hooks.after(CrashPoint::ChainFile)?;
    generation.sync()?;
    hooks.after(CrashPoint::GenerationBarrier)?;

    manifest.entries.retain(|entry| entry.host_key != host_key);
    manifest.entries.insert(
        0,
        ManifestEntry {
            host_key,
            generation: generation_id.clone(),
        },
    );
    manifest.entries.truncate(state.capacity);
    if !state.accepting.load(Ordering::Acquire) {
        return Err(LeafStorageError::ShuttingDown);
    }
    publish_manifest_with(&transaction, &manifest, Some(gate), hooks)?;
    Ok(identity)
}

fn publish_manifest_with(
    transaction: &StorageTransaction,
    manifest: &LeafManifest,
    gate: Option<&PublicationGate>,
    hooks: &mut impl Hooks,
) -> Result<(), LeafStorageError> {
    let encoded = encode_manifest(manifest)?;
    let temporary = transaction.create_manifest_temp(ManifestKind::Leaves, &encoded)?;
    hooks.after(CrashPoint::TemporaryManifest)?;
    let _claim = gate.map(PublicationGate::claim).transpose()?;
    transaction.rename_manifest(&temporary)?;
    hooks.after(CrashPoint::ManifestRename)?;
    transaction.sync_root()?;
    hooks.after(CrashPoint::RootBarrier)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use x509_cert::Certificate;
    use x509_cert::der::Decode as _;
    use x509_cert::der::asn1::OctetString;
    use x509_cert::der::oid::AssociatedOid as _;
    use x509_cert::ext::pkix::AuthorityKeyIdentifier;

    use crate::test_certificates::{TestCertificateAuthority, TestLeafKey, TestLeafProfile};
    use crate::{MitmIdentityManager, MitmLimits, MitmWallClock};

    use super::*;

    const CA_NOT_BEFORE: i64 = 1_700_000_000;
    const CA_NOT_AFTER: i64 = 2_000_000_000;
    const LEAF_NOT_BEFORE: i64 = 1_735_689_600;
    const LEAF_NOT_AFTER: i64 = 1_736_899_200;
    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory {
        path: PathBuf,
    }

    impl TestDirectory {
        fn new() -> Self {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .canonicalize()
                .expect("canonical test temp directory")
                .join(format!(
                    "http-access-mitm-leaf-storage-{}-{sequence}",
                    std::process::id()
                ));
            fs::create_dir(&path).expect("create test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("secure test directory");
            Self { path }
        }

        fn root(&self) -> PrivateStorageRoot {
            PrivateStorageRoot::open_or_create(&self.path).expect("open private root")
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn manifest(&self) -> LeafManifest {
            parse_manifest(&fs::read(self.path.join("leaves.current")).expect("read manifest"))
                .expect("parse manifest")
        }

        fn leaf_path(&self, entry: &ManifestEntry) -> PathBuf {
            self.path
                .join(format!("leaf-{}", entry.generation))
                .join("leaf.der")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn authority(name: &str) -> TestCertificateAuthority {
        TestCertificateAuthority::root(name, CA_NOT_BEFORE, CA_NOT_AFTER)
    }

    fn issuing_authority(name: &str) -> TestCertificateAuthority {
        let root = authority(&format!("{name} root"));
        TestCertificateAuthority::issuing_ca(&root, name, CA_NOT_BEFORE + 1, CA_NOT_AFTER - 1)
    }

    fn identity(authority: &TestCertificateAuthority, host: &str) -> Arc<MitmServerIdentity> {
        let host = CanonicalHost::new(host).expect("canonical test host");
        let key = TestLeafKey::generate();
        let leaf = authority.sign_leaf_der(
            key.spki_der(),
            &host,
            LEAF_NOT_BEFORE,
            LEAF_NOT_AFTER,
            TestLeafProfile::Server,
        );
        Arc::new(
            MitmServerIdentity::from_persisted(
                authority.identity(),
                host,
                leaf,
                authority.certificate_chain_der().to_vec(),
                Zeroizing::new(key.pkcs8_der().to_vec().into_boxed_slice()),
            )
            .expect("validate persisted identity")
            .expect("reusable leaf"),
        )
    }

    #[test]
    fn exact_manifest_and_chain_grammars_round_trip_and_reject_alternates() {
        let generation = GenerationId::parse(&"2".repeat(64)).expect("generation");
        let manifest = LeafManifest {
            ca_identity_id: [0x11; 32],
            entries: vec![ManifestEntry {
                host_key: [0x22; 32],
                generation,
            }],
        };
        let encoded = encode_manifest(&manifest).expect("encode manifest");
        assert_eq!(parse_manifest(&encoded).expect("parse manifest"), manifest);
        for malformed in [
            encoded[..encoded.len() - 1].to_vec(),
            encoded.iter().flat_map(|byte| [*byte, b'\r']).collect(),
            String::from_utf8(encoded.clone())
                .expect("manifest UTF-8")
                .replace("entry ", "entry  ")
                .into_bytes(),
        ] {
            assert_eq!(
                parse_manifest(&malformed),
                Err(LeafStorageError::InvalidState)
            );
        }

        let chain = vec![vec![1, 2, 3], vec![4, 5]];
        let chain_bytes = encode_chain(&chain).expect("encode chain");
        assert_eq!(decode_chain(&chain_bytes).expect("decode chain"), chain);
        let mut trailing = chain_bytes;
        trailing.push(0);
        assert_eq!(decode_chain(&trailing), Err(LeafStorageError::InvalidState));

        let mut oversized_read_buffer = Vec::with_capacity(64);
        oversized_read_buffer.extend_from_slice(b"persisted secret");
        let oversized_read_buffer = Zeroizing::new(oversized_read_buffer);
        let source_capacity = oversized_read_buffer.capacity();
        let boxed = copy_secret_into_zeroizing_box(&oversized_read_buffer);
        assert_eq!(&**boxed, oversized_read_buffer.as_slice());
        assert_eq!(oversized_read_buffer.capacity(), source_capacity);
        assert!(source_capacity > oversized_read_buffer.len());
    }

    #[test]
    fn publication_gate_has_one_irreversible_claim_or_cancel_winner() {
        let cancelled = PublicationGate::new();
        cancelled.cancel();
        assert_eq!(
            cancelled.claim().unwrap_err(),
            LeafStorageError::ShuttingDown
        );

        let claimed = PublicationGate::new();
        let _claim = claimed.claim().expect("claim open gate");
        claimed.cancel();
        assert_eq!(
            claimed.state.load(Ordering::Acquire),
            PublicationGate::CLAIMED
        );
        assert_eq!(claimed.claim().unwrap_err(), LeafStorageError::ShuttingDown);
    }

    #[tokio::test]
    async fn persisted_leaf_order_changes_only_on_publication() {
        let directory = TestDirectory::new();
        let authority = authority("leaf persistence ordering");
        let ca_identity = Arc::new(authority.identity().clone());
        let activation =
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca_identity), 3)
                .expect("activate empty leaf storage");
        for host in ["first.test", "second.test", "third.test"] {
            activation
                .writer
                .publish(identity(&authority, host), Arc::new(PublicationGate::new()))
                .await
                .expect("durably publish identity");
        }
        activation
            .writer
            .shutdown_and_join()
            .await
            .expect("join leaf writer");

        let recovered =
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca_identity), 2)
                .expect("recover with reduced capacity");
        assert_eq!(
            recovered
                .identities
                .iter()
                .map(|identity| identity.host().as_str())
                .collect::<Vec<_>>(),
            ["third.test", "second.test"]
        );
        recovered
            .writer
            .shutdown_and_join()
            .await
            .expect("join recovered writer");
    }

    async fn publish_mixed_manifest(
        directory: &TestDirectory,
        authority: &TestCertificateAuthority,
    ) -> LeafManifest {
        let activation = LeafStorageActivation::activate(
            &directory.root(),
            Arc::new(authority.identity().clone()),
            3,
        )
        .expect("activate storage");
        for host in ["current.test", "sibling.test", "upgrade.test"] {
            activation
                .writer
                .publish(identity(authority, host), Arc::new(PublicationGate::new()))
                .await
                .expect("persist leaf");
        }
        activation
            .writer
            .shutdown_and_join()
            .await
            .expect("join writer");

        // Recreate the pre-upgrade profile for the two most recent hosts.
        let manifest = directory.manifest();
        for entry in &manifest.entries[..2] {
            let path = directory.leaf_path(entry);
            let leaf = fs::read(&path).expect("read committed leaf");
            let old = authority.edit_leaf_extensions(&leaf, |extensions| {
                extensions.retain(|ext| ext.extn_id != AuthorityKeyIdentifier::OID);
            });
            fs::write(path, old).expect("store signed leaf without identifier");
        }
        manifest
    }

    #[tokio::test]
    async fn recovery_skips_old_leaves_before_applying_capacity_but_rejects_malformed_aki() {
        let directory = TestDirectory::new();
        let authority = authority("mixed persisted profiles");
        let manifest = publish_mixed_manifest(&directory, &authority).await;
        let ca = Arc::new(authority.identity().clone());
        validate_only(&directory.root(), &ca, 1).expect("validate mixed manifest");
        let recovered = LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca), 1)
            .expect("load the one reusable leaf");
        assert_eq!(recovered.identities.len(), 1);
        assert_eq!(recovered.identities[0].host().as_str(), "current.test");
        recovered
            .writer
            .shutdown_and_join()
            .await
            .expect("join writer");
        assert_eq!(directory.manifest(), manifest);

        let path = directory.leaf_path(&manifest.entries[2]);
        let leaf = fs::read(&path).expect("read current leaf");
        let malformed = authority.edit_leaf_extensions(&leaf, |extensions| {
            let id = extensions
                .iter_mut()
                .find(|ext| ext.extn_id == AuthorityKeyIdentifier::OID)
                .expect("current leaf identifier");
            id.extn_value = OctetString::new([0x05, 0x00]).expect("wrap invalid identifier");
        });
        fs::write(path, malformed).expect("store signed leaf with malformed identifier");
        assert_eq!(
            validate_only(&directory.root(), &ca, 1),
            Err(LeafStorageError::Certificate)
        );
        assert!(matches!(
            LeafStorageActivation::activate(&directory.root(), ca, 1),
            Err(LeafStorageError::Certificate)
        ));
    }

    #[tokio::test]
    async fn standalone_replaces_only_the_requested_old_leaf_and_reuses_it_after_restart() {
        struct FixedClock;
        impl MitmWallClock for FixedClock {
            fn unix_seconds(&self) -> Result<i64, MitmError> {
                Ok(LEAF_NOT_BEFORE)
            }
        }

        let directory = TestDirectory::new();
        let authority = issuing_authority("standalone upgrade");
        let original = publish_mixed_manifest(&directory, &authority).await;
        let open = || {
            let signer = Arc::new(authority.standalone_signer());
            let ca = authority.identity();
            let storage =
                LeafStorageActivation::activate(&directory.root(), Arc::new(ca.clone()), 3)
                    .expect("recover mixed manifest");
            MitmIdentityManager::new_with_storage(
                ca.clone(),
                signer.handle(),
                MitmLimits::new(3).expect("valid capacity"),
                Arc::new(FixedClock),
                LEAF_NOT_BEFORE,
                storage,
            )
        };
        let host = CanonicalHost::new("upgrade.test").expect("canonical test host");
        let deadline = || Instant::now() + Duration::from_secs(10);
        let manager = open();
        assert_eq!(directory.manifest(), original);
        let replacement = manager
            .identity_for_host(host.clone(), deadline())
            .await
            .expect("replace old leaf on demand");
        let certificate =
            Certificate::from_der(replacement.leaf_certificate_der()).expect("decode replacement");
        assert!(
            certificate
                .tbs_certificate()
                .get_extension::<AuthorityKeyIdentifier>()
                .expect("decode replacement identifier")
                .expect("replacement AKI")
                .1
                .key_identifier
                .is_some_and(|id| !id.is_empty())
        );
        let updated = directory.manifest();
        assert_eq!(updated.entries[0].host_key, original.entries[0].host_key);
        assert_ne!(
            updated.entries[0].generation,
            original.entries[0].generation
        );
        assert_eq!(updated.entries[1..], original.entries[1..]);
        manager.shutdown_and_join().await;

        let restarted = open();
        let reused = restarted
            .identity_for_host(host, deadline())
            .await
            .expect("reuse upgraded leaf");
        assert_eq!(
            reused.leaf_certificate_der(),
            replacement.leaf_certificate_der()
        );
        assert_eq!(directory.manifest(), updated);
        restarted.shutdown_and_join().await;
    }

    #[tokio::test]
    async fn leaf_manifest_ca_rotation_resets_only_valid_foreign_state() {
        let directory = TestDirectory::new();
        let first = authority("first persistence authority");
        let first_identity = Arc::new(first.identity().clone());
        let activation =
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&first_identity), 2)
                .expect("activate first authority");

        let cancelled = Arc::new(PublicationGate::new());
        cancelled.cancel();
        assert_eq!(
            activation
                .writer
                .publish(identity(&first, "cancelled.test"), cancelled)
                .await
                .unwrap_err(),
            LeafStorageError::ShuttingDown
        );
        activation
            .writer
            .publish(
                identity(&first, "committed.test"),
                Arc::new(PublicationGate::new()),
            )
            .await
            .expect("publish committed identity after recovery cleanup");
        activation
            .writer
            .shutdown_and_join()
            .await
            .expect("join first writer");

        let second = authority("second persistence authority");
        let manifest_path = directory.path().join("leaves.current");
        let first_manifest = fs::read(&manifest_path).expect("read first manifest");
        let first_parsed = parse_manifest(&first_manifest).expect("parse first manifest");
        let chain_path = directory
            .path()
            .join(format!("leaf-{}", first_parsed.entries[0].generation))
            .join("chain.bin");
        let original_chain = fs::read(&chain_path).expect("read first chain");
        fs::write(&chain_path, [0]).expect("corrupt foreign chain");
        assert!(matches!(
            LeafStorageActivation::activate(
                &directory.root(),
                Arc::new(second.identity().clone()),
                2,
            ),
            Err(LeafStorageError::InvalidState)
        ));
        assert_eq!(
            fs::read(&manifest_path).expect("foreign manifest unchanged"),
            first_manifest
        );
        fs::write(&chain_path, original_chain).expect("restore valid foreign chain");

        let rotated = LeafStorageActivation::activate(
            &directory.root(),
            Arc::new(second.identity().clone()),
            2,
        )
        .expect("durably reset fully validated foreign state");
        assert!(rotated.identities.is_empty());
        rotated
            .writer
            .shutdown_and_join()
            .await
            .expect("join rotated writer");

        let manifest = fs::read(manifest_path).expect("read reset leaf manifest");
        let parsed = parse_manifest(&manifest).expect("parse reset leaf manifest");
        assert_eq!(parsed.ca_identity_id, *second.identity().id().as_bytes());
        assert_eq!(parsed.entries, Vec::new());
    }

    #[derive(Default)]
    struct FailingHooks {
        fail_at: Option<CrashPoint>,
    }

    impl Hooks for FailingHooks {
        fn after(&mut self, point: CrashPoint) -> Result<(), LeafStorageError> {
            if self.fail_at == Some(point) {
                return Err(LeafStorageError::WorkerFailed);
            }
            Ok(())
        }
    }

    #[test]
    fn manifest_last_leaf_persistence_recovers_each_crash_point() {
        let points = [
            CrashPoint::GenerationDirectory,
            CrashPoint::HostFile,
            CrashPoint::LeafFile,
            CrashPoint::PrivateKeyFile,
            CrashPoint::ChainFile,
            CrashPoint::GenerationBarrier,
            CrashPoint::TemporaryManifest,
            CrashPoint::ManifestRename,
            CrashPoint::RootBarrier,
        ];
        for point in points {
            let directory = TestDirectory::new();
            let authority = authority(&format!("crash point {point:?}"));
            let root = TransactionRoot::from_private(&directory.root()).expect("transaction root");
            let state = WriterState {
                root,
                ca_identity: Arc::new(authority.identity().clone()),
                capacity: 2,
                accepting: Arc::new(AtomicBool::new(true)),
            };
            let mut hooks = FailingHooks {
                fail_at: Some(point),
            };
            assert_eq!(
                publish_one_with(
                    &state,
                    identity(&authority, "crash.test"),
                    &Arc::new(PublicationGate::new()),
                    &mut hooks,
                )
                .unwrap_err(),
                LeafStorageError::WorkerFailed
            );
            let recovered =
                recover(&state.root, &state.ca_identity, 2).expect("recover crash state");
            let committed = matches!(point, CrashPoint::ManifestRename | CrashPoint::RootBarrier);
            assert_eq!(recovered.len(), usize::from(committed), "point {point:?}");
        }
    }

    #[tokio::test]
    async fn malformed_committed_state_never_recovers_partially() {
        let directory = TestDirectory::new();
        let authority = authority("malformed committed state");
        let ca_identity = Arc::new(authority.identity().clone());
        let activation =
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca_identity), 2)
                .expect("activate storage");
        activation
            .writer
            .publish(
                identity(&authority, "malformed.test"),
                Arc::new(PublicationGate::new()),
            )
            .await
            .expect("publish identity");
        activation
            .writer
            .shutdown_and_join()
            .await
            .expect("join writer");

        let manifest_path = directory.path().join("leaves.current");
        let original = fs::read(&manifest_path).expect("read original manifest");
        fs::write(&manifest_path, b"malformed\n").expect("corrupt manifest grammar");
        assert!(matches!(
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca_identity), 2),
            Err(LeafStorageError::InvalidState)
        ));
        assert_eq!(
            fs::read(&manifest_path).expect("reread malformed"),
            b"malformed\n"
        );

        fs::write(&manifest_path, &original).expect("restore manifest");
        let parsed = parse_manifest(&original).expect("parse original manifest");
        let generation = parsed.entries.first().expect("manifest entry");
        fs::write(
            directory
                .path()
                .join(format!("leaf-{}", generation.generation))
                .join("leaf.der"),
            [0],
        )
        .expect("corrupt committed certificate");
        assert!(matches!(
            LeafStorageActivation::activate(&directory.root(), ca_identity, 2),
            Err(LeafStorageError::Certificate)
        ));
        assert_eq!(
            fs::read(&manifest_path).expect("manifest unchanged"),
            original
        );
    }

    #[tokio::test]
    async fn persisted_dynamic_certificates_are_bounded_across_runtime_and_restart() {
        let directory = TestDirectory::new();
        let authority = authority("bounded dynamic persistence");
        let ca_identity = Arc::new(authority.identity().clone());
        let activation =
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca_identity), 2)
                .expect("activate bounded storage");
        for host in ["one.test", "two.test", "three.test", "four.test"] {
            activation
                .writer
                .publish(identity(&authority, host), Arc::new(PublicationGate::new()))
                .await
                .expect("publish bounded identity");
            let manifest = parse_manifest(
                &fs::read(directory.path().join("leaves.current")).expect("read manifest"),
            )
            .expect("parse manifest");
            assert!(manifest.entries.len() <= 2);
        }
        activation
            .writer
            .shutdown_and_join()
            .await
            .expect("join bounded writer");
        let recovered = LeafStorageActivation::activate(&directory.root(), ca_identity, 2)
            .expect("recover bounded state");
        assert_eq!(
            recovered
                .identities
                .iter()
                .map(|identity| identity.host().as_str())
                .collect::<Vec<_>>(),
            ["four.test", "three.test"]
        );
        recovered
            .writer
            .shutdown_and_join()
            .await
            .expect("join recovered bounded writer");
    }

    #[tokio::test]
    async fn persisted_chain_suffix_host_is_counted_and_evictable_after_restart() {
        let directory = TestDirectory::new();
        let authority = issuing_authority("suffix issuing authority");
        let ca_identity = Arc::new(authority.identity().clone());
        let activation =
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca_identity), 2)
                .expect("activate suffix storage");
        for host in ["a.example.test", "b.example.test"] {
            activation
                .writer
                .publish(identity(&authority, host), Arc::new(PublicationGate::new()))
                .await
                .expect("publish suffix identity");
        }
        activation
            .writer
            .shutdown_and_join()
            .await
            .expect("join initial writer");

        let restarted =
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca_identity), 2)
                .expect("restart suffix storage");
        restarted
            .writer
            .publish(
                identity(&authority, "c.example.test"),
                Arc::new(PublicationGate::new()),
            )
            .await
            .expect("publish after restart");
        restarted
            .writer
            .shutdown_and_join()
            .await
            .expect("join restarted writer");

        let recovered = LeafStorageActivation::activate(&directory.root(), ca_identity, 2)
            .expect("recover evicted suffix state");
        assert_eq!(
            recovered
                .identities
                .iter()
                .map(|identity| identity.host().as_str())
                .collect::<Vec<_>>(),
            ["c.example.test", "b.example.test"]
        );
        assert!(
            recovered
                .identities
                .iter()
                .all(|identity| identity.ca_certificate_chain_der().len() == 2)
        );
        recovered
            .writer
            .shutdown_and_join()
            .await
            .expect("join final suffix writer");
    }

    #[tokio::test]
    async fn strict_files_mitm_serves_and_persists_the_exact_ordered_ca_chain() {
        let directory = TestDirectory::new();
        let authority = issuing_authority("strict ordered chain");
        let expected_chain = authority.certificate_chain_der().to_vec();
        let ca_identity = Arc::new(authority.identity().clone());
        let activation =
            LeafStorageActivation::activate(&directory.root(), Arc::clone(&ca_identity), 1)
                .expect("activate strict storage");
        let published = activation
            .writer
            .publish(
                identity(&authority, "strict-chain.test"),
                Arc::new(PublicationGate::new()),
            )
            .await
            .expect("publish strict identity");
        assert_eq!(published.ca_certificate_chain_der(), expected_chain);
        activation
            .writer
            .shutdown_and_join()
            .await
            .expect("join strict writer");

        let recovered = LeafStorageActivation::activate(&directory.root(), ca_identity, 1)
            .expect("recover strict ordered chain");
        assert_eq!(recovered.identities.len(), 1);
        assert_eq!(
            recovered.identities[0].ca_certificate_chain_der(),
            expected_chain
        );
        recovered
            .writer
            .shutdown_and_join()
            .await
            .expect("join recovered strict writer");
    }

    #[tokio::test]
    async fn leaf_writer_shutdown_joins_once_and_rejects_publication() {
        let directory = TestDirectory::new();
        let authority = authority("writer shutdown");
        let activation = LeafStorageActivation::activate(
            &directory.root(),
            Arc::new(authority.identity().clone()),
            1,
        )
        .expect("activate writer");
        let first = activation.writer.clone();
        let second = activation.writer.clone();
        activation.writer.begin_shutdown();
        let (first_result, second_result) =
            tokio::join!(first.shutdown_and_join(), second.shutdown_and_join());
        assert_eq!(first_result, Ok(()));
        assert_eq!(second_result, Ok(()));
        assert_eq!(
            activation
                .writer
                .publish(
                    identity(&authority, "after-shutdown.test"),
                    Arc::new(PublicationGate::new()),
                )
                .await
                .unwrap_err(),
            LeafStorageError::ShuttingDown
        );
    }
}
