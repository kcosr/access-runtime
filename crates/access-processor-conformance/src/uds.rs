//! Persistent Unix-domain-socket binding.
//!
//! The receiver owns one listener inside a private directory: the directory
//! is created with mode `0700` or verified to be a non-symlink directory
//! owned by the current user without group or other permissions; an existing
//! socket is never guessed to be stale or unlinked; the bound socket is set to
//! mode `0600` and removed on drop only while its device and inode still match.
//! Every accepted connection may be required to carry a specific peer
//! UID. Active and observe physical sessions are separate connections paired
//! by family identifier through the shared [`FamilyRegistry`], a duplicate
//! live class is rejected, and a reconnect must carry a new physical
//! identifier and reproduce the activated contract.
//!
//! [`FamilyRegistry`]: access_processor_sdk::FamilyRegistry

use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::task::Poll;

use access_async_contracts::AccessCancellation;
use access_processor_sdk::{ProcessorHandler, serve};
use tokio::net::UnixListener;
use tokio::task::JoinSet;

use crate::diagnostics::Record;
use crate::faults::FaultStream;
use crate::processor::ScriptedProcessor;
use crate::signal::ShutdownSignal;

/// Maximum concurrently served sessions per endpoint.
const MAX_LIVE_SESSIONS: usize = 64;

/// Socket file name inside the private directory.
pub const SOCKET_NAME: &str = "processor.sock";

/// Receiver-owned listener in a guarded private directory.
#[derive(Debug)]
pub struct UdsEndpoint {
    path: PathBuf,
    listener: UnixListener,
    required_peer_uid: Option<u32>,
    owner_uid: u32,
    socket_device: u64,
    socket_inode: u64,
}

fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn guard_directory(directory: &Path, owner_uid: u32) -> io::Result<()> {
    match std::fs::symlink_metadata(directory) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir() {
                return Err(invalid("socket directory is not a directory"));
            }
            if metadata.uid() != owner_uid {
                return Err(invalid("socket directory is not owned by the receiver"));
            }
            if metadata.mode() & 0o077 != 0 {
                return Err(invalid("socket directory grants group or other access"));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(0o700).create(directory)
        }
        Err(error) => Err(error),
    }
}

fn remove_owned_socket(
    path: &Path,
    owner_uid: u32,
    expected_identity: Option<(u64, u64)>,
) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(invalid("socket path is not a socket"));
            }
            if metadata.uid() != owner_uid {
                return Err(invalid("socket path is not owned by the receiver"));
            }
            if expected_identity
                .is_some_and(|(device, inode)| metadata.dev() != device || metadata.ino() != inode)
            {
                return Err(invalid("socket path is not the receiver's bound endpoint"));
            }
            std::fs::remove_file(path)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

impl UdsEndpoint {
    /// Creates or verifies the private directory and binds the listener.
    ///
    /// # Errors
    ///
    /// Returns the guard or bind failure.
    pub fn bind(directory: &Path, required_peer_uid: Option<u32>) -> io::Result<Self> {
        let owner_uid = current_uid();
        guard_directory(directory, owner_uid)?;
        let path = directory.join(SOCKET_NAME);
        // Never guess that an existing endpoint is stale. The caller owns a
        // private directory and must explicitly remove a stale socket before
        // binding; silently unlinking here can sever another live listener.
        let listener = UnixListener::bind(&path)?;
        if let Err(error) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        {
            let metadata = std::fs::symlink_metadata(&path)?;
            let _ = remove_owned_socket(&path, owner_uid, Some((metadata.dev(), metadata.ino())));
            return Err(error);
        }
        let metadata = std::fs::symlink_metadata(&path)?;
        Ok(Self {
            path,
            listener,
            required_peer_uid,
            owner_uid,
            socket_device: metadata.dev(),
            socket_inode: metadata.ino(),
        })
    }

    /// Returns the bound socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Accepts connections until `shutdown` fires, serving each as one
    /// physical session, then drains every session.
    ///
    /// # Errors
    ///
    /// Returns a listener failure; session failures are diagnostics only.
    pub async fn serve_all(
        &self,
        processor: Arc<ScriptedProcessor>,
        shutdown: ShutdownSignal,
    ) -> io::Result<()> {
        let config = processor
            .receiver_config()
            .map_err(|_| invalid("scenario limits are not representable"))?;
        let diagnostics = processor.diagnostics();
        let mut sessions = JoinSet::new();
        // The proactive expiry sweep runs for the listener's lifetime so
        // prepared state is released at receiver-owned expiry even while no
        // session carries finalize traffic.
        let sweeper = tokio::spawn({
            let processor = Arc::clone(&processor);
            let signal = shutdown.clone();
            async move { processor.sweep_until_shutdown(&signal).await }
        });
        let mut cancelled = Box::pin(shutdown.cancelled());
        loop {
            // Reap finished sessions and bound the live set: accepting waits
            // for a session to end once the ceiling is reached, so the
            // exerciser never holds an unbounded number of connections.
            while sessions.try_join_next().is_some() {}
            while sessions.len() >= MAX_LIVE_SESSIONS {
                if sessions.join_next().await.is_none() {
                    break;
                }
            }
            // Accept the next connection unless shutdown fires first. This is
            // written without a select macro so the platform-conditioned
            // module stays within the conservative syntax inventory.
            let accepted = std::future::poll_fn(|context| {
                if cancelled.as_mut().poll(context).is_ready() {
                    return Poll::Ready(None);
                }
                self.listener.poll_accept(context).map(Some)
            })
            .await;
            let Some(accepted) = accepted else {
                break;
            };
            let (stream, _) = accepted?;
            if let Some(required) = self.required_peer_uid {
                let uid = stream.peer_cred().ok().map(|credentials| credentials.uid());
                if uid != Some(required) {
                    diagnostics.emit(Record::new("session", "peer_rejected"));
                    drop(stream);
                    continue;
                }
            }
            let shared: Arc<ScriptedProcessor> = Arc::clone(&processor);
            let handler: Arc<dyn ProcessorHandler> = shared;
            let stream = FaultStream::new(stream, processor.faults().clone());
            let config = config.clone();
            let signal = shutdown.clone();
            let diagnostics = Arc::clone(&diagnostics);
            sessions.spawn(async move {
                let outcome = serve(stream, handler, &signal, config).await;
                diagnostics.emit(Record::new(
                    "session",
                    match outcome {
                        Ok(access_processor_sdk::SessionEnd::Shutdown) => "shutdown",
                        Ok(access_processor_sdk::SessionEnd::LocalShutdown) => "local_shutdown",
                        Ok(access_processor_sdk::SessionEnd::Disconnected) => "disconnected",
                        Err(_) => "failed",
                    },
                ));
            });
        }
        while sessions.join_next().await.is_some() {}
        sweeper.abort();
        Ok(())
    }
}

impl Drop for UdsEndpoint {
    fn drop(&mut self) {
        let _ = remove_owned_socket(
            &self.path,
            self.owner_uid,
            Some((self.socket_device, self.socket_inode)),
        );
    }
}
