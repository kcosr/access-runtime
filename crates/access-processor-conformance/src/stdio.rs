//! Managed-process binding over framed standard input and output.
//!
//! Standard input is the caller-to-receiver framed stream and standard
//! output the receiver-to-caller stream; standard error carries
//! metadata-only diagnostics. The SDK receiver drains stdin continuously
//! through header-first charged admission, dispatches bounded concurrent
//! handlers, and writes every frame through its single writer. The binding
//! admits exactly one active physical session and no observation class.

use std::sync::Arc;

use access_async_contracts::AccessCancellation;
use access_processor_sdk::{ProcessorHandler, SdkError, SessionEnd, serve};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::faults::FaultStream;
use crate::processor::ScriptedProcessor;

/// Process exit code after a completed shutdown exchange.
pub const EXIT_SHUTDOWN: i32 = 0;
/// Process exit code after the caller closed the stream.
pub const EXIT_DISCONNECTED: i32 = 2;
/// Process exit code when the session was refused or failed.
pub const EXIT_FAILED: i32 = 3;
/// Process exit code for a scenario or argument problem.
pub const EXIT_USAGE: i32 = 64;

/// Serves exactly one session over `reader`/`writer`.
///
/// # Errors
///
/// Returns the sanitized session failure.
pub async fn serve_stdio<R, W>(
    reader: R,
    writer: W,
    processor: Arc<ScriptedProcessor>,
    shutdown: &dyn AccessCancellation,
) -> Result<SessionEnd, SdkError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let config = processor.receiver_config()?;
    let stream = FaultStream::new(tokio::io::join(reader, writer), processor.faults().clone());
    let shared: Arc<ScriptedProcessor> = Arc::clone(&processor);
    let handler: Arc<dyn ProcessorHandler> = shared;
    let serving = serve(stream, handler, shutdown, config);
    // The proactive expiry sweep runs beside the session so prepared state
    // is released at receiver-owned expiry even without finalize traffic;
    // it resolves only at shutdown (or at once without a configured expiry),
    // after which only the session is awaited.
    let sweeping = processor.sweep_until_shutdown(shutdown);
    tokio::pin!(serving);
    tokio::pin!(sweeping);
    let mut sweeping_done = false;
    loop {
        tokio::select! {
            biased;
            outcome = &mut serving => return outcome,
            () = &mut sweeping, if !sweeping_done => {
                sweeping_done = true;
            }
        }
    }
}

/// Serves one session over the process's standard streams, then flushes
/// standard output explicitly and returns the exit code.
pub async fn run_stdio(
    processor: Arc<ScriptedProcessor>,
    shutdown: &dyn AccessCancellation,
) -> i32 {
    let outcome = serve_stdio(tokio::io::stdin(), tokio::io::stdout(), processor, shutdown).await;
    let _ = tokio::io::stdout().flush().await;
    exit_code(outcome)
}

/// Maps a session end to the process exit code.
#[must_use]
pub fn exit_code(outcome: Result<SessionEnd, SdkError>) -> i32 {
    match outcome {
        Ok(SessionEnd::Shutdown | SessionEnd::LocalShutdown) => EXIT_SHUTDOWN,
        Ok(SessionEnd::Disconnected) => EXIT_DISCONNECTED,
        Err(_) => EXIT_FAILED,
    }
}
