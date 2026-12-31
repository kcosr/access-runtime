//! Persistent Unix-domain-socket exerciser.
//!
//! Usage: `processor-exerciser-uds --scenario <path> --socket-dir <dir>
//! [--required-peer-uid <uid>]`. The process prints `ready` on standard
//! output once the listener is bound and runs until its standard input
//! reaches end of file, which is the supervisor's stop signal; sessions then
//! drain within the scenario's shutdown grace.

#[cfg(unix)]
fn main() {
    unix::main();
}

#[cfg(not(unix))]
fn main() {
    eprintln!("the UDS exerciser requires a Unix platform");
    std::process::exit(64);
}

#[cfg(unix)]
mod unix {
    use std::path::PathBuf;
    use std::sync::Arc;

    use access_processor_conformance::stdio::{EXIT_FAILED, EXIT_SHUTDOWN, EXIT_USAGE};
    use access_processor_conformance::uds::UdsEndpoint;
    use access_processor_conformance::{
        ClassPolicy, Diagnostics, ScriptedProcessor, ShutdownSignal,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Arguments {
        scenario: PathBuf,
        socket_dir: PathBuf,
        required_peer_uid: Option<u32>,
    }

    fn parse() -> Option<Arguments> {
        let mut arguments = std::env::args_os().skip(1);
        let mut scenario = None;
        let mut socket_dir = None;
        let mut required_peer_uid = None;
        while let Some(argument) = arguments.next() {
            if argument == "--scenario" {
                scenario = arguments.next().map(PathBuf::from);
            } else if argument == "--socket-dir" {
                socket_dir = arguments.next().map(PathBuf::from);
            } else if argument == "--required-peer-uid" {
                required_peer_uid = Some(arguments.next()?.to_str()?.parse::<u32>().ok()?);
            } else {
                return None;
            }
        }
        Some(Arguments {
            scenario: scenario?,
            socket_dir: socket_dir?,
            required_peer_uid,
        })
    }

    pub(super) fn main() {
        let Some(arguments) = parse() else {
            eprintln!(
                "usage: processor-exerciser-uds --scenario <path> --socket-dir <dir> [--required-peer-uid <uid>]"
            );
            std::process::exit(EXIT_USAGE);
        };
        let scenario = match access_processor_conformance::load_scenario(&arguments.scenario) {
            Ok(scenario) => scenario,
            Err(error) => {
                eprintln!("scenario rejected: {error}");
                std::process::exit(EXIT_USAGE);
            }
        };
        let processor = match ScriptedProcessor::new(
            scenario,
            ClassPolicy::Any,
            Arc::new(Diagnostics::stderr()),
        ) {
            Ok(processor) => processor,
            Err(error) => {
                eprintln!("scenario rejected: {error}");
                std::process::exit(EXIT_USAGE);
            }
        };
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            eprintln!("runtime unavailable");
            std::process::exit(EXIT_USAGE);
        };
        let code = runtime.block_on(async move {
            let endpoint =
                match UdsEndpoint::bind(&arguments.socket_dir, arguments.required_peer_uid) {
                    Ok(endpoint) => endpoint,
                    Err(error) => {
                        eprintln!("listener unavailable: {}", error.kind());
                        return EXIT_FAILED;
                    }
                };
            let mut stdout = tokio::io::stdout();
            if stdout.write_all(b"ready\n").await.is_err() || stdout.flush().await.is_err() {
                return EXIT_FAILED;
            }
            let signal = ShutdownSignal::new();
            let stop = signal.clone();
            tokio::spawn(async move {
                let mut stdin = tokio::io::stdin();
                let mut sink = [0_u8; 64];
                loop {
                    match stdin.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                stop.cancel();
            });
            match endpoint.serve_all(processor, signal).await {
                Ok(()) => EXIT_SHUTDOWN,
                Err(error) => {
                    eprintln!("listener failed: {}", error.kind());
                    EXIT_FAILED
                }
            }
        });
        // Exit without dropping the runtime: the blocking stdin reader may
        // still be parked on the supervisor's pipe.
        std::process::exit(code);
    }
}
