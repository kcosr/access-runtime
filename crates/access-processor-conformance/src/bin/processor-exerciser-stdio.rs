//! Managed-process exerciser over framed stdin/stdout.
//!
//! Usage: `processor-exerciser-stdio --scenario <path>`.

use std::path::PathBuf;
use std::sync::Arc;

use access_processor_conformance::stdio::{EXIT_USAGE, run_stdio};
use access_processor_conformance::{ClassPolicy, Diagnostics, ScriptedProcessor, ShutdownSignal};
use access_processor_protocol::SessionClass;

fn scenario_path() -> Option<PathBuf> {
    let mut arguments = std::env::args_os().skip(1);
    let mut path = None;
    while let Some(argument) = arguments.next() {
        if argument == "--scenario" {
            path = arguments.next().map(PathBuf::from);
        } else {
            return None;
        }
    }
    path
}

fn main() {
    let Some(path) = scenario_path() else {
        eprintln!("usage: processor-exerciser-stdio --scenario <path>");
        std::process::exit(EXIT_USAGE);
    };
    let scenario = match access_processor_conformance::load_scenario(&path) {
        Ok(scenario) => scenario,
        Err(error) => {
            eprintln!("scenario rejected: {error}");
            std::process::exit(EXIT_USAGE);
        }
    };
    let processor = match ScriptedProcessor::new(
        scenario,
        ClassPolicy::Only(SessionClass::Active),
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
    let signal = ShutdownSignal::new();
    let code = runtime.block_on(run_stdio(processor, &signal));
    // Exit without dropping the runtime: the blocking stdin reader may still
    // be parked on the caller's pipe after the session ended.
    std::process::exit(code);
}
