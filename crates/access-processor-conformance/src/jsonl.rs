//! Sequential deterministic exerciser for `processor_jsonl_v1`.

use std::io::{self, Read, Write};

use access_processor_protocol::Coverage;
use access_processor_protocol::CoverageStatus;
use access_processor_protocol::jsonl::{self, LineDecoder, Request, ResultRecord};
use zeroize::Zeroizing;

use crate::stdio::{EXIT_FAILED, EXIT_SHUTDOWN, EXIT_USAGE};

/// Runs the deterministic JSON-lines child over standard input and output.
///
/// The exerciser returns `continue` for every valid request, adding complete
/// coverage when the invocation requires it. It serves requests sequentially
/// until clean EOF and writes diagnostics only to stderr.
#[must_use]
pub fn run() -> i32 {
    exit_status(serve(io::stdin().lock(), io::stdout().lock()))
}

fn exit_status(result: Result<(), RunError>) -> i32 {
    match result {
        Ok(()) => EXIT_SHUTDOWN,
        Err(RunError::Startup) => EXIT_USAGE,
        Err(RunError::Protocol | RunError::Io) => EXIT_FAILED,
    }
}

fn serve(mut input: impl Read, mut output: impl Write) -> Result<(), RunError> {
    let mut startup = LineDecoder::new(access_processor_protocol::bounds::MAX_METADATA_BYTES)
        .map_err(|_| RunError::Startup)?;
    let line = read_one(&mut input, &mut startup)?.ok_or(RunError::Startup)?;
    let hello = jsonl::decode_hello(&line).map_err(|_| RunError::Startup)?;
    let mut ready = jsonl::encode_ready(&jsonl::Ready::new()).map_err(|_| RunError::Startup)?;
    write_record(&mut output, &mut ready)?;

    let maximum =
        usize::try_from(hello.limits.max_request_line_bytes).map_err(|_| RunError::Startup)?;
    let mut decoder = LineDecoder::new(maximum).map_err(|_| RunError::Startup)?;
    while let Some(line) = read_one(&mut input, &mut decoder)? {
        let request = jsonl::decode_request(&line, hello.limits).map_err(|_| RunError::Protocol)?;
        let result = deterministic_result(&request);
        let mut encoded =
            jsonl::encode_result(&result, hello.limits).map_err(|_| RunError::Protocol)?;
        write_record(&mut output, &mut encoded)?;
    }
    decoder.finish().map_err(|_| RunError::Protocol)
}

fn deterministic_result(request: &Request) -> ResultRecord {
    let mut result = ResultRecord::effects(request, access_processor_protocol::Flow::Continue);
    if request.allowed.coverage == access_processor_protocol::CoverageRequirement::Required {
        let _ = result.set_coverage(Coverage {
            status: CoverageStatus::Complete,
            profile: request.payload.payload_profile().map(str::to_owned),
        });
    }
    result
}

fn read_one(
    input: &mut impl Read,
    decoder: &mut LineDecoder,
) -> Result<Option<Zeroizing<Vec<u8>>>, RunError> {
    let mut byte = [0_u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => {
                let mut records = decoder.push(&byte).map_err(|_| RunError::Protocol)?;
                if let Some(record) = records.pop() {
                    return Ok(Some(record));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(RunError::Io),
        }
    }
}

fn write_record(output: &mut impl Write, record: &mut Zeroizing<Vec<u8>>) -> Result<(), RunError> {
    output.write_all(record).map_err(|_| RunError::Io)?;
    output.write_all(b"\n").map_err(|_| RunError::Io)?;
    output.flush().map_err(|_| RunError::Io)
}

#[derive(Clone, Copy, Debug)]
enum RunError {
    Startup,
    Protocol,
    Io,
}

trait PayloadProfile {
    fn payload_profile(&self) -> Option<&str>;
}

impl PayloadProfile for access_processor_protocol::jsonl::RequestPayload {
    fn payload_profile(&self) -> Option<&str> {
        match self {
            Self::HttpRequest(payload) => payload.content.payload_profile.as_deref(),
            Self::AccessContext(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_two_requests_sequentially() {
        let limits = jsonl::Limits::new(32_768, 1024, 1024).expect("limits");
        let hello = jsonl::Hello::new(limits).expect("hello");
        let mut input = jsonl::encode_hello(&hello).expect("hello bytes").to_vec();
        input.push(b'\n');
        let request = br#"{"type":"invoke","processing_protocol_version":2,"operation_id":"op_1","event":"access.request.context","stage":"ordinary_http","rule_id":"rule","identity":{"state":"anonymous"},"execution_context":null,"remaining_budget_ms":100,"payload":{"kind":"access_context","method":"GET","url":"https://example.invalid/","http_version":"1.1","headers":[],"body_availability":"omitted"},"allowed":{"flows":["continue","deny"],"outputs":[],"finalization":"none","coverage":"forbidden","metadata_only_unit":true}}"#;
        input.extend_from_slice(request);
        input.push(b'\n');
        input.extend_from_slice(
            std::str::from_utf8(request)
                .expect("request text")
                .replace("op_1", "op_2")
                .as_bytes(),
        );
        input.push(b'\n');

        let mut output = Vec::new();
        serve(input.as_slice(), &mut output).expect("serve");
        assert_eq!(exit_status(Ok(())), EXIT_SHUTDOWN);
        let lines: Vec<&[u8]> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .collect();
        assert_eq!(lines.len(), 3);
        jsonl::decode_ready(lines[0]).expect("ready");
        assert_eq!(
            jsonl::decode_result(lines[1], limits)
                .expect("first")
                .operation_id(),
            "op_1"
        );
        assert_eq!(
            jsonl::decode_result(lines[2], limits)
                .expect("second")
                .operation_id(),
            "op_2"
        );
    }
}
