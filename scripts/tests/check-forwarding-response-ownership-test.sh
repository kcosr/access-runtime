#!/usr/bin/env bash
set -euo pipefail

SOURCE_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/forwarding-response-ownership-test.XXXXXX")
cleanup() { rm -rf -- "$TEST_ROOT"; }
trap cleanup EXIT INT TERM

BASELINE="$TEST_ROOT/baseline"
mkdir -p "$BASELINE/scripts" "$BASELINE/crates/http-access-runtime/src"
cp "$SOURCE_ROOT/scripts/check-forwarding-response-ownership.sh" "$BASELINE/scripts/"
cp "$SOURCE_ROOT/crates/http-access-runtime/src/forwarding_response.rs" \
    "$BASELINE/crates/http-access-runtime/src/"
cp "$SOURCE_ROOT/crates/http-access-runtime/src/downstream_response.rs" \
    "$BASELINE/crates/http-access-runtime/src/"

runner() { "$1/scripts/check-forwarding-response-ownership.sh"; }
runner "$BASELINE" >"$TEST_ROOT/pass.log"
grep -Fq 'shared forwarding response delivery ownership gate passed' "$TEST_ROOT/pass.log"

mutations=0
mutate() {
    local description=$1
    local before=$2
    local after=$3
    mutate_file "$description" 'forwarding_response.rs' "$before" "$after"
}

mutate_downstream() {
    local description=$1
    local before=$2
    local after=$3
    mutate_file "$description" 'downstream_response.rs' "$before" "$after"
}

mutate_file() {
    local description=$1
    local source_file=$2
    local before=$3
    local after=$4
    mutations=$((mutations + 1))
    local root="$TEST_ROOT/case-$mutations"
    cp -R "$BASELINE" "$root"
    python3 - "$root/crates/http-access-runtime/src/$source_file" "$before" "$after" <<'PY'
import pathlib
import sys
path = pathlib.Path(sys.argv[1])
source = path.read_text(encoding="utf-8")
before, after = sys.argv[2:]
test_marker = source.index("#[cfg(test)]\nmod tests")
production, tests = source[:test_marker], source[test_marker:]
if production.count(before) != 1:
    raise SystemExit(f"mutation anchor is not unique: {before!r}")
path.write_text(production.replace(before, after) + tests, encoding="utf-8")
PY
    if runner "$root" >"$TEST_ROOT/failure.log" 2>&1; then
        printf '%s was accepted\n' "$description" >&2
        exit 1
    fi
    grep -Fq 'shared forwarding response ownership violation:' "$TEST_ROOT/failure.log"
}

mutate 'strong guard-to-tracker cycle' \
    'tracker: Weak<ForwardingResponseDeliveryTrackerInner>' \
    'tracker: Arc<ForwardingResponseDeliveryTrackerInner>'
mutate 'completion without end acknowledgement' \
    'self.outstanding == 0 && self.end_observed' \
    'self.outstanding == 0'
mutate 'LIFO public guard delivery' $'.pending\n            .pop_front()' \
    $'.pending\n            .pop_back()'
mutate 'LIFO guard registration' 'state.pending.push_back(Arc::clone(&guard));' \
    'state.pending.push_front(Arc::clone(&guard));'
mutate 'non-tail failed-send rollback' 'let removed = state.pending.pop_back();' \
    'let removed = state.pending.pop_front();'
mutate 'tracking without exact abort ownership' 'let delivery = downstream_abort' \
    'let delivery = Some(&downstream_abort)'
mutate 'missing public end acknowledgement' 'delivery.acknowledge_end();' \
    'delivery.begin_wait();'
mutate 'public trailer polling bypasses actor publication' \
    'Pin::new(&mut self.published_trailers).poll(context)' \
    'Poll::Ready(Ok(Ok(None)))'
mutate 'ordinary trailer polling bypasses end metadata validation' \
    $'pub fn poll_trailers(\n        &mut self,\n        context: &mut Context<\'_>,\n    ) -> Poll<Result<Option<Vec<HeaderField>>, RuntimeError>> {\n        match self.poll_end_metadata(context) {' \
    $'pub fn poll_trailers(\n        &mut self,\n        context: &mut Context<\'_>,\n    ) -> Poll<Result<Option<Vec<HeaderField>>, RuntimeError>> {\n        match Poll::Ready(Ok(())) {'
mutate 'final handoff drops cancellation ownership' \
    'self.cancel.take().ok_or(RuntimeError::InvalidInput)?' \
    'None.ok_or(RuntimeError::InvalidInput)?'
mutate 'final handoff drops actor-completion ownership' \
    $'let actor_completion = self\n            .actor_completion\n            .take()' \
    $'let actor_completion = None\n            .take()'
mutate 'final handoff drops response-resource ownership' \
    'let resources = self.resources.take().ok_or(RuntimeError::InvalidInput)?;' \
    'let resources = None.ok_or(RuntimeError::InvalidInput)?;'
mutate 'final handoff does not spawn cleanup ownership' \
    $'let cleanup_cancel = Arc::clone(&cancel);\n        drop(tokio::spawn(async move {' \
    $'let cleanup_cancel = Arc::clone(&cancel);\n        drop(Box::pin(async move {'
mutate 'delivered final handoff does not await actor completion' \
    $'Ok(ForwardingResponseFinalOutcome::Delivered) => {\n                    let _ = actor_completion.await;\n                }' \
    $'Ok(ForwardingResponseFinalOutcome::Delivered) => {}'
mutate 'cancelled final handoff does not await actor completion' \
    $'if let Some(cancel) = cancel {\n                        let _ = cancel.send(ForwardResponseStop::Cancelled);\n                    }\n                    let _ = actor_completion.await;' \
    $'if let Some(cancel) = cancel {\n                        let _ = cancel.send(ForwardResponseStop::Cancelled);\n                    }\n                    drop(actor_completion);'
mutate 'failed final handoff is misclassified as cancellation' \
    $'Ok(ForwardingResponseFinalOutcome::Failed) => {\n                    let cancel = cleanup_cancel\n                        .lock()\n                        .unwrap_or_else(std::sync::PoisonError::into_inner)\n                        .take();\n                    if let Some(cancel) = cancel {\n                        let _ = cancel.send(ForwardResponseStop::Failed);' \
    $'Ok(ForwardingResponseFinalOutcome::Failed) => {\n                    let cancel = cleanup_cancel\n                        .lock()\n                        .unwrap_or_else(std::sync::PoisonError::into_inner)\n                        .take();\n                    if let Some(cancel) = cancel {\n                        let _ = cancel.send(ForwardResponseStop::Cancelled);'
mutate 'final cleanup releases resources before actor completion' \
    $'match disposition.await {\n                Ok(ForwardingResponseFinalOutcome::Delivered)' \
    $'drop(resources);\n            match disposition.await {\n                Ok(ForwardingResponseFinalOutcome::Delivered)'
mutate 'final handoff leaves trailers available to a second owner' \
    'self.trailers = PublishedTrailerState::Delivered;' \
    'self.trailers = PublishedTrailerState::Ready(None);'
mutate 'final disposition signals Cancelled before sending downstream cancel' \
    $'if let Some(cancel) = cancel {\n                let _ = cancel.send(ForwardResponseStop::Cancelled);\n            }\n            let _ = sender.send(ForwardingResponseFinalOutcome::Cancelled);' \
    $'let _ = sender.send(ForwardingResponseFinalOutcome::Cancelled);\n            if let Some(cancel) = cancel {\n                let _ = cancel.send(ForwardResponseStop::Cancelled);\n            }'
mutate 'registration after immediate publication attempt' \
    'let guard = delivery.as_ref().map(|delivery| delivery.register());' \
    'let guard = None;'
mutate 'transport trailers bypass private ordered validation' \
    $'if publish_before_driver_drain {\n        let trailers = match &mut source.trailers {' \
    $'if false {\n        let trailers = match &mut source.trailers {'
mutate 'actor completion bypasses trailer publication' \
    'let mut published_trailers = Some(published_trailers);' \
    'let mut published_trailers = None;'
mutate 'completion before delivery wait' 'match source.complete().await {' \
    'match Ok(()) {'
mutate 'unguarded Completed terminal transition' \
    'self.poll_terminal(context, ForwardingTerminalOutcome::Completed)' \
    'self.poll_terminal(context, ForwardingTerminalOutcome::Failed)'
mutate_downstream 'forwarded final chunk drops disposition ownership' \
    'final_disposition: Option<ForwardingResponseFinalDisposition>' \
    'final_disposition: Option<()> '
mutate_downstream 'downstream chunk drops its guard before settling disposition' \
    'final_disposition.take();' \
    'let _ = final_disposition;'
mutate_downstream 'downstream partial chunk drop bypasses cancellation' \
    $'if let Self::Forwarded {\n            final_disposition, ..\n        } = self\n        {\n            final_disposition.take();\n        }' \
    $'if let Self::Forwarded {\n            chunk,\n            offset,\n            final_disposition,\n            ..\n        } = self\n        {\n            if *offset == chunk.len() {\n                final_disposition.take();\n            }\n        }'
mutate_downstream 'forwarded buffer reports partial delivery' \
    'if *offset == chunk.len()' \
    'if *offset <= chunk.len()'
mutate_downstream 'forwarded buffer delivery escapes the full-consumption guard' \
    $'if *offset == chunk.len()\n                    && let Some(disposition) = final_disposition.as_mut()\n                {\n                    disposition.delivered();\n                }' \
    $'if *offset == chunk.len() {}\n                if let Some(disposition) = final_disposition.as_mut() {\n                    disposition.delivered();\n                }'
mutate_downstream 'fixed final omits disposition ownership' \
    '.retain_final_disposition(disposition);' \
    '.retain_final_disposition_placeholder(disposition);'
mutate_downstream 'fixed final marks completion before attaching disposition' \
    $'.retain_final_disposition(disposition);\n                        self.trailers_done = true;' \
    $'self.trailers_done = true;\n                        self.pending_h1_final\n                            .as_mut()\n                            .expect("an exact-length response retains its final chunk")\n                            .retain_final_disposition(disposition);'

printf 'shared forwarding response ownership mutation tests passed (%d mutations)\n' "$mutations"
