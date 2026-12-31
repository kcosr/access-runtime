#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

python3 - "$ROOT" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
forwarding_path = root / "crates/http-access-runtime/src/forwarding_response.rs"
downstream_path = root / "crates/http-access-runtime/src/downstream_response.rs"
forwarding_source = forwarding_path.read_text(encoding="utf-8")
downstream_source = downstream_path.read_text(encoding="utf-8")


def mask_non_code(text: str) -> str:
    output = []
    index = 0
    state = "code"
    depth = 0
    hashes = 0
    while index < len(text):
        char = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if state == "line":
            output.append("\n" if char == "\n" else " ")
            state = "code" if char == "\n" else state
            index += 1
        elif state == "block":
            if char == "/" and following == "*":
                output.extend((" ", " "))
                depth += 1
                index += 2
            elif char == "*" and following == "/":
                output.extend((" ", " "))
                depth -= 1
                state = "code" if depth == 0 else state
                index += 2
            else:
                output.append("\n" if char == "\n" else " ")
                index += 1
        elif state == "string":
            output.append("\n" if char == "\n" else " ")
            index += 1
            if char == "\\" and index < len(text):
                output.append("\n" if text[index] == "\n" else " ")
                index += 1
            elif char == '"':
                state = "code"
        elif state == "raw":
            terminator = '"' + "#" * hashes
            if text.startswith(terminator, index):
                output.extend(" " * len(terminator))
                index += len(terminator)
                state = "code"
            else:
                output.append("\n" if char == "\n" else " ")
                index += 1
        elif state == "char":
            output.append("\n" if char == "\n" else " ")
            index += 1
            if char == "\\" and index < len(text):
                output.append("\n" if text[index] == "\n" else " ")
                index += 1
            elif char == "'":
                state = "code"
        elif char == "/" and following == "/":
            output.extend((" ", " "))
            index += 2
            state = "line"
        elif char == "/" and following == "*":
            output.extend((" ", " "))
            index += 2
            state = "block"
            depth = 1
        elif char == '"':
            output.append(" ")
            index += 1
            state = "string"
        elif char == "r":
            raw = re.match(r'r(#+)?"', text[index:])
            if raw is None:
                output.append(char)
                index += 1
            else:
                opener = raw.group(0)
                output.extend(" " * len(opener))
                index += len(opener)
                hashes = len(raw.group(1) or "")
                state = "raw"
        elif char == "'":
            lifetime = re.match(r"'[A-Za-z_][A-Za-z0-9_]*", text[index:])
            end = index + len(lifetime.group(0)) if lifetime else index
            if lifetime and (end >= len(text) or text[end] != "'"):
                output.extend(lifetime.group(0))
                index = end
            else:
                output.append(" ")
                index += 1
                state = "char"
        else:
            output.append(char)
            index += 1
    return "".join(output)


def production_source(source: str, name: str) -> str:
    masked = mask_non_code(source)
    test_module = re.search(
        r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*mod\s+tests\s*\{",
        masked,
    )
    if test_module is None:
        raise SystemExit(f"{name} must retain its cfg(test) module")
    return masked[: test_module.start()]


forwarding = production_source(forwarding_source, forwarding_path.name)
downstream = production_source(downstream_source, downstream_path.name)


def item(production: str, name: str, after: str | None = None) -> str:
    start = 0
    if after is not None:
        start = production.find(after)
        if start == -1:
            raise ValueError(f"missing owner for production {name} function")
    declaration = re.search(
        rf"\bfn\s+{re.escape(name)}\s*(?:<[^>{{}}]*>)?\s*\(",
        production[start:],
    )
    if declaration is None:
        raise ValueError(f"missing production {name} function")
    declaration_start = start + declaration.start()
    declaration_end = start + declaration.end()
    opening = production.find("{", declaration_end)
    depth = 0
    for index in range(opening, len(production)):
        if production[index] == "{":
            depth += 1
        elif production[index] == "}":
            depth -= 1
            if depth == 0:
                return production[declaration_start : index + 1]
    raise ValueError(f"unterminated production {name} function")


def require(pattern: str, text: str, description: str) -> None:
    if re.search(pattern, text, re.S) is None:
        raise ValueError(description)


def ordered(text: str, tokens: list[str], description: str) -> None:
    cursor = 0
    for token in tokens:
        found = text.find(token, cursor)
        if found == -1:
            raise ValueError(description)
        cursor = found + len(token)


try:
    require(
        r"struct\s+ForwardingResponseDeliveryGuard\s*\{[^}]*Weak\s*<\s*ForwardingResponseDeliveryTrackerInner\s*>",
        forwarding,
        "delivery guards must retain the tracker weakly",
    )
    require(
        r"fn\s+ready\s*\([^)]*\)[^{]*\{[^}]*outstanding\s*==\s*0\s*&&\s*self\.end_observed",
        forwarding,
        "delivery readiness must require both zero outstanding chunks and end acknowledgement",
    )
    ordered(item(forwarding, "drop", "impl Drop for ForwardingResponseDeliveryGuard"), ["active.swap(false", "tracker.upgrade()", ".outstanding", ".checked_sub(1)"],
            "the final delivery-guard drop must decrement outstanding delivery")
    ordered(item(forwarding, "register"), [".outstanding", ".checked_add(1)", ".pending.push_back"],
            "chunk registration must increment and append to the FIFO before publication")
    require(r"\.pending\s*\.pop_front\s*\(", item(forwarding, "take_next"),
            "public chunk delivery must consume the FIFO head")
    ordered(item(forwarding, "rollback_tail"), [".pending", ".back()", "Arc::ptr_eq", ".pending.pop_back()", ".checked_sub(1)"],
            "failed publication must roll back only the exact FIFO tail")
    require(
        r"let\s+delivery\s*=\s*downstream_abort\s*\.\s*as_ref\s*\(\s*\)\s*\.\s*map\s*\(",
        item(forwarding, "spawn", "impl ForwardingResponseBody"),
        "delivery tracking must be enabled only with a downstream abort capability",
    )
    ordered(item(forwarding, "poll_data", "impl ForwardingResponseBody"), ["tracker.take_next()", "ForwardingResponseChunk::delivered"],
            "public body polling must attach the next registered guard to the delivered chunk")
    ordered(
        item(forwarding, "poll_end_metadata", "impl ForwardingResponseBody"),
        [
            "Pin::new(&mut self.published_trailers).poll(context)",
            "self.trailers = PublishedTrailerState::Ready(trailers)",
            "delivery.acknowledge_end()",
        ],
        "end-metadata polling must observe and retain published trailers before acknowledging end",
    )
    ordered(
        item(forwarding, "poll_trailers", "impl ForwardingResponseBody"),
        ["self.poll_end_metadata(context)", "self.poll_actor_completion(context)"],
        "ordinary trailer polling must validate end metadata before awaiting actor completion",
    )
    handoff = item(forwarding, "handoff_final_delivery", "impl ForwardingResponseBody")
    require(
        r"self\.cancel\s*\.\s*take\s*\(",
        handoff,
        "final delivery handoff must transfer downstream cancellation ownership",
    )
    require(
        r"self\s*\.\s*actor_completion\s*\.\s*take\s*\(",
        handoff,
        "final delivery handoff must transfer actor completion ownership",
    )
    require(
        r"self\.resources\s*\.\s*take\s*\(",
        handoff,
        "final delivery handoff must transfer response resource ownership",
    )
    ordered(
        handoff,
        [
            "tokio::spawn(async move",
            "disposition.await",
            "Ok(ForwardingResponseFinalOutcome::Delivered)",
            "actor_completion.await",
            "Ok(ForwardingResponseFinalOutcome::Cancelled) | Err(_)",
            "cancel.send(ForwardResponseStop::Cancelled)",
            "actor_completion.await",
            "Ok(ForwardingResponseFinalOutcome::Failed)",
            "cancel.send(ForwardResponseStop::Failed)",
            "actor_completion.await",
            "drop(resources)",
            "self.trailers = PublishedTrailerState::Delivered",
        ],
        "final delivery handoff must spawn bounded cleanup, distinguish cancellation from failure, await the actor, retain resources, and consume trailers",
    )
    if handoff.count("drop(resources)") != 1:
        raise ValueError("final delivery cleanup must release transferred resources exactly once")
    ordered(
        item(forwarding, "drop", "impl Drop for ForwardingResponseFinalDisposition"),
        [
            "self.sender.take()",
            ".cancel",
            ".take()",
            "cancel.send(ForwardResponseStop::Cancelled)",
            "sender.send(ForwardingResponseFinalOutcome::Cancelled)",
        ],
        "an incomplete final disposition must synchronously cancel before signalling Cancelled",
    )
    ordered(item(forwarding, "run_forward_response_pump"), ["delivery.register()", ".try_send", ".send_data", "delivery.rollback_tail"],
            "the response pump must register before send and roll back an unsent FIFO tail")
    pump = item(forwarding, "run_forward_response_pump")
    ordered(
        pump,
        [
            "source.poll_trailers_ready",
            "publish_before_driver_drain",
            "published_trailers",
            "source.poll_completed_h2_driver_cleanup",
            "finish_forward_response_pump_after_end_publication",
        ],
        "the response pump must publish checked H2 end metadata before independent request-half cleanup",
    )
    require(
        r"if\s+publish_before_driver_drain\s*\{\s*let\s+trailers\s*=\s*match\s+&mut\s+source\.trailers",
        pump,
        "checked H2 end publication must have its own pre-driver branch",
    )
    if pump.count("trailers.map(private_response_trailers).transpose()") != 2:
        raise ValueError("H2 and H1 must each validate one owned trailer value")
    require(
        r"let\s+mut\s+published_trailers\s*=\s*Some\s*\(\s*published_trailers\s*\)",
        pump,
        "the response pump must retain exactly one end-publication sender",
    )
    ordered(
        item(forwarding, "finish_forward_response_pump_after_end_publication"),
        [
            "delivery.begin_wait()",
            "drop(publication)",
            "select_delivery_event_after_h2_end",
            "source.complete().await",
        ],
        "Completed must follow data closure, end publication, and delivery acknowledgement",
    )
    require(r"ForwardingTerminalOutcome\s*::\s*Completed", item(forwarding, "complete"),
            "the guarded completion path must own the Completed terminal transition")
    require(
        r"Forwarded\s*\{[^}]*chunk\s*:\s*ForwardingResponseChunk[^}]*final_disposition\s*:\s*Option\s*<\s*ForwardingResponseFinalDisposition\s*>",
        downstream,
        "forwarded downstream chunks must retain final disposition ownership",
    )
    require(
        r"fn\s+drop\s*\([^)]*\)\s*\{\s*if\s+let\s+Self::Forwarded\s*\{\s*final_disposition\s*,\s*\.\.\s*\}\s*=\s*self\s*\{\s*final_disposition\.take\s*\(\s*\)\s*;\s*\}\s*\}",
        item(downstream, "drop", "impl Drop for DownstreamBodyChunk"),
        "every forwarded downstream chunk drop must unconditionally settle final disposition before field-owned delivery guards drop",
    )
    advance = item(downstream, "advance", "impl Buf for DownstreamBodyChunk")
    require(
        r"\*offset\s*\+=\s*count\s*;\s*if\s+\*offset\s*==\s*chunk\.len\s*\(\s*\)\s*&&\s*let\s+Some\s*\(\s*disposition\s*\)\s*=\s*final_disposition\.as_mut\s*\(\s*\)\s*\{\s*disposition\.delivered\s*\(\s*\)",
        advance,
        "forwarded buffer advance must signal delivery only after full chunk consumption",
    )
    if advance.count("disposition.delivered()") != 1:
        raise ValueError("forwarded buffer advance must have exactly one full-consumption delivery signal")
    ordered(
        item(downstream, "poll_h1_fixed_final", "impl DownstreamResponseBody"),
        ["H1FixedValidation::Handoff(disposition)", "retain_final_disposition(disposition)", "self.trailers_done = true"],
        "fixed-length H1 final publication must attach disposition ownership before marking trailers done",
    )
except ValueError as error:
    print(f"shared forwarding response ownership violation: {error}", file=sys.stderr)
    raise SystemExit(1)

print("shared forwarding response delivery ownership gate passed")
PY
