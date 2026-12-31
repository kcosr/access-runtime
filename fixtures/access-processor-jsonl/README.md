# Processor JSON-lines v1 fixtures

This directory is the language-neutral corpus for `processor_jsonl_v1`, the
persistent sequential stdio projection of semantic processor protocol v2.
Line ceilings exclude the terminating LF. The framing cases cover LF, CRLF,
blank, overlong, and unterminated records. Typed decoding separately rejects
non-object roots, duplicate or unknown members, invalid UTF-8/Unicode scalar
values, explicit null for optional members, and trailing non-whitespace bytes.

`corpus.json` covers positive and negative startup, both admitted invocation
events, strict request facts and grants, effects and failure results, inline
empty/multiline/JSON source text, request/metadata/replacement limits, and
framing. Result coverage includes output list and identifier wire-shape limits
even though well-formed nonempty outputs remain application-invalid for this
profile. Each case is classified as `valid`, worker-fatal `codec_invalid`, or
nonfatal `application_invalid`. The last class is structurally decodable and
must reach expansion plus the common result/effect validator. `source_vector`
identifies the common semantic vector from which a request projection is
derived.

Every object-backed case also declares whether its standalone JSON Schema is
expected to accept it. This intentionally differs for context-sensitive cases:
for example, a stale basis revision or replacement over a negotiated grant is
schema-valid but application-invalid. The Python corpus check executes the
published schemas with its stdlib-only keyword evaluator, and the Rust
conformance test independently checks codec/application classification.

Run these checks from the repository root with Python 3.11 or later.
The [JSON-lines guide](../../docs/processors.md#json-lines-stdio) describes
which requests and effects are allowed.

```sh
cd fixtures/access-processor-jsonl
python3 reference_exerciser.py --check-corpus corpus.json
python3 reference_exerciser.py --self-test-schema
```

The corpus check audits every schema before evaluating records and fails loudly
if a schema contains a keyword the stdlib evaluator does not implement or a
reference other than a local JSON Pointer. The focused schema self-test covers
both rejection paths so additions cannot silently weaken conformance checking.

To run it as a sequential child from this directory, use
`python3 reference_exerciser.py`. It waits on stdin for the exact hello,
writes ready, then answers one invoke
at a time with `continue` and required complete coverage. EOF at a record
boundary is successful graceful stop; partial records and codec faults exit 3.
Stdout is protocol only. As a script-runtime example it uses ordinary JSON
parser storage and does not promise the Rust caller's memory-zeroization
properties.
