#!/usr/bin/env python3
"""Enforce the C05 upgrade and repository-owned Hyper dependency families."""

import os
import pathlib
import re
import sys
import tomllib


ROOT = pathlib.Path(os.environ.get("UPGRADE_DEPENDENCY_ROOT", pathlib.Path(__file__).resolve().parent.parent))
ROOT_MANIFEST = ROOT / "Cargo.toml"
RUNTIME_MANIFEST = ROOT / "crates/http-access-runtime/Cargo.toml"
CONSUMER_MANIFEST = ROOT / "fixtures/consumer-harness/Cargo.toml"
RUNTIME_SOURCE = ROOT / "crates/http-access-runtime/src/upgrade_runtime.rs"
RELAY_SOURCE = ROOT / "crates/http-access-runtime/src/upgrade_relay.rs"
CAPACITY_SOURCE = ROOT / "crates/http-access-runtime/src/upgrade_relay/capacity.rs"
LOCKFILES = (
    ROOT / "Cargo.lock",
    ROOT / "fixtures/consumer-harness/Cargo.lock",
)
EXPECTED = {
    "allocator-api2": "=0.2.21",
    "flate2": {"version": "=1.1.9", "default-features": False, "features": ["rust_backend"]},
    "httparse": "=1.10.1",
    "rand": "=0.10.3",
    "zeroize": "=1.9.0",
}
EXPECTED_HYPER = {
    "version": "=1.10.1",
    "default-features": False,
    "features": ["client", "http1", "http2", "server"],
}
EXPECTED_HTTP_FAMILY = {
    "http": "=1.4.2",
    "http-body": "=1.0.1",
    "http-body-util": {
        "version": "=0.1.3",
        "default-features": False,
        "features": ["channel"],
    },
    "h2": "=0.4.16",
    "hyper-util": {
        "version": "=0.1.20",
        "default-features": False,
        "features": ["tokio"],
    },
}
RESOLVED = {
    "allocator-api2": "0.2.21",
    "flate2": "1.1.9",
    "httparse": "1.10.1",
    "miniz_oxide": "0.8.9",
    "rand": "0.10.3",
    "zeroize": "1.9.0",
    "http": "1.4.2",
    "http-body": "1.0.1",
    "http-body-util": "0.1.3",
    "h2": "0.4.16",
    "hyper-util": "0.1.20",
}
FORBIDDEN = {
    "chrono",
    "tokio-tungstenite",
    "tungstenite",
    "websocket",
    "websocket-codec",
    "websocket-lite",
}
DEPENDENCY_TABLES = {"dependencies", "dev-dependencies", "build-dependencies"}


def fail(message: str) -> None:
    print(f"P11 C05 upgrade dependency shape violation: {message}", file=sys.stderr)
    raise SystemExit(1)


def load(path: pathlib.Path) -> dict[str, object]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"cannot read {path.relative_to(ROOT)}: {error}")


def dependencies(document: object, table: tuple[str, ...] = ()):
    if not isinstance(document, dict):
        return
    for key, value in document.items():
        child = (*table, key)
        if key in DEPENDENCY_TABLES and isinstance(value, dict):
            for authored, specification in value.items():
                package = specification.get("package", authored) if isinstance(specification, dict) else authored
                if not isinstance(package, str):
                    fail(f"dependency {authored} has a non-string package name")
                yield authored, package, child
        elif isinstance(value, dict):
            yield from dependencies(value, child)


root = load(ROOT_MANIFEST)
workspace = root.get("workspace")
workspace_dependencies = workspace.get("dependencies") if isinstance(workspace, dict) else None
if not isinstance(workspace_dependencies, dict):
    fail("root manifest lacks [workspace.dependencies]")
for name, expected in EXPECTED.items():
    if workspace_dependencies.get(name) != expected:
        fail(f"workspace {name} specification must be exactly {expected!r}, found {workspace_dependencies.get(name)!r}")
if workspace_dependencies.get("hyper") != EXPECTED_HYPER:
    fail(
        "workspace Hyper specification must be the exact local client/server union "
        f"{EXPECTED_HYPER!r}, found {workspace_dependencies.get('hyper')!r}"
    )
for name, expected in EXPECTED_HTTP_FAMILY.items():
    if workspace_dependencies.get(name) != expected:
        fail(
            f"workspace {name} specification must be exactly {expected!r}, "
            f"found {workspace_dependencies.get(name)!r}"
        )
expected_root_patch = {
    "h2": {"path": "third_party/h2"},
    "hyper": {"path": "third_party/hyper"},
}
patch = root.get("patch")
if not isinstance(patch, dict) or patch.get("crates-io") != expected_root_patch:
    fail(f"root crates.io patch must be exactly {expected_root_patch!r}")
consumer = load(CONSUMER_MANIFEST)
expected_consumer_patch = {
    "h2": {"path": "../../third_party/h2"},
    "hyper": {"path": "../../third_party/hyper"},
}
consumer_patch = consumer.get("patch")
if (
    not isinstance(consumer_patch, dict)
    or consumer_patch.get("crates-io") != expected_consumer_patch
):
    fail(
        "consumer crates.io patch must be exactly "
        f"{expected_consumer_patch!r}"
    )

runtime = load(RUNTIME_MANIFEST)
runtime_dependencies = runtime.get("dependencies")
if not isinstance(runtime_dependencies, dict):
    fail("runtime manifest lacks [dependencies]")
for name in EXPECTED:
    if runtime_dependencies.get(name) != {"workspace": True}:
        fail(f"runtime {name} dependency must inherit the workspace specification")
if runtime_dependencies.get("hyper") != {"workspace": True}:
    fail("runtime Hyper dependency must inherit the workspace specification")
for name in ("http", "http-body", "http-body-util", "hyper-util"):
    if runtime_dependencies.get(name) != {"workspace": True}:
        fail(f"runtime {name} dependency must inherit the workspace specification")
runtime_dev_dependencies = runtime.get("dev-dependencies")
if not isinstance(runtime_dev_dependencies, dict):
    fail("runtime manifest lacks [dev-dependencies]")
if runtime_dev_dependencies.get("h2") != {"workspace": True}:
    fail("runtime H2 development dependency must inherit the workspace specification")
if "hyper" in runtime_dev_dependencies:
    fail("runtime must not duplicate Hyper in development dependencies")

flate2_occurrences = []
parser_occurrences = {"allocator-api2": [], "httparse": []}
for manifest in ROOT.rglob("Cargo.toml"):
    if "target" in manifest.parts or ".git" in manifest.parts:
        continue
    for authored, package, table in dependencies(load(manifest)):
        if package in EXPECTED and authored != package:
            fail(f"shared dependency {package} uses unexpected authored alias {authored} in {manifest.relative_to(ROOT)}:{'.'.join(table)}")
        if package == "flate2":
            flate2_occurrences.append((manifest.relative_to(ROOT), table))
        if package in parser_occurrences:
            parser_occurrences[package].append((manifest.relative_to(ROOT), table))
        if package in FORBIDDEN:
            fail(f"forbidden dependency {package} authored as {authored} in {manifest.relative_to(ROOT)}:{'.'.join(table)}")

expected_flate2_occurrences = [
    (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
    (pathlib.Path("crates/http-access-runtime/Cargo.toml"), ("dependencies",)),
]
if sorted(flate2_occurrences) != sorted(expected_flate2_occurrences):
    fail(f"flate2 authored placements must be exactly {expected_flate2_occurrences!r}, found {flate2_occurrences!r}")

expected_parser_occurrences = {
    "allocator-api2": [
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (pathlib.Path("crates/http-access-runtime/Cargo.toml"), ("dependencies",)),
    ],
    "httparse": [
        (pathlib.Path("Cargo.toml"), ("workspace", "dependencies")),
        (pathlib.Path("crates/http-access-runtime/Cargo.toml"), ("dependencies",)),
        (pathlib.Path("third_party/hyper/Cargo.toml"), ("dependencies",)),
    ],
}
for name, expected_occurrences in expected_parser_occurrences.items():
    if sorted(parser_occurrences[name]) != sorted(expected_occurrences):
        fail(
            f"{name} authored placements must be exactly {expected_occurrences!r}, "
            f"found {parser_occurrences[name]!r}"
        )

for lockfile in LOCKFILES:
    document = load(lockfile)
    packages = document.get("package")
    if not isinstance(packages, list):
        fail(f"{lockfile.relative_to(ROOT)} lacks package records")
    for forbidden in FORBIDDEN:
        if any(isinstance(package, dict) and package.get("name") == forbidden for package in packages):
            fail(f"{lockfile.relative_to(ROOT)} resolves forbidden package {forbidden}")
    for name, version in RESOLVED.items():
        versions = sorted(
            package.get("version")
            for package in packages
            if isinstance(package, dict) and package.get("name") == name and isinstance(package.get("version"), str)
        )
        if versions != [version]:
            fail(f"{lockfile.relative_to(ROOT)} resolved {name} versions must be exactly {[version]!r}, found {versions!r}")
    hyper = [
        package
        for package in packages
        if isinstance(package, dict) and package.get("name") == "hyper"
    ]
    if len(hyper) != 1 or hyper[0].get("version") != "1.10.1":
        fail(f"{lockfile.relative_to(ROOT)} must resolve exactly one Hyper 1.10.1 package")
    if "source" in hyper[0] or "checksum" in hyper[0]:
        fail(f"{lockfile.relative_to(ROOT)} Hyper must be the repository-owned path package")

try:
    runtime_source = RUNTIME_SOURCE.read_text(encoding="utf-8")
    relay_source = RELAY_SOURCE.read_text(encoding="utf-8")
    capacity_source = CAPACITY_SOURCE.read_text(encoding="utf-8")
except OSError as error:
    fail(f"cannot read pinned codec authority source: {error}")

runtime_bound = "pub(crate) const WEBSOCKET_INFLATE_STATE_BYTES: usize = 43_296;"
if runtime_source.count(runtime_bound) != 1:
    fail("pinned miniz_oxide InflateState payload authority must be exactly one 43,296-byte runtime constant")
def production_without_test_modules(source: str) -> str:
    # Capacity helpers live between test modules: splitting at the first cfg
    # would silently exclude production code. Skip balanced modules while
    # treating comments/string/character literals as opaque tokens.
    module = re.compile(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{")
    tokens = re.compile(r'''//[^\n]*|/\*.*?\*/|r(#{0,})".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])'|[{}]''', re.S)
    while match := module.search(source):
        depth = 1
        for token in tokens.finditer(source, match.end()):
            if token.group() == "{":
                depth += 1
            elif token.group() == "}":
                depth -= 1
                if depth == 0:
                    source = source[:match.start()] + source[token.end():]
                    break
        else:
            fail("cannot delimit codec test module")
    return source


production_relay = production_without_test_modules(relay_source)
production_runtime = production_without_test_modules(runtime_source)
production_capacity = production_without_test_modules(capacity_source)
if production_relay.count("WEBSOCKET_INFLATE_STATE_BYTES") != 3:
    fail("relay must use runtime InflateState authority for its single and three-slot checks")
production_codec = production_runtime + production_relay + production_capacity
for compressor_api in ("Compress::new", "fn compress_message(", "FlushCompress", "Compression::"):
    if compressor_api in production_codec:
        fail(f"production relay must not retain compressor API {compressor_api}")
if production_runtime.count("Decompress::new(false)") != 1 or production_runtime.count("Decompress::new(") != 1:
    fail("precommit upgrade reservation must construct one bounded decoder array")
if "std::array::from_fn(|index| (index < codec_count).then(|| Decompress::new(false)))" not in production_runtime:
    fail("decoder construction must be conditional on admitted fixed codec workspace")
if (production_relay + production_capacity).count("Decompress::new(") != 0:
    fail("post-101 relay must not construct a decoder")
authority_shape = """pub(crate) struct UpgradeCodecAuthority {
    bytes: usize,
    decoders: [Option<Decompress>; 3],
}"""
if production_runtime.count(authority_shape) != 1:
    fail("precommit codec authority must structurally own the allocated decoder")
if production_runtime.count("pub(crate) fn into_decoders(self) -> [Option<Decompress>; 3]") != 1:
    fail("precommit codec authority must expose one consuming decoder transfer")
if production_runtime.count("decoders,\n        },") != 1:
    fail("upgrade reservation must transfer the preallocated decoder into its codec authority")
if production_runtime.index("Decompress::new(false)") > production_runtime.index("Ok(UpgradeReservation {"):
    fail("decoder must be allocated before the upgrade reservation can commit")
charged_shape = """struct ChargedDecompress {
    decoder: Option<Decompress>,
    pool: Arc<WireBufferPool>,
    capacity_direction: Option<WebSocketDirection>,
}"""
if production_relay.count(charged_shape) != 1:
    fail("charged decoder wrapper must retain the pool until decoder return")
if production_relay.count("let [codec, client_capacity_codec, server_capacity_codec] = parts.codec.into_decoders();") != 1:
    fail("relay arena must consume exactly one preallocated decoder authority")
if production_relay.count("codec: Mutex::new(codec),") != 1:
    fail("relay pool must retain the preallocated decoder behind exclusive ownership")
if production_relay.count("fn charged_decompress(") != 1:
    fail("production relay must have exactly one charged decoder constructor")
if production_relay.count("self.charge_codec()") != 1:
    fail("charged decoder constructor must acquire the preallocated codec exactly once")
if production_relay.count("let decoder = decoder_guard.take().ok_or(RelayProtocolError::Allocation)?;") != 1:
    fail("charged decoder acquisition must take exclusive ownership from the pool")
if production_relay.count("let mut decoder = wire.charged_decompress()?;") != 1:
    fail("decompression must obtain its decoder only from the charged constructor")
if production_relay.count("decoder.reset(false);") != 1:
    fail("charged decoder must reset before reuse")
if production_relay.count("= Some(decoder);") != 1:
    fail("charged decoder must return exclusive ownership to the pool")
if "drop(decoder);" in (production_relay + production_capacity) or "drop(self.pool" in (production_relay + production_capacity):
    fail("decoder or codec pool must not be explicitly dropped before structural return")

# Keep workspace admission, array construction, exclusive directional slots,
# and return routing coherent rather than merely accepting extra references.
required_shapes = {
    "ordinary codec acquisition must require admitted workspace": (production_relay, "if self.codec_bytes < WEBSOCKET_INFLATE_STATE_BYTES {"),
    "directional codec acquisition must require all three admitted slots": (production_relay, "if self.codec_bytes < WEBSOCKET_INFLATE_STATE_BYTES * 3 {"),
    "codec slots must be derived from admitted workspace": (production_runtime, "let codec_count = projection.codec_workspace / WEBSOCKET_INFLATE_STATE_BYTES;"),
    "active processing must fund three codecs while other compression funds one": (production_runtime, "WEBSOCKET_INFLATE_STATE_BYTES * if message_processing.is_some() { 3 } else { 1 }"),
    "capacity codecs must use two fixed exclusive slots": (production_relay, "capacity_codecs: [Mutex<Option<Decompress>>; 2]"),
    "client capacity codec must retain transferred authority": (production_relay, "Mutex::new(client_capacity_codec)"),
    "server capacity codec must retain transferred authority": (production_relay, "Mutex::new(server_capacity_codec)"),
    "capacity acquisition must retain its return direction": (production_relay, "capacity_direction: Some(direction)"),
    "ordinary acquisition must retain its ordinary return slot": (production_relay, "capacity_direction: None"),
    "decoder return must select its original directional slot": (production_relay, ".map_or(&self.pool.codec, |direction| {"),
    "decoder return must preserve independent server slot": (production_relay, "[usize::from(direction == WebSocketDirection::UpstreamToClient)]"),
}
for message, (source, shape) in required_shapes.items():
    expected_count = 2 if message == "active processing must fund three codecs while other compression funds one" else 1
    if source.count(shape) != expected_count:
        fail(message)
capacity_take = """let decoder = self.capacity_codecs[index]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or(RelayProtocolError::Allocation)?;"""
if production_relay.count(capacity_take) != 1:
    fail("capacity decoder acquisition must take exclusive ownership")
if production_capacity.count("Some(wire.capacity_decompress(direction)?)") != 2:
    fail("both capacity validators must borrow admitted directional codecs")
if production_capacity.count("Zeroizing::new([0_u8; 8192])") != 2:
    fail("capacity relay and validator must retain fixed 8 KiB payload workspace")

print("P11 C05 upgrade dependency shape passed")
