use std::future::pending;
use std::sync::Arc;

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use base64::Engine as _;
use rustls::ClientConfig;
use serde_json::Value;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

use crate::anchors::{CanonicalRoots, logical_union, parse_certificate_pem};
use crate::{
    CUSTOM_COMPONENT_RETAINED_CEILING, EFFECTIVE_PLAN_CONTROL_BYTES, GENERATION_CONTROL_BYTES,
    MAX_CUSTOM_DER_BYTES, MAX_CUSTOM_PEM_BYTES, MAX_DISTINCT_AUTHORED_SOURCES,
    MAX_SYSTEM_DER_BYTES, MAX_SYSTEM_ROOTS, SYSTEM_COMPONENT_RETAINED_CEILING,
    TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE, TRUST_SOURCE_WORKSPACE_CONTROL_BYTES, TlsClientTrustMode,
    TlsClientTrustPlan, TlsTrustFileSource, TlsTrustGeneration, TlsTrustLoadError,
    TlsTrustLoadLimits, TlsTrustLoadWorkspace, TlsTrustRevalidationProgress,
    WORKSPACE_SCRATCH_BYTES,
};

const PKI_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../access-flow-conformance/data/tls-pki-v1.json"
));
const MATRIX_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../access-flow-conformance/data/tls-certificate-matrix-v1.json"
));

#[derive(Default)]
struct NeverCancelled;

impl AccessCancellation for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(pending())
    }
}

struct AlwaysCancelled;

impl AccessCancellation for AlwaysCancelled {
    fn is_cancelled(&self) -> bool {
        true
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(async {})
    }
}

fn fixture_root() -> Vec<u8> {
    let fixture: Value = serde_json::from_str(PKI_FIXTURE).expect("fixture parses");
    decode(
        fixture["trust_anchors_der_base64"][0]
            .as_str()
            .expect("root string"),
    )
}

fn matrix_root() -> Vec<u8> {
    let fixture: Value = serde_json::from_str(MATRIX_FIXTURE).expect("fixture parses");
    decode(fixture["root_der_base64"].as_str().expect("root string"))
}

fn decode(value: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .expect("base64 fixture")
}

fn pem(certificates: &[Vec<u8>]) -> Vec<u8> {
    certificates
        .iter()
        .map(|certificate| {
            pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, certificate)
                .expect("fixture PEM")
        })
        .collect::<String>()
        .into_bytes()
}

#[cfg(unix)]
fn secure_tempdir() -> tempfile::TempDir {
    let home = std::env::var_os("HOME").expect("HOME is set");
    let directory = tempfile::Builder::new()
        .prefix(".access-tls-trust-test-")
        .tempdir_in(home)
        .expect("secure tempdir");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .expect("secure tempdir mode");
    directory
}

#[cfg(unix)]
fn write_secure(path: &Path, contents: &[u8]) {
    fs::write(path, contents).expect("write fixture");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("secure fixture mode");
}

fn system_plan() -> TlsClientTrustPlan {
    TlsClientTrustPlan::new(TlsClientTrustMode::System, None).expect("system plan")
}

fn custom_plan(source: &TlsTrustFileSource) -> TlsClientTrustPlan {
    TlsClientTrustPlan::new(
        TlsClientTrustMode::Custom,
        Some(source.authored_source_id()),
    )
    .expect("custom plan")
}

fn system_plus_custom_plan(source: &TlsTrustFileSource) -> TlsClientTrustPlan {
    TlsClientTrustPlan::new(
        TlsClientTrustMode::SystemPlusCustom,
        Some(source.authored_source_id()),
    )
    .expect("system-plus-custom plan")
}

fn permissive_load_limits() -> TlsTrustLoadLimits {
    TlsTrustLoadLimits::new(u64::MAX, u64::MAX).expect("positive test limits")
}

fn load_workspace(
    generation: TlsTrustGeneration,
    plans: impl IntoIterator<Item = TlsClientTrustPlan>,
) -> Result<TlsTrustLoadWorkspace, TlsTrustLoadError> {
    TlsTrustLoadWorkspace::new(generation, plans, permissive_load_limits())
}

fn synthetic_source(name: &str) -> TlsTrustFileSource {
    #[cfg(unix)]
    let path = PathBuf::from(format!("/home/example/{name}.pem"));
    #[cfg(windows)]
    let path = PathBuf::from(format!(r"C:\example\{name}.pem"));
    TlsTrustFileSource::new(path).expect("synthetic absolute source")
}

#[test]
fn generation_and_mode_source_matrix_are_strict() {
    assert_eq!(
        TlsTrustGeneration::new(0),
        Err(TlsTrustLoadError::InvalidPlan)
    );
    #[cfg(unix)]
    let path = "/home/example/roots.pem";
    #[cfg(windows)]
    let path = r"C:\example\roots.pem";
    let source = TlsTrustFileSource::new(path)
        .expect("strict path")
        .authored_source_id();
    for (mode, with_source, valid) in [
        (TlsClientTrustMode::System, false, true),
        (TlsClientTrustMode::System, true, false),
        (TlsClientTrustMode::Custom, false, false),
        (TlsClientTrustMode::Custom, true, true),
        (TlsClientTrustMode::SystemPlusCustom, false, false),
        (TlsClientTrustMode::SystemPlusCustom, true, true),
        (TlsClientTrustMode::Insecure, false, true),
        (TlsClientTrustMode::Insecure, true, false),
    ] {
        assert_eq!(
            TlsClientTrustPlan::new(mode, with_source.then_some(source)).is_ok(),
            valid
        );
    }
}

#[test]
#[cfg(unix)]
fn authored_paths_reject_noncanonical_or_unbounded_shapes() {
    for path in [
        "",
        ".",
        "/",
        "relative/roots.pem",
        "/a//roots.pem",
        "/a/./roots.pem",
        "/a/../roots.pem",
    ] {
        assert!(
            TlsTrustFileSource::new(path)
                .is_err_and(|error| error == TlsTrustLoadError::InvalidPlan)
        );
    }
    let excessive = format!("/{}", "a/".repeat(257));
    assert_eq!(
        TlsTrustFileSource::new(excessive).err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );
}

#[test]
fn custom_pem_is_strict_bounded_and_duplicate_free() {
    let root = fixture_root();
    assert!(CanonicalRoots::custom(vec![root.clone()]).is_ok());
    assert_eq!(
        CanonicalRoots::custom(vec![root.clone(), root.clone()]).err(),
        Some(TlsTrustLoadError::InvalidMaterial)
    );
    assert_eq!(
        parse_certificate_pem(b"not pem").err(),
        Some(TlsTrustLoadError::InvalidMaterial)
    );
    assert_eq!(
        parse_certificate_pem(
            [
                b"-----BEGIN PRIVATE ".as_slice(),
                b"KEY-----\nAA==\n-----END PRIVATE KEY-----",
            ]
            .concat()
            .as_slice(),
        )
        .err(),
        Some(TlsTrustLoadError::InvalidMaterial)
    );
    assert_eq!(
        CanonicalRoots::custom(vec![vec![0; crate::MAX_DER_CERTIFICATE_BYTES + 1]]).err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );
}

#[test]
fn system_roots_deduplicate_and_union_is_exact() {
    let first = fixture_root();
    let second = matrix_root();
    let system =
        CanonicalRoots::system(vec![first.clone(), first.clone()]).expect("system deduplicates");
    let custom = CanonicalRoots::custom(vec![first, second]).expect("custom roots");
    let (union, der_bytes) = logical_union(&system, &custom).expect("logical union");
    assert_eq!(union.len(), 2);
    assert_eq!(
        der_bytes,
        union
            .iter()
            .map(|certificate| certificate.len())
            .sum::<usize>()
    );
}

#[test]
#[cfg(unix)]
fn workspace_loads_revalidates_and_prepares_custom_trust() {
    let directory = secure_tempdir();
    let path = directory.path().join("roots.pem");
    write_secure(&path, &pem(&[fixture_root()]));
    let source = TlsTrustFileSource::new(&path).expect("source");
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let plan = custom_plan(&source);
    let mut workspace = load_workspace(generation, [plan]).expect("workspace");
    assert_eq!(
        workspace.descriptor_projection().expect("descriptors"),
        TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE + 1
    );
    workspace
        .load_custom(&source, &NeverCancelled)
        .expect("custom roots");
    assert_eq!(
        workspace
            .revalidate_next(&NeverCancelled)
            .expect("revalidation"),
        TlsTrustRevalidationProgress::Complete
    );
    let candidate = workspace.finalize().expect("candidate");
    let prepared = candidate.prepared(&plan).expect("registered plan");
    assert_eq!(prepared.mode(), TlsClientTrustMode::Custom);
    assert_eq!(prepared.resource_projection().anchor_count(), 1);
    let builder = ClientConfig::builder();
    let _ = prepared
        .install_into_rustls_builder(builder)
        .expect("activation")
        .with_no_client_auth();
    let projection = candidate.resource_projection();
    assert_eq!(projection.distinct_authored_sources(), 1);
    assert_eq!(projection.unique_canonical_sources(), 1);
    assert!(projection.retained_bytes() >= GENERATION_CONTROL_BYTES + EFFECTIVE_PLAN_CONTROL_BYTES);
    assert!(projection.working_bytes() >= projection.retained_bytes());
}

#[test]
#[cfg(unix)]
fn aggregate_projection_charges_generation_and_shared_components_once() {
    let directory = secure_tempdir();
    let path = directory.path().join("roots.pem");
    write_secure(&path, &pem(&[matrix_root()]));
    let source = TlsTrustFileSource::new(&path).expect("source");
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let custom = custom_plan(&source);
    let combined = TlsClientTrustPlan::new(
        TlsClientTrustMode::SystemPlusCustom,
        Some(source.authored_source_id()),
    )
    .expect("combined plan");
    let mut workspace =
        load_workspace(generation, [system_plan(), custom, combined]).expect("workspace");
    workspace
        .load_system_injected(vec![fixture_root()], false, &NeverCancelled)
        .expect("system roots");
    workspace
        .load_custom(&source, &NeverCancelled)
        .expect("custom roots");
    assert_eq!(
        workspace
            .revalidate_next(&NeverCancelled)
            .expect("revalidation"),
        TlsTrustRevalidationProgress::Complete
    );
    let candidate = workspace.finalize().expect("candidate");
    let system = candidate.prepared(&system_plan()).expect("system");
    let custom = candidate.prepared(&custom).expect("custom");
    let combined = candidate.prepared(&combined).expect("combined");
    let projection = crate::aggregate_tls_client_trust_projection(&[
        Arc::clone(&system),
        Arc::clone(&custom),
        Arc::clone(&combined),
        Arc::clone(&combined),
    ])
    .expect("aggregate projection");

    assert_eq!(projection.anchor_count(), 2);
    assert_eq!(
        projection.der_bytes(),
        u64::try_from(fixture_root().len() + matrix_root().len()).unwrap()
    );
    assert_eq!(
        projection.retained_bytes(),
        candidate.resource_projection().retained_bytes()
    );
    assert!(
        projection.retained_bytes()
            >= system
                .resource_projection()
                .retained_bytes()
                .checked_add(custom.resource_projection().retained_bytes())
                .and_then(|value| value.checked_add(EFFECTIVE_PLAN_CONTROL_BYTES))
                .and_then(|value| value.checked_add(GENERATION_CONTROL_BYTES))
                .unwrap()
    );
}

#[test]
#[cfg(unix)]
fn workspace_limits_enforce_exact_initial_and_next_source_boundaries() {
    assert_eq!(
        TlsTrustLoadLimits::new(0, 1),
        Err(TlsTrustLoadError::ResourceLimit)
    );
    assert_eq!(
        TlsTrustLoadLimits::new(1, 0),
        Err(TlsTrustLoadError::ResourceLimit)
    );

    let generation = TlsTrustGeneration::new(1).expect("generation");
    let missing = TlsTrustFileSource::new("/home/example/missing.pem").expect("source");
    let plan = custom_plan(&missing);
    let projected = load_workspace(generation, [plan]).expect("projected workspace");
    let initial_bytes = projected.working_bytes();
    let descriptors = projected.descriptor_projection().expect("descriptors");

    let exact_limits =
        TlsTrustLoadLimits::new(initial_bytes, descriptors).expect("exact positive limits");
    let mut exact =
        TlsTrustLoadWorkspace::new(generation, [plan], exact_limits).expect("exact initial bound");
    assert_eq!(exact.limits(), exact_limits);
    assert_eq!(
        exact.next_custom_working_bytes(&missing),
        Err(TlsTrustLoadError::ResourceLimit),
        "projection and load enforce the same workspace limit"
    );
    assert_eq!(
        exact.load_custom(&missing, &NeverCancelled).err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );
    assert_eq!(
        TlsTrustLoadWorkspace::new(
            generation,
            [plan],
            TlsTrustLoadLimits::new(initial_bytes - 1, descriptors).expect("positive limits"),
        )
        .err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );
    assert_eq!(
        TlsTrustLoadWorkspace::new(
            generation,
            [plan],
            TlsTrustLoadLimits::new(initial_bytes, descriptors - 1).expect("positive limits"),
        )
        .err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );

    let directory = secure_tempdir();
    let path = directory.path().join("roots.pem");
    write_secure(&path, &pem(&[fixture_root()]));
    let source = TlsTrustFileSource::new(path).expect("source");
    let plan = custom_plan(&source);
    let projected = load_workspace(generation, [plan]).expect("projected workspace");
    let exact_next_bytes = projected
        .working_bytes()
        .checked_add(CUSTOM_COMPONENT_RETAINED_CEILING)
        .and_then(|value| value.checked_add(u64::try_from(MAX_CUSTOM_DER_BYTES).ok()?))
        .expect("bounded next-source projection");
    let limits = TlsTrustLoadLimits::new(
        exact_next_bytes,
        projected.descriptor_projection().expect("descriptors"),
    )
    .expect("limits");
    let mut workspace = TlsTrustLoadWorkspace::new(generation, [plan], limits).expect("workspace");
    assert_eq!(
        workspace
            .next_custom_working_bytes(&source)
            .expect("exact custom projection"),
        exact_next_bytes
    );
    workspace
        .load_custom(&source, &NeverCancelled)
        .expect("exact next-source boundary");
    assert_eq!(workspace.working_bytes(), exact_next_bytes);
}

#[test]
fn next_load_projections_enforce_the_same_workspace_state_and_source_contract() {
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let source = synthetic_source("roots");
    let foreign = synthetic_source("foreign");

    let system = load_workspace(generation, [system_plan()]).expect("system workspace");
    assert_eq!(
        system.next_custom_working_bytes(&source),
        Err(TlsTrustLoadError::InvalidPlan)
    );

    let custom = load_workspace(generation, [custom_plan(&source)]).expect("custom workspace");
    assert_eq!(
        custom.next_system_working_bytes(),
        Err(TlsTrustLoadError::InvalidPlan)
    );
    assert_eq!(
        custom.next_custom_working_bytes(&foreign),
        Err(TlsTrustLoadError::InvalidPlan)
    );
}

#[test]
#[cfg(unix)]
fn loaded_custom_projection_and_revalidation_follow_the_unix_source_state() {
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let directory = secure_tempdir();
    let path = directory.path().join("roots.pem");
    write_secure(&path, &pem(&[fixture_root()]));
    let source = TlsTrustFileSource::new(path).expect("source");
    let mut custom = load_workspace(generation, [custom_plan(&source)]).expect("custom workspace");
    custom
        .load_custom(&source, &NeverCancelled)
        .expect("load source");
    assert_eq!(
        custom
            .next_custom_working_bytes(&source)
            .expect("loaded source projection"),
        custom.working_bytes()
    );
    assert_eq!(
        custom
            .revalidate_next(&NeverCancelled)
            .expect("revalidate source"),
        TlsTrustRevalidationProgress::Complete
    );
    assert_eq!(
        custom.next_custom_working_bytes(&source),
        Err(TlsTrustLoadError::InvalidPlan)
    );
}

#[test]
#[cfg(unix)]
fn mixed_system_then_custom_projection_never_decreases_the_observed_peak() {
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let directory = secure_tempdir();
    let path = directory.path().join("roots.pem");
    write_secure(&path, &pem(&[fixture_root()]));
    let source = TlsTrustFileSource::new(path).expect("source");
    let mut workspace =
        load_workspace(generation, [system_plus_custom_plan(&source)]).expect("mixed workspace");

    let system_peak = workspace
        .next_system_working_bytes()
        .expect("system projection");
    workspace
        .load_system_injected(vec![matrix_root()], false, &NeverCancelled)
        .expect("system load");
    assert_eq!(workspace.working_bytes(), system_peak);
    assert_eq!(
        workspace
            .next_custom_working_bytes(&source)
            .expect("custom projection after system"),
        system_peak
    );
    workspace
        .load_custom(&source, &NeverCancelled)
        .expect("custom load");
    assert_eq!(workspace.working_bytes(), system_peak);
}

#[test]
fn workspace_limits_enforce_exact_system_source_boundary() {
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let plan = system_plan();
    let projected = load_workspace(generation, [plan]).expect("projected workspace");
    let exact_next_bytes = projected
        .working_bytes()
        .checked_add(SYSTEM_COMPONENT_RETAINED_CEILING)
        .and_then(|value| value.checked_add(u64::try_from(MAX_SYSTEM_DER_BYTES).ok()?))
        .expect("bounded next-source projection");
    let descriptors = projected.descriptor_projection().expect("descriptors");
    let mut exact = TlsTrustLoadWorkspace::new(
        generation,
        [plan],
        TlsTrustLoadLimits::new(exact_next_bytes, descriptors).expect("limits"),
    )
    .expect("workspace");
    assert_eq!(
        exact.next_system_working_bytes().expect("projection"),
        exact_next_bytes
    );
    exact
        .load_system_injected(vec![fixture_root()], false, &NeverCancelled)
        .expect("exact system boundary");
    assert_eq!(exact.working_bytes(), exact_next_bytes);

    let mut insufficient = TlsTrustLoadWorkspace::new(
        generation,
        [plan],
        TlsTrustLoadLimits::new(exact_next_bytes - 1, descriptors).expect("limits"),
    )
    .expect("initial workspace");
    assert_eq!(
        insufficient
            .load_system_injected(vec![fixture_root()], false, &NeverCancelled)
            .err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );
}

#[test]
#[cfg(unix)]
fn final_revalidation_detects_path_mutation() {
    let directory = secure_tempdir();
    let path = directory.path().join("roots.pem");
    write_secure(&path, &pem(&[fixture_root()]));
    let source = TlsTrustFileSource::new(&path).expect("source");
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let mut workspace = load_workspace(generation, [custom_plan(&source)]).expect("workspace");
    workspace
        .load_custom(&source, &NeverCancelled)
        .expect("initial load");
    write_secure(&path, &pem(&[matrix_root()]));
    assert_eq!(
        workspace.revalidate_next(&NeverCancelled).err(),
        Some(TlsTrustLoadError::UntrustedSource)
    );
}

#[test]
#[cfg(unix)]
fn custom_loading_cannot_interleave_after_revalidation_begins() {
    let directory = secure_tempdir();
    let first_path = directory.path().join("first.pem");
    let second_path = directory.path().join("second.pem");
    write_secure(&first_path, &pem(&[fixture_root()]));
    write_secure(&second_path, &pem(&[matrix_root()]));
    let first = TlsTrustFileSource::new(first_path).expect("first source");
    let second = TlsTrustFileSource::new(second_path).expect("second source");
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let mut workspace =
        load_workspace(generation, [custom_plan(&first), custom_plan(&second)]).expect("workspace");
    workspace
        .load_custom(&first, &NeverCancelled)
        .expect("first source");
    assert_eq!(
        workspace
            .revalidate_next(&NeverCancelled)
            .expect("first revalidation"),
        TlsTrustRevalidationProgress::Complete
    );
    assert_eq!(
        workspace.load_custom(&second, &NeverCancelled).err(),
        Some(TlsTrustLoadError::InvalidPlan)
    );
}

#[test]
#[cfg(unix)]
fn system_loading_cannot_interleave_after_revalidation_begins() {
    let directory = secure_tempdir();
    let path = directory.path().join("roots.pem");
    write_secure(&path, &pem(&[fixture_root()]));
    let source = TlsTrustFileSource::new(path).expect("source");
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let mut workspace =
        load_workspace(generation, [system_plus_custom_plan(&source)]).expect("workspace");
    workspace
        .load_custom(&source, &NeverCancelled)
        .expect("custom source");
    assert_eq!(
        workspace
            .revalidate_next(&NeverCancelled)
            .expect("custom revalidation"),
        TlsTrustRevalidationProgress::Complete
    );
    assert_eq!(
        workspace
            .load_system_injected(vec![fixture_root()], false, &NeverCancelled)
            .err(),
        Some(TlsTrustLoadError::InvalidPlan)
    );
}

#[test]
#[cfg(unix)]
fn unix_source_rejects_symbolic_and_hard_links() {
    let directory = secure_tempdir();
    let original = directory.path().join("original.pem");
    let symbolic = directory.path().join("symbolic.pem");
    let hard = directory.path().join("hard.pem");
    write_secure(&original, &pem(&[fixture_root()]));
    symlink(&original, &symbolic).expect("symlink");
    fs::hard_link(&original, &hard).expect("hard link");
    for path in [&symbolic, &hard] {
        let source = TlsTrustFileSource::new(path).expect("authored source");
        let generation = TlsTrustGeneration::new(1).expect("generation");
        let mut workspace = load_workspace(generation, [custom_plan(&source)]).expect("workspace");
        assert_eq!(
            workspace.load_custom(&source, &NeverCancelled).err(),
            Some(TlsTrustLoadError::UntrustedSource)
        );
    }
}

#[test]
#[cfg(unix)]
fn unix_source_rejects_unsafe_permissions_and_oversize() {
    let directory = secure_tempdir();
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let baseline = directory.path().join("baseline.pem");
    write_secure(&baseline, &pem(&[fixture_root()]));
    let source = TlsTrustFileSource::new(&baseline).expect("source");
    let mut workspace = load_workspace(generation, [custom_plan(&source)]).expect("workspace");
    workspace
        .load_custom(&source, &NeverCancelled)
        .expect("secure baseline source");

    let writable_directory = directory.path().join("writable");
    fs::create_dir(&writable_directory).expect("directory");
    fs::set_permissions(&writable_directory, fs::Permissions::from_mode(0o777))
        .expect("unsafe directory mode");
    let nested = writable_directory.join("roots.pem");
    write_secure(&nested, &pem(&[fixture_root()]));
    let source = TlsTrustFileSource::new(&nested).expect("source");
    let mut workspace = load_workspace(generation, [custom_plan(&source)]).expect("workspace");
    assert_eq!(
        workspace.load_custom(&source, &NeverCancelled).err(),
        Some(TlsTrustLoadError::UntrustedSource)
    );

    let leaf = directory.path().join("writable.pem");
    write_secure(&leaf, &pem(&[fixture_root()]));
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o666)).expect("unsafe leaf mode");
    let source = TlsTrustFileSource::new(&leaf).expect("source");
    let mut workspace = load_workspace(generation, [custom_plan(&source)]).expect("workspace");
    assert_eq!(
        workspace.load_custom(&source, &NeverCancelled).err(),
        Some(TlsTrustLoadError::UntrustedSource)
    );

    let oversized = directory.path().join("oversized.pem");
    write_secure(&oversized, &vec![b'x'; MAX_CUSTOM_PEM_BYTES + 1]);
    let source = TlsTrustFileSource::new(&oversized).expect("source");
    let mut workspace = load_workspace(generation, [custom_plan(&source)]).expect("workspace");
    assert_eq!(
        workspace.load_custom(&source, &NeverCancelled).err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );
}

#[test]
#[cfg(unix)]
fn cancellation_and_incomplete_workspaces_fail_closed() {
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let mut workspace = load_workspace(generation, [system_plan()]).expect("workspace");
    assert_eq!(
        workspace.load_system(&AlwaysCancelled).err(),
        Some(TlsTrustLoadError::Cancelled)
    );
    assert_eq!(
        load_workspace(generation, []).err(),
        Some(TlsTrustLoadError::InvalidPlan)
    );
    let source = TlsTrustFileSource::new("/home/example/roots.pem").expect("source");
    let workspace = load_workspace(generation, [custom_plan(&source)]).expect("workspace");
    assert_eq!(
        workspace.finalize().err(),
        Some(TlsTrustLoadError::InvalidPlan)
    );
}

#[test]
fn injected_system_roots_have_deterministic_errors_and_projection() {
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let mut empty = load_workspace(generation, [system_plan()]).expect("workspace");
    assert_eq!(
        empty
            .load_system_injected(Vec::new(), false, &NeverCancelled)
            .err(),
        Some(TlsTrustLoadError::SystemStoreEmpty)
    );
    let mut partial = load_workspace(generation, [system_plan()]).expect("workspace");
    assert_eq!(
        partial
            .load_system_injected(vec![fixture_root()], true, &NeverCancelled)
            .err(),
        Some(TlsTrustLoadError::SystemStoreUnavailable)
    );
    let mut valid = load_workspace(generation, [system_plan()]).expect("workspace");
    valid
        .load_system_injected(vec![fixture_root(), fixture_root()], false, &NeverCancelled)
        .expect("roots");
    let candidate = valid.finalize().expect("system candidate");
    let prepared = candidate
        .prepared(&system_plan())
        .expect("registered system plan");
    assert_eq!(prepared.resource_projection().anchor_count(), 1);

    let mut excessive = load_workspace(generation, [system_plan()]).expect("workspace");
    assert_eq!(
        excessive
            .load_system_injected(
                vec![fixture_root(); MAX_SYSTEM_ROOTS + 1],
                false,
                &NeverCancelled,
            )
            .err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );
}

#[test]
#[cfg(unix)]
fn workspace_preflight_enforces_source_count_bound() {
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let plans = (0..MAX_DISTINCT_AUTHORED_SOURCES)
        .map(|index| {
            let source = TlsTrustFileSource::new(format!("/home/example/{index}.pem"))
                .expect("bounded source");
            custom_plan(&source)
        })
        .collect::<Vec<_>>();
    let workspace = load_workspace(generation, plans.clone()).expect("maximum workspace");
    assert_eq!(
        workspace.descriptor_projection().expect("descriptors"),
        u64::try_from(MAX_DISTINCT_AUTHORED_SOURCES).expect("count")
            + TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE
    );
    assert_eq!(
        workspace.workspace_base_bytes(),
        WORKSPACE_SCRATCH_BYTES
            + u64::try_from(MAX_CUSTOM_PEM_BYTES).expect("PEM bound")
            + u64::try_from(MAX_DISTINCT_AUTHORED_SOURCES).expect("count")
                * TRUST_SOURCE_WORKSPACE_CONTROL_BYTES
    );
    let extra = TlsTrustFileSource::new("/home/example/extra.pem").expect("extra source");
    let mut excessive = plans;
    excessive.push(custom_plan(&extra));
    assert_eq!(
        load_workspace(generation, excessive).err(),
        Some(TlsTrustLoadError::ResourceLimit)
    );

    let one = TlsTrustFileSource::new("/home/example/one.pem").expect("source");
    let deduplicated =
        load_workspace(generation, [custom_plan(&one), custom_plan(&one)]).expect("deduplicated");
    assert_eq!(
        deduplicated.descriptor_projection().expect("descriptors"),
        TRUST_CANDIDATE_DESCRIPTOR_ENVELOPE + 1
    );
}

#[test]
#[cfg(unix)]
fn finalized_candidate_rejects_undeclared_plans_and_torn_sources() {
    let directory = secure_tempdir();
    let first_path = directory.path().join("first.pem");
    let second_path = directory.path().join("second.pem");
    let undeclared_path = directory.path().join("undeclared.pem");
    write_secure(&first_path, &pem(&[fixture_root()]));
    write_secure(&second_path, &pem(&[matrix_root()]));
    write_secure(&undeclared_path, &pem(&[fixture_root()]));
    let first = TlsTrustFileSource::new(&first_path).expect("first source");
    let second = TlsTrustFileSource::new(&second_path).expect("second source");
    let undeclared = TlsTrustFileSource::new(&undeclared_path).expect("undeclared source");
    let first_plan = custom_plan(&first);
    let second_plan = custom_plan(&second);
    let generation = TlsTrustGeneration::new(1).expect("generation");
    let mut workspace = load_workspace(generation, [first_plan, second_plan]).expect("workspace");
    assert_eq!(
        workspace.load_custom(&undeclared, &NeverCancelled).err(),
        Some(TlsTrustLoadError::InvalidPlan)
    );
    workspace
        .load_custom(&first, &NeverCancelled)
        .expect("first roots");
    workspace
        .load_custom(&second, &NeverCancelled)
        .expect("second roots");
    assert_eq!(
        workspace
            .revalidate_next(&NeverCancelled)
            .expect("first revalidation"),
        TlsTrustRevalidationProgress::Pending { remaining: 1 }
    );
    write_secure(&second_path, &pem(&[fixture_root()]));
    assert_eq!(
        workspace.revalidate_next(&NeverCancelled).err(),
        Some(TlsTrustLoadError::UntrustedSource)
    );

    let mut complete = load_workspace(generation, [first_plan]).expect("workspace");
    complete
        .load_custom(&first, &NeverCancelled)
        .expect("first roots");
    complete
        .revalidate_next(&NeverCancelled)
        .expect("revalidation");
    let candidate = complete.finalize().expect("candidate");
    assert!(candidate.prepared(&first_plan).is_some());
    assert!(candidate.prepared(&second_plan).is_none());
    assert_eq!(candidate.plan_count(), 1);
    assert_eq!(candidate.generation(), generation);
}

#[cfg(feature = "conformance-fixtures")]
#[test]
fn conformance_der_preparation_is_deterministic_and_ioless() {
    use crate::prepare_tls_client_trust_from_conformance_der;

    let generation = TlsTrustGeneration::new(7).expect("generation");
    let first = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Custom,
        generation,
        &[],
        &[fixture_root()],
    )
    .expect("first");
    let second = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Custom,
        generation,
        &[],
        &[fixture_root()],
    )
    .expect("second");
    assert_eq!(first.binding(), second.binding());
    let debug = format!("{first:?}");
    assert!(debug.contains("generation: TlsTrustGeneration(7)"));
    assert!(debug.contains("mode: Custom"));
    assert!(debug.contains("anchor_count: 1"));
    assert!(!debug.contains("binding"));
    assert!(!debug.contains("CERTIFICATE"));

    let system = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::System,
        generation,
        &[fixture_root()],
        &[],
    )
    .expect("system");
    let composite = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::SystemPlusCustom,
        generation,
        &[fixture_root()],
        &[matrix_root()],
    )
    .expect("composite");
    let insecure = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Insecure,
        generation,
        &[],
        &[],
    )
    .expect("insecure");
    for prepared in [system, composite, insecure] {
        let _ = prepared
            .install_into_rustls_builder(ClientConfig::builder())
            .expect("activation")
            .with_no_client_auth();
    }
    assert_eq!(
        prepare_tls_client_trust_from_conformance_der(
            TlsClientTrustMode::System,
            generation,
            &[],
            &[fixture_root()],
        )
        .err(),
        Some(TlsTrustLoadError::InvalidPlan)
    );

    let forward = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Custom,
        generation,
        &[],
        &[fixture_root(), matrix_root()],
    )
    .expect("forward");
    let reverse = prepare_tls_client_trust_from_conformance_der(
        TlsClientTrustMode::Custom,
        generation,
        &[],
        &[matrix_root(), fixture_root()],
    )
    .expect("reverse");
    assert_eq!(forward.binding(), reverse.binding());
}
