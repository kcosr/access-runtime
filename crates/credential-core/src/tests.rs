use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use http_access_types::{
    BodyLimits, CanonicalAuthority, CanonicalHost, CanonicalUrl, CredentialMutation, CredentialRef,
    CredentialTransportRequirement, DecisionProvenance, DecisionReason, DecisionReasonCategory,
    EffectivePolicy, ForwardingPlan, ForwardingPlanInput, HeaderName, HttpScheme, PlanBinding,
    PolicyGeneration, RedirectPolicy, RequestBinding, RequestBodyPolicy, ResponsePolicy, Route,
    SnapshotIdentity, StableId, StageTimeouts, TrailerPolicy, TransportSecurity, UpgradePolicy,
};

use super::*;

struct TlsCredentialMutation;

impl TlsCredentialMutation {
    fn bearer(reference: CredentialRef) -> CredentialMutation {
        CredentialMutation::bearer(reference, CredentialTransportRequirement::TlsRequired)
    }

    fn basic(
        username: impl Into<String>,
        password: CredentialRef,
    ) -> Result<CredentialMutation, http_access_types::ContractError> {
        CredentialMutation::basic(
            username,
            password,
            CredentialTransportRequirement::TlsRequired,
        )
    }

    fn custom_header(
        name: HeaderName,
        credential: CredentialRef,
    ) -> Result<CredentialMutation, http_access_types::ContractError> {
        CredentialMutation::custom_header(
            name,
            credential,
            CredentialTransportRequirement::TlsRequired,
        )
    }
}

#[derive(Default)]
struct DropLog(Mutex<Vec<Vec<u8>>>);

struct TestBuffer {
    bytes: Vec<u8>,
    read_bytes: Option<Vec<u8>>,
    drops: Arc<DropLog>,
}

impl CredentialExactBuffer for TestBuffer {
    fn as_bytes(&self) -> &[u8] {
        self.read_bytes.as_deref().unwrap_or(&self.bytes)
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl Drop for TestBuffer {
    fn drop(&mut self) {
        self.drops.0.lock().unwrap().push(self.bytes.clone());
    }
}

struct TestReservation {
    drops: Arc<DropLog>,
    allocations: Arc<AtomicUsize>,
    allocation_classes: Arc<Mutex<Vec<CredentialAllocationClass>>>,
    reservation_drops: Arc<AtomicUsize>,
    fail_class: Option<CredentialAllocationClass>,
    fail_occurrence: usize,
    wrong_length: bool,
    prefill: u8,
    split_view: bool,
}

impl CredentialBatchReservation for TestReservation {
    fn allocate_exact(
        &self,
        class: CredentialAllocationClass,
        len: usize,
    ) -> Result<Box<dyn CredentialExactBuffer>, CredentialBufferError> {
        self.allocations.fetch_add(1, Ordering::SeqCst);
        let mut classes = self.allocation_classes.lock().unwrap();
        let occurrence = classes.iter().filter(|seen| **seen == class).count() + 1;
        classes.push(class);
        drop(classes);
        if self.fail_class == Some(class) && self.fail_occurrence == occurrence {
            return Err(CredentialBufferError::AllocationFailed);
        }
        Ok(Box::new(TestBuffer {
            bytes: vec![self.prefill; len + usize::from(self.wrong_length)],
            read_bytes: self
                .split_view
                .then(|| vec![self.prefill; len + usize::from(self.wrong_length)]),
            drops: Arc::clone(&self.drops),
        }))
    }
}

impl Drop for TestReservation {
    fn drop(&mut self) {
        self.reservation_drops.fetch_add(1, Ordering::SeqCst);
    }
}

struct TestContext {
    drops: Arc<DropLog>,
    allocations: Arc<AtomicUsize>,
    allocation_classes: Arc<Mutex<Vec<CredentialAllocationClass>>>,
    reservation_drops: Arc<AtomicUsize>,
    reservations: AtomicUsize,
    projection_calls: Mutex<Vec<(CredentialAllocationClass, usize)>>,
    overhead: u64,
    overflow: bool,
    wrong_length: bool,
    prefill: u8,
    split_view: bool,
    fail_class: Option<CredentialAllocationClass>,
    fail_occurrence: usize,
}

impl TestContext {
    fn new() -> Self {
        Self {
            drops: Arc::new(DropLog::default()),
            allocations: Arc::new(AtomicUsize::new(0)),
            allocation_classes: Arc::new(Mutex::new(Vec::new())),
            reservation_drops: Arc::new(AtomicUsize::new(0)),
            reservations: AtomicUsize::new(0),
            projection_calls: Mutex::new(Vec::new()),
            overhead: u64::try_from(std::mem::size_of::<TestBuffer>()).unwrap(),
            overflow: false,
            wrong_length: false,
            prefill: 0,
            split_view: false,
            fail_class: None,
            fail_occurrence: 0,
        }
    }
}

impl CredentialBufferContext for TestContext {
    fn projected_maximum_allocation_bytes(
        &self,
        class: CredentialAllocationClass,
        payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError> {
        self.projection_calls
            .lock()
            .unwrap()
            .push((class, payload_bytes));
        if self.overflow {
            return Ok(u64::MAX);
        }
        u64::try_from(payload_bytes)
            .ok()
            .and_then(|value| value.checked_add(self.overhead))
            .ok_or(CredentialBufferError::CapacityExhausted)
    }

    fn projected_maximum_conversion_bytes(
        &self,
        rendered_values: usize,
        _rendered_payload_bytes: usize,
    ) -> Result<u64, CredentialBufferError> {
        u64::try_from(rendered_values)
            .ok()
            .and_then(|value| value.checked_mul(16))
            .ok_or(CredentialBufferError::CapacityExhausted)
    }

    fn projected_reservation_bytes(&self) -> Result<u64, CredentialBufferError> {
        Ok(32)
    }

    fn reserve_batch(
        &self,
        _projection: CredentialResourceProjection,
        _composed_process_peak_bytes: u64,
    ) -> Result<Arc<dyn CredentialBatchReservation>, CredentialBufferError> {
        self.reservations.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(TestReservation {
            drops: Arc::clone(&self.drops),
            allocations: Arc::clone(&self.allocations),
            allocation_classes: Arc::clone(&self.allocation_classes),
            reservation_drops: Arc::clone(&self.reservation_drops),
            fail_class: self.fail_class,
            fail_occurrence: self.fail_occurrence,
            wrong_length: self.wrong_length,
            prefill: self.prefill,
            split_view: self.split_view,
        }))
    }
}

struct TestCancellation(Arc<AtomicBool>);

impl CredentialCancellation for TestCancellation {
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct FakeResolver {
    value: Vec<u8>,
    calls: Arc<AtomicUsize>,
    cancel_after_resolution: Option<Arc<AtomicBool>>,
    use_staging: bool,
}

struct PartialResolver;

struct PendingSecretResolver {
    allocated: Arc<AtomicBool>,
}

impl CredentialResolver for PartialResolver {
    fn resolve<'a>(
        &'a self,
        request: CredentialResolutionRequest<'a>,
        _cancellation: &'a dyn CredentialCancellation,
    ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            let mut writer = request.material_writer(4)?;
            writer.as_mut_bytes()[0] = b'x';
            writer.finish()
        })
    }
}

impl CredentialResolver for PendingSecretResolver {
    fn resolve<'a>(
        &'a self,
        request: CredentialResolutionRequest<'a>,
        _cancellation: &'a dyn CredentialCancellation,
    ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            let mut writer = request.material_writer(4)?;
            writer.as_mut_bytes().copy_from_slice(b"hold");
            self.allocated.store(true, Ordering::SeqCst);
            std::future::pending::<()>().await;
            unreachable!()
        })
    }
}

impl CredentialResolver for FakeResolver {
    fn resolve<'a>(
        &'a self,
        request: CredentialResolutionRequest<'a>,
        _cancellation: &'a dyn CredentialCancellation,
    ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let resolved = if self.use_staging {
                let mut staging = request.staging_buffer(self.value.len() + 2)?;
                staging.as_mut_bytes()[1..=self.value.len()].copy_from_slice(&self.value);
                staging.rehome(1..1 + self.value.len())?
            } else {
                let mut writer = request.material_writer(self.value.len())?;
                writer.as_mut_bytes().copy_from_slice(&self.value);
                writer.finish()?
            };
            if let Some(cancelled) = &self.cancel_after_resolution {
                cancelled.store(true, Ordering::SeqCst);
            }
            Ok(resolved)
        })
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn make_reference(identity: &SnapshotIdentity, ordinal: usize) -> CredentialRef {
    CredentialRef::new(
        identity.clone(),
        StableId::new(format!("credential-{ordinal}")).unwrap(),
        7,
    )
    .unwrap()
}

fn plan(identity: SnapshotIdentity, mutations: Vec<CredentialMutation>) -> Arc<ForwardingPlan> {
    let scheme = HttpScheme::Https;
    let origin = CanonicalUrl::new(
        scheme,
        CanonicalAuthority::new(scheme, CanonicalHost::new("example.test").unwrap(), 443).unwrap(),
        "/",
        None,
    )
    .unwrap();
    let body_limits = BodyLimits::new(1024, 2048, 4, 1, 512, 0, 0).unwrap();
    Arc::new(
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding: RequestBinding::from_bytes([1; 32]),
            origin: origin.clone(),
            origin_protocol: http_access_types::HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
                origin.authority().host().clone(),
                http_access_types::TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(1000, 1000, 1000, 1000).unwrap(),
            request_body: RequestBodyPolicy::new(
                http_access_types::BodyRepresentation::PreservedContentCoded,
                body_limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(body_limits, 1000, RedirectPolicy::ReturnToCaller)
                .unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: DecisionProvenance::new(
                PolicyGeneration::new(1).unwrap(),
                EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 0),
                None,
            ),
            credential_mutations: mutations,
        })
        .unwrap(),
    )
}

fn compile(
    plan: &Arc<ForwardingPlan>,
    descriptors: Vec<CredentialDescriptor>,
    buffers: &Arc<TestContext>,
) -> Result<CredentialProgram, CredentialError> {
    let authority: Arc<dyn CredentialBufferContext> = buffers.clone();
    let preparation = CredentialProgram::prepare(
        CredentialRequestSession::new(Arc::clone(plan), CredentialProfile::StandaloneTrusted),
        descriptors,
        authority,
    )?;
    let peak = preparation.projection().simultaneous_peak_bytes();
    preparation.admit(peak)
}

fn failing_context(class: CredentialAllocationClass, occurrence: usize) -> Arc<TestContext> {
    Arc::new(TestContext {
        fail_class: Some(class),
        fail_occurrence: occurrence,
        ..TestContext::new()
    })
}

fn assert_all_allocated_bytes_wiped(buffers: &TestContext) {
    assert!(
        buffers
            .drops
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    );
}

fn limits(material: usize) -> CredentialLimits {
    CredentialLimits::new(material, material + 2).unwrap()
}

fn bearer_descriptor(reference: CredentialRef, material: usize) -> CredentialDescriptor {
    CredentialDescriptor::new(
        reference,
        CredentialPurpose::Bearer,
        CredentialTransportRequirement::TlsRequired,
        CredentialProfile::StandaloneTrusted,
        limits(material),
    )
    .unwrap()
}

#[test]
fn bearer_and_custom_render_exact_values_and_wipe_every_owner() {
    let identity = SnapshotIdentity::new();
    let bearer_ref = make_reference(&identity, 1);
    let custom_ref = make_reference(&identity, 2);
    let custom_name = HeaderName::new("x-credential").unwrap();
    let descriptors = vec![
        bearer_descriptor(bearer_ref.clone(), 6),
        CredentialDescriptor::new(
            custom_ref.clone(),
            CredentialPurpose::CustomHeader(custom_name.clone()),
            CredentialTransportRequirement::TlsRequired,
            CredentialProfile::StandaloneTrusted,
            limits(6),
        )
        .unwrap(),
    ];
    let mutations = vec![
        TlsCredentialMutation::bearer(bearer_ref),
        TlsCredentialMutation::custom_header(custom_name, custom_ref).unwrap(),
    ];
    let plan = plan(identity, mutations);
    let buffers = Arc::new(TestContext::new());
    let program = compile(&plan, descriptors, &buffers).unwrap();
    assert_eq!(program.projection().unique_material_payload_bytes(), 12);
    assert_eq!(program.projection().rendered_payload_bytes(), 19);

    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::clone(&calls),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    let batch = block_on(program.execute(&resolver, &cancellation)).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(batch.len(), 2);
    assert!(!format!("{batch:?}").contains("secret"));
    let mut values = batch
        .into_transport_for(&plan, CredentialProfile::StandaloneTrusted)
        .unwrap();
    let (_, bearer) = values.next().unwrap().into_parts();
    let (_, custom) = values.next().unwrap().into_parts();
    assert_eq!(&bearer[..], b"Bearer secret");
    assert_eq!(&custom[..], b"secret");
    drop((bearer, custom));

    let dropped = buffers.drops.0.lock().unwrap();
    assert!(dropped.len() >= 4);
    assert!(
        dropped
            .iter()
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    );
}

#[test]
fn basic_render_uses_exact_charged_workspace() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::basic("user", reference.clone()).unwrap()],
    );
    let descriptor = CredentialDescriptor::new(
        reference,
        CredentialPurpose::BasicPassword,
        CredentialTransportRequirement::TlsRequired,
        CredentialProfile::StandaloneTrusted,
        limits(6),
    )
    .unwrap();
    let buffers = Arc::new(TestContext::new());
    let program = compile(&plan, vec![descriptor], &buffers).unwrap();
    assert_eq!(
        program.projection().maximum_basic_workspace_payload_bytes(),
        11
    );
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    let batch = block_on(program.execute(&resolver, &cancellation)).unwrap();
    let (_, bytes) = batch
        .into_transport_for(&plan, CredentialProfile::StandaloneTrusted)
        .unwrap()
        .next()
        .unwrap()
        .into_parts();
    assert_eq!(&bytes[..], b"Basic dXNlcjpzZWNyZXQ=");
    drop(bytes);
    assert!(
        buffers
            .drops
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    );
}

#[test]
fn staging_rehome_wipes_staging_and_retained_material() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext::new());
    let program = compile(&plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: true,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    drop(block_on(program.execute(&resolver, &cancellation)).unwrap());
    let dropped = buffers.drops.0.lock().unwrap();
    assert!(
        dropped
            .iter()
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    );
}

#[test]
fn staging_allocation_failure_rolls_back_without_publication() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = failing_context(CredentialAllocationClass::ResolverStaging, 1);
    let program = compile(&plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: true,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));

    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Buffer
    );
    assert_all_allocated_bytes_wiped(&buffers);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 1);
}

#[test]
fn staging_rehome_allocation_failure_wipes_the_source() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = failing_context(CredentialAllocationClass::Material, 1);
    let program = compile(&plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: true,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));

    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Buffer
    );
    assert_all_allocated_bytes_wiped(&buffers);
    assert_eq!(buffers.drops.0.lock().unwrap().len(), 1);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 1);
}

#[test]
fn rendered_allocation_failure_wipes_resolved_material() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = failing_context(CredentialAllocationClass::RenderedValue, 1);
    let program = compile(&plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));

    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Buffer
    );
    assert_all_allocated_bytes_wiped(&buffers);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 1);
}

#[test]
fn basic_workspace_failure_wipes_material_and_rendered_output() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::basic("user", reference.clone()).unwrap()],
    );
    let descriptor = CredentialDescriptor::new(
        reference,
        CredentialPurpose::BasicPassword,
        CredentialTransportRequirement::TlsRequired,
        CredentialProfile::StandaloneTrusted,
        limits(6),
    )
    .unwrap();
    let buffers = failing_context(CredentialAllocationClass::BasicWorkspace, 1);
    let program = compile(&plan, vec![descriptor], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));

    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Buffer
    );
    assert_all_allocated_bytes_wiped(&buffers);
    assert_eq!(buffers.drops.0.lock().unwrap().len(), 2);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 1);
}

#[test]
fn later_render_failure_rolls_back_prior_rendered_entries() {
    let identity = SnapshotIdentity::new();
    let first_reference = make_reference(&identity, 1);
    let second_reference = make_reference(&identity, 2);
    let first_name = HeaderName::new("x-first").unwrap();
    let second_name = HeaderName::new("x-second").unwrap();
    let plan = plan(
        identity,
        vec![
            TlsCredentialMutation::custom_header(first_name.clone(), first_reference.clone())
                .unwrap(),
            TlsCredentialMutation::custom_header(second_name.clone(), second_reference.clone())
                .unwrap(),
        ],
    );
    let buffers = failing_context(CredentialAllocationClass::RenderedValue, 2);
    let program = compile(
        &plan,
        vec![
            CredentialDescriptor::new(
                first_reference,
                CredentialPurpose::CustomHeader(first_name),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(6),
            )
            .unwrap(),
            CredentialDescriptor::new(
                second_reference,
                CredentialPurpose::CustomHeader(second_name),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(6),
            )
            .unwrap(),
        ],
        &buffers,
    )
    .unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));

    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Buffer
    );
    assert_all_allocated_bytes_wiped(&buffers);
    assert_eq!(buffers.drops.0.lock().unwrap().len(), 3);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 1);
}

#[test]
fn descriptor_mismatch_duplicate_and_projection_overflow_fail_closed() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let descriptor = bearer_descriptor(reference.clone(), 1);
    let custom = TlsCredentialMutation::custom_header(
        HeaderName::new("x-credential").unwrap(),
        reference.clone(),
    )
    .unwrap();
    let mismatch_plan = plan(identity.clone(), vec![custom]);
    let buffers = Arc::new(TestContext::new());
    assert_eq!(
        compile(&mismatch_plan, vec![descriptor.clone()], &buffers).unwrap_err(),
        CredentialError::UseMismatch
    );

    let transport_mismatch_plan = plan(
        identity.clone(),
        vec![CredentialMutation::bearer(
            reference.clone(),
            CredentialTransportRequirement::CleartextAllowed,
        )],
    );
    assert_eq!(
        compile(&transport_mismatch_plan, vec![descriptor.clone()], &buffers,).unwrap_err(),
        CredentialError::UseMismatch
    );

    let second_reference = make_reference(&identity, 2);
    let duplicate_plan = plan(
        identity,
        vec![
            TlsCredentialMutation::bearer(reference.clone()),
            TlsCredentialMutation::custom_header(
                HeaderName::new("x-second").unwrap(),
                second_reference,
            )
            .unwrap(),
        ],
    );
    assert_eq!(
        compile(
            &duplicate_plan,
            vec![descriptor.clone(), descriptor],
            &buffers
        )
        .unwrap_err(),
        CredentialError::InvalidContract
    );

    let overflow = Arc::new(TestContext {
        overflow: true,
        ..TestContext::new()
    });
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 2);
    let overflow_plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    assert_eq!(
        compile(
            &overflow_plan,
            vec![bearer_descriptor(reference, 1)],
            &overflow,
        )
        .unwrap_err(),
        CredentialError::ResourceLimit
    );
}

#[test]
fn session_rejects_foreign_snapshot_and_plan_substitution() {
    let first_identity = SnapshotIdentity::new();
    let first_reference = make_reference(&first_identity, 1);
    let first_plan = plan(
        first_identity,
        vec![TlsCredentialMutation::bearer(first_reference.clone())],
    );
    let foreign_identity = SnapshotIdentity::new();
    let foreign_reference = make_reference(&foreign_identity, 1);
    let buffers = Arc::new(TestContext::new());
    assert_eq!(
        compile(
            &first_plan,
            vec![bearer_descriptor(foreign_reference.clone(), 1)],
            &buffers,
        )
        .unwrap_err(),
        CredentialError::BindingMismatch
    );

    let foreign_plan = plan(
        foreign_identity,
        vec![TlsCredentialMutation::bearer(foreign_reference)],
    );
    assert_eq!(
        compile(
            &foreign_plan,
            vec![bearer_descriptor(first_reference, 1)],
            &buffers,
        )
        .unwrap_err(),
        CredentialError::BindingMismatch
    );
}

#[test]
fn preparation_requires_product_composed_peak_before_admission() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext::new());
    let authority: Arc<dyn CredentialBufferContext> = buffers.clone();
    let preparation = CredentialProgram::prepare(
        CredentialRequestSession::new(Arc::clone(&plan), CredentialProfile::StandaloneTrusted),
        vec![bearer_descriptor(reference, 1)],
        authority,
    )
    .unwrap();
    let shared_peak = preparation.projection().simultaneous_peak_bytes();
    assert_eq!(
        preparation.admit(shared_peak - 1).unwrap_err(),
        CredentialError::InvalidContract
    );
    assert_eq!(buffers.reservations.load(Ordering::SeqCst), 0);
}

#[test]
fn preparation_projection_normalizes_spare_descriptor_capacity() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let mut descriptors = Vec::with_capacity(8);
    descriptors.push(bearer_descriptor(reference, 1));
    let buffers = Arc::new(TestContext::new());
    let authority: Arc<dyn CredentialBufferContext> = buffers;
    let preparation = CredentialProgram::prepare(
        CredentialRequestSession::new(plan, CredentialProfile::StandaloneTrusted),
        descriptors,
        authority,
    )
    .unwrap();

    assert_eq!(
        preparation.projection().preparation_entry_bytes(),
        u64::try_from(std::mem::size_of::<CredentialDescriptor>()).unwrap()
    );
}

#[test]
fn compiler_projection_matches_runtime_preparation_for_exact_contract() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity.clone(),
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let descriptors = vec![bearer_descriptor(reference, 1)];
    let buffers = Arc::new(TestContext::new());
    let projected = project_credential_resources(
        &identity,
        CredentialProfile::StandaloneTrusted,
        &descriptors,
        plan.credential_mutations(),
        buffers.as_ref(),
    )
    .unwrap();
    let authority: Arc<dyn CredentialBufferContext> = buffers;
    let preparation = CredentialProgram::prepare(
        CredentialRequestSession::new(plan, CredentialProfile::StandaloneTrusted),
        descriptors,
        authority,
    )
    .unwrap();

    assert_eq!(projected, preparation.projection());
}

#[test]
fn aggregate_raw_rendered_and_count_boundaries_are_exact() {
    let buffers = Arc::new(TestContext::new());
    let identity = SnapshotIdentity::new();
    let mut descriptors = Vec::new();
    let mut mutations = Vec::new();
    for ordinal in 0..16 {
        let reference = make_reference(&identity, ordinal);
        let name = HeaderName::new(format!("x-credential-{ordinal}")).unwrap();
        descriptors.push(
            CredentialDescriptor::new(
                reference.clone(),
                CredentialPurpose::CustomHeader(name.clone()),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(MAX_CREDENTIAL_MATERIAL_BYTES),
            )
            .unwrap(),
        );
        mutations.push(TlsCredentialMutation::custom_header(name, reference).unwrap());
    }
    let exact_plan = plan(identity.clone(), mutations);
    let exact = compile(&exact_plan, descriptors, &buffers).unwrap();
    assert_eq!(
        exact.projection().unique_material_payload_bytes(),
        MAX_CREDENTIAL_RAW_BATCH_BYTES as u64
    );
    assert_eq!(
        exact.projection().rendered_payload_bytes(),
        MAX_CREDENTIAL_RENDERED_BATCH_BYTES as u64
    );

    let mut descriptors = Vec::new();
    let mut mutations = Vec::new();
    for ordinal in 0..17 {
        let reference = make_reference(&identity, 100 + ordinal);
        let name = HeaderName::new(format!("x-over-{ordinal}")).unwrap();
        descriptors.push(
            CredentialDescriptor::new(
                reference.clone(),
                CredentialPurpose::CustomHeader(name.clone()),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(MAX_CREDENTIAL_MATERIAL_BYTES),
            )
            .unwrap(),
        );
        mutations.push(TlsCredentialMutation::custom_header(name, reference).unwrap());
    }
    let over_plan = plan(identity.clone(), mutations);
    assert_eq!(
        compile(&over_plan, descriptors, &buffers).unwrap_err(),
        CredentialError::ResourceLimit
    );

    let mut descriptors = Vec::new();
    let mut mutations = Vec::new();
    for ordinal in 0..MAX_CREDENTIAL_BATCH_ENTRIES {
        let reference = make_reference(&identity, 1_000 + ordinal);
        let name = HeaderName::new(format!("x-count-{ordinal}")).unwrap();
        descriptors.push(
            CredentialDescriptor::new(
                reference.clone(),
                CredentialPurpose::CustomHeader(name.clone()),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(1),
            )
            .unwrap(),
        );
        mutations.push(TlsCredentialMutation::custom_header(name, reference).unwrap());
    }
    let count_plan = plan(identity, mutations);
    let exact_count = compile(&count_plan, descriptors, &buffers).unwrap();
    assert_eq!(
        exact_count.projection().unique_material_payload_bytes(),
        256
    );
}

#[test]
fn cancellation_before_and_after_resolution_never_publishes() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let first_plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let cancelled = Arc::new(AtomicBool::new(true));
    let program = compile(&first_plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::clone(&calls),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::clone(&cancelled));
    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Cancelled
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    cancelled.store(false, Ordering::SeqCst);
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 2);
    let second_plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let program = compile(
        &second_plan,
        vec![bearer_descriptor(reference, 6)],
        &buffers,
    )
    .unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::clone(&calls),
        cancel_after_resolution: Some(Arc::clone(&cancelled)),
        use_staging: false,
    };
    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Cancelled
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let dropped = buffers.drops.0.lock().unwrap();
    assert!(
        dropped
            .iter()
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    );
}

#[test]
fn dropping_a_pending_resolver_future_wipes_its_owned_secret() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext::new());
    let program = compile(&plan, vec![bearer_descriptor(reference, 4)], &buffers).unwrap();
    let allocated = Arc::new(AtomicBool::new(false));
    let resolver = PendingSecretResolver {
        allocated: Arc::clone(&allocated),
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    let mut execution = Box::pin(program.execute(&resolver, &cancellation));
    let mut context = Context::from_waker(Waker::noop());

    assert!(execution.as_mut().poll(&mut context).is_pending());
    assert!(allocated.load(Ordering::SeqCst));
    drop(execution);

    assert_all_allocated_bytes_wiped(&buffers);
    assert_eq!(buffers.drops.0.lock().unwrap().len(), 1);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 1);
}

#[test]
fn invalid_header_material_rolls_back_the_atomic_batch() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext::new());
    let program = compile(&plan, vec![bearer_descriptor(reference, 3)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"a\nb".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::InvalidMaterial
    );
    let dropped = buffers.drops.0.lock().unwrap();
    assert!(
        dropped
            .iter()
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    );
}

#[test]
fn zero_length_transients_are_not_projected_or_allocated() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let descriptor = CredentialDescriptor::new(
        reference,
        CredentialPurpose::Bearer,
        CredentialTransportRequirement::TlsRequired,
        CredentialProfile::StandaloneTrusted,
        CredentialLimits::new(1, 0).unwrap(),
    )
    .unwrap();
    let buffers = Arc::new(TestContext::new());
    let program = compile(&plan, vec![descriptor], &buffers).unwrap();
    assert_eq!(program.projection().resolver_staging_allocation_bytes(), 0);
    assert_eq!(
        program
            .projection()
            .maximum_basic_workspace_allocation_bytes(),
        0
    );
    assert!(
        buffers
            .projection_calls
            .lock()
            .unwrap()
            .iter()
            .all(|(_, payload)| *payload != 0)
    );
}

#[test]
fn heterogeneous_phase_projection_matches_exact_ordered_lifetimes() {
    let identity = SnapshotIdentity::new();
    let first_reference = make_reference(&identity, 1);
    let second_reference = make_reference(&identity, 2);
    let first_name = HeaderName::new("x-first").unwrap();
    let second_name = HeaderName::new("x-second").unwrap();
    let first_literal = first_reference.id().retained_heap_bytes()
        + first_name.retained_heap_bytes()
        + first_reference.id().as_str().len()
        + first_name.as_str().len();
    let second_literal = second_reference.id().retained_heap_bytes()
        + second_name.retained_heap_bytes()
        + second_reference.id().as_str().len()
        + second_name.as_str().len();
    let first_destination = first_name.as_str().len();
    let second_destination = second_name.as_str().len();
    let first_mutation_literal = first_reference.id().as_str().len() + first_destination;
    let second_mutation_literal = second_reference.id().as_str().len() + second_destination;
    let plan = plan(
        identity,
        vec![
            TlsCredentialMutation::custom_header(first_name.clone(), first_reference.clone())
                .unwrap(),
            TlsCredentialMutation::custom_header(second_name.clone(), second_reference.clone())
                .unwrap(),
        ],
    );
    let descriptors = vec![
        CredentialDescriptor::new(
            first_reference,
            CredentialPurpose::CustomHeader(first_name),
            CredentialTransportRequirement::TlsRequired,
            CredentialProfile::StandaloneTrusted,
            CredentialLimits::new(64, 1).unwrap(),
        )
        .unwrap(),
        CredentialDescriptor::new(
            second_reference,
            CredentialPurpose::CustomHeader(second_name),
            CredentialTransportRequirement::TlsRequired,
            CredentialProfile::StandaloneTrusted,
            CredentialLimits::new(2, 20).unwrap(),
        )
        .unwrap(),
    ];
    let buffers = Arc::new(TestContext {
        overhead: 0,
        ..TestContext::new()
    });
    let program = compile(&plan, descriptors, &buffers).unwrap();
    let projection = program.projection();
    assert_eq!(
        projection.program_literal_bytes(),
        u64::try_from(first_literal + second_literal).unwrap()
    );
    assert_eq!(
        projection.rendering_literal_bytes(),
        u64::try_from(first_mutation_literal + second_mutation_literal).unwrap()
    );

    let resolution_metadata = projection.reservation_allocation_bytes()
        + projection.program_entry_bytes()
        + projection.program_literal_bytes()
        + projection.resolved_entry_bytes();
    assert_eq!(projection.resolution_peak_bytes(), resolution_metadata + 86);

    let owner = projection.rendered_owner_control_bytes() / 2;
    let rendering_metadata = projection.reservation_allocation_bytes()
        + projection.program_entry_bytes()
        + projection.resolved_entry_bytes()
        + projection.rendered_entry_bytes();
    let all_literals = u64::try_from(first_mutation_literal + second_mutation_literal).unwrap();
    let first_destination = u64::try_from(first_destination).unwrap();
    let second_destination = u64::try_from(second_destination).unwrap();
    let first_owner = 66
        + 64
        + (all_literals - u64::try_from(first_mutation_literal).unwrap())
        + first_destination
        + owner;
    let first_workspace = 66 + 64 + all_literals;
    let second_workspace =
        2 + 66 + u64::try_from(second_mutation_literal).unwrap() + first_destination + owner;
    let second_owner = 2 + 66 + first_destination + second_destination + 2 * owner;
    assert_eq!(
        projection.rendering_peak_bytes(),
        rendering_metadata
            + first_workspace
                .max(first_owner)
                .max(second_workspace)
                .max(second_owner)
    );
    assert_eq!(
        projection.conversion_peak_bytes(),
        projection.reservation_allocation_bytes()
            + projection.rendered_entry_bytes()
            + projection.rendered_destination_bytes()
            + projection.rendered_owner_control_bytes()
            + projection.rendered_allocation_bytes()
            + projection.conversion_allocation_bytes()
    );
}

#[test]
fn malformed_exact_buffer_is_wiped_before_rejection() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext {
        wrong_length: true,
        ..TestContext::new()
    });
    let program = compile(&plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Buffer
    );
    let dropped = buffers.drops.0.lock().unwrap();
    assert_eq!(dropped.len(), 1);
    assert!(dropped[0].iter().all(|byte| *byte == 0));
}

#[test]
fn split_exact_buffer_views_are_rejected_and_mutable_view_is_wiped() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext {
        prefill: b'A',
        split_view: true,
        ..TestContext::new()
    });
    let program = compile(&plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    assert_eq!(
        block_on(program.execute(&resolver, &cancellation)).unwrap_err(),
        CredentialError::Buffer
    );
    let dropped = buffers.drops.0.lock().unwrap();
    assert_eq!(dropped.len(), 1);
    assert!(dropped[0].iter().all(|byte| *byte == 0));
}

#[test]
fn accepted_pooled_buffer_is_zeroed_before_partial_resolver_write() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let name = HeaderName::new("x-partial").unwrap();
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::custom_header(name.clone(), reference.clone()).unwrap()],
    );
    let descriptor = CredentialDescriptor::new(
        reference,
        CredentialPurpose::CustomHeader(name),
        CredentialTransportRequirement::TlsRequired,
        CredentialProfile::StandaloneTrusted,
        CredentialLimits::new(4, 0).unwrap(),
    )
    .unwrap();
    let buffers = Arc::new(TestContext {
        prefill: b'A',
        ..TestContext::new()
    });
    let program = compile(&plan, vec![descriptor], &buffers).unwrap();
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    assert_eq!(
        block_on(program.execute(&PartialResolver, &cancellation)).unwrap_err(),
        CredentialError::InvalidMaterial
    );
    assert!(
        buffers
            .drops
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    );
}

#[test]
fn checked_transport_handoff_rejects_binding_swap_and_wipes() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let source_plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext::new());
    let program = compile(
        &source_plan,
        vec![bearer_descriptor(reference, 6)],
        &buffers,
    )
    .unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    let batch = block_on(program.execute(&resolver, &cancellation)).unwrap();
    let foreign_identity = SnapshotIdentity::new();
    let foreign_reference = make_reference(&foreign_identity, 1);
    let foreign_plan = plan(
        foreign_identity,
        vec![TlsCredentialMutation::bearer(foreign_reference)],
    );
    assert_eq!(
        batch
            .into_transport_for(&foreign_plan, CredentialProfile::StandaloneTrusted)
            .unwrap_err(),
        CredentialError::BindingMismatch
    );
    assert!(
        buffers
            .drops
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|bytes| bytes.iter().all(|byte| *byte == 0))
    );
}

#[test]
fn checked_transport_handoff_rejects_profile_swap() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext::new());
    let program = compile(&plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    let batch = block_on(program.execute(&resolver, &cancellation)).unwrap();
    assert_eq!(
        batch
            .into_transport_for(&plan, CredentialProfile::HostEnforcer)
            .unwrap_err(),
        CredentialError::BindingMismatch
    );
}

#[test]
fn compiled_program_retains_projection_authority_and_bytes_wipe_after_last_owner() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let plan = plan(
        identity,
        vec![TlsCredentialMutation::bearer(reference.clone())],
    );
    let buffers = Arc::new(TestContext::new());
    let program = compile(&plan, vec![bearer_descriptor(reference, 6)], &buffers).unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    let batch = block_on(program.execute(&resolver, &cancellation)).unwrap();
    assert_eq!(buffers.reservations.load(Ordering::SeqCst), 1);
    let transport = batch
        .into_transport_for(&plan, CredentialProfile::StandaloneTrusted)
        .unwrap()
        .next()
        .unwrap();
    assert!(!format!("{transport:?}").contains("secret"));
    let (_, bytes) = transport.into_parts();
    let clone = bytes.clone();
    let dropped_before = buffers.drops.0.lock().unwrap().len();
    drop(bytes);
    assert_eq!(buffers.drops.0.lock().unwrap().len(), dropped_before);
    drop(clone);
    let dropped = buffers.drops.0.lock().unwrap();
    assert_eq!(dropped.len(), dropped_before + 1);
    assert!(dropped.last().unwrap().iter().all(|byte| *byte == 0));
}

#[test]
fn partial_transport_iteration_retains_reservation_until_the_last_bytes_clone() {
    let identity = SnapshotIdentity::new();
    let first_reference = make_reference(&identity, 1);
    let second_reference = make_reference(&identity, 2);
    let first_name = HeaderName::new("x-first").unwrap();
    let second_name = HeaderName::new("x-second").unwrap();
    let plan = plan(
        identity,
        vec![
            TlsCredentialMutation::custom_header(first_name.clone(), first_reference.clone())
                .unwrap(),
            TlsCredentialMutation::custom_header(second_name.clone(), second_reference.clone())
                .unwrap(),
        ],
    );
    let buffers = Arc::new(TestContext::new());
    let program = compile(
        &plan,
        vec![
            CredentialDescriptor::new(
                first_reference,
                CredentialPurpose::CustomHeader(first_name),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(6),
            )
            .unwrap(),
            CredentialDescriptor::new(
                second_reference,
                CredentialPurpose::CustomHeader(second_name),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(6),
            )
            .unwrap(),
        ],
        &buffers,
    )
    .unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    let batch = block_on(program.execute(&resolver, &cancellation)).unwrap();
    let mut transport = batch
        .into_transport_for(&plan, CredentialProfile::StandaloneTrusted)
        .unwrap();
    let (destination, bytes) = transport.next().unwrap().into_parts();
    let clone = bytes.clone();

    drop(transport);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 0);
    drop(bytes);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 0);
    drop(clone);
    assert_eq!(buffers.reservation_drops.load(Ordering::SeqCst), 1);
    drop(destination);
    assert_all_allocated_bytes_wiped(&buffers);
}

#[test]
fn transport_metadata_is_repeatable_and_tracks_partial_iteration_without_advancing() {
    let identity = SnapshotIdentity::new();
    let first_reference = make_reference(&identity, 1);
    let second_reference = make_reference(&identity, 2);
    let first_name = HeaderName::new("x-first").unwrap();
    let second_name = HeaderName::new("x-second").unwrap();
    let plan = plan(
        identity,
        vec![
            TlsCredentialMutation::custom_header(first_name.clone(), first_reference.clone())
                .unwrap(),
            TlsCredentialMutation::custom_header(second_name.clone(), second_reference.clone())
                .unwrap(),
        ],
    );
    let buffers = Arc::new(TestContext::new());
    let program = compile(
        &plan,
        vec![
            CredentialDescriptor::new(
                first_reference,
                CredentialPurpose::CustomHeader(first_name),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(6),
            )
            .unwrap(),
            CredentialDescriptor::new(
                second_reference,
                CredentialPurpose::CustomHeader(second_name),
                CredentialTransportRequirement::TlsRequired,
                CredentialProfile::StandaloneTrusted,
                limits(6),
            )
            .unwrap(),
        ],
        &buffers,
    )
    .unwrap();
    let resolver = FakeResolver {
        value: b"secret".to_vec(),
        calls: Arc::new(AtomicUsize::new(0)),
        cancel_after_resolution: None,
        use_staging: false,
    };
    let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
    let batch = block_on(program.execute(&resolver, &cancellation)).unwrap();
    let mut transport = batch
        .into_transport_for(&plan, CredentialProfile::StandaloneTrusted)
        .unwrap();

    let initial = transport
        .metadata()
        .map(|(destination, len)| (format!("{destination:?}"), len))
        .collect::<Vec<_>>();
    let repeated = transport
        .metadata()
        .map(|(destination, len)| (format!("{destination:?}"), len))
        .collect::<Vec<_>>();
    assert_eq!(initial.len(), 2);
    assert_eq!(initial[0].1, 6);
    assert_eq!(initial[1].1, 6);
    assert_eq!(repeated, initial);

    let first = transport.next().unwrap();
    let remaining = transport
        .metadata()
        .map(|(destination, len)| (format!("{destination:?}"), len))
        .collect::<Vec<_>>();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0], initial[1]);
    assert_eq!(transport.len(), 1);
    drop(first);
    drop(transport);
    assert_all_allocated_bytes_wiped(&buffers);
}

#[test]
fn managed_lease_limits_are_checked() {
    let id = StableId::new("lease").unwrap();
    assert!(ManagedStreamLeaseGrant::new(id.clone(), 0, 0, 10, 1, 1_000, 5_000).is_err());
    assert!(ManagedStreamLeaseGrant::new(id.clone(), 1, 0, 0, 1, 1_000, 5_000).is_err());
    assert!(ManagedStreamLeaseGrant::new(id.clone(), 1, 0, 10, 1, 1_000, 5_000).is_ok());
    assert!(ManagedStreamLeaseGrant::new(id.clone(), 1, 1, 10, 1, 1_000, 5_000).is_ok());
    assert!(ManagedStreamLeaseGrant::new(id.clone(), 1, 1, 10, 1, 1_001, 5_000).is_err());
    assert!(ManagedStreamLeaseGrant::new(id, 1, 1, 10, 1, 1_000, 5_001).is_err());
}

struct ManagedRequestFixture {
    event_binding: http_access_types::AuditEventBinding,
    request_binding: RequestBinding,
    plan_binding: PlanBinding,
    deployment_id: StableId,
    workload_id: StableId,
    trusted_enforcer_id: StableId,
    generation: http_access_types::PolicyGeneration,
    nonce: [u8; 32],
    expires_at_unix_millis: u64,
    origin: http_access_types::CanonicalUrl,
    route: http_access_types::Route,
    origin_security: http_access_types::TransportSecurity,
    selected_endpoint: std::net::SocketAddr,
    authenticated_name: CanonicalHost,
    tls_version: ManagedTlsVersion,
    negotiated_alpn: http_access_types::HttpProtocol,
    leaf_spki_sha256: [u8; 32],
}

impl ManagedRequestFixture {
    fn new() -> Self {
        let scheme = http_access_types::HttpScheme::Https;
        let authority = http_access_types::CanonicalAuthority::new(
            scheme,
            http_access_types::CanonicalHost::new("example.test").unwrap(),
            443,
        )
        .unwrap();
        Self {
            event_binding: http_access_types::AuditEventBinding::from_bytes([3; 32]),
            request_binding: RequestBinding::from_bytes([1; 32]),
            plan_binding: PlanBinding::from_bytes([2; 32]),
            deployment_id: StableId::new("deployment").unwrap(),
            workload_id: StableId::new("workload").unwrap(),
            trusted_enforcer_id: StableId::new("enforcer").unwrap(),
            generation: http_access_types::PolicyGeneration::new(7).unwrap(),
            nonce: [4; 32],
            expires_at_unix_millis: 10_000,
            origin: http_access_types::CanonicalUrl::new(scheme, authority, "/", None).unwrap(),
            route: http_access_types::Route::direct_origin(),
            origin_security: http_access_types::TransportSecurity::Tls(
                http_access_types::ClientTlsIntent::new(
                    http_access_types::CanonicalHost::new("example.test").unwrap(),
                    http_access_types::TlsTrust::SystemRoots,
                ),
            ),
            selected_endpoint: "127.0.0.1:443".parse().unwrap(),
            authenticated_name: CanonicalHost::new("example.test").unwrap(),
            tls_version: ManagedTlsVersion::Tls13,
            negotiated_alpn: http_access_types::HttpProtocol::Http2,
            leaf_spki_sha256: [5; 32],
        }
    }

    fn handle(
        &self,
        credential_id: &str,
        material_version: u64,
        handle_id: &str,
        handle_version: u64,
    ) -> ManagedRedemptionHandle {
        let credential_id = StableId::new(credential_id).unwrap();
        let handle_id = StableId::new(handle_id).unwrap();
        let binding = http_access_types::ReleaseHandleBinding::compute(
            http_access_types::ReleaseHandleBindingInput {
                request_binding: self.request_binding,
                plan_binding: self.plan_binding,
                deployment_id: &self.deployment_id,
                workload_id: &self.workload_id,
                trusted_enforcer_id: &self.trusted_enforcer_id,
                policy_generation: self.generation,
                credential_id: &credential_id,
                material_version,
                handle_id: &handle_id,
                handle_version,
                origin: &self.origin,
                route: &self.route,
                origin_security: &self.origin_security,
                nonce: self.nonce,
                expires_at_unix_ms: self.expires_at_unix_millis,
            },
        )
        .unwrap();
        ManagedRedemptionHandle::new(
            credential_id,
            material_version,
            handle_id,
            handle_version,
            binding,
        )
    }

    fn request(
        &self,
        handles: Vec<ManagedRedemptionHandle>,
    ) -> Result<ManagedRedemptionRequest, CredentialError> {
        ManagedRedemptionRequest::new(
            self.event_binding,
            self.request_binding,
            self.plan_binding,
            handles,
            self.deployment_id.clone(),
            self.workload_id.clone(),
            self.trusted_enforcer_id.clone(),
            self.generation,
            self.nonce,
            self.expires_at_unix_millis,
            self.origin.clone(),
            self.route.clone(),
            self.origin_security.clone(),
            self.selected_endpoint,
            self.authenticated_name.clone(),
            self.tls_version,
            self.negotiated_alpn,
            self.leaf_spki_sha256,
        )
    }
}

#[test]
fn managed_redemption_request_recomputes_every_release_binding() {
    let fixture = ManagedRequestFixture::new();
    let handle = fixture.handle("credential", 1, "handle", 1);
    let request = fixture.request(vec![handle.clone()]).unwrap();
    let connection = request.connection();
    assert_eq!(connection.selected_endpoint(), fixture.selected_endpoint);
    assert_eq!(connection.authenticated_name(), &fixture.authenticated_name);
    assert_eq!(connection.tls_version(), ManagedTlsVersion::Tls13);
    assert_eq!(
        connection.negotiated_alpn(),
        http_access_types::HttpProtocol::Http2
    );
    assert_eq!(connection.leaf_spki_sha256(), &[5; 32]);

    let mut other_context = ManagedRequestFixture::new();
    other_context.request_binding = RequestBinding::from_bytes([9; 32]);
    assert_eq!(
        other_context.request(vec![handle]).unwrap_err(),
        CredentialError::InvalidContract
    );

    let invalid_binding = http_access_types::ReleaseHandleBinding::from_bytes([8; 32]);
    let zero_material = ManagedRedemptionHandle::new(
        StableId::new("zero-material").unwrap(),
        0,
        StableId::new("zero-material-handle").unwrap(),
        1,
        invalid_binding,
    );
    assert_eq!(
        fixture.request(vec![zero_material]).unwrap_err(),
        CredentialError::InvalidContract
    );
    let zero_handle = ManagedRedemptionHandle::new(
        StableId::new("zero-handle").unwrap(),
        1,
        StableId::new("zero-handle-id").unwrap(),
        0,
        invalid_binding,
    );
    assert_eq!(
        fixture.request(vec![zero_handle]).unwrap_err(),
        CredentialError::InvalidContract
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn managed_redemption_request_rejects_invalid_connection_evidence() {
    let fixture = ManagedRequestFixture::new();

    let mut unspecified = ManagedRequestFixture::new();
    unspecified.selected_endpoint = "0.0.0.0:443".parse().unwrap();
    assert_eq!(
        unspecified
            .request(vec![unspecified.handle("credential", 1, "unspecified", 1)])
            .unwrap_err(),
        CredentialError::InvalidContract
    );

    let mut zero_port = ManagedRequestFixture::new();
    zero_port.selected_endpoint = "127.0.0.1:0".parse().unwrap();
    assert_eq!(
        zero_port
            .request(vec![zero_port.handle("credential", 1, "zero-port", 1)])
            .unwrap_err(),
        CredentialError::InvalidContract
    );

    let mut wrong_port = ManagedRequestFixture::new();
    wrong_port.selected_endpoint = "127.0.0.1:8443".parse().unwrap();
    assert_eq!(
        wrong_port
            .request(vec![wrong_port.handle("credential", 1, "wrong-port", 1)])
            .unwrap_err(),
        CredentialError::InvalidContract
    );

    let mut wrong_name = ManagedRequestFixture::new();
    wrong_name.authenticated_name = CanonicalHost::new("other.test").unwrap();
    assert_eq!(
        wrong_name
            .request(vec![wrong_name.handle("credential", 1, "wrong-name", 1)])
            .unwrap_err(),
        CredentialError::InvalidContract
    );

    let mut origin_name_mismatch = ManagedRequestFixture::new();
    origin_name_mismatch.authenticated_name = CanonicalHost::new("other.test").unwrap();
    origin_name_mismatch.origin_security =
        TransportSecurity::Tls(http_access_types::ClientTlsIntent::new(
            origin_name_mismatch.authenticated_name.clone(),
            http_access_types::TlsTrust::SystemRoots,
        ));
    assert_eq!(
        origin_name_mismatch
            .request(vec![origin_name_mismatch.handle(
                "credential",
                1,
                "origin-name-mismatch",
                1,
            )])
            .unwrap_err(),
        CredentialError::InvalidContract
    );

    let mut missing_spki = ManagedRequestFixture::new();
    missing_spki.leaf_spki_sha256 = [0; 32];
    assert_eq!(
        missing_spki
            .request(vec![missing_spki.handle(
                "credential",
                1,
                "missing-spki",
                1,
            )])
            .unwrap_err(),
        CredentialError::InvalidContract
    );

    let mut cleartext = ManagedRequestFixture::new();
    cleartext.origin_security = TransportSecurity::Cleartext;
    assert_eq!(
        cleartext
            .request(vec![cleartext.handle("credential", 1, "cleartext", 1)])
            .unwrap_err(),
        CredentialError::InvalidContract
    );

    let mut parent = ManagedRequestFixture::new();
    parent.route = Route::GenericParent {
        target: fixture.origin.clone(),
        security: fixture.origin_security.clone(),
    };
    assert_eq!(
        parent
            .request(vec![parent.handle("credential", 1, "parent", 1)])
            .unwrap_err(),
        CredentialError::InvalidContract
    );

    let mut direct_endpoint = ManagedRequestFixture::new();
    direct_endpoint.route =
        Route::direct_endpoint(http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new("backend").unwrap(),
            http_access_types::DirectConnectEndpoint::new(
                CanonicalHost::new("backend.internal").unwrap(),
                std::num::NonZeroU16::new(8443).unwrap(),
            )
            .unwrap(),
            http_access_types::DirectEndpointTransport::Https,
            None,
        ));
    assert_eq!(
        direct_endpoint
            .request(vec![direct_endpoint.handle(
                "credential",
                1,
                "direct-endpoint",
                1,
            )])
            .unwrap_err(),
        CredentialError::InvalidContract
    );
}

#[test]
fn managed_redemption_request_rejects_duplicate_identities_and_bounds() {
    let fixture = ManagedRequestFixture::new();
    assert_eq!(
        fixture.request(Vec::new()).unwrap_err(),
        CredentialError::InvalidContract
    );

    let duplicate_credential = vec![
        fixture.handle("credential", 1, "handle-1", 1),
        fixture.handle("credential", 2, "handle-2", 1),
    ];
    assert_eq!(
        fixture.request(duplicate_credential).unwrap_err(),
        CredentialError::InvalidContract
    );

    let duplicate_handle = vec![
        fixture.handle("credential-1", 1, "handle", 1),
        fixture.handle("credential-2", 1, "handle", 2),
    ];
    assert_eq!(
        fixture.request(duplicate_handle).unwrap_err(),
        CredentialError::InvalidContract
    );

    let over_limit = (0..=crate::MAX_CREDENTIAL_BATCH_ENTRIES)
        .map(|index| {
            fixture.handle(
                &format!("credential-{index}"),
                1,
                &format!("handle-{index}"),
                1,
            )
        })
        .collect();
    assert_eq!(
        fixture.request(over_limit).unwrap_err(),
        CredentialError::InvalidContract
    );
}

#[test]
fn managed_lease_renewals_preserve_identity_cap_and_monotonicity() {
    let id = StableId::new("lease").unwrap();
    let current =
        ManagedStreamLeaseGrant::new(id.clone(), 1, 0, 10_000, 5_000, 1_000, 5_000).unwrap();
    let claimed =
        ManagedStreamLeaseGrant::new(id.clone(), 1, 0, 10_000, 4_500, 500, 2_000).unwrap();
    assert!(current.validate_claim(&claimed).is_ok());
    let changed_claim_revision =
        ManagedStreamLeaseGrant::new(id.clone(), 1, 1, 10_000, 4_500, 500, 2_000).unwrap();
    assert_eq!(
        current.validate_claim(&changed_claim_revision),
        Err(CredentialError::InvalidContract)
    );
    let increased_claim =
        ManagedStreamLeaseGrant::new(id.clone(), 1, 0, 10_000, 5_001, 500, 2_000).unwrap();
    assert_eq!(
        current.validate_claim(&increased_claim),
        Err(CredentialError::InvalidContract)
    );
    let renewed =
        ManagedStreamLeaseGrant::new(id.clone(), 1, 1, 10_000, 4_000, 500, 2_000).unwrap();
    assert!(current.validate_renewal(&renewed).is_ok());

    let stale = ManagedStreamLeaseGrant::new(id.clone(), 1, 0, 10_000, 4_000, 500, 2_000).unwrap();
    assert_eq!(
        current.validate_renewal(&stale),
        Err(CredentialError::InvalidContract)
    );
    let changed_id = ManagedStreamLeaseGrant::new(
        StableId::new("other-lease").unwrap(),
        1,
        1,
        10_000,
        4_000,
        500,
        2_000,
    )
    .unwrap();
    assert_eq!(
        current.validate_renewal(&changed_id),
        Err(CredentialError::InvalidContract)
    );
    let changed_version =
        ManagedStreamLeaseGrant::new(id.clone(), 2, 1, 10_000, 4_000, 500, 2_000).unwrap();
    assert_eq!(
        current.validate_renewal(&changed_version),
        Err(CredentialError::InvalidContract)
    );
    let changed_cap =
        ManagedStreamLeaseGrant::new(id.clone(), 1, 1, 10_001, 4_000, 500, 2_000).unwrap();
    assert_eq!(
        current.validate_renewal(&changed_cap),
        Err(CredentialError::InvalidContract)
    );
    let increased_remaining =
        ManagedStreamLeaseGrant::new(id, 1, 1, 10_000, 5_001, 500, 2_000).unwrap();
    assert_eq!(
        current.validate_renewal(&increased_remaining),
        Err(CredentialError::InvalidContract)
    );
}

#[test]
fn material_preview_uses_rendering_header_rules_and_basic_encoding() {
    let reference = CredentialRef::new(
        SnapshotIdentity::new(),
        StableId::new("preview").unwrap(),
        1,
    )
    .unwrap();
    let bearer = TlsCredentialMutation::bearer(reference.clone());
    let header = TlsCredentialMutation::custom_header(
        HeaderName::new("x-secret").unwrap(),
        reference.clone(),
    )
    .unwrap();
    let basic = TlsCredentialMutation::basic("user", reference).unwrap();
    for mutation in [&bearer, &header, &basic] {
        assert!(validate_credential_material(mutation.kind(), b"").is_err());
        assert!(validate_credential_material(mutation.kind(), b"valid-token").is_ok());
    }
    for invalid in [b"a\r\nb".as_slice(), b"a\0b", b"a\x7fb"] {
        assert!(validate_credential_material(bearer.kind(), invalid).is_err());
        assert!(validate_credential_material(header.kind(), invalid).is_err());
        assert!(validate_credential_material(basic.kind(), invalid).is_ok());
    }
}

#[test]
fn prepared_static_credentials_match_request_rendering_and_keep_snapshot_binding() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let cases = [
        (
            TlsCredentialMutation::bearer(reference.clone()),
            CredentialPurpose::Bearer,
            b"token".as_slice(),
            b"Bearer token".as_slice(),
        ),
        (
            TlsCredentialMutation::basic("user", reference.clone()).unwrap(),
            CredentialPurpose::BasicPassword,
            b"pass\0\r\n\xff".as_slice(),
            b"Basic dXNlcjpwYXNzAA0K/w==".as_slice(),
        ),
        (
            TlsCredentialMutation::custom_header(
                HeaderName::new("x-key").unwrap(),
                reference.clone(),
            )
            .unwrap(),
            CredentialPurpose::CustomHeader(HeaderName::new("x-key").unwrap()),
            b"custom\tkey\x80".as_slice(),
            b"custom\tkey\x80".as_slice(),
        ),
    ];
    for (mutation, purpose, material, expected) in cases {
        let prepared = PreparedStaticCredential::new(&mutation, material).unwrap();
        assert!(prepared.belongs_to(&identity));
        assert!(!prepared.belongs_to(&SnapshotIdentity::new()));
        assert_eq!(prepared.retained_secret_bytes(), expected.len());
        assert_eq!(
            PreparedStaticCredential::projected_secret_bytes(&mutation, material).unwrap(),
            prepared.retained_secret_bytes()
        );
        assert_eq!(
            prepared.transport_requirement(),
            CredentialTransportRequirement::TlsRequired
        );
        prepared.expose(|bytes| assert_eq!(bytes, expected));
        assert_eq!(
            format!("{prepared:?}"),
            "PreparedStaticCredential(<redacted>)"
        );

        let descriptor = CredentialDescriptor::new(
            reference.clone(),
            purpose,
            CredentialTransportRequirement::TlsRequired,
            CredentialProfile::StandaloneTrusted,
            limits(material.len()),
        )
        .unwrap();
        let plan = plan(identity.clone(), vec![mutation]);
        let buffers = Arc::new(TestContext::new());
        let program = compile(&plan, vec![descriptor], &buffers).unwrap();
        let resolver = FakeResolver {
            value: material.to_vec(),
            calls: Arc::new(AtomicUsize::new(0)),
            cancel_after_resolution: None,
            use_staging: false,
        };
        let cancellation = TestCancellation(Arc::new(AtomicBool::new(false)));
        let batch = block_on(program.execute(&resolver, &cancellation)).unwrap();
        let request_value = batch
            .into_transport_for(&plan, CredentialProfile::StandaloneTrusted)
            .unwrap()
            .next()
            .unwrap();
        assert_eq!(request_value.destination(), prepared.destination());
        let (_, request_value) = request_value.into_parts();
        prepared.expose(|bytes| assert_eq!(bytes, &request_value[..]));
        drop(request_value);
        assert_all_allocated_bytes_wiped(&buffers);
    }
}

#[test]
fn prepared_static_credentials_reject_invalid_and_oversized_material() {
    let identity = SnapshotIdentity::new();
    let reference = make_reference(&identity, 1);
    let mutations = [
        TlsCredentialMutation::bearer(reference.clone()),
        TlsCredentialMutation::basic("user", reference.clone()).unwrap(),
        TlsCredentialMutation::custom_header(HeaderName::new("x-key").unwrap(), reference).unwrap(),
    ];
    for mutation in &mutations {
        assert!(matches!(
            PreparedStaticCredential::new(mutation, b""),
            Err(CredentialError::InvalidMaterial)
        ));
        assert!(
            PreparedStaticCredential::new(mutation, &vec![b'a'; MAX_CREDENTIAL_MATERIAL_BYTES])
                .is_ok()
        );
        assert!(matches!(
            PreparedStaticCredential::new(mutation, &vec![b'a'; MAX_CREDENTIAL_MATERIAL_BYTES + 1]),
            Err(CredentialError::ResourceLimit)
        ));
    }
    for mutation in [&mutations[0], &mutations[2]] {
        for material in [b"a\0b".as_slice(), b"a\rb", b"a\nb", b"a\x7fb"] {
            assert!(matches!(
                PreparedStaticCredential::new(mutation, material),
                Err(CredentialError::InvalidMaterial)
            ));
        }
    }
    let cleartext = CredentialMutation::bearer(
        make_reference(&identity, 2),
        CredentialTransportRequirement::CleartextAllowed,
    );
    assert_eq!(
        PreparedStaticCredential::new(&cleartext, b"token")
            .unwrap()
            .transport_requirement(),
        CredentialTransportRequirement::CleartextAllowed
    );
}
