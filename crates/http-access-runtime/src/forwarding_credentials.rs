//! Late credential publication owned by the private forwarding transport.

use std::sync::Arc;

use credential_core::{
    CredentialCancellation, CredentialDestination, CredentialError, CredentialProfile,
    CredentialProgram, CredentialResolver, TransportCredentialBatch,
};
use http::{HeaderMap, HeaderName, HeaderValue};
use http_access_types::{CredentialMutationKind, ForwardingPlan};

use crate::{ForwardingCancellation, validate_header_projection};

/// One admitted, request-bound credential program consumed by forwarding.
///
/// Product adapters retain ownership of environment, file, provider-wire, and
/// buffer-admission mechanics. This capability transfers the admitted program
/// and its neutral resolver to the sole shared transport publisher.
pub struct ForwardingCredentials {
    plan: Arc<ForwardingPlan>,
    program: CredentialProgram,
    resolver: Box<dyn CredentialResolver>,
}

impl ForwardingCredentials {
    /// Transfers one admitted standalone credential program to forwarding.
    ///
    /// # Errors
    ///
    /// Rejects a program admitted for another plan or trust profile.
    pub fn new<T>(
        plan: Arc<ForwardingPlan>,
        program: CredentialProgram,
        resolver: T,
    ) -> Result<Self, CredentialError>
    where
        T: CredentialResolver + 'static,
    {
        if !program.belongs_to(&plan, CredentialProfile::StandaloneTrusted) {
            return Err(CredentialError::BindingMismatch);
        }
        validate_credential_transport(&plan)?;
        Ok(Self {
            plan,
            program,
            resolver: Box::new(resolver),
        })
    }

    pub(crate) fn matches_plan(&self, plan: &Arc<ForwardingPlan>) -> bool {
        Arc::ptr_eq(&self.plan, plan)
            && self
                .program
                .belongs_to(plan, CredentialProfile::StandaloneTrusted)
    }

    pub(crate) fn projected_header_usage(
        &self,
        plan: &Arc<ForwardingPlan>,
        headers: &HeaderMap,
    ) -> Result<(usize, usize), CredentialError> {
        if !self.matches_plan(plan) {
            return Err(CredentialError::BindingMismatch);
        }
        validate_credential_transport(plan)?;
        let rendered_payload_bytes =
            usize::try_from(self.program.projection().rendered_payload_bytes())
                .map_err(|_| CredentialError::ResourceLimit)?;
        projected_header_usage_for_payload(plan, headers, rendered_payload_bytes)
    }

    pub(crate) async fn publish(
        self,
        plan: &Arc<ForwardingPlan>,
        cancellation: &ForwardingCancellation,
        headers: &mut HeaderMap,
    ) -> Result<(), CredentialError> {
        if !self.matches_plan(plan) {
            return Err(CredentialError::BindingMismatch);
        }
        // This guard runs before the resolver can access any secret material.
        validate_credential_transport(plan)?;
        let rendered = self
            .program
            .execute(self.resolver.as_ref(), cancellation)
            .await?;
        let transport =
            rendered.into_transport_for(plan.as_ref(), CredentialProfile::StandaloneTrusted)?;
        publish_transport_batch(plan, cancellation, headers, transport)
    }
}

pub(crate) fn transport_projected_header_usage(
    plan: &ForwardingPlan,
    headers: &HeaderMap,
    transport: &TransportCredentialBatch,
) -> Result<(usize, usize), CredentialError> {
    validate_credential_transport(plan)?;
    let destinations = credential_destinations(plan)?;
    if transport.len() != destinations.len() {
        return Err(CredentialError::BindingMismatch);
    }
    let mut rendered_payload_bytes = 0_usize;
    for ((rendered, value_len), destination) in transport.metadata().zip(&destinations) {
        if !destination_matches(rendered, destination) {
            return Err(CredentialError::BindingMismatch);
        }
        rendered_payload_bytes = rendered_payload_bytes
            .checked_add(value_len)
            .ok_or(CredentialError::ResourceLimit)?;
    }
    projected_header_usage(headers, &destinations, rendered_payload_bytes)
}

fn projected_header_usage_for_payload(
    plan: &ForwardingPlan,
    headers: &HeaderMap,
    rendered_payload_bytes: usize,
) -> Result<(usize, usize), CredentialError> {
    let destinations = credential_destinations(plan)?;
    projected_header_usage(headers, &destinations, rendered_payload_bytes)
}

fn projected_header_usage(
    headers: &HeaderMap,
    destinations: &[HeaderName],
    rendered_payload_bytes: usize,
) -> Result<(usize, usize), CredentialError> {
    let retained_fields = headers
        .iter()
        .filter(|(name, _)| !destinations.contains(name))
        .count();
    let retained_bytes = headers
        .iter()
        .filter(|(name, _)| !destinations.contains(name))
        .try_fold(0_usize, |total, (name, value)| {
            total
                .checked_add(name.as_str().len())?
                .checked_add(value.as_bytes().len())
        })
        .ok_or(CredentialError::ResourceLimit)?;
    let destination_name_bytes = destinations.iter().try_fold(0_usize, |total, destination| {
        total.checked_add(destination.as_str().len())
    });
    let fields = retained_fields
        .checked_add(destinations.len())
        .ok_or(CredentialError::ResourceLimit)?;
    let bytes = retained_bytes
        .checked_add(destination_name_bytes.ok_or(CredentialError::ResourceLimit)?)
        .and_then(|bytes| bytes.checked_add(rendered_payload_bytes))
        .ok_or(CredentialError::ResourceLimit)?;
    Ok((fields, bytes))
}

pub(crate) fn publish_transport_batch(
    plan: &ForwardingPlan,
    cancellation: &dyn CredentialCancellation,
    headers: &mut HeaderMap,
    mut transport: TransportCredentialBatch,
) -> Result<(), CredentialError> {
    if cancellation.is_cancelled() {
        return Err(CredentialError::Cancelled);
    }
    validate_credential_transport(plan)?;
    let destinations = credential_destinations(plan)?;
    if transport.len() != destinations.len() {
        return Err(CredentialError::BindingMismatch);
    }
    validate_final_projection(headers, &destinations, transport.metadata())?;
    let mut staged = stage_without_destinations(headers, &destinations)?;
    for expected in destinations {
        let credential = transport.next().ok_or(CredentialError::BindingMismatch)?;
        let (destination, bytes) = credential.into_parts();
        if !destination_matches(&destination, &expected) {
            return Err(CredentialError::BindingMismatch);
        }
        let mut value =
            HeaderValue::from_maybe_shared(bytes).map_err(|_| CredentialError::InvalidMaterial)?;
        value.set_sensitive(true);
        if staged
            .try_insert(expected, value)
            .map_err(|_| CredentialError::ResourceLimit)?
            .is_some()
        {
            return Err(CredentialError::InvalidContract);
        }
    }
    if transport.next().is_some() {
        return Err(CredentialError::BindingMismatch);
    }
    if cancellation.is_cancelled() {
        return Err(CredentialError::Cancelled);
    }
    // Recheck against the exact final plan immediately before atomic publication.
    validate_credential_transport(plan)?;
    std::mem::swap(headers, &mut staged);
    Ok(())
}

fn validate_credential_transport(plan: &ForwardingPlan) -> Result<(), CredentialError> {
    if plan.credential_mutations().iter().all(|mutation| {
        mutation
            .transport_requirement()
            .allows(plan.origin_security())
    }) {
        Ok(())
    } else {
        Err(CredentialError::BindingMismatch)
    }
}

fn credential_destinations(plan: &ForwardingPlan) -> Result<Vec<HeaderName>, CredentialError> {
    let mutations = plan.credential_mutations();
    let mut destinations = Vec::new();
    destinations
        .try_reserve_exact(mutations.len())
        .map_err(|_| CredentialError::ResourceLimit)?;
    for mutation in mutations {
        let destination = match mutation.kind() {
            CredentialMutationKind::Bearer(_) | CredentialMutationKind::Basic { .. } => {
                http::header::AUTHORIZATION
            }
            CredentialMutationKind::CustomHeader { name, .. } => {
                HeaderName::from_bytes(name.as_str().as_bytes())
                    .map_err(|_| CredentialError::InvalidContract)?
            }
        };
        if destinations.contains(&destination) {
            return Err(CredentialError::InvalidContract);
        }
        destinations.push(destination);
    }
    Ok(destinations)
}

fn validate_final_projection<'a>(
    headers: &HeaderMap,
    destinations: &[HeaderName],
    metadata: impl ExactSizeIterator<Item = (&'a CredentialDestination, usize)>,
) -> Result<(), CredentialError> {
    if metadata.len() != destinations.len() {
        return Err(CredentialError::BindingMismatch);
    }
    let mut field_count = headers.len();
    let mut name_value_bytes = headers
        .iter()
        .try_fold(0_usize, |total, (name, value)| {
            total
                .checked_add(name.as_str().len())?
                .checked_add(value.as_bytes().len())
        })
        .ok_or(CredentialError::ResourceLimit)?;
    for ((rendered, value_len), destination) in metadata.zip(destinations) {
        if !destination_matches(rendered, destination) {
            return Err(CredentialError::BindingMismatch);
        }
        let existing = headers.get_all(destination);
        let existing_count = existing.iter().count();
        let existing_bytes = existing
            .iter()
            .try_fold(0_usize, |total, value| {
                total
                    .checked_add(destination.as_str().len())?
                    .checked_add(value.as_bytes().len())
            })
            .ok_or(CredentialError::ResourceLimit)?;
        field_count = field_count
            .checked_sub(existing_count)
            .and_then(|count| count.checked_add(1))
            .ok_or(CredentialError::ResourceLimit)?;
        name_value_bytes = name_value_bytes
            .checked_sub(existing_bytes)
            .and_then(|bytes| bytes.checked_add(destination.as_str().len()))
            .and_then(|bytes| bytes.checked_add(value_len))
            .ok_or(CredentialError::ResourceLimit)?;
    }
    validate_header_projection(field_count, name_value_bytes)
        .map_err(|_| CredentialError::ResourceLimit)
}

fn stage_without_destinations(
    headers: &HeaderMap,
    destinations: &[HeaderName],
) -> Result<HeaderMap, CredentialError> {
    let retained = headers
        .iter()
        .filter(|(name, _)| !destinations.contains(name))
        .count();
    let capacity = retained
        .checked_add(destinations.len())
        .ok_or(CredentialError::ResourceLimit)?;
    let mut staged = HeaderMap::new();
    staged
        .try_reserve(capacity)
        .map_err(|_| CredentialError::ResourceLimit)?;
    for (name, value) in headers {
        if !destinations.contains(name) {
            staged
                .try_append(name.clone(), value.clone())
                .map_err(|_| CredentialError::ResourceLimit)?;
        }
    }
    Ok(staged)
}

fn destination_matches(destination: &CredentialDestination, expected: &HeaderName) -> bool {
    match destination {
        CredentialDestination::Authorization => expected == http::header::AUTHORIZATION,
        CredentialDestination::CustomHeader(name) => name.as_str() == expected.as_str(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use credential_core::{
        BoxCredentialFuture, CredentialAllocationClass, CredentialBatchReservation,
        CredentialBufferContext, CredentialBufferError, CredentialDescriptor,
        CredentialExactBuffer, CredentialLimits, CredentialPurpose, CredentialRequestSession,
        CredentialResolutionRequest, CredentialResourceProjection, ResolvedCredential,
    };
    use http_access_types::{
        BodyLimits, CanonicalAuthority, CanonicalHost, CanonicalUrl, ClientTlsIntent,
        ContractError, CredentialMutation, CredentialRef, DecisionProvenance, DecisionReason,
        DecisionReasonCategory, EffectivePolicy, ForwardingPlanInput, HttpProtocol, HttpScheme,
        PolicyGeneration, RedirectPolicy, RequestBinding, RequestBodyPolicy, Route,
        SnapshotIdentity, StableId, StageTimeouts, TlsTrust, TrailerPolicy, TransportSecurity,
        UpgradePolicy,
    };

    use super::*;
    use crate::{MAX_HEADER_HYGIENE_BYTES, MAX_HEADER_HYGIENE_FIELDS};

    #[derive(Default)]
    struct DropLog(Mutex<Vec<Vec<u8>>>);

    struct TestBuffer {
        bytes: Vec<u8>,
        drops: Arc<DropLog>,
    }

    impl CredentialExactBuffer for TestBuffer {
        fn as_bytes(&self) -> &[u8] {
            &self.bytes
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
    }

    impl CredentialBatchReservation for TestReservation {
        fn allocate_exact(
            &self,
            _class: CredentialAllocationClass,
            len: usize,
        ) -> Result<Box<dyn CredentialExactBuffer>, CredentialBufferError> {
            Ok(Box::new(TestBuffer {
                bytes: vec![0; len],
                drops: Arc::clone(&self.drops),
            }))
        }
    }

    struct TestBufferContext {
        drops: Arc<DropLog>,
    }

    impl TestBufferContext {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                drops: Arc::new(DropLog::default()),
            })
        }
    }

    impl CredentialBufferContext for TestBufferContext {
        fn projected_maximum_allocation_bytes(
            &self,
            _class: CredentialAllocationClass,
            maximum_payload_bytes: usize,
        ) -> Result<u64, CredentialBufferError> {
            u64::try_from(maximum_payload_bytes)
                .map_err(|_| CredentialBufferError::CapacityExhausted)
        }

        fn projected_maximum_conversion_bytes(
            &self,
            rendered_values: usize,
            rendered_payload_bytes: usize,
        ) -> Result<u64, CredentialBufferError> {
            u64::try_from(rendered_values)
                .ok()
                .and_then(|count| count.checked_mul(16))
                .and_then(|owners| {
                    u64::try_from(rendered_payload_bytes)
                        .ok()
                        .and_then(|payload| owners.checked_add(payload))
                })
                .ok_or(CredentialBufferError::CapacityExhausted)
        }

        fn projected_reservation_bytes(&self) -> Result<u64, CredentialBufferError> {
            Ok(1)
        }

        fn reserve_batch(
            &self,
            _projection: CredentialResourceProjection,
            _composed_process_peak_bytes: u64,
        ) -> Result<Arc<dyn CredentialBatchReservation>, CredentialBufferError> {
            Ok(Arc::new(TestReservation {
                drops: Arc::clone(&self.drops),
            }))
        }
    }

    struct SecretResolver;

    impl CredentialResolver for SecretResolver {
        fn resolve<'a>(
            &'a self,
            request: CredentialResolutionRequest<'a>,
            _cancellation: &'a dyn CredentialCancellation,
        ) -> BoxCredentialFuture<'a, Result<ResolvedCredential, CredentialError>> {
            Box::pin(async move {
                let mut writer = request.material_writer(6)?;
                writer.as_mut_bytes().copy_from_slice(b"secret");
                writer.finish()
            })
        }
    }

    struct CancelOnCheck {
        checks: AtomicUsize,
        cancel_at: usize,
    }

    impl CancelOnCheck {
        fn new(cancel_at: usize) -> Self {
            Self {
                checks: AtomicUsize::new(0),
                cancel_at,
            }
        }
    }

    impl CredentialCancellation for CancelOnCheck {
        fn is_cancelled(&self) -> bool {
            self.checks.fetch_add(1, Ordering::SeqCst) >= self.cancel_at
        }
    }

    fn plan_input(
        identity: SnapshotIdentity,
        credential_mutations: Vec<CredentialMutation>,
    ) -> ForwardingPlanInput {
        let scheme = HttpScheme::Https;
        let origin = CanonicalUrl::new(
            scheme,
            CanonicalAuthority::new(scheme, CanonicalHost::new("example.test").unwrap(), 443)
                .unwrap(),
            "/",
            None,
        )
        .unwrap();
        let limits = BodyLimits::new(1024, 2048, 4, 1, 512, 0, 0).unwrap();
        ForwardingPlanInput {
            snapshot_identity: identity,
            request_binding: RequestBinding::from_bytes([1; 32]),
            origin: origin.clone(),
            origin_protocol: HttpProtocol::Http1,
            route: Route::direct_origin(),
            origin_security: TransportSecurity::Tls(ClientTlsIntent::new(
                origin.authority().host().clone(),
                TlsTrust::SystemRoots,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(1000, 1000, 1000, 1000).unwrap(),
            request_body: RequestBodyPolicy::new(
                http_access_types::BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: http_access_types::ResponsePolicy::new(
                limits,
                1000,
                RedirectPolicy::ReturnToCaller,
            )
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
            credential_mutations,
        }
    }

    fn bearer_plan() -> (Arc<ForwardingPlan>, CredentialRef) {
        let identity = SnapshotIdentity::new();
        let reference =
            CredentialRef::new(identity.clone(), StableId::new("credential").unwrap(), 1).unwrap();
        let plan = ForwardingPlan::new(plan_input(
            identity,
            vec![CredentialMutation::bearer(
                reference.clone(),
                http_access_types::CredentialTransportRequirement::TlsRequired,
            )],
        ))
        .unwrap();
        (Arc::new(plan), reference)
    }

    async fn bearer_transport(
        plan: &Arc<ForwardingPlan>,
        reference: CredentialRef,
        buffers: Arc<TestBufferContext>,
    ) -> TransportCredentialBatch {
        let context: Arc<dyn CredentialBufferContext> = buffers;
        let preparation = CredentialProgram::prepare(
            CredentialRequestSession::new(Arc::clone(plan), CredentialProfile::StandaloneTrusted),
            vec![
                CredentialDescriptor::new(
                    reference,
                    CredentialPurpose::Bearer,
                    http_access_types::CredentialTransportRequirement::TlsRequired,
                    CredentialProfile::StandaloneTrusted,
                    CredentialLimits::new(6, 13).unwrap(),
                )
                .unwrap(),
            ],
            context,
        )
        .unwrap();
        let peak = preparation.projection().simultaneous_peak_bytes();
        let rendered = preparation
            .admit(peak)
            .unwrap()
            .execute(&SecretResolver, &ForwardingCancellation::new())
            .await
            .unwrap();
        rendered
            .into_transport_for(plan, CredentialProfile::StandaloneTrusted)
            .unwrap()
    }

    fn maximum_field_headers() -> HeaderMap {
        let mut headers = HeaderMap::with_capacity(MAX_HEADER_HYGIENE_FIELDS);
        for ordinal in 0..MAX_HEADER_HYGIENE_FIELDS {
            let name = HeaderName::from_bytes(format!("x-field-{ordinal:x}").as_bytes()).unwrap();
            headers.insert(name, HeaderValue::from_static("x"));
        }
        headers
    }

    fn byte_limit_headers(destination_present: bool, rendered_len: usize) -> HeaderMap {
        let retained = HeaderName::from_static("x-retained");
        let retained_len = MAX_HEADER_HYGIENE_BYTES
            - retained.as_str().len()
            - http::header::AUTHORIZATION.as_str().len()
            - rendered_len;
        let mut headers = HeaderMap::new();
        headers.insert(
            retained,
            HeaderValue::from_bytes(&vec![b'x'; retained_len]).unwrap(),
        );
        if destination_present {
            headers.append(
                http::header::AUTHORIZATION,
                HeaderValue::from_static("old-first"),
            );
            headers.append(
                http::header::AUTHORIZATION,
                HeaderValue::from_static("old-second"),
            );
        }
        headers
    }

    fn validate_authorization_projection(
        headers: &HeaderMap,
        rendered_len: usize,
    ) -> Result<(), CredentialError> {
        let destinations = [http::header::AUTHORIZATION];
        let rendered = CredentialDestination::Authorization;
        validate_final_projection(
            headers,
            &destinations,
            std::iter::once((&rendered, rendered_len)),
        )
    }

    #[tokio::test]
    async fn header_value_conversion_preserves_zeroizing_owner_allocation() {
        let (plan, reference) = bearer_plan();
        let buffers = TestBufferContext::new();
        let transport = bearer_transport(&plan, reference, Arc::clone(&buffers)).await;
        assert_eq!(buffers.drops.0.lock().unwrap().len(), 1);

        let mut headers = HeaderMap::new();
        publish_transport_batch(
            &plan,
            &ForwardingCancellation::new(),
            &mut headers,
            transport,
        )
        .unwrap();
        assert_eq!(buffers.drops.0.lock().unwrap().len(), 1);
        drop(headers);

        let dropped = buffers.drops.0.lock().unwrap();
        assert_eq!(dropped.len(), 2);
        assert!(
            dropped
                .iter()
                .all(|bytes| bytes.iter().all(|byte| *byte == 0))
        );
    }

    #[tokio::test]
    async fn cancellation_before_atomic_publication_leaves_headers_unchanged() {
        let (plan, reference) = bearer_plan();
        let transport = bearer_transport(&plan, reference, TestBufferContext::new()).await;
        let mut headers = HeaderMap::new();
        let mut original = HeaderValue::from_static("original");
        original.set_sensitive(true);
        headers.append("x-retained", original);
        headers.append(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("old-secret"),
        );
        let before = headers.clone();
        let cancellation = CancelOnCheck::new(1);

        assert_eq!(
            publish_transport_batch(&plan, &cancellation, &mut headers, transport),
            Err(CredentialError::Cancelled)
        );
        assert_eq!(headers, before);
        assert!(headers["x-retained"].is_sensitive());
        assert_eq!(cancellation.checks.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cancellation_precedes_final_projection_validation() {
        let (plan, reference) = bearer_plan();
        let transport = bearer_transport(&plan, reference, TestBufferContext::new()).await;
        let mut headers = maximum_field_headers();
        let before = headers.clone();
        let cancellation = CancelOnCheck::new(0);

        assert_eq!(
            publish_transport_batch(&plan, &cancellation, &mut headers, transport),
            Err(CredentialError::Cancelled)
        );
        assert_eq!(headers, before);
        assert_eq!(cancellation.checks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn staged_publication_preserves_duplicate_order_and_sensitive_bits() {
        let (plan, reference) = bearer_plan();
        let transport = bearer_transport(&plan, reference, TestBufferContext::new()).await;
        let mut headers = HeaderMap::new();
        let first = HeaderValue::from_static("first");
        let mut second = HeaderValue::from_static("second");
        second.set_sensitive(true);
        headers.append("x-duplicate", first);
        headers.append("x-duplicate", second);

        publish_transport_batch(
            &plan,
            &ForwardingCancellation::new(),
            &mut headers,
            transport,
        )
        .unwrap();

        let values = headers.get_all("x-duplicate").iter().collect::<Vec<_>>();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0], "first");
        assert!(!values[0].is_sensitive());
        assert_eq!(values[1], "second");
        assert!(values[1].is_sensitive());
        assert!(headers[http::header::AUTHORIZATION].is_sensitive());
    }

    #[tokio::test]
    async fn exact_capacity_projection_failure_leaves_headers_unchanged() {
        let (plan, reference) = bearer_plan();
        let transport = bearer_transport(&plan, reference, TestBufferContext::new()).await;
        let mut headers = maximum_field_headers();
        let before = headers.clone();

        assert_eq!(
            publish_transport_batch(
                &plan,
                &ForwardingCancellation::new(),
                &mut headers,
                transport,
            ),
            Err(CredentialError::ResourceLimit)
        );
        assert_eq!(headers, before);
    }

    #[tokio::test]
    async fn final_projection_replaces_all_existing_destination_values() {
        let (plan, reference) = bearer_plan();
        let transport = bearer_transport(&plan, reference, TestBufferContext::new()).await;
        let mut headers = HeaderMap::new();
        headers.append(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("old-first"),
        );
        headers.append(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("old-second"),
        );

        publish_transport_batch(
            &plan,
            &ForwardingCancellation::new(),
            &mut headers,
            transport,
        )
        .unwrap();

        let values = headers
            .get_all(http::header::AUTHORIZATION)
            .iter()
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0], "Bearer secret");
        assert!(values[0].is_sensitive());
    }

    #[test]
    fn replacement_projection_enforces_exact_shared_limits() {
        let headers = byte_limit_headers(true, 13);
        assert_eq!(validate_authorization_projection(&headers, 13), Ok(()));
        assert_eq!(
            validate_authorization_projection(&headers, 14),
            Err(CredentialError::ResourceLimit)
        );
    }

    #[test]
    fn absent_destination_projection_enforces_exact_shared_limits() {
        let headers = byte_limit_headers(false, 13);
        assert_eq!(validate_authorization_projection(&headers, 13), Ok(()));
        assert_eq!(
            validate_authorization_projection(&headers, 14),
            Err(CredentialError::ResourceLimit)
        );
    }

    #[test]
    fn duplicate_credential_destinations_are_rejected_before_projection() {
        let identity = SnapshotIdentity::new();
        let bearer =
            CredentialRef::new(identity.clone(), StableId::new("bearer").unwrap(), 1).unwrap();
        let password =
            CredentialRef::new(identity.clone(), StableId::new("password").unwrap(), 1).unwrap();

        assert!(matches!(
            ForwardingPlan::new(plan_input(
                identity,
                vec![
                    CredentialMutation::bearer(
                        bearer,
                        http_access_types::CredentialTransportRequirement::TlsRequired,
                    ),
                    CredentialMutation::basic(
                        "user",
                        password,
                        http_access_types::CredentialTransportRequirement::TlsRequired,
                    )
                    .unwrap(),
                ],
            )),
            Err(ContractError::InvalidContract)
        ));
    }
}
