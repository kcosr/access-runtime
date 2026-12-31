use credential_core::{CredentialDestination, PreparedStaticCredential};
use http_access_types::{HttpProtocol, NamedDirectConnectEndpoint, SnapshotIdentity};

/// Maximum canonical byte length of an active endpoint-probe path.
pub const MAX_ENDPOINT_PROBE_PATH_BYTES: usize = 1_024;
/// Maximum number of exact successful response statuses accepted by one probe.
pub const MAX_ENDPOINT_PROBE_SUCCESS_STATUSES: usize = 16;

/// Maximum number of explicitly configured credential fields in one active probe.
pub const MAX_ENDPOINT_PROBE_AUTHENTICATION_FIELDS: usize =
    credential_core::MAX_CREDENTIAL_BATCH_ENTRIES;
/// Maximum aggregate field-name and credential-value bytes in one active probe.
pub const MAX_ENDPOINT_PROBE_AUTHENTICATION_BYTES: usize =
    credential_core::MAX_CREDENTIAL_RENDERED_BATCH_BYTES;

/// Prepared, wiping authentication bound to one exact activated probe scope.
///
/// Only [`crate::ForwardingExecutor::prepare_endpoint_probe_authentication`] can
/// create this capability. It has no caller, rule, or application-request context.
/// The generation owner must account for [`Self::retained_secret_bytes`] while
/// retaining the handle. The handle deliberately cannot be cloned or serialized.
///
/// ```compile_fail
/// fn requires<T: Clone>() {}
/// requires::<http_access_runtime::EndpointProbeAuthentication>();
/// ```
/// ```compile_fail
/// fn requires<T: serde::Serialize>() {}
/// requires::<http_access_runtime::EndpointProbeAuthentication>();
/// ```
pub struct EndpointProbeAuthentication {
    pub(crate) snapshot: SnapshotIdentity,
    pub(crate) executor_identity: std::sync::Arc<()>,
    pub(crate) input: EndpointProbeInput,
    pub(crate) credentials: Box<[PreparedStaticCredential]>,
}

impl EndpointProbeAuthentication {
    /// Returns the exact retained rendered secret bytes for generation accounting.
    #[must_use]
    pub fn retained_secret_bytes(&self) -> usize {
        self.credentials
            .iter()
            .map(PreparedStaticCredential::retained_secret_bytes)
            .sum()
    }

    pub(crate) fn belongs_to(
        &self,
        snapshot: &SnapshotIdentity,
        executor_identity: &std::sync::Arc<()>,
        input: &EndpointProbeInput,
    ) -> bool {
        self.snapshot.same_snapshot(snapshot)
            && std::sync::Arc::ptr_eq(&self.executor_identity, executor_identity)
            && self.input == *input
    }
}

impl std::fmt::Debug for EndpointProbeAuthentication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EndpointProbeAuthentication(<redacted>)")
    }
}

pub(crate) fn credential_destination_name(credential: &PreparedStaticCredential) -> &str {
    match credential.destination() {
        CredentialDestination::Authorization => "authorization",
        CredentialDestination::CustomHeader(name) => name.as_str(),
    }
}

/// Sanitized rejection of a prepared endpoint probe credential capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum EndpointProbeAuthenticationError {
    /// The endpoint, protocol, or source belongs to a different activation scope.
    #[error("endpoint probe authentication binding mismatch")]
    Binding,
    /// Configured origin protection cannot satisfy a credential's requirement.
    #[error("endpoint probe authentication transport is insufficient")]
    Transport,
    /// Actions are empty, duplicated, or exceed bounded header storage.
    #[error("endpoint probe authentication exceeds limits or conflicts")]
    InvalidActions,
}

/// Checked, transport-neutral input for one generation-bound active probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointProbeInput {
    endpoint: NamedDirectConnectEndpoint,
    protocol: HttpProtocol,
    path: Box<str>,
    success_statuses: Box<[u16]>,
}

impl EndpointProbeInput {
    /// Checks one exact endpoint, protocol, path, and bounded success set.
    ///
    /// # Errors
    ///
    /// Rejects endpoints without a stable upstream authority, non-origin-form
    /// paths, and empty, duplicate, excess, or non-2xx status sets.
    pub fn new(
        endpoint: NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
        path: String,
        success_statuses: Vec<u16>,
    ) -> Result<Self, EndpointProbeInputError> {
        if endpoint.upstream_authority().is_none() {
            return Err(EndpointProbeInputError::MissingUpstreamAuthority);
        }
        if path.is_empty() || path.len() > MAX_ENDPOINT_PROBE_PATH_BYTES {
            return Err(EndpointProbeInputError::InvalidPath);
        }
        if !path.starts_with('/')
            || path.starts_with("//")
            || path
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || path.contains('?')
            || path.contains('#')
        {
            return Err(EndpointProbeInputError::InvalidPath);
        }
        if success_statuses.is_empty()
            || success_statuses.len() > MAX_ENDPOINT_PROBE_SUCCESS_STATUSES
            || success_statuses
                .iter()
                .any(|status| !(200..300).contains(status))
            || success_statuses
                .iter()
                .enumerate()
                .any(|(index, status)| success_statuses[index + 1..].contains(status))
        {
            return Err(EndpointProbeInputError::InvalidSuccessStatuses);
        }
        Ok(Self {
            endpoint,
            protocol,
            path: path.into_boxed_str(),
            success_statuses: success_statuses.into_boxed_slice(),
        })
    }

    /// Returns the exact named endpoint to probe.
    #[must_use]
    pub const fn endpoint(&self) -> &NamedDirectConnectEndpoint {
        &self.endpoint
    }

    /// Returns the exact origin protocol exercised by the probe.
    #[must_use]
    pub const fn protocol(&self) -> HttpProtocol {
        self.protocol
    }

    /// Returns the checked origin-form path.
    #[must_use]
    pub const fn path(&self) -> &str {
        &self.path
    }

    /// Returns the bounded exact set of successful statuses.
    #[must_use]
    pub fn success_statuses(&self) -> &[u16] {
        &self.success_statuses
    }
}

/// Checked active-probe input failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum EndpointProbeInputError {
    /// Active monitoring requires one configuration-owned DNS authority.
    #[error("active endpoint probe requires upstream authority")]
    MissingUpstreamAuthority,
    /// The path is not one bounded absolute origin-form path.
    #[error("active endpoint probe path is invalid")]
    InvalidPath,
    /// The success-status set is not one bounded unique 2xx set.
    #[error("active endpoint probe success statuses are invalid")]
    InvalidSuccessStatuses,
}

/// Bounded active-probe failure classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EndpointProbeFailureCategory {
    /// The endpoint or protocol is not owned by this activated generation.
    Binding,
    /// Resolution failed or yielded no usable address.
    Resolution,
    /// A resolved or connected destination violated live network policy.
    Destination,
    /// No pinned candidate produced one validated connection.
    Connect,
    /// TLS trust, SNI, certificate, or exact ALPN validation failed.
    Tls,
    /// The selected HTTP protocol could not complete its bounded handshake.
    HttpHandshake,
    /// A request could not produce one valid response head.
    ResponseHead,
    /// The valid response status was not in the configured success set.
    Status,
    /// The probe's total monotonic deadline elapsed.
    Timeout,
    /// Generation retirement or shutdown cancelled the probe.
    Cancelled,
    /// A checked local resource limit was unavailable.
    Limit,
}

/// One complete bounded active-probe result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EndpointProbeOutcome {
    /// A valid bounded response head carried an allowed exact status.
    Healthy {
        /// Exact successful response status returned by the endpoint.
        status: u16,
    },
    /// The active attempt did not prove endpoint readiness.
    Failed(EndpointProbeFailureCategory),
}

#[cfg(test)]
mod tests {
    use http_access_types::{
        CanonicalHost, DirectConnectEndpoint, DirectEndpointId, DirectEndpointTransport,
        DirectEndpointUpstreamAuthority,
    };

    use super::*;

    fn endpoint(with_authority: bool) -> NamedDirectConnectEndpoint {
        NamedDirectConnectEndpoint::new(
            DirectEndpointId::new("model-a").unwrap(),
            DirectConnectEndpoint::new(
                CanonicalHost::new("192.0.2.8").unwrap(),
                std::num::NonZeroU16::new(8443).unwrap(),
            )
            .unwrap(),
            DirectEndpointTransport::Https,
            with_authority.then(|| {
                DirectEndpointUpstreamAuthority::new(
                    CanonicalHost::new("model-a.internal.example").unwrap(),
                )
                .unwrap()
            }),
        )
    }

    #[test]
    fn input_requires_stable_authority_and_strict_bounded_path_and_statuses() {
        assert_eq!(
            EndpointProbeInput::new(
                endpoint(false),
                HttpProtocol::Http1,
                "/healthz".into(),
                vec![200],
            )
            .unwrap_err(),
            EndpointProbeInputError::MissingUpstreamAuthority
        );
        for path in [
            "",
            "healthz",
            "//authority/path",
            "/health?q=1",
            "/health#x",
            "/bad\r\n",
        ] {
            assert_eq!(
                EndpointProbeInput::new(
                    endpoint(true),
                    HttpProtocol::Http1,
                    path.into(),
                    vec![200],
                )
                .unwrap_err(),
                EndpointProbeInputError::InvalidPath
            );
        }
        for statuses in [vec![], vec![199], vec![300], vec![200, 200]] {
            assert_eq!(
                EndpointProbeInput::new(
                    endpoint(true),
                    HttpProtocol::Http2,
                    "/healthz".into(),
                    statuses,
                )
                .unwrap_err(),
                EndpointProbeInputError::InvalidSuccessStatuses
            );
        }
        let input = EndpointProbeInput::new(
            endpoint(true),
            HttpProtocol::Http2,
            "/healthz".into(),
            vec![200, 204],
        )
        .unwrap();
        assert_eq!(input.protocol(), HttpProtocol::Http2);
        assert_eq!(input.path(), "/healthz");
        assert_eq!(input.success_statuses(), [200, 204]);
    }
}
