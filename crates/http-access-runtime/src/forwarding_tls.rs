use std::sync::{Arc, OnceLock};

use access_tls_trust::PreparedTlsClientTrust;
use http_access_types::{
    AllowedForwardingRoutes, CanonicalHost, ClientTlsIntent, ForwardingPlan, HttpProtocol,
    HttpProtocolSet, NamedDirectConnectEndpoint, PlanBinding, Route, TlsTrust, TransportSecurity,
};
use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ProtocolVersion};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

use crate::{ForwardingCancellation, SnapshotLease};
use credential_core::ManagedTlsVersion;

const HTTP1_ALPN: &[u8] = b"http/1.1";
const HTTP2_ALPN: &[u8] = b"h2";
const PARENT_PROTOCOLS: [HttpProtocol; 2] = [HttpProtocol::Http1, HttpProtocol::Http2];

#[derive(Clone, Copy, Debug, thiserror::Error, Eq, PartialEq)]
pub(crate) enum ForwardingTlsError {
    #[error("TLS activation was cancelled")]
    Cancelled,
    #[error("system TLS roots are unavailable")]
    SystemRoots,
    #[error("snapshot TLS roots are unavailable")]
    SnapshotRoots,
    #[error("forwarding plan belongs to a different snapshot")]
    ForeignSnapshot,
    #[error("TLS authenticated name is invalid")]
    AuthenticatedName,
    #[error("TLS client configuration is unavailable")]
    Configuration,
    #[error("TLS is not configured for this hop")]
    CleartextHop,
    #[error("TLS is not configured for the selected HTTP protocol")]
    ProtocolDisabled,
    #[error("TLS handshake failed")]
    Handshake,
    #[error("TLS negotiated an incompatible HTTP protocol")]
    IncompatibleAlpn,
}

pub(crate) struct ForwardingTlsActivator {
    snapshot: SnapshotLease,
    provider: Arc<CryptoProvider>,
    configuration: OnceLock<TlsGenerationConfiguration>,
}

struct TlsGenerationConfiguration {
    origin_trust: TlsTrust,
    origin_dns_configs: TlsConfigBank,
    origin_ip_configs: TlsConfigBank,
    allowed_routes: AllowedForwardingRoutes,
    parent: Option<TlsClientProfile>,
}

impl ForwardingTlsActivator {
    pub(crate) fn new(snapshot: SnapshotLease) -> Self {
        Self {
            snapshot,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
            configuration: OnceLock::new(),
        }
    }

    pub(crate) fn activate_plan(
        &self,
        plan: &ForwardingPlan,
        cancellation: &ForwardingCancellation,
    ) -> Result<ForwardingTlsRuntime, ForwardingTlsError> {
        check_cancelled(cancellation)?;
        if !self.snapshot.owns(plan.snapshot_identity()) {
            return Err(ForwardingTlsError::ForeignSnapshot);
        }
        let configured = self
            .configuration
            .get()
            .ok_or(ForwardingTlsError::Configuration)?;
        if !configured.allowed_routes.contains(plan.route()) {
            return Err(ForwardingTlsError::Configuration);
        }

        let origin = match plan.origin_security() {
            TransportSecurity::Cleartext => None,
            TransportSecurity::Tls(intent) => {
                if intent.trust() != &configured.origin_trust {
                    return Err(ForwardingTlsError::Configuration);
                }
                let configs = if intent
                    .authenticated_name()
                    .as_str()
                    .parse::<std::net::IpAddr>()
                    .is_ok()
                {
                    configured.origin_ip_configs.clone()
                } else {
                    configured.origin_dns_configs.clone()
                };
                Some(TlsClientProfile::from_configs(intent, configs)?)
            }
        };
        check_cancelled(cancellation)?;
        let parent = if matches!(plan.route(), Route::Direct { .. }) {
            None
        } else {
            configured.parent.clone()
        };
        Ok(ForwardingTlsRuntime {
            plan_binding: plan.binding(),
            origin_protocol: plan.origin_protocol(),
            origin,
            parent,
        })
    }

    pub(crate) fn activate_configuration(
        &self,
        origin_protocols: &HttpProtocolSet,
        origin_trust: &TlsTrust,
        allowed_routes: &AllowedForwardingRoutes,
        cancellation: &ForwardingCancellation,
    ) -> Result<(), ForwardingTlsError> {
        check_cancelled(cancellation)?;
        if !self.snapshot.owns(allowed_routes.snapshot_identity()) {
            return Err(ForwardingTlsError::ForeignSnapshot);
        }
        let trust = self.activate_trust(origin_trust, cancellation)?;
        let origin_dns_configs =
            TlsConfigBank::new(trust, origin_protocols.protocols(), &self.provider, true)?;
        let origin_ip_configs =
            TlsConfigBank::new(trust, origin_protocols.protocols(), &self.provider, false)?;
        check_cancelled(cancellation)?;
        let parent = match allowed_routes.global_route() {
            Route::Direct { .. } => None,
            Route::GenericParent { security, .. } | Route::AclProxyParent { security, .. } => {
                self.activate_security(security, &PARENT_PROTOCOLS, cancellation)?
            }
        };
        check_cancelled(cancellation)?;
        self.configuration
            .set(TlsGenerationConfiguration {
                origin_trust: origin_trust.clone(),
                origin_dns_configs,
                origin_ip_configs,
                allowed_routes: allowed_routes.clone(),
                parent,
            })
            .map_err(|_| ForwardingTlsError::Configuration)
    }

    pub(crate) async fn connect_endpoint_probe<S>(
        &self,
        stream: S,
        endpoint: &NamedDirectConnectEndpoint,
        protocol: HttpProtocol,
        cancellation: &ForwardingCancellation,
    ) -> Result<TlsStream<S>, ForwardingTlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        check_cancelled(cancellation)?;
        let configured = self
            .configuration
            .get()
            .ok_or(ForwardingTlsError::Configuration)?;
        if !configured.allowed_routes.contains_monitor_path(endpoint) {
            return Err(ForwardingTlsError::Configuration);
        }
        let authenticated_name = endpoint
            .upstream_authority()
            .ok_or(ForwardingTlsError::AuthenticatedName)?
            .host()
            .clone();
        let profile = TlsClientProfile::from_configs(
            &ClientTlsIntent::new(authenticated_name, configured.origin_trust.clone()),
            configured.origin_dns_configs.clone(),
        )?;
        connect_tls(
            stream,
            &profile.configs,
            profile.server_name,
            protocol,
            cancellation,
        )
        .await
    }

    fn activate_security(
        &self,
        security: &TransportSecurity,
        protocols: &[HttpProtocol],
        cancellation: &ForwardingCancellation,
    ) -> Result<Option<TlsClientProfile>, ForwardingTlsError> {
        let TransportSecurity::Tls(intent) = security else {
            return Ok(None);
        };
        self.activate_profile(intent, protocols, cancellation)
            .map(Some)
    }

    fn activate_profile(
        &self,
        intent: &ClientTlsIntent,
        protocols: &[HttpProtocol],
        cancellation: &ForwardingCancellation,
    ) -> Result<TlsClientProfile, ForwardingTlsError> {
        let trust = self.activate_trust(intent.trust(), cancellation)?;
        check_cancelled(cancellation)?;
        let profile = TlsClientProfile::new(intent, trust, protocols, &self.provider)?;
        check_cancelled(cancellation)?;
        Ok(profile)
    }

    fn activate_trust(
        &self,
        trust: &TlsTrust,
        cancellation: &ForwardingCancellation,
    ) -> Result<&PreparedTlsClientTrust, ForwardingTlsError> {
        check_cancelled(cancellation)?;
        let activated = self.snapshot.prepared_tls_trust(trust).ok_or(match trust {
            TlsTrust::SystemRoots => ForwardingTlsError::SystemRoots,
            TlsTrust::CustomRoots(_) | TlsTrust::SystemAndCustomRoots(_) | TlsTrust::Insecure => {
                ForwardingTlsError::SnapshotRoots
            }
        })?;
        check_cancelled(cancellation)?;
        Ok(activated)
    }
}

pub(crate) struct ForwardingTlsRuntime {
    plan_binding: PlanBinding,
    origin_protocol: HttpProtocol,
    origin: Option<TlsClientProfile>,
    parent: Option<TlsClientProfile>,
}

pub(crate) struct ManagedTlsEvidence {
    pub(crate) authenticated_name: CanonicalHost,
    pub(crate) tls_version: ManagedTlsVersion,
    pub(crate) negotiated_alpn: HttpProtocol,
    pub(crate) leaf_spki_sha256: [u8; 32],
}

pub(crate) struct ManagedTlsConnection<S> {
    pub(crate) stream: TlsStream<S>,
    pub(crate) evidence: ManagedTlsEvidence,
}

impl ForwardingTlsRuntime {
    pub(crate) async fn connect_origin<S>(
        &self,
        stream: S,
        cancellation: &ForwardingCancellation,
    ) -> Result<TlsStream<S>, ForwardingTlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let profile = self
            .origin
            .as_ref()
            .ok_or(ForwardingTlsError::CleartextHop)?;
        connect_tls(
            stream,
            &profile.configs,
            profile.server_name.clone(),
            self.origin_protocol,
            cancellation,
        )
        .await
    }

    pub(crate) async fn connect_managed_origin<S>(
        &self,
        stream: S,
        cancellation: &ForwardingCancellation,
    ) -> Result<ManagedTlsConnection<S>, ForwardingTlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let profile = self
            .origin
            .as_ref()
            .ok_or(ForwardingTlsError::CleartextHop)?;
        let stream = connect_tls(
            stream,
            &profile.configs,
            profile.server_name.clone(),
            self.origin_protocol,
            cancellation,
        )
        .await?;
        let connection = stream.get_ref().1;
        validate_managed_negotiated_alpn(self.origin_protocol, connection.alpn_protocol())?;
        let tls_version = match connection.protocol_version() {
            Some(ProtocolVersion::TLSv1_2) => ManagedTlsVersion::Tls12,
            Some(ProtocolVersion::TLSv1_3) => ManagedTlsVersion::Tls13,
            _ => return Err(ForwardingTlsError::Handshake),
        };
        let leaf = connection
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .ok_or(ForwardingTlsError::Handshake)?;
        let certificate =
            Certificate::from_der(leaf.as_ref()).map_err(|_| ForwardingTlsError::Handshake)?;
        let spki = certificate
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|_| ForwardingTlsError::Handshake)?;
        let leaf_spki_sha256 = Sha256::digest(spki).into();
        check_cancelled(cancellation)?;
        Ok(ManagedTlsConnection {
            stream,
            evidence: ManagedTlsEvidence {
                authenticated_name: profile.authenticated_name.clone(),
                tls_version,
                negotiated_alpn: self.origin_protocol,
                leaf_spki_sha256,
            },
        })
    }

    pub(crate) async fn connect_parent<S>(
        &self,
        stream: S,
        protocol: HttpProtocol,
        cancellation: &ForwardingCancellation,
    ) -> Result<TlsStream<S>, ForwardingTlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let profile = self
            .parent
            .as_ref()
            .ok_or(ForwardingTlsError::CleartextHop)?;
        connect_tls(
            stream,
            &profile.configs,
            profile.server_name.clone(),
            protocol,
            cancellation,
        )
        .await
    }

    pub(crate) fn matches_plan(&self, plan: &ForwardingPlan) -> bool {
        self.plan_binding == plan.binding() && self.origin_protocol == plan.origin_protocol()
    }

    #[cfg(test)]
    fn parent_profile(&self) -> Option<&TlsClientProfile> {
        self.parent.as_ref()
    }
}

#[derive(Clone)]
struct TlsClientProfile {
    authenticated_name: CanonicalHost,
    server_name: ServerName<'static>,
    configs: TlsConfigBank,
}

impl TlsClientProfile {
    fn new(
        intent: &ClientTlsIntent,
        trust: &PreparedTlsClientTrust,
        protocols: &[HttpProtocol],
        provider: &Arc<CryptoProvider>,
    ) -> Result<Self, ForwardingTlsError> {
        let server_name = owned_server_name(intent.authenticated_name())?;
        let enable_sni = matches!(server_name, ServerName::DnsName(_));
        let configs = TlsConfigBank::new(trust, protocols, provider, enable_sni)?;
        Ok(Self {
            authenticated_name: intent.authenticated_name().clone(),
            server_name,
            configs,
        })
    }

    fn from_configs(
        intent: &ClientTlsIntent,
        configs: TlsConfigBank,
    ) -> Result<Self, ForwardingTlsError> {
        let server_name = owned_server_name(intent.authenticated_name())?;
        Ok(Self {
            authenticated_name: intent.authenticated_name().clone(),
            server_name,
            configs,
        })
    }
}

#[derive(Clone)]
struct TlsConfigBank {
    http1: Option<Arc<ClientConfig>>,
    http2: Option<Arc<ClientConfig>>,
}

impl TlsConfigBank {
    fn new(
        trust: &PreparedTlsClientTrust,
        protocols: &[HttpProtocol],
        provider: &Arc<CryptoProvider>,
        enable_sni: bool,
    ) -> Result<Self, ForwardingTlsError> {
        let http1 = protocols
            .contains(&HttpProtocol::Http1)
            .then(|| build_client_config(trust, HttpProtocol::Http1, enable_sni, provider))
            .transpose()?
            .map(Arc::new);
        let http2 = protocols
            .contains(&HttpProtocol::Http2)
            .then(|| build_client_config(trust, HttpProtocol::Http2, enable_sni, provider))
            .transpose()?
            .map(Arc::new);
        Ok(Self { http1, http2 })
    }

    fn config(&self, protocol: HttpProtocol) -> Result<Arc<ClientConfig>, ForwardingTlsError> {
        match protocol {
            HttpProtocol::Http1 => &self.http1,
            HttpProtocol::Http2 => &self.http2,
        }
        .clone()
        .ok_or(ForwardingTlsError::ProtocolDisabled)
    }

    #[cfg(test)]
    fn supports(&self, protocol: HttpProtocol) -> bool {
        match protocol {
            HttpProtocol::Http1 => self.http1.is_some(),
            HttpProtocol::Http2 => self.http2.is_some(),
        }
    }
}

fn build_client_config(
    trust: &PreparedTlsClientTrust,
    protocol: HttpProtocol,
    enable_sni: bool,
    provider: &Arc<CryptoProvider>,
) -> Result<ClientConfig, ForwardingTlsError> {
    let builder = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| ForwardingTlsError::Configuration)?;
    let mut config = trust
        .install_into_rustls_builder(builder)
        .map_err(|_| ForwardingTlsError::Configuration)?
        .with_no_client_auth();
    config.alpn_protocols = vec![expected_alpn(protocol).to_vec()];
    config.enable_sni = enable_sni;
    config.resumption = Resumption::disabled();
    Ok(config)
}

async fn connect_tls<S>(
    stream: S,
    configs: &TlsConfigBank,
    server_name: ServerName<'static>,
    protocol: HttpProtocol,
    cancellation: &ForwardingCancellation,
) -> Result<TlsStream<S>, ForwardingTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connector = TlsConnector::from(configs.config(protocol)?);
    check_cancelled(cancellation)?;
    let connecting = connector.connect(server_name, stream);
    tokio::pin!(connecting);
    let stream = tokio::select! {
        biased;
        () = cancellation.cancelled() => return Err(ForwardingTlsError::Cancelled),
        result = &mut connecting => result.map_err(|_| ForwardingTlsError::Handshake)?,
    };
    check_cancelled(cancellation)?;
    validate_negotiated_alpn(protocol, stream.get_ref().1.alpn_protocol())?;
    check_cancelled(cancellation)?;
    Ok(stream)
}

fn owned_server_name(name: &CanonicalHost) -> Result<ServerName<'static>, ForwardingTlsError> {
    ServerName::try_from(name.as_str().to_owned())
        .map_err(|_| ForwardingTlsError::AuthenticatedName)
}

fn validate_negotiated_alpn(
    protocol: HttpProtocol,
    negotiated: Option<&[u8]>,
) -> Result<(), ForwardingTlsError> {
    let compatible = match protocol {
        HttpProtocol::Http1 => negotiated.is_none() || negotiated == Some(HTTP1_ALPN),
        HttpProtocol::Http2 => negotiated == Some(HTTP2_ALPN),
    };
    compatible
        .then_some(())
        .ok_or(ForwardingTlsError::IncompatibleAlpn)
}

fn validate_managed_negotiated_alpn(
    protocol: HttpProtocol,
    negotiated: Option<&[u8]>,
) -> Result<(), ForwardingTlsError> {
    (negotiated == Some(expected_alpn(protocol)))
        .then_some(())
        .ok_or(ForwardingTlsError::IncompatibleAlpn)
}

const fn expected_alpn(protocol: HttpProtocol) -> &'static [u8] {
    match protocol {
        HttpProtocol::Http1 => HTTP1_ALPN,
        HttpProtocol::Http2 => HTTP2_ALPN,
    }
}

fn check_cancelled(cancellation: &ForwardingCancellation) -> Result<(), ForwardingTlsError> {
    if cancellation.is_cancelled() {
        Err(ForwardingTlsError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use access_tls_trust::{
        TlsClientTrustMode, TlsTrustGeneration, prepare_tls_client_trust_from_conformance_der,
    };
    use http_access_types::{
        BodyLimits, BodyRepresentation, CanonicalAuthority, CanonicalHost, CanonicalUrl,
        DecisionProvenance, DecisionReason, DecisionReasonCategory, EffectivePolicy,
        ForwardingPlanInput, HttpScheme, PolicyGeneration, RedirectPolicy, RequestBinding,
        RequestBodyPolicy, ResponsePolicy, SnapshotIdentity, StableId, StageTimeouts, TlsRootsRef,
        TlsTrust, TrailerPolicy, UpgradePolicy,
    };
    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::{
        RuntimeResourceLimits, SnapshotLeaseInput, SnapshotRegistries, TlsTrustRegistration,
    };

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn intent(name: &str) -> ClientTlsIntent {
        ClientTlsIntent::new(
            CanonicalHost::new(name.to_owned()).unwrap(),
            TlsTrust::Insecure,
        )
    }

    fn prepared_trust(
        mode: TlsClientTrustMode,
        generation: PolicyGeneration,
        system: &[Vec<u8>],
        custom: &[Vec<u8>],
    ) -> Arc<PreparedTlsClientTrust> {
        prepare_tls_client_trust_from_conformance_der(
            mode,
            TlsTrustGeneration::new(generation.get()).unwrap(),
            system,
            custom,
        )
        .unwrap()
    }

    fn insecure_trust() -> Arc<PreparedTlsClientTrust> {
        prepared_trust(
            TlsClientTrustMode::Insecure,
            PolicyGeneration::new(1).unwrap(),
            &[],
            &[],
        )
    }

    fn snapshot_with_root(
        der: &[u8],
    ) -> (SnapshotLease, TlsRootsRef, TlsRootsRef, PolicyGeneration) {
        let der = der.to_vec();
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let system = crate::tls_trust::test_root_der(true);
        let custom_registration = TlsTrustRegistration::custom(
            identity.clone(),
            StableId::new("origin-roots").unwrap(),
            1,
            prepared_trust(
                TlsClientTrustMode::Custom,
                generation,
                &[],
                std::slice::from_ref(&der),
            ),
        )
        .unwrap();
        let TlsTrust::CustomRoots(custom_reference) = custom_registration.selector() else {
            unreachable!("custom registration derives a custom selector");
        };
        let custom_reference = custom_reference.clone();
        let combined_registration = TlsTrustRegistration::system_plus_custom(
            identity.clone(),
            StableId::new("combined-origin-roots").unwrap(),
            1,
            prepared_trust(
                TlsClientTrustMode::SystemPlusCustom,
                generation,
                std::slice::from_ref(&system),
                std::slice::from_ref(&der),
            ),
        )
        .unwrap();
        let TlsTrust::SystemAndCustomRoots(combined_reference) = combined_registration.selector()
        else {
            unreachable!("combined registration derives a combined selector");
        };
        let combined_reference = combined_reference.clone();
        let snapshot = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: vec![
                custom_registration,
                combined_registration,
                TlsTrustRegistration::system(prepared_trust(
                    TlsClientTrustMode::System,
                    generation,
                    std::slice::from_ref(&system),
                    &[],
                ))
                .unwrap(),
            ],
            resource_limits: RuntimeResourceLimits::new(1024, 1024, 0).unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        (snapshot, custom_reference, combined_reference, generation)
    }

    fn forwarding_plan(
        snapshot: &SnapshotLease,
        generation: PolicyGeneration,
        trust: TlsTrust,
        protocol: HttpProtocol,
        route: Route,
    ) -> ForwardingPlan {
        forwarding_plan_for_host(
            snapshot,
            generation,
            trust,
            protocol,
            route,
            "origin.example",
        )
    }

    fn forwarding_plan_for_host(
        snapshot: &SnapshotLease,
        generation: PolicyGeneration,
        trust: TlsTrust,
        protocol: HttpProtocol,
        route: Route,
        origin_host: &str,
    ) -> ForwardingPlan {
        forwarding_plan_for_names(
            snapshot,
            generation,
            trust,
            protocol,
            route,
            origin_host,
            origin_host,
        )
    }

    fn forwarding_plan_for_names(
        snapshot: &SnapshotLease,
        generation: PolicyGeneration,
        trust: TlsTrust,
        protocol: HttpProtocol,
        route: Route,
        origin_host: &str,
        authenticated_name: &str,
    ) -> ForwardingPlan {
        let host = CanonicalHost::new(origin_host).unwrap();
        let authenticated_name = CanonicalHost::new(authenticated_name).unwrap();
        let origin = CanonicalUrl::new(
            HttpScheme::Https,
            CanonicalAuthority::new(HttpScheme::Https, host.clone(), 443).unwrap(),
            "/",
            None,
        )
        .unwrap();
        let limits = BodyLimits::new(1024, 1024, 1, 1, 512, 0, 0).unwrap();
        ForwardingPlan::new(ForwardingPlanInput {
            snapshot_identity: snapshot.identity().clone(),
            request_binding: RequestBinding::from_bytes([1; 32]),
            origin,
            origin_protocol: protocol,
            route,
            origin_security: TransportSecurity::Tls(ClientTlsIntent::new(
                authenticated_name,
                trust,
            )),
            managed_network_policy: None,
            timeouts: StageTimeouts::new(100, 100, 100, 100).unwrap(),
            request_body: RequestBodyPolicy::new(
                BodyRepresentation::PreservedContentCoded,
                limits,
                TrailerPolicy::Deny,
            )
            .unwrap(),
            response: ResponsePolicy::new(limits, 100, RedirectPolicy::ReturnToCaller).unwrap(),
            request_mutation_batches: Vec::new(),
            response_mutation_batches: Vec::new(),
            redaction: None,
            capture: None,
            upgrade: UpgradePolicy::Deny,
            provenance: DecisionProvenance::new(
                generation,
                EffectivePolicy::Default,
                DecisionReason::new(DecisionReasonCategory::Policy, 1),
                None,
            ),
            credential_mutations: Vec::new(),
        })
        .unwrap()
    }

    fn allowed_routes(snapshot: &SnapshotLease, route: Route) -> AllowedForwardingRoutes {
        AllowedForwardingRoutes::new(
            snapshot.identity().clone(),
            route,
            http_access_types::AllowedForwardingRouteSet::new(Vec::new(), Vec::new()),
        )
        .unwrap()
    }

    fn https_url(name: &str) -> CanonicalUrl {
        CanonicalUrl::new(
            HttpScheme::Https,
            CanonicalAuthority::new(
                HttpScheme::Https,
                CanonicalHost::new(name.to_owned()).unwrap(),
                443,
            )
            .unwrap(),
            "/",
            None,
        )
        .unwrap()
    }

    #[test]
    fn profiles_use_exact_protocol_alpn_and_dns_sni() {
        let profile = TlsClientProfile::new(
            &intent("origin.example"),
            &insecure_trust(),
            &[HttpProtocol::Http1, HttpProtocol::Http2],
            &provider(),
        )
        .unwrap();

        assert!(matches!(profile.server_name, ServerName::DnsName(_)));
        let http1 = profile.configs.config(HttpProtocol::Http1).unwrap();
        let http2 = profile.configs.config(HttpProtocol::Http2).unwrap();
        assert_eq!(http1.alpn_protocols, [HTTP1_ALPN.to_vec()]);
        assert_eq!(http2.alpn_protocols, [HTTP2_ALPN.to_vec()]);
        assert!(http1.enable_sni);
        assert!(http2.enable_sni);
    }

    #[test]
    fn fixed_parent_ip_authenticated_names_disable_sni() {
        let profile = TlsClientProfile::new(
            &intent("192.0.2.10"),
            &insecure_trust(),
            &[HttpProtocol::Http1],
            &provider(),
        )
        .unwrap();

        assert!(matches!(profile.server_name, ServerName::IpAddress(_)));
        assert!(
            !profile
                .configs
                .config(HttpProtocol::Http1)
                .unwrap()
                .enable_sni
        );
        assert!(matches!(
            owned_server_name(&CanonicalHost::new("192.0.2.10").unwrap()).unwrap(),
            ServerName::IpAddress(_)
        ));
    }

    #[test]
    fn disabled_protocol_has_no_fallback_config() {
        let profile = TlsClientProfile::new(
            &intent("origin.example"),
            &insecure_trust(),
            &[HttpProtocol::Http1],
            &provider(),
        )
        .unwrap();

        assert_eq!(
            profile.configs.config(HttpProtocol::Http2).err(),
            Some(ForwardingTlsError::ProtocolDisabled)
        );
    }

    #[test]
    fn negotiated_alpn_validation_is_exact() {
        assert_eq!(validate_negotiated_alpn(HttpProtocol::Http1, None), Ok(()));
        assert_eq!(
            validate_negotiated_alpn(HttpProtocol::Http1, Some(HTTP1_ALPN)),
            Ok(())
        );
        assert_eq!(
            validate_negotiated_alpn(HttpProtocol::Http1, Some(HTTP2_ALPN)),
            Err(ForwardingTlsError::IncompatibleAlpn)
        );
        assert_eq!(
            validate_negotiated_alpn(HttpProtocol::Http2, Some(HTTP2_ALPN)),
            Ok(())
        );
        assert_eq!(
            validate_negotiated_alpn(HttpProtocol::Http2, None),
            Err(ForwardingTlsError::IncompatibleAlpn)
        );
        assert_eq!(
            validate_negotiated_alpn(HttpProtocol::Http2, Some(HTTP1_ALPN)),
            Err(ForwardingTlsError::IncompatibleAlpn)
        );
    }

    #[test]
    fn managed_alpn_evidence_requires_an_explicit_exact_selection() {
        assert_eq!(
            validate_managed_negotiated_alpn(HttpProtocol::Http1, None),
            Err(ForwardingTlsError::IncompatibleAlpn)
        );
        assert_eq!(
            validate_managed_negotiated_alpn(HttpProtocol::Http1, Some(HTTP1_ALPN)),
            Ok(())
        );
        assert_eq!(
            validate_managed_negotiated_alpn(HttpProtocol::Http2, Some(HTTP2_ALPN)),
            Ok(())
        );
        assert_eq!(
            validate_managed_negotiated_alpn(HttpProtocol::Http2, Some(HTTP1_ALPN)),
            Err(ForwardingTlsError::IncompatibleAlpn)
        );
    }

    #[test]
    fn checked_custom_root_config_uses_the_selected_alpn() {
        let generation = PolicyGeneration::new(1).unwrap();
        let root = crate::tls_trust::test_root_der(false);
        let trust = prepared_trust(
            TlsClientTrustMode::Custom,
            generation,
            &[],
            std::slice::from_ref(&root),
        );
        let config = build_client_config(&trust, HttpProtocol::Http2, true, &provider()).unwrap();

        assert_eq!(config.alpn_protocols, [HTTP2_ALPN.to_vec()]);
        assert!(config.enable_sni);
    }

    #[test]
    fn activator_uses_exact_snapshot_custom_and_combined_roots() {
        let (snapshot, custom_reference, combined_reference, _) =
            snapshot_with_root(&crate::tls_trust::test_root_der(false));
        let cancellation = ForwardingCancellation::new();
        let activator = ForwardingTlsActivator::new(snapshot);

        let custom = activator
            .activate_trust(&TlsTrust::CustomRoots(custom_reference), &cancellation)
            .unwrap();
        assert_eq!(custom.mode(), TlsClientTrustMode::Custom);
        assert_eq!(custom.resource_projection().anchor_count(), 1);

        let combined = activator
            .activate_trust(
                &TlsTrust::SystemAndCustomRoots(combined_reference),
                &cancellation,
            )
            .unwrap();
        assert_eq!(combined.mode(), TlsClientTrustMode::SystemPlusCustom);
        assert_eq!(combined.resource_projection().anchor_count(), 2);
    }

    #[test]
    fn configuration_validation_eagerly_checks_origin_and_parent_tls() {
        let (snapshot, reference, _, _) =
            snapshot_with_root(&crate::tls_trust::test_root_der(false));
        let protocols =
            HttpProtocolSet::new(vec![HttpProtocol::Http2, HttpProtocol::Http1]).unwrap();
        let route = Route::GenericParent {
            target: https_url("parent.example"),
            security: TransportSecurity::Tls(ClientTlsIntent::new(
                CanonicalHost::new("parent.example").unwrap(),
                TlsTrust::CustomRoots(reference.clone()),
            )),
        };
        let routes = allowed_routes(&snapshot, route);
        let activator = ForwardingTlsActivator::new(snapshot);
        let cancellation = ForwardingCancellation::new();

        activator
            .activate_configuration(
                &protocols,
                &TlsTrust::CustomRoots(reference),
                &routes,
                &cancellation,
            )
            .unwrap();

        cancellation.cancel();
        assert_eq!(
            activator.activate_configuration(
                &protocols,
                &TlsTrust::Insecure,
                &routes,
                &cancellation,
            ),
            Err(ForwardingTlsError::Cancelled)
        );
    }

    #[test]
    fn configuration_validation_rejects_foreign_custom_roots() {
        let (snapshot, _, _, _) = snapshot_with_root(&crate::tls_trust::test_root_der(false));
        let routes = allowed_routes(&snapshot, Route::direct_origin());
        let activator = ForwardingTlsActivator::new(snapshot);
        let (_, foreign_reference, _, _) =
            snapshot_with_root(&crate::tls_trust::test_root_der(true));
        let cancellation = ForwardingCancellation::new();

        assert_eq!(
            activator.activate_configuration(
                &HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                &TlsTrust::CustomRoots(foreign_reference),
                &routes,
                &cancellation,
            ),
            Err(ForwardingTlsError::SnapshotRoots)
        );
    }

    #[test]
    fn configuration_validation_requires_snapshot_system_roots() {
        let identity = SnapshotIdentity::new();
        let generation = PolicyGeneration::new(1).unwrap();
        let snapshot = SnapshotLease::new(SnapshotLeaseInput {
            identity: identity.clone(),
            generation,
            sensitive_headers: Vec::new(),
            registries: SnapshotRegistries::empty(&identity),
            managed_network_policies: Vec::new(),
            tls_trust: Vec::new(),
            resource_limits: RuntimeResourceLimits::new(1024, 1024, 0).unwrap(),
            templates: Vec::new(),
            handles: Vec::new(),
        })
        .unwrap();
        let routes = allowed_routes(&snapshot, Route::direct_origin());
        let activator = ForwardingTlsActivator::new(snapshot);

        assert_eq!(
            activator.activate_configuration(
                &HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                &TlsTrust::SystemRoots,
                &routes,
                &ForwardingCancellation::new(),
            ),
            Err(ForwardingTlsError::SystemRoots)
        );
    }

    #[test]
    fn plan_activation_binds_snapshot_protocol_and_authenticated_name() {
        let (snapshot, reference, _, generation) =
            snapshot_with_root(&crate::tls_trust::test_root_der(false));
        let trust = TlsTrust::CustomRoots(reference);
        let plan = forwarding_plan(
            &snapshot,
            generation,
            trust.clone(),
            HttpProtocol::Http2,
            Route::direct_origin(),
        );
        let routes = allowed_routes(&snapshot, Route::direct_origin());
        let activator = ForwardingTlsActivator::new(snapshot);
        let cancellation = ForwardingCancellation::new();
        activator
            .activate_configuration(
                &HttpProtocolSet::new(vec![HttpProtocol::Http2]).unwrap(),
                &trust,
                &routes,
                &cancellation,
            )
            .unwrap();
        let runtime = activator.activate_plan(&plan, &cancellation).unwrap();

        assert!(runtime.matches_plan(&plan));
        let origin = runtime.origin.as_ref().unwrap();
        assert!(matches!(origin.server_name, ServerName::DnsName(_)));
        assert!(origin.configs.supports(HttpProtocol::Http2));
        assert!(!origin.configs.supports(HttpProtocol::Http1));
        let runtime_again = activator.activate_plan(&plan, &cancellation).unwrap();
        assert!(Arc::ptr_eq(
            origin.configs.http2.as_ref().unwrap(),
            runtime_again
                .origin
                .as_ref()
                .unwrap()
                .configs
                .http2
                .as_ref()
                .unwrap(),
        ));

        let (foreign_snapshot, foreign_reference, _, foreign_generation) =
            snapshot_with_root(&crate::tls_trust::test_root_der(true));
        let foreign_plan = forwarding_plan(
            &foreign_snapshot,
            foreign_generation,
            TlsTrust::CustomRoots(foreign_reference),
            HttpProtocol::Http2,
            Route::direct_origin(),
        );
        assert!(matches!(
            activator.activate_plan(&foreign_plan, &cancellation),
            Err(ForwardingTlsError::ForeignSnapshot)
        ));
    }

    #[test]
    fn mixed_route_activation_allows_exact_endpoint_without_parent_tls_authority() {
        let (snapshot, reference, _, generation) =
            snapshot_with_root(&crate::tls_trust::test_root_der(false));
        let trust = TlsTrust::CustomRoots(reference.clone());
        let parent = Route::AclProxyParent {
            target: https_url("parent.example"),
            security: TransportSecurity::Tls(ClientTlsIntent::new(
                CanonicalHost::new("parent.example").unwrap(),
                TlsTrust::CustomRoots(reference),
            )),
        };
        let endpoint = http_access_types::DirectConnectEndpoint::new(
            CanonicalHost::new("physical.example").unwrap(),
            std::num::NonZeroU16::new(8443).unwrap(),
        )
        .unwrap();
        let endpoint = http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new("physical").unwrap(),
            endpoint,
            http_access_types::DirectEndpointTransport::Https,
            None,
        );
        let endpoint_route = Route::direct_endpoint(endpoint.clone());
        let routes = AllowedForwardingRoutes::new(
            snapshot.identity().clone(),
            parent.clone(),
            http_access_types::AllowedForwardingRouteSet::new(
                vec![http_access_types::DirectEndpointDefinition::try_from(endpoint).unwrap()],
                Vec::new(),
            ),
        )
        .unwrap();
        let endpoint_plan = forwarding_plan(
            &snapshot,
            generation,
            trust.clone(),
            HttpProtocol::Http1,
            endpoint_route,
        );
        let parent_plan = forwarding_plan(
            &snapshot,
            generation,
            trust.clone(),
            HttpProtocol::Http1,
            parent,
        );
        let unknown_plan = forwarding_plan(
            &snapshot,
            generation,
            trust.clone(),
            HttpProtocol::Http1,
            Route::direct_endpoint(http_access_types::NamedDirectConnectEndpoint::new(
                http_access_types::DirectEndpointId::new("physical-alias").unwrap(),
                http_access_types::DirectConnectEndpoint::new(
                    CanonicalHost::new("physical.example").unwrap(),
                    std::num::NonZeroU16::new(8443).unwrap(),
                )
                .unwrap(),
                http_access_types::DirectEndpointTransport::Https,
                None,
            )),
        );
        let activator = ForwardingTlsActivator::new(snapshot);
        let cancellation = ForwardingCancellation::new();
        activator
            .activate_configuration(
                &HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                &trust,
                &routes,
                &cancellation,
            )
            .unwrap();

        let endpoint_runtime = activator
            .activate_plan(&endpoint_plan, &cancellation)
            .unwrap();
        assert!(endpoint_runtime.origin.is_some());
        assert!(endpoint_runtime.parent.is_none());
        assert_eq!(
            endpoint_runtime.origin.as_ref().unwrap().server_name,
            ServerName::try_from("origin.example".to_owned()).unwrap()
        );
        assert!(
            activator
                .activate_plan(&parent_plan, &cancellation)
                .unwrap()
                .parent
                .is_some()
        );
        assert_eq!(
            activator.activate_plan(&unknown_plan, &cancellation).err(),
            Some(ForwardingTlsError::Configuration)
        );
    }

    #[test]
    fn shared_https_endpoint_keeps_each_logical_tls_authenticated_name() {
        let (snapshot, reference, _, generation) =
            snapshot_with_root(&crate::tls_trust::test_root_der(false));
        let trust = TlsTrust::CustomRoots(reference);
        let endpoint = http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new("shared-physical").unwrap(),
            http_access_types::DirectConnectEndpoint::new(
                CanonicalHost::new("physical.example").unwrap(),
                std::num::NonZeroU16::new(8443).unwrap(),
            )
            .unwrap(),
            http_access_types::DirectEndpointTransport::Https,
            None,
        );
        let routes = AllowedForwardingRoutes::new(
            snapshot.identity().clone(),
            Route::direct_origin(),
            http_access_types::AllowedForwardingRouteSet::new(
                vec![
                    http_access_types::DirectEndpointDefinition::try_from(endpoint.clone())
                        .unwrap(),
                ],
                Vec::new(),
            ),
        )
        .unwrap();
        let service_a = forwarding_plan_for_host(
            &snapshot,
            generation,
            trust.clone(),
            HttpProtocol::Http1,
            Route::direct_endpoint(endpoint.clone()),
            "service-a.example",
        );
        let service_b = forwarding_plan_for_host(
            &snapshot,
            generation,
            trust.clone(),
            HttpProtocol::Http1,
            Route::direct_endpoint(endpoint),
            "service-b.example",
        );
        let activator = ForwardingTlsActivator::new(snapshot);
        let cancellation = ForwardingCancellation::new();
        activator
            .activate_configuration(
                &HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                &trust,
                &routes,
                &cancellation,
            )
            .unwrap();

        let service_a = activator.activate_plan(&service_a, &cancellation).unwrap();
        let service_b = activator.activate_plan(&service_b, &cancellation).unwrap();
        assert_eq!(
            service_a.origin.as_ref().unwrap().server_name,
            ServerName::try_from("service-a.example".to_owned()).unwrap()
        );
        assert_eq!(
            service_b.origin.as_ref().unwrap().server_name,
            ServerName::try_from("service-b.example".to_owned()).unwrap()
        );
    }

    #[test]
    fn https_endpoint_override_activates_exact_upstream_tls_name() {
        let (snapshot, reference, _, generation) =
            snapshot_with_root(&crate::tls_trust::test_root_der(false));
        let trust = TlsTrust::CustomRoots(reference);
        let endpoint = http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new("virtual-backend").unwrap(),
            http_access_types::DirectConnectEndpoint::new(
                CanonicalHost::new("192.0.2.20").unwrap(),
                std::num::NonZeroU16::new(8443).unwrap(),
            )
            .unwrap(),
            http_access_types::DirectEndpointTransport::Https,
            Some(
                http_access_types::DirectEndpointUpstreamAuthority::new(
                    CanonicalHost::new("upstream.example").unwrap(),
                )
                .unwrap(),
            ),
        );
        let route = Route::direct_endpoint(endpoint.clone());
        let routes = AllowedForwardingRoutes::new(
            snapshot.identity().clone(),
            Route::direct_origin(),
            http_access_types::AllowedForwardingRouteSet::new(
                vec![http_access_types::DirectEndpointDefinition::try_from(endpoint).unwrap()],
                Vec::new(),
            ),
        )
        .unwrap();
        let plan = forwarding_plan_for_names(
            &snapshot,
            generation,
            trust.clone(),
            HttpProtocol::Http1,
            route,
            "logical.example",
            "upstream.example",
        );
        let activator = ForwardingTlsActivator::new(snapshot);
        let cancellation = ForwardingCancellation::new();
        activator
            .activate_configuration(
                &HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
                &trust,
                &routes,
                &cancellation,
            )
            .unwrap();
        let runtime = activator.activate_plan(&plan, &cancellation).unwrap();
        assert_eq!(
            runtime.origin.unwrap().server_name,
            ServerName::try_from("upstream.example".to_owned()).unwrap()
        );
    }

    #[test]
    fn cancellation_check_is_fail_closed() {
        let live = ForwardingCancellation::new();
        assert_eq!(check_cancelled(&live), Ok(()));
        live.cancel();
        assert_eq!(check_cancelled(&live), Err(ForwardingTlsError::Cancelled));
    }

    #[tokio::test]
    async fn pending_handshake_cancellation_drops_the_private_stream() {
        let configs =
            TlsConfigBank::new(&insecure_trust(), &[HttpProtocol::Http1], &provider(), true)
                .unwrap();
        let cancellation = ForwardingCancellation::new();
        let cancel = cancellation.clone();
        let (client, mut server) = tokio::io::duplex(4096);
        let connecting = connect_tls(
            client,
            &configs,
            owned_server_name(&CanonicalHost::new("origin.example").unwrap()).unwrap(),
            HttpProtocol::Http1,
            &cancellation,
        );
        let cancelling = async move {
            tokio::task::yield_now().await;
            cancel.cancel();
        };

        let (result, ()) = tokio::join!(connecting, cancelling);
        assert!(matches!(result, Err(ForwardingTlsError::Cancelled)));
        let mut written = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            server.read_to_end(&mut written),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[test]
    fn test_only_runtime_profile_accessors_preserve_hop_separation() {
        let origin = TlsClientProfile::new(
            &intent("origin.example"),
            &insecure_trust(),
            &[HttpProtocol::Http1],
            &provider(),
        )
        .unwrap();
        let runtime = ForwardingTlsRuntime {
            plan_binding: PlanBinding::from_bytes([7; 32]),
            origin_protocol: HttpProtocol::Http1,
            origin: Some(origin),
            parent: None,
        };

        assert!(
            runtime
                .origin
                .as_ref()
                .unwrap()
                .configs
                .supports(HttpProtocol::Http1)
        );
        assert!(runtime.parent_profile().is_none());
    }
}
