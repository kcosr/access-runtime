#![cfg_attr(not(unix), allow(missing_docs))]
#![cfg(unix)]

//! Live transport parity for the canonical mixed-version AWAF corpus.

use std::convert::Infallible;
use std::future::pending;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use access_async_contracts::{AccessCancellation, BoxAccessFuture};
use access_execution_context::ExecutionContext;
use access_flow::{
    ACCESS_FLOW_BASE_HEADER_LEN, ACCESS_FLOW_V2_HEADER_LEN, AccessFlowAcceptError,
    AccessFlowAcceptor, AccessFlowAdmission, AccessFlowAdmissionInput, AccessFlowAdmissionOutcome,
    AccessFlowAllowedPresentations, AccessFlowDecodeError, AccessFlowWireVersion,
};
use access_flow_conformance::{
    AwafVector, FixturePresentationKind, InvalidAwafVector, load_awaf_vector_suite,
    load_tls_pki_fixture,
};
use access_flow_relay::{AccessFlowConnectContext, AccessFlowConnector};
use access_flow_tls::{
    TlsAccessFlowAddress, TlsAccessFlowClientEndpoint, TlsAccessFlowClientLimits,
    TlsAccessFlowConnector, TlsAccessFlowHandshakeTimeout, TlsAccessFlowPerSourceLimits,
    TlsAccessFlowServerAdapter, TlsAccessFlowServerChannel, TlsAccessFlowServerLimits,
    TlsAccessFlowTcpListener,
};
use access_flow_unix::{UnixAccessFlowListenerAdapter, UnixChannelPeer, UnixListenerAcceptError};
use access_identity::IdentityPresentation;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};

struct NeverCancelled;

impl AccessCancellation for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }

    fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
        Box::pin(pending())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ObservedAdmission {
    presentation: ObservedPresentation,
    execution_context: Option<ExecutionContext>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ObservedPresentation {
    kind: FixturePresentationKind,
    length: usize,
}

fn observe_presentation(presentation: &IdentityPresentation) -> ObservedPresentation {
    match presentation {
        IdentityPresentation::Disabled => ObservedPresentation {
            kind: FixturePresentationKind::Disabled,
            length: 0,
        },
        IdentityPresentation::Anonymous => ObservedPresentation {
            kind: FixturePresentationKind::Anonymous,
            length: 0,
        },
        IdentityPresentation::Bearer(bearer) => ObservedPresentation {
            kind: FixturePresentationKind::Bearer,
            length: bearer.len(),
        },
    }
}

fn capture_presentation(
    presentation: &IdentityPresentation,
    expected_bearer: Option<&[u8]>,
) -> ObservedPresentation {
    match presentation {
        IdentityPresentation::Bearer(bearer) => bearer.expose(|bytes| {
            assert!(
                Some(bytes) == expected_bearer,
                "bearer bytes changed across the adapter"
            );
        }),
        IdentityPresentation::Disabled | IdentityPresentation::Anonymous => {
            assert!(expected_bearer.is_none(), "expected a bearer presentation");
        }
    }
    observe_presentation(presentation)
}

struct CaptureUnixPresentation<'a> {
    expected_bearer: Option<&'a [u8]>,
}

impl AccessFlowAdmission<UnixChannelPeer> for CaptureUnixPresentation<'_> {
    type Facts = ObservedAdmission;
    type Error = Infallible;

    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, UnixChannelPeer>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>> {
        let observed = ObservedAdmission {
            presentation: capture_presentation(input.presentation, self.expected_bearer),
            execution_context: input.execution_context.cloned(),
        };
        let execution_context = input.execution_context.cloned();
        Box::pin(async move { Ok(AccessFlowAdmissionOutcome::new(observed, execution_context)) })
    }
}

struct CaptureTlsPresentation<'a> {
    expected_bearer: Option<&'a [u8]>,
}

impl AccessFlowAdmission<TlsAccessFlowServerChannel> for CaptureTlsPresentation<'_> {
    type Facts = ObservedAdmission;
    type Error = Infallible;

    fn admit<'a>(
        &'a self,
        input: AccessFlowAdmissionInput<'a, TlsAccessFlowServerChannel>,
    ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>> {
        assert!(
            input.channel_facts.peer_ip().is_loopback(),
            "production TLS fixture must retain the exact loopback kernel peer"
        );
        input.channel_facts.mark_admitted();
        let observed = ObservedAdmission {
            presentation: capture_presentation(input.presentation, self.expected_bearer),
            execution_context: input.execution_context.cloned(),
        };
        let execution_context = input.execution_context.cloned();
        Box::pin(async move { Ok(AccessFlowAdmissionOutcome::new(observed, execution_context)) })
    }
}

fn allowed_presentations(kind: FixturePresentationKind) -> AccessFlowAllowedPresentations {
    match kind {
        FixturePresentationKind::Disabled => {
            AccessFlowAllowedPresentations::new(true, false, false).unwrap()
        }
        FixturePresentationKind::Anonymous | FixturePresentationKind::Bearer => {
            AccessFlowAllowedPresentations::new(false, true, true).unwrap()
        }
    }
}

fn assert_valid<A, C, S>(
    vector: &AwafVector,
    result: Result<access_flow::AcceptedAccessFlow<S, A, C>, AccessFlowAcceptError<Infallible>>,
) where
    A: std::borrow::Borrow<ObservedAdmission>,
{
    let accepted = result.unwrap_or_else(|_| panic!("{} was rejected", vector.name()));
    assert_eq!(
        accepted.destination(),
        vector.destination(),
        "{} destination",
        vector.name()
    );
    assert_eq!(
        accepted.admission().borrow(),
        &ObservedAdmission {
            presentation: ObservedPresentation {
                kind: vector.presentation(),
                length: vector.presentation_length(),
            },
            execution_context: vector.execution_context().cloned(),
        },
        "{} admission facts",
        vector.name()
    );
    assert_eq!(
        accepted.execution_context(),
        vector.execution_context(),
        "{} accepted execution context",
        vector.name()
    );
}

fn assert_invalid<S, A, C>(
    vector: &InvalidAwafVector,
    result: &Result<access_flow::AcceptedAccessFlow<S, A, C>, AccessFlowAcceptError<Infallible>>,
) {
    match result {
        Err(AccessFlowAcceptError::Decode(error)) => {
            assert_eq!(*error, vector.expected_error(), "{}", vector.name());
        }
        Err(
            AccessFlowAcceptError::Presentation(_)
            | AccessFlowAcceptError::WireVersionMismatch
            | AccessFlowAcceptError::Admission(_)
            | AccessFlowAcceptError::AdmissionDeadlineExceeded
            | AccessFlowAcceptError::AdmissionCancelled,
        ) => panic!("{} failed outside AWAF decoding", vector.name()),
        Ok(_) => panic!("{} was accepted", vector.name()),
    }
}

struct SocketPath(std::path::PathBuf);

impl SocketPath {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "access-flow-awaf-parity-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mixed_awaf_corpus_has_unix_and_production_tls_parity() {
    let suite = load_awaf_vector_suite().expect("AWAF corpus");
    let cancellation = NeverCancelled;

    let socket_path = SocketPath::new();
    let unix_listener = UnixListener::bind(&socket_path.0).expect("bind Unix listener");
    let unix_adapter =
        UnixAccessFlowListenerAdapter::from_prebound(unix_listener, Duration::from_secs(2))
            .expect("Unix adapter");

    let tcp_listener =
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TCP listener");
    let tcp_address = tcp_listener.local_addr().expect("TCP listener address");
    let mut tls_listener = TlsAccessFlowTcpListener::from_std(tcp_listener).expect("TLS listener");
    let (server_name, trust, server_identity) = load_tls_pki_fixture()
        .expect("TLS PKI fixture")
        .into_parts();
    let tls_server = TlsAccessFlowServerAdapter::new(
        server_identity,
        TlsAccessFlowHandshakeTimeout::new(Duration::from_secs(2)).expect("handshake timeout"),
        TlsAccessFlowServerLimits::new(
            64,
            Some(
                TlsAccessFlowPerSourceLimits::new(64, 100, 200, 1).expect("test per-source limits"),
            ),
        )
        .expect("test limits"),
    )
    .expect("TLS server adapter");
    let tls_endpoint = TlsAccessFlowClientEndpoint::new(
        TlsAccessFlowAddress::parse(&tcp_address.to_string()).expect("TLS address"),
        server_name,
        trust,
    )
    .activate()
    .expect("TLS endpoint");
    let tls_connector =
        TlsAccessFlowConnector::with_system_resolver(TlsAccessFlowClientLimits::default());

    for vector in suite.vectors() {
        let bearer_offset = match vector.wire_version() {
            AccessFlowWireVersion::One => ACCESS_FLOW_BASE_HEADER_LEN,
            AccessFlowWireVersion::Two => ACCESS_FLOW_V2_HEADER_LEN,
        };
        let expected_bearer = (vector.presentation() == FixturePresentationKind::Bearer)
            .then(|| &vector.wire()[bearer_offset..bearer_offset + vector.presentation_length()]);
        let acceptor = AccessFlowAcceptor::new(
            allowed_presentations(vector.presentation()),
            vector.allowed_destination_ports().clone(),
        );

        let mut unix_client = UnixStream::connect(&socket_path.0)
            .await
            .expect("connect Unix");
        unix_client
            .write_all(vector.wire())
            .await
            .expect("write Unix AWAF");
        unix_client.shutdown().await.expect("close Unix writer");
        let unix_accepted = unix_adapter
            .accept(&cancellation)
            .await
            .unwrap_or_else(|error| match error {
                UnixListenerAcceptError::Cancelled => panic!("Unix accept cancelled"),
                _ => panic!("Unix accept failed"),
            });
        let (unix_channel, unix_deadline) = unix_accepted.into_access_flow();
        assert_valid(
            vector,
            acceptor
                .accept(
                    unix_channel,
                    unix_deadline,
                    &cancellation,
                    &CaptureUnixPresentation { expected_bearer },
                )
                .await,
        );

        // The production TLS connector negotiates AWAF v2 exclusively. Unix
        // remains wire-unbound and exercises both supported revisions above.
        if vector.wire_version() != AccessFlowWireVersion::Two {
            continue;
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        let (tls_client, tls_channel) = tokio::join!(
            tls_connector.connect(
                &tls_endpoint,
                AccessFlowConnectContext::new(deadline, &cancellation),
            ),
            async {
                tls_server
                    .accept(&mut tls_listener, &cancellation)
                    .await?
                    .establish(&cancellation)
                    .await
            },
        );
        let mut tls_client = tls_client.expect("connect TLS");
        let tls_channel = tls_channel.expect("accept TLS");
        tls_client
            .write_all(vector.wire())
            .await
            .expect("write TLS AWAF");
        tls_client.shutdown().await.expect("close TLS writer");
        assert_valid(
            vector,
            acceptor
                .accept(
                    tls_channel,
                    deadline,
                    &cancellation,
                    &CaptureTlsPresentation { expected_bearer },
                )
                .await,
        );
    }

    for vector in suite.invalid_vectors() {
        let trailing_application = vector.expected_error() == AccessFlowDecodeError::TrailingData;
        let acceptor = AccessFlowAcceptor::new(
            if trailing_application {
                AccessFlowAllowedPresentations::new(true, false, false).unwrap()
            } else {
                AccessFlowAllowedPresentations::new(false, true, true).unwrap()
            },
            vector.allowed_destination_ports().clone(),
        );

        let mut unix_client = UnixStream::connect(&socket_path.0)
            .await
            .expect("connect Unix");
        unix_client
            .write_all(vector.wire())
            .await
            .expect("write Unix AWAF");
        unix_client.shutdown().await.expect("close Unix writer");
        let unix_accepted = unix_adapter
            .accept(&cancellation)
            .await
            .expect("accept Unix");
        let (unix_channel, unix_deadline) = unix_accepted.into_access_flow();
        let unix_result = acceptor
            .accept(
                unix_channel,
                unix_deadline,
                &cancellation,
                &CaptureUnixPresentation {
                    expected_bearer: None,
                },
            )
            .await;
        if trailing_application {
            let mut application = Vec::new();
            unix_result
                .expect("Unix stream accepts bytes after the exact preface")
                .into_parts()
                .io
                .read_to_end(&mut application)
                .await
                .expect("read Unix application bytes");
            assert_eq!(application, [0]);
        } else {
            assert_invalid(vector, &unix_result);
        }

        // Invalid vectors which advertise v2 exercise the production TLS
        // path. Legacy and unsupported-version vectors remain Unix coverage.
        if vector.wire().get(4) != Some(&2) {
            continue;
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        let (tls_client, tls_channel) = tokio::join!(
            tls_connector.connect(
                &tls_endpoint,
                AccessFlowConnectContext::new(deadline, &cancellation),
            ),
            async {
                tls_server
                    .accept(&mut tls_listener, &cancellation)
                    .await?
                    .establish(&cancellation)
                    .await
            },
        );
        let mut tls_client = tls_client.expect("connect TLS");
        let tls_channel = tls_channel.expect("accept TLS");
        tls_client
            .write_all(vector.wire())
            .await
            .expect("write TLS AWAF");
        tls_client.shutdown().await.expect("close TLS writer");
        let tls_result = acceptor
            .accept(
                tls_channel,
                deadline,
                &cancellation,
                &CaptureTlsPresentation {
                    expected_bearer: None,
                },
            )
            .await;
        if trailing_application {
            let mut application = Vec::new();
            tls_result
                .expect("TLS stream accepts bytes after the exact preface")
                .into_parts()
                .io
                .read_to_end(&mut application)
                .await
                .expect("read TLS application bytes");
            assert_eq!(application, [0]);
        } else {
            assert_invalid(vector, &tls_result);
        }
    }

    let server_snapshot = tls_server.snapshot();
    assert_eq!(server_snapshot.connecting_channels(), 0);
    assert_eq!(server_snapshot.active_channels(), 0);
    assert_eq!(server_snapshot.held_global_permits(), 0);
    assert_eq!(server_snapshot.held_handshake_permits(), 0);
    assert_eq!(server_snapshot.held_preface_permits(), 0);
    assert_eq!(server_snapshot.held_source_permits(), 0);
    let connector_snapshot = tls_connector.snapshot();
    assert_eq!(connector_snapshot.connecting_channels(), 0);
    assert_eq!(connector_snapshot.active_channels(), 0);
}
