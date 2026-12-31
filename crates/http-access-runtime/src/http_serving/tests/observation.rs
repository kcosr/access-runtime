use super::*;
use crate::{ForwardingDeliveryCompletion, ForwardingDeliveryOutcome};
use std::sync::Mutex;

pub(super) fn observed_factory(
    upgrade: UpgradePolicy,
    options: ForwardTestOptions,
) -> Arc<dyn StandaloneRequestFactory> {
    test_forward_factory_with_options(
        Route::direct_origin(),
        upgrade,
        Arc::new(ForwardingNetworkGuard::system(
            ForwardingNetworkFacts::new(Vec::new(), None, None, None).unwrap(),
        )),
        options,
    )
}

fn upgrade_runtime() -> Arc<UpgradeRuntime> {
    UpgradeRuntime::activate(UpgradeRuntimeLimits::new(
        2,
        64 * 1024 * 1024,
        4096,
        Duration::from_secs(10),
    ))
    .unwrap()
}

fn request(url: &str, version: HttpVersion, upgrade: bool) -> Request<TestBody> {
    let mut request = Request::builder()
        .method("GET")
        .version(match version {
            HttpVersion::Http2 => Version::HTTP_2,
            _ => Version::HTTP_11,
        })
        .uri(url)
        .header(
            "host",
            url.strip_prefix("http://")
                .unwrap()
                .split('/')
                .next()
                .unwrap(),
        );
    if upgrade {
        request = request
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
    }
    request.body(TestBody::empty()).unwrap()
}

fn request_dispatch(
    factory: &dyn StandaloneRequestFactory,
    context: Option<UpgradeDispatchContext>,
) -> RequestDispatch<'_> {
    RequestDispatch {
        factory,
        http_bearer_admission: &DISABLED_HTTP_BEARER_ADMISSION,
        authentication_permits: None,
        projection: local_projection(),
        connection_identity: BoundIdentity::disabled(),
        execution_context: None,
        listener_transport: ListenerTransport::Tcp,
        listener_connect_denied: false,
        identity: ListenerIdentityContract::disabled(),
        identity_deadline: None,
        cancellation: disabled_request_cancellation(),
        authority: crate::connection_transport::ConnectionAuthorityEvidence {
            ingress_mode: http_access_types::IngressMode::ExplicitHttp,
            connect_authority: None,
            sni: None,
            destination_port: None,
        },
        upgrade_context: context,
    }
}

async fn dispatch(
    factory: Arc<dyn StandaloneRequestFactory>,
    request: Request<TestBody>,
    context: Option<UpgradeDispatchContext>,
    ticket: &mut Option<IngressValidationTicket>,
) -> HandledResponse {
    dispatch_request(request_dispatch(factory.as_ref(), context), request, ticket).await
}

async fn wait_delivery(records: &Arc<Mutex<ForwardTestRecords>>) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !records.lock().unwrap().observer_dropped {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("exchange delivery did not settle");
    assert_eq!(records.lock().unwrap().delivery.len(), 1);
}

async fn publish_handled(mut handled: HandledResponse) -> u16 {
    let status = handled.response.status().as_u16();
    let http2 = handled.response.version() == Version::HTTP_2;
    if let Some(selection) = handled.forwarding.take() {
        selection.observation.publish_listener_response();
    }
    let response = Arc::new(Mutex::new(Some(handled.response)));
    let service = hyper::service::service_fn(move |_request| {
        let response = Arc::clone(&response);
        async move { Ok::<_, std::convert::Infallible>(response.lock().unwrap().take().unwrap()) }
    });
    let (mut client, server) = tokio::io::duplex(8192);
    if http2 {
        let serving = tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(client))
                .await
                .unwrap();
        let connection = tokio::spawn(connection);
        let response = sender
            .send_request(
                Request::builder()
                    .uri("http://runtime.test/")
                    .body(TestBody::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        response.into_body().collect().await.unwrap();
        drop(sender);
        connection.abort();
        let _ = connection.await;
        serving.abort();
        let _ = serving.await;
    } else {
        let serving = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(server), service)
                .await
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: runtime.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut wire))
            .await
            .unwrap()
            .unwrap();
        serving.await.unwrap().unwrap();
        assert!(wire.starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
    }
    status
}

#[derive(Clone, Copy, Debug)]
enum Precheck {
    MissingUpgradeContext,
    ClosedHandoff,
    UpgradeIdentityLink,
    OrdinaryIdentityLink,
    MissingH2Cancellation,
    UpgradePolicyDenied,
    StoppedUpgradeRuntime,
    ExpiredUpgrade,
    UpgradeAtCapacity,
}

struct AdvanceClock(std::sync::atomic::AtomicU64);

impl Clock for AdvanceClock {
    fn monotonic_millis(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn unix_millis(&self) -> u64 {
        self.monotonic_millis()
    }
    fn sleep_until(&self, _: u64) -> BoxFuture<'static, ()> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn forwarding_dispatch_prechecks_deliver_one_local_terminal_without_request_source() {
    for case in [
        Precheck::MissingUpgradeContext,
        Precheck::ClosedHandoff,
        Precheck::UpgradeIdentityLink,
        Precheck::OrdinaryIdentityLink,
        Precheck::MissingH2Cancellation,
        Precheck::UpgradePolicyDenied,
        Precheck::StoppedUpgradeRuntime,
        Precheck::ExpiredUpgrade,
        Precheck::UpgradeAtCapacity,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/socket", listener.local_addr().unwrap());
        let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
        let upgrading = !matches!(
            case,
            Precheck::OrdinaryIdentityLink | Precheck::MissingH2Cancellation
        );
        let version = if matches!(case, Precheck::MissingH2Cancellation) {
            HttpVersion::Http2
        } else {
            HttpVersion::Http11
        };
        let clock = Arc::new(AdvanceClock(std::sync::atomic::AtomicU64::new(1)));
        let factory = observed_factory(
            if upgrading && !matches!(case, Precheck::UpgradePolicyDenied) {
                UpgradePolicy::WebSocket
            } else {
                UpgradePolicy::Deny
            },
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                prelinked_identity: matches!(
                    case,
                    Precheck::UpgradeIdentityLink | Precheck::OrdinaryIdentityLink
                ),
                allow_upgrade_denial: matches!(case, Precheck::UpgradePolicyDenied),
                clock: Some(clock.clone()),
                after_forward: matches!(case, Precheck::ExpiredUpgrade).then(|| {
                    let clock = Arc::clone(&clock);
                    Arc::new(move || clock.0.store(1001, Ordering::SeqCst))
                        as Arc<dyn Fn() + Send + Sync>
                }),
                ..ForwardTestOptions::default()
            },
        );
        let runtime = upgrade_runtime();
        if matches!(case, Precheck::StoppedUpgradeRuntime) {
            runtime
                .shutdown_and_wait(Some(std::time::Instant::now()))
                .await;
        }
        if matches!(case, Precheck::UpgradeAtCapacity) {
            for _ in 0..2 {
                runtime
                    .try_spawn_handshake(
                        UpgradeAdmissionPlan::from_checked_parts(
                            PlanBinding::from_bytes([9; 32]),
                            UpgradePolicy::WebSocket,
                            None,
                            Duration::from_secs(30),
                        )
                        .unwrap(),
                        ForwardingCancellation::new(),
                        |_| std::future::pending::<()>(),
                    )
                    .unwrap();
            }
        }
        let (handoff_tx, handoff_rx) = mpsc::channel(1);
        let handoff_rx = if matches!(case, Precheck::ClosedHandoff) {
            drop(handoff_rx);
            None
        } else {
            Some(handoff_rx)
        };
        let context =
            (!matches!(case, Precheck::MissingUpgradeContext)).then(|| UpgradeDispatchContext {
                runtime: Arc::clone(&runtime),
                handoff_tx,
                connection_close: Arc::new(ConnectionClose::default()),
            });
        let handled = tokio::time::timeout(
            Duration::from_secs(2),
            dispatch(
                factory,
                request(&url, version, upgrading),
                context,
                &mut None,
            ),
        )
        .await
        .unwrap();
        let expected = if matches!(
            case,
            Precheck::ClosedHandoff | Precheck::StoppedUpgradeRuntime | Precheck::UpgradeAtCapacity
        ) {
            503
        } else {
            500
        };
        assert_eq!(handled.response.status().as_u16(), expected, "{case:?}");
        assert!(records.lock().unwrap().delivery.is_empty(), "{case:?}");
        publish_handled(handled).await;
        runtime
            .shutdown_and_wait(Some(std::time::Instant::now()))
            .await;
        drop(handoff_rx);
        wait_delivery(&records).await;
        let records = records.lock().unwrap();
        assert!(records.request.is_empty(), "{case:?}");
        assert!(records.request_complete.is_empty(), "{case:?}");
        assert!(records.response.is_empty(), "{case:?}");
        assert_eq!(
            records.delivery,
            [ForwardingDeliveryCompletion::local(
                ForwardingDeliveryOutcome::Delivered
            )],
            "{case:?}"
        );
    }
}

fn service(
    factory: Arc<dyn StandaloneRequestFactory>,
    runtime: Arc<UpgradeRuntime>,
    protocol: HttpProtocol,
    validation: Option<IngressValidationControl>,
) -> (
    RequestService,
    mpsc::Receiver<ConnectionHandoff>,
    tokio::sync::watch::Sender<bool>,
) {
    let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
    let (handoff_tx, handoff_rx) = mpsc::channel(1);
    let config = ListenerConfig::explicit_http(
        HttpProtocolSet::new(vec![protocol]).unwrap(),
        Http1ConnectPolicy::Deny,
        ListenerIdentityContract::disabled(),
        crate::ListenerLimits::new(2, 2, Duration::from_secs(2)).unwrap(),
    )
    .unwrap();
    (
        RequestService {
            services: SharedHttpServices {
                http_bearer_admission: disabled_http_bearer_admission(),
                factory,
                upgrade_runtime: runtime,
                connect_mitm_tls: None,
            },
            authority: Arc::new(ConnectionAuthority::ExplicitHttp),
            projection: local_projection(),
            identity: BoundIdentity::from_context_for_test(Arc::new(IdentityContext::Disabled)),
            execution_context: None,
            listener_transport: ListenerTransport::Tcp,
            config,
            connect_policy: Http1ConnectPolicy::Deny,
            protocol,
            validation,
            close: Arc::new(ConnectionClose::default()),
            shutdown: ConnectionShutdown::test(shutdown_rx),
            handoff_tx,
            authentication_permits: None,
        },
        handoff_rx,
        shutdown,
    )
}

async fn roundtrip_service(service: RequestService, url: &str) -> u16 {
    let (client, server) = tokio::io::duplex(8192);
    let serving = tokio::spawn(async move {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .await
    });
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let response = sender
        .send_request(request(url, HttpVersion::Http11, false))
        .await
        .unwrap();
    let status = response.status().as_u16();
    response.into_body().collect().await.unwrap();
    drop(sender);
    connection.await.unwrap().unwrap();
    serving.await.unwrap().unwrap();
    status
}

#[tokio::test]
async fn request_service_network_failure_delivers_local_body_with_no_accepted_attempt() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/request", listener.local_addr().unwrap());
    drop(listener);
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let runtime = upgrade_runtime();
    let (service, handoff, shutdown) = service(
        observed_factory(
            UpgradePolicy::Deny,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                ..ForwardTestOptions::default()
            },
        ),
        Arc::clone(&runtime),
        HttpProtocol::Http1,
        None,
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), roundtrip_service(service, &url))
            .await
            .unwrap(),
        502
    );
    drop((handoff, shutdown));
    runtime.shutdown_and_wait(None).await;
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_ne!(
        records.request,
        [] as [crate::forwarding_resources::ObservationRecord; 0]
    );
    assert_eq!(records.request_complete.len(), 1);
    assert_eq!(
        records.response,
        [] as [crate::forwarding_resources::SourceAttemptId; 0]
    );
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::Delivered
        )]
    );
}

const ORDINARY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata";
const SWITCHING: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

async fn upstream(wire: &'static [u8]) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/request", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_http_head(&mut socket).await;
        socket.write_all(wire).await.unwrap();
        let mut remaining = Vec::new();
        let _ = socket.read_to_end(&mut remaining).await;
    });
    (url, task)
}

fn context(
    runtime: &Arc<UpgradeRuntime>,
) -> (UpgradeDispatchContext, mpsc::Receiver<ConnectionHandoff>) {
    let (handoff_tx, receiver) = mpsc::channel(1);
    (
        UpgradeDispatchContext {
            runtime: Arc::clone(runtime),
            handoff_tx,
            connection_close: Arc::new(ConnectionClose::default()),
        },
        receiver,
    )
}

enum FiniteAction {
    Deny,
    Synthesize(crate::HttpUnitConnectionDisposition),
    Pending(Arc<tokio::sync::Notify>),
}

struct FiniteHook(FiniteAction);

impl crate::HttpResponseHook for FiniteHook {
    fn process<'a>(
        &'a self,
        _: crate::HttpResponseControl<'a>,
        _: crate::HttpResponseUnit<'a>,
    ) -> BoxFuture<'a, crate::HttpResponseDecision> {
        match &self.0 {
            FiniteAction::Deny => Box::pin(std::future::ready(crate::HttpResponseDecision::Deny)),
            FiniteAction::Synthesize(connection) => Box::pin(std::future::ready(
                crate::HttpResponseDecision::Synthesize(crate::HttpResponseSynthesis::new(
                    403,
                    Vec::new(),
                    crate::processing_payload::test_payload(b"screened".to_vec()),
                    Vec::new(),
                    *connection,
                )),
            )),
            FiniteAction::Pending(entered) => {
                entered.notify_one();
                Box::pin(std::future::pending())
            }
        }
    }
}

fn finite(hook: Arc<dyn crate::HttpResponseHook>) -> crate::ForwardingResponseProcessing {
    let limits = crate::HttpResponseLimits::new(1024, 1024, 2048, 1024, 0, 0, 1000).unwrap();
    let binding = crate::HttpResponseBinding::new(crate::HttpResponseBindingInput {
        on_capacity: crate::CapacityAction::Error,
        representation: BodyRepresentation::CanonicalIdentity,
        limits,
        entity_decoders: None,
        allow_integrity_mutation: false,
        streaming_media_types: vec!["text/event-stream".to_owned()],
        on_failure: crate::HttpResponseFailureAction::Error,
        on_unsupported: crate::HttpResponseFailureAction::Error,
        on_oversize: crate::HttpResponseFailureAction::Error,
    })
    .unwrap();
    let processing = crate::HttpResponseProcessing::new(
        crate::HttpResponseGate::new(
            hook,
            binding,
            crate::HttpResponseAdmission::new(1, 16 * 1024 * 1024).unwrap(),
        ),
        None,
        None,
    );
    crate::ForwardingResponseProcessing::new(None, None, Some(processing), None, None).unwrap()
}

#[tokio::test]
async fn ordinary_and_upgrade_preparation_rejections_publish_local_after_accepted_source() {
    for upgrading in [false, true] {
        let (url, upstream) = upstream(ORDINARY).await;
        let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
        let runtime = upgrade_runtime();
        let (context, handoff) = context(&runtime);
        let factory = observed_factory(
            if upgrading {
                UpgradePolicy::WebSocket
            } else {
                UpgradePolicy::Deny
            },
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                response_processing: Some(Arc::new(|| {
                    finite(Arc::new(FiniteHook(FiniteAction::Deny)))
                })),
                ..ForwardTestOptions::default()
            },
        );
        let handled = dispatch(
            factory,
            request(&url, HttpVersion::Http11, upgrading),
            Some(context),
            &mut None,
        )
        .await;
        assert_eq!(handled.response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            records.lock().unwrap().delivery,
            [] as [crate::forwarding_resources::ForwardingDeliveryCompletion; 0]
        );
        publish_handled(handled).await;
        runtime.shutdown_and_wait(None).await;
        drop(handoff);
        upstream.abort();
        let _ = upstream.await;
        wait_delivery(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.response.len(), 1);
        assert_eq!(records.request_complete.len(), 1);
        assert_eq!(records.response_complete.len(), 1);
        assert_eq!(
            records.delivery,
            [ForwardingDeliveryCompletion::local(
                ForwardingDeliveryOutcome::Delivered
            )]
        );
    }
}

#[tokio::test]
async fn abandoned_real_finite_gate_await_reports_local_fallback_after_accepted_h1_and_h2_sources()
{
    for version in [HttpVersion::Http11, HttpVersion::Http2] {
        let (url, upstream) = upstream(ORDINARY).await;
        let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
        let entered = Arc::new(tokio::sync::Notify::new());
        let factory = observed_factory(
            UpgradePolicy::Deny,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                response_processing: Some(Arc::new({
                    let entered = Arc::clone(&entered);
                    move || {
                        finite(Arc::new(FiniteHook(FiniteAction::Pending(Arc::clone(
                            &entered,
                        )))))
                    }
                })),
                ..ForwardTestOptions::default()
            },
        );
        let cancellation = H2StreamCancellation::test();
        let mut pending = Box::pin(cancellation.scope(async {
            dispatch(factory, request(&url, version, false), None, &mut None).await
        }));
        tokio::select! {
            result = &mut pending => panic!("finite gate unexpectedly completed: {}", result.response.status()),
            () = entered.notified() => {},
            () = tokio::time::sleep(Duration::from_secs(2)) => panic!("finite gate was never entered"),
        }
        assert_eq!(
            records.lock().unwrap().delivery,
            [] as [crate::forwarding_resources::ForwardingDeliveryCompletion; 0]
        );
        drop(pending);
        upstream.abort();
        let _ = upstream.await;
        wait_delivery(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.response.len(), 1);
        assert_eq!(records.request_complete.len(), 1);
        assert_eq!(records.response_complete.len(), 1);
        assert_eq!(records.local, [] as [u16; 0]);
        assert_eq!(
            records.delivery,
            [ForwardingDeliveryCompletion::local(
                ForwardingDeliveryOutcome::DownstreamCancelled
            )]
        );
    }
}

#[tokio::test]
async fn switching_ticket_rejection_reserves_local_delivery_before_upgrade_cleanup() {
    let (url, upstream) = upstream(SWITCHING).await;
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let runtime = upgrade_runtime();
    let (context, mut handoff) = context(&runtime);
    let factory = observed_factory(
        UpgradePolicy::WebSocket,
        ForwardTestOptions {
            observation: Some(Arc::clone(&records)),
            ..ForwardTestOptions::default()
        },
    );
    let mut ticket = Some(IngressValidationControl::ticket_for_test(
        crate::http1::IngressRequestKind::Upgrade,
    ));
    ticket.as_ref().unwrap().invalidate_for_test();
    let handled = tokio::time::timeout(
        Duration::from_secs(2),
        dispatch(
            factory,
            request(&url, HttpVersion::Http11, true),
            Some(context),
            &mut ticket,
        ),
    )
    .await
    .unwrap();
    assert_eq!(handled.response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(handoff.try_recv().is_err());
    assert_eq!(
        records.lock().unwrap().delivery,
        [] as [crate::forwarding_resources::ForwardingDeliveryCompletion; 0]
    );
    publish_handled(handled).await;
    runtime.shutdown_and_wait(None).await;
    upstream.abort();
    let _ = upstream.await;
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(records.response.len(), 1);
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::Delivered
        )]
    );
}

#[tokio::test]
async fn upgrade_oneshot_rejection_cleans_ordinary_and_switching_results_once() {
    for wire in [ORDINARY, SWITCHING] {
        let (url, upstream) = upstream(wire).await;
        let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
        let runtime = upgrade_runtime();
        let (context, mut handoff) = context(&runtime);
        let factory = observed_factory(
            UpgradePolicy::WebSocket,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                ..ForwardTestOptions::default()
            },
        );
        let gate = Arc::new(crate::http_upgrade::DispatchResultTestGate {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            lose_sender: false,
        });
        let mut pending = Box::pin(crate::http_upgrade::DISPATCH_RESULT_TEST_GATE.scope(
            Arc::clone(&gate),
            async {
                dispatch(
                    factory,
                    request(&url, HttpVersion::Http11, true),
                    Some(context),
                    &mut None,
                )
                .await
            },
        ));
        tokio::select! {
            _ = &mut pending => panic!("upgrade result gate must hold publication"),
            () = gate.entered.notified() => {},
            () = tokio::time::sleep(Duration::from_secs(2)) => panic!("upgrade result gate was never entered"),
        }
        assert_eq!(records.lock().unwrap().response.len(), 1);
        assert_eq!(
            records.lock().unwrap().delivery,
            [] as [crate::forwarding_resources::ForwardingDeliveryCompletion; 0]
        );
        drop(pending);
        gate.release.notify_one();
        runtime.shutdown_and_wait(None).await;
        assert!(handoff.try_recv().is_err());
        upstream.abort();
        let _ = upstream.await;
        wait_delivery(&records).await;
        let records = records.lock().unwrap();
        assert_eq!(records.local, [] as [u16; 0]);
        assert_eq!(
            records.delivery,
            [ForwardingDeliveryCompletion::selected(
                ForwardingDeliveryOutcome::DownstreamCancelled,
                crate::ForwardingResponseProvenance::Upstream(records.response[0])
            )]
        );
    }
}

#[tokio::test]
async fn upgrade_lost_handshake_sender_delivers_one_local_failure_without_source() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/request", listener.local_addr().unwrap());
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let runtime = upgrade_runtime();
    let (context, handoff) = context(&runtime);
    let factory = observed_factory(
        UpgradePolicy::WebSocket,
        ForwardTestOptions {
            observation: Some(Arc::clone(&records)),
            ..ForwardTestOptions::default()
        },
    );
    let gate = Arc::new(crate::http_upgrade::DispatchResultTestGate {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        lose_sender: true,
    });
    let pending = crate::http_upgrade::DISPATCH_RESULT_TEST_GATE.scope(Arc::clone(&gate), async {
        dispatch(
            factory,
            request(&url, HttpVersion::Http11, true),
            Some(context),
            &mut None,
        )
        .await
    });
    let release = async {
        gate.entered.notified().await;
        gate.release.notify_one();
    };
    let (handled, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(pending, release)
    })
    .await
    .unwrap();
    assert_eq!(handled.response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    publish_handled(handled).await;
    runtime.shutdown_and_wait(None).await;
    drop(handoff);
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(
        records.request,
        [] as [crate::forwarding_resources::ObservationRecord; 0]
    );
    assert_eq!(
        records.response,
        [] as [crate::forwarding_resources::SourceAttemptId; 0]
    );
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::Delivered
        )]
    );
}

#[tokio::test]
async fn request_service_committed_upgrade_transfers_terminal_to_established_owner() {
    let (url, upstream) = upstream(SWITCHING).await;
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let runtime = upgrade_runtime();
    let (service, mut handoff, shutdown) = service(
        observed_factory(
            UpgradePolicy::WebSocket,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                ..ForwardTestOptions::default()
            },
        ),
        Arc::clone(&runtime),
        HttpProtocol::Http1,
        None,
    );
    let (client, server) = tokio::io::duplex(8192);
    let serving = tokio::spawn(async move {
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(server), service)
            .with_upgrades()
            .await
    });
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(connection.with_upgrades());
    let mut response = sender
        .send_request(request(&url, HttpVersion::Http11, true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let upgraded = hyper::upgrade::on(&mut response).await.unwrap();
    drop(response);
    let ConnectionHandoff::Upgrade(committed) = handoff.recv().await.unwrap() else {
        panic!("expected upgrade handoff")
    };
    assert_eq!(records.lock().unwrap().response.len(), 1);
    assert_eq!(
        records.lock().unwrap().delivery,
        [] as [crate::forwarding_resources::ForwardingDeliveryCompletion; 0]
    );
    committed.submit_terminal(UpgradeTerminalCause::Cancelled);
    committed.wait_closed().await.unwrap();
    drop((upgraded, sender, shutdown));
    runtime.shutdown_and_wait(None).await;
    connection.await.unwrap().unwrap();
    serving.await.unwrap().unwrap();
    upstream.abort();
    let _ = upstream.await;
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(records.local, [] as [u16; 0]);
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::selected(
            ForwardingDeliveryOutcome::DownstreamCancelled,
            crate::ForwardingResponseProvenance::Upstream(records.response[0])
        )]
    );
}

#[tokio::test]
async fn request_service_h2_request_synthesis_close_drops_response_at_real_stream_yield() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/request", listener.local_addr().unwrap());
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let runtime = upgrade_runtime();
    let (service, handoff, shutdown) = service(
        observed_factory(
            UpgradePolicy::Deny,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                origin_protocol: Some(HttpProtocol::Http2),
                request_processing: Some(Arc::new(|request| {
                    request_synthesis_connection(
                        request,
                        crate::HttpUnitConnectionDisposition::Close,
                    )
                })),
                ..ForwardTestOptions::default()
            },
        ),
        Arc::clone(&runtime),
        HttpProtocol::Http2,
        None,
    );
    let (client, server) = tokio::io::duplex(8192);
    let (executor, mut tasks) = H2StreamExecutor::new();
    let serving = tokio::spawn(async move {
        hyper::server::conn::http2::Builder::new(executor)
            .serve_connection(TokioIo::new(server), service)
            .await
    });
    let (mut sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        sender.send_request(stream_request(&url, HttpVersion::Http2)),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(
        error.is_canceled() || format!("{error:?}").contains("CANCEL"),
        "{error:?}"
    );
    drop(sender);
    connection.abort();
    let _ = connection.await;
    serving.abort();
    let _ = serving.await;
    tasks.shutdown_and_join().await.unwrap();
    drop((handoff, shutdown));
    runtime.shutdown_and_wait(None).await;
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(
        records.response,
        [] as [crate::forwarding_resources::SourceAttemptId; 0]
    );
    assert_ne!(
        records.request,
        [] as [crate::forwarding_resources::ObservationRecord; 0]
    );
    assert_eq!(records.request_complete.len(), 1);
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::DownstreamCancelled
        )]
    );
}

struct SyntheticRequestHook(Mutex<Option<crate::HttpUnitSyntheticResponse>>);

impl crate::StreamRequestHook for SyntheticRequestHook {
    fn process<'a>(
        &'a self,
        _: crate::StreamRequestMessageControl<'a>,
        _: crate::StreamRequestMessage<'a>,
    ) -> BoxFuture<'a, crate::StreamRequestDecision> {
        Box::pin(std::future::ready(
            crate::StreamRequestDecision::Synthesize(self.0.lock().unwrap().take().unwrap()),
        ))
    }
}

fn request_synthesis(request: &RuntimeRequest) -> crate::StreamRequestProcessing {
    request_synthesis_connection(request, crate::HttpUnitConnectionDisposition::KeepAlive)
}

fn request_synthesis_connection(
    request: &RuntimeRequest,
    connection: crate::HttpUnitConnectionDisposition,
) -> crate::StreamRequestProcessing {
    let response_bounds = BodyBounds::new(64, 64, 64, 0, 0, 1000).unwrap();
    let body = RuntimeBody::from_chunks(
        vec![b"screened".to_vec()],
        response_bounds,
        request.body.clock.clone(),
        crate::test_body_budget(4096).unwrap(),
        1000,
    )
    .unwrap();
    let response = RuntimeResponse::new(
        403,
        Vec::new(),
        body,
        request
            .local_response_policy(response_bounds, 8, 4096)
            .unwrap(),
    )
    .unwrap();
    let response = crate::HttpUnitSyntheticResponse::new(response, connection);
    let framing = crate::StreamRequestFraming::from_headers(
        crate::StreamFramingProfile::Grpc,
        request.facts().headers(),
    )
    .unwrap();
    let limits = crate::StreamRequestLimits::new(4, 1024, 1024).unwrap();
    let binding = crate::StreamRequestBinding::new(
        crate::StreamRequestBindingInput {
            on_capacity: crate::CapacityAction::Error,
            max_replacement_bytes: Some(1024),
            head_hold_budget: Duration::from_secs(1),
            decision_budget: Duration::from_secs(1),
            on_failure: crate::StreamRequestFailureAction::Error,
            on_empty: crate::StreamRequestEmptyAction::Publish,
        },
        limits,
    )
    .unwrap();
    crate::StreamRequestProcessing::new(
        framing,
        limits,
        binding,
        Arc::new(SyntheticRequestHook(Mutex::new(Some(response)))),
        crate::StreamRequestAdmission::new(1, 16 * 1024).unwrap(),
        crate::StreamRequestSequence::after_head(0).unwrap(),
        None,
    )
}

#[tokio::test]
async fn request_stream_synthesis_and_identity_cancel_select_one_delivered_local_response() {
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/request", listener.local_addr().unwrap());
        let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
        let retirement = ForwardingCancellation::new();
        let lifetime = HttpIdentityLifetime::from_retirement_for_test(Arc::new(retirement.clone()));
        let factory = observed_factory(
            UpgradePolicy::Deny,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                origin_protocol: Some(HttpProtocol::Http2),
                request_processing: Some(Arc::new(request_synthesis)),
                local_selected: cancel
                    .then(|| Arc::new(move || retirement.cancel()) as Arc<dyn Fn() + Send + Sync>),
                ..ForwardTestOptions::default()
            },
        );
        let request = stream_request(&url, HttpVersion::Http11);
        let mut prepared =
            match prepare_request_dispatch(request_dispatch(factory.as_ref(), None), request).await
            {
                Ok(prepared) => prepared,
                Err(response) => panic!(
                    "request synthesis fixture rejected: {}",
                    response.response.status()
                ),
            };
        // The real listener supplies this checked lifetime after identity admission.
        // Injection here allows deterministic retirement from the local-selection callback.
        prepared.identity_lifetime = lifetime;
        let handled = tokio::time::timeout(
            Duration::from_secs(2),
            execute_prepared_request(prepared, &mut None),
        )
        .await
        .unwrap();
        assert_eq!(
            handled.response.status().as_u16(),
            if cancel { 500 } else { 403 }
        );
        assert_eq!(
            records.lock().unwrap().delivery,
            [] as [crate::forwarding_resources::ForwardingDeliveryCompletion; 0]
        );
        publish_handled(handled).await;
        wait_delivery(&records).await;
        let records = records.lock().unwrap();
        assert!(
            !records.request.is_empty(),
            "the actual prepared request head is observed before its publication fence"
        );
        for (sequence, record) in records.request.iter().enumerate() {
            assert_eq!(record.sequence(), sequence as u64);
        }
        assert_eq!(records.request_complete.len(), 1);
        assert_eq!(
            records.request_complete[0].last_sequence(),
            Some((records.request.len() - 1) as u64)
        );
        assert_eq!(
            records.response,
            [] as [crate::forwarding_resources::SourceAttemptId; 0]
        );
        assert_eq!(
            records.delivery,
            [ForwardingDeliveryCompletion::local(
                ForwardingDeliveryOutcome::Delivered
            )]
        );
    }
}

#[tokio::test]
async fn upgrade_handshake_transport_failure_has_no_accepted_response_attempt() {
    for wire in [
        b"invalid response\r\n\r\n".as_slice(),
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: unexpected\r\n\r\n"
            .as_slice(),
    ] {
        let (url, upstream) = upstream(wire).await;
        let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
        let runtime = upgrade_runtime();
        let (context, handoff) = context(&runtime);
        let factory = observed_factory(
            UpgradePolicy::WebSocket,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                ..ForwardTestOptions::default()
            },
        );
        let handled = tokio::time::timeout(
            Duration::from_secs(2),
            dispatch(
                factory,
                request(&url, HttpVersion::Http11, true),
                Some(context),
                &mut None,
            ),
        )
        .await
        .unwrap();
        assert_eq!(handled.response.status(), StatusCode::BAD_GATEWAY);
        publish_handled(handled).await;
        runtime.shutdown_and_wait(None).await;
        drop(handoff);
        upstream.abort();
        let _ = upstream.await;
        wait_delivery(&records).await;
        let records = records.lock().unwrap();
        assert_ne!(
            records.request,
            [] as [crate::forwarding_resources::ObservationRecord; 0]
        );
        assert_eq!(records.request_complete.len(), 1);
        assert_eq!(
            records.response,
            [] as [crate::forwarding_resources::SourceAttemptId; 0]
        );
        assert_eq!(
            records.delivery,
            [ForwardingDeliveryCompletion::local(
                ForwardingDeliveryOutcome::Delivered
            )]
        );
    }
}

#[tokio::test]
async fn request_service_unscoped_h2_precheck_delivers_without_replacing_its_local_selection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/request", listener.local_addr().unwrap());
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let runtime = upgrade_runtime();
    let (service, handoff, shutdown) = service(
        observed_factory(
            UpgradePolicy::Deny,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                ..ForwardTestOptions::default()
            },
        ),
        Arc::clone(&runtime),
        HttpProtocol::Http2,
        None,
    );
    let close = Arc::clone(&service.close);
    let (client, server) = tokio::io::duplex(8192);
    let serving = tokio::spawn(async move {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server), service)
            .await
    });
    let (mut sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let response = sender
        .send_request(request(&url, HttpVersion::Http2, false))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    response.into_body().collect().await.unwrap();
    assert!(!close.is_internal_failure());
    drop(sender);
    connection.abort();
    let _ = connection.await;
    serving.abort();
    let _ = serving.await;
    drop((handoff, shutdown));
    runtime.shutdown_and_wait(None).await;
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(
        records.request,
        [] as [crate::forwarding_resources::ObservationRecord; 0]
    );
    assert_eq!(
        records.response,
        [] as [crate::forwarding_resources::SourceAttemptId; 0]
    );
    assert_eq!(records.local, [500]);
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::Delivered
        )]
    );
}

#[tokio::test]
async fn request_service_unscoped_h2_local_close_reaches_service_replacement() {
    let url = "http://example.test/empty";
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = upgrade_runtime();
    let (service, handoff, shutdown) = service(
        Arc::new(ClosingLocalFactory {
            calls: Arc::clone(&calls),
        }),
        Arc::clone(&runtime),
        HttpProtocol::Http2,
        None,
    );
    let close = Arc::clone(&service.close);
    let (client, server) = tokio::io::duplex(8192);
    let serving = tokio::spawn(async move {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(server), service)
            .await
    });
    let (mut sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let response = sender
        .send_request(request(url, HttpVersion::Http2, false))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    response.into_body().collect().await.unwrap();
    assert!(close.is_internal_failure());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    drop(sender);
    connection.abort();
    let _ = connection.await;
    serving.abort();
    let _ = serving.await;
    drop((handoff, shutdown));
    runtime.shutdown_and_wait(None).await;
}

fn stream_request(url: &str, version: HttpVersion) -> Request<TestBody> {
    Request::builder()
        .method("POST")
        .version(if version == HttpVersion::Http2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        })
        .uri(url)
        .header(
            "host",
            url.strip_prefix("http://")
                .unwrap()
                .split('/')
                .next()
                .unwrap(),
        )
        .header("content-type", "application/grpc")
        .header("grpc-encoding", "identity")
        .header("content-length", "6")
        .body(TestBody::from(bytes::Bytes::from_static(&[
            0, 0, 0, 0, 1, b'x',
        ])))
        .unwrap()
}

#[tokio::test]
async fn abandoned_listener_precheck_body_reports_one_local_cancellation_without_source() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/request", listener.local_addr().unwrap());
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let factory = observed_factory(
        UpgradePolicy::WebSocket,
        ForwardTestOptions {
            observation: Some(Arc::clone(&records)),
            ..ForwardTestOptions::default()
        },
    );
    let handled = dispatch(
        factory,
        request(&url, HttpVersion::Http11, true),
        None,
        &mut None,
    )
    .await;
    assert_eq!(handled.response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        records.lock().unwrap().delivery,
        [] as [crate::forwarding_resources::ForwardingDeliveryCompletion; 0]
    );
    drop(handled);
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(
        records.request,
        [] as [crate::forwarding_resources::ObservationRecord; 0]
    );
    assert_eq!(
        records.request_complete,
        [] as [crate::forwarding_resources::ForwardingSourceCompletion; 0]
    );
    assert_eq!(
        records.response,
        [] as [crate::forwarding_resources::SourceAttemptId; 0]
    );
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::DownstreamCancelled
        )]
    );
}

#[tokio::test]
async fn request_service_h1_ticket_resolution_failure_delivers_one_local_replacement() {
    let (url, upstream) = upstream(ORDINARY).await;
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let validation = IngressValidationControl::claimable_ticket_for_test(
        crate::http1::IngressRequestKind::Ordinary,
    );
    let invalidated = Arc::new(AtomicUsize::new(0));
    let runtime = upgrade_runtime();
    let (service, handoff, shutdown) = service(
        observed_factory(
            UpgradePolicy::Deny,
            ForwardTestOptions {
                observation: Some(Arc::clone(&records)),
                source_head: Some(Arc::new({
                    let validation = validation.clone();
                    let invalidated = Arc::clone(&invalidated);
                    move || {
                        // RequestService has claimed the ticket. A second claim
                        // invalidates its disposition before service resolution.
                        assert!(
                            validation
                                .claim(Some(crate::http1::IngressRequestKind::Ordinary))
                                .is_err()
                        );
                        invalidated.fetch_add(1, Ordering::SeqCst);
                    }
                })),
                ..ForwardTestOptions::default()
            },
        ),
        Arc::clone(&runtime),
        HttpProtocol::Http1,
        Some(validation),
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), roundtrip_service(service, &url))
            .await
            .unwrap(),
        500
    );
    assert_eq!(invalidated.load(Ordering::SeqCst), 1);
    drop((handoff, shutdown));
    runtime.shutdown_and_wait(None).await;
    upstream.abort();
    let _ = upstream.await;
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(records.response.len(), 1);
    assert_eq!(records.request_complete.len(), 1);
    assert_eq!(records.response_complete.len(), 1);
    assert_eq!(records.local, [500]);
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::Delivered
        )]
    );
}

#[tokio::test]
async fn unprocessed_forwarded_response_conversion_failure_preserves_accepted_attempt() {
    // Hyper accepts and preserves this origin framing. The downstream adapter's
    // canonical Content-Length check rejects its leading zero after head acceptance.
    let (url, upstream) = upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 04\r\n\r\ndata").await;
    let records = Arc::new(Mutex::new(ForwardTestRecords::default()));
    let factory = observed_factory(
        UpgradePolicy::Deny,
        ForwardTestOptions {
            observation: Some(Arc::clone(&records)),
            ..ForwardTestOptions::default()
        },
    );
    let handled = tokio::time::timeout(
        Duration::from_secs(2),
        dispatch(
            factory,
            request(&url, HttpVersion::Http11, false),
            None,
            &mut None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(handled.response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(records.lock().unwrap().response.len(), 1);
    assert_eq!(
        records.lock().unwrap().delivery,
        [] as [crate::forwarding_resources::ForwardingDeliveryCompletion; 0]
    );
    publish_handled(handled).await;
    upstream.abort();
    let _ = upstream.await;
    wait_delivery(&records).await;
    let records = records.lock().unwrap();
    assert_eq!(records.request_complete.len(), 1);
    assert_eq!(records.response_complete.len(), 1);
    assert_eq!(records.local, [500]);
    assert_eq!(
        records.delivery,
        [ForwardingDeliveryCompletion::local(
            ForwardingDeliveryOutcome::Delivered
        )]
    );
}

#[tokio::test]
async fn peer_eof_follows_the_forwarded_response_in_the_shared_handler() {
    use crate::Http1PeerEofPhase::{AwaitingResponse, ResponseBody};
    for phase in [Some(AwaitingResponse), Some(ResponseBody), None] {
        let runtime = upgrade_runtime();
        let (events, mut received) = mpsc::unbounded_channel();
        let factory = observed_factory(
            UpgradePolicy::Deny,
            ForwardTestOptions {
                peer_eof: Some(events),
                ..ForwardTestOptions::default()
            },
        );
        let handler = SharedConnectionHandler::new(
            disabled_http_bearer_admission(),
            factory,
            Arc::clone(&runtime),
            None,
            None,
            None,
            None,
        );
        let config = ListenerConfig::explicit_http(
            HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
            Http1ConnectPolicy::Deny,
            ListenerIdentityContract::disabled(),
            crate::ListenerLimits::new(1, 1, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = origin.local_addr().unwrap();
        let (mut client, socket) = socket_pair().await;
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let serving =
            tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(shutdown_rx)));
        // Only the serving task should retain the factory's event sender.
        drop(handler);
        tokio::time::timeout(Duration::from_secs(5), async {
            client
                .write_all(
                    format!("GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let (mut backend, _) = origin.accept().await.unwrap();
            read_http_head(&mut backend).await;
            if phase == Some(AwaitingResponse) {
                client.shutdown().await.unwrap();
                assert_eq!(received.recv().await, Some(AwaitingResponse));
            }
            backend
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
                .await
                .unwrap();
            assert!(
                read_http_head(&mut client)
                    .await
                    .starts_with(b"HTTP/1.1 200 ")
            );
            assert_eq!(client.read_u8().await.unwrap(), b'a');
            if phase == Some(ResponseBody) {
                client.shutdown().await.unwrap();
                assert_eq!(received.recv().await, Some(ResponseBody));
            }
            backend.write_all(b"b").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'b');
            if phase.is_none() {
                client.shutdown().await.unwrap();
            }
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            serving.await.unwrap().unwrap();
            assert_eq!(received.recv().await, None);
        })
        .await
        .expect("peer EOF observation or reply timed out");
        runtime.shutdown_and_wait(None).await;
    }
}

#[tokio::test]
async fn peer_eof_watch_ends_before_local_failure_and_synthetic_body_delivery() {
    use crate::HttpUnitConnectionDisposition::{Close, KeepAlive};
    enum Reply {
        Failure,
        Request(crate::HttpUnitConnectionDisposition),
        Response(crate::HttpUnitConnectionDisposition),
    }
    for reply in [
        Reply::Failure,
        Reply::Request(Close),
        Reply::Request(KeepAlive),
        Reply::Response(Close),
        Reply::Response(KeepAlive),
    ] {
        let (events, mut received) = mpsc::unbounded_channel();
        let mut options = ForwardTestOptions {
            peer_eof: Some(events),
            ..ForwardTestOptions::default()
        };
        let mut origin = None;
        let reserved;
        let (input, status, close) = match reply {
            Reply::Response(connection) => {
                let (url, task) = upstream(ORDINARY).await;
                origin = Some(task);
                options.response_processing = Some(Arc::new(move || {
                    finite(Arc::new(FiniteHook(FiniteAction::Synthesize(connection))))
                }));
                (
                    request(&url, HttpVersion::Http11, false),
                    403,
                    connection == Close,
                )
            }
            Reply::Request(connection) => {
                options.origin_protocol = Some(HttpProtocol::Http2);
                options.request_processing = Some(Arc::new(move |request| {
                    request_synthesis_connection(request, connection)
                }));
                reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let url = format!("http://{}/request", reserved.local_addr().unwrap());
                (
                    stream_request(&url, HttpVersion::Http11),
                    403,
                    connection == Close,
                )
            }
            Reply::Failure => {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let url = format!("http://{}/request", listener.local_addr().unwrap());
                drop(listener);
                (request(&url, HttpVersion::Http11, false), 502, true)
            }
        };
        let factory = observed_factory(UpgradePolicy::Deny, options);
        let mut ticket = Some(IngressValidationControl::ticket_for_test(
            crate::http1::IngressRequestKind::Ordinary,
        ));
        let handled = dispatch(factory, input, None, &mut ticket).await;
        assert_eq!(handled.response.status().as_u16(), status);
        assert_eq!(handled.close_connection, close);
        assert!(!hyper::body::Body::is_end_stream(handled.response.body()));
        // A pending local body must have released the ticket's watch already.
        let replacement = ticket.as_ref().unwrap().watch_forwarding(None);
        assert!(replacement.is_some());
        assert!(received.try_recv().is_err());
        drop(handled);
        if let Some(task) = origin {
            task.abort();
            let _ = task.await;
        }
    }
}
