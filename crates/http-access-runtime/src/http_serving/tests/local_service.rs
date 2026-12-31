use super::*;
use crate::{OriginBodyError, OriginService, OriginServiceRequest, OriginServiceResponse};

struct LocalFactory {
    ordinary: OriginIntegrationFactory,
    permits: Arc<tokio::sync::Semaphore>,
}

impl StandaloneRequestFactory for LocalFactory {
    fn origin_service(&self) -> Option<&dyn OriginService> {
        Some(self)
    }

    fn prepare(
        &self,
        ingress: StandaloneIngress,
    ) -> BoxFuture<'_, Result<PreparedStandaloneRequest, RuntimeError>> {
        self.ordinary.prepare(ingress)
    }
}

impl OriginService for LocalFactory {
    fn claims(&self, url: &http_access_types::CanonicalUrl) -> bool {
        url.path().starts_with("/local/")
    }

    fn handle<'a>(
        &'a self,
        mut request: OriginServiceRequest<'a>,
    ) -> BoxFuture<'a, OriginServiceResponse> {
        Box::pin(async move {
            assert!(request.peer.ip().is_loopback());
            match request.url.path() {
                "/local/read" => {
                    assert!(request.end_stream);
                    OriginServiceResponse::new(200, b"ok".to_vec())
                        .with_header("x-local", "yes")
                        .with_owner(self.permits.clone().try_acquire_owned().unwrap())
                }
                "/local/large" => OriginServiceResponse::new(200, vec![b'x'; 4 * 1024 * 1024])
                    .with_owner(self.permits.clone().try_acquire_owned().unwrap()),
                "/local/write" => {
                    assert_eq!(request.method, "POST");
                    if request.authorization != Some(b"Basic dTpw") {
                        return OriginServiceResponse::new(401, Vec::new());
                    }
                    assert_eq!(request.content_type, Some(b"application/json".as_slice()));
                    assert_eq!(request.origin, Some(b"https://a.example".as_slice()));
                    assert_eq!(request.content_length, None);
                    assert_eq!(request.chunked, request.version == HttpVersion::Http11);
                    assert!(!request.end_stream);
                    let status = match request.read_body(8, Duration::from_millis(200)).await {
                        Ok(bytes) => {
                            assert_eq!(bytes.as_slice(), b"{}");
                            assert_eq!(
                                request.read_body(8, Duration::from_secs(1)).await,
                                Err(OriginBodyError::Invalid)
                            );
                            204
                        }
                        Err(OriginBodyError::TooLarge) => 413,
                        Err(OriginBodyError::Timeout) => 408,
                        Err(OriginBodyError::Invalid) => 400,
                    };
                    OriginServiceResponse::new(status, Vec::new())
                }
                _ => OriginServiceResponse::new(404, Vec::new()),
            }
        })
    }
}

struct Fixture {
    factory: Arc<LocalFactory>,
    shutdown: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), ConnectionHandlerError>>,
    upgrades: Arc<UpgradeRuntime>,
}

impl Fixture {
    fn resources() -> (Arc<LocalFactory>, Arc<UpgradeRuntime>) {
        let factory = Arc::new(LocalFactory {
            ordinary: OriginIntegrationFactory {
                observations: Arc::new(std::sync::Mutex::new(Vec::new())),
                prepared: None,
            },
            permits: Arc::new(tokio::sync::Semaphore::new(1)),
        });
        let upgrades =
            UpgradeRuntime::activate(UpgradeRuntimeLimits::new(1, 64, 8, Duration::from_secs(1)))
                .unwrap();
        (factory, upgrades)
    }

    async fn start(protocol: HttpProtocol) -> (Self, TlsStream<TcpStream>) {
        let (factory, upgrades) = Self::resources();
        let protocols = HttpProtocolSet::new(vec![protocol]).unwrap();
        let handler = SharedConnectionHandler::new(
            Arc::new(OriginHttpIdentityAdmission {
                first: authenticated_test_identity_for("origin-first", ORIGIN_IDENTITY_BEARER_A)
                    .await,
                second: authenticated_test_identity_for("origin-second", ORIGIN_IDENTITY_BEARER_B)
                    .await,
            }),
            factory.clone(),
            upgrades.clone(),
            Some(origin_static_tls(
                &TlsTestDirectory::new(),
                protocols.clone(),
            )),
            None,
            None,
            None,
        );
        let config = ListenerConfig::origin_https(
            protocols,
            ListenerIdentityContract::required_authorization_bearer(),
            None,
            Duration::from_secs(2),
            crate::ListenerLimits::new(1, 4, Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        let (client, socket) = socket_pair().await;
        let (shutdown, rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(handler.serve(config, socket, ConnectionShutdown::test(rx)));
        let tls = origin_tls_connector(if protocol == HttpProtocol::Http1 {
            b"http/1.1"
        } else {
            b"h2"
        })
        .connect(
            ServerName::try_from("ec-fixture.example.test").unwrap(),
            client,
        )
        .await
        .unwrap();
        (
            Self {
                factory,
                shutdown,
                task,
                upgrades,
            },
            tls,
        )
    }

    async fn finish(self) {
        self.shutdown.send_replace(true);
        tokio::time::timeout(Duration::from_secs(3), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        self.upgrades.shutdown_and_wait(None).await;
    }
}

const POST: &str = "POST /local/write HTTP/1.1\r\nHost: a.example\r\nAuthorization: Basic dTpw\r\nOrigin: https://a.example\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";

#[tokio::test]
async fn claimed_h1_is_reusable_and_precedes_identity_only_after_canonical_check() {
    let (fixture, mut client) = Fixture::start(HttpProtocol::Http1).await;
    for path in ["/%6cocal/read", "/x/../local/read"] {
        client
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: a.example\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let head = read_http_head(&mut client).await;
        assert!(head.starts_with(b"HTTP/1.1 200 "));
        assert!(String::from_utf8(head).unwrap().contains("x-local: yes"));
        let mut bytes = [0; 2];
        client.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ok");
        assert_eq!(fixture.factory.permits.available_permits(), 1);
    }
    client
        .write_all(format!("{POST}1\r\n{{\r\n1\r\n}}\r\n0\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(
        read_http_head(&mut client)
            .await
            .starts_with(b"HTTP/1.1 204 ")
    );
    client
        .write_all(b"GET /local/../ordinary HTTP/1.1\r\nHost: b.example\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_head(&mut client)
            .await
            .starts_with(b"HTTP/1.1 401 ")
    );
    assert!(
        fixture
            .factory
            .ordinary
            .observations
            .lock()
            .unwrap()
            .is_empty()
    );
    drop(client);
    fixture.finish().await;
}

#[tokio::test]
async fn local_h1_rejects_ambiguous_headers_upgrade_oversize_trailers_and_stalled_bodies() {
    for (request, expected) in [
        ("GET /local/read HTTP/1.1\r\nHost: a.example\r\nAuthorization: a\r\nAuthorization: b\r\n\r\n".to_owned(),400),
        ("GET /local/read HTTP/1.1\r\nHost: a.example\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n".to_owned(),400),
        ("POST /local/write HTTP/1.1\r\nHost: a.example\r\nContent-Length: 10\r\n\r\n".to_owned(),401),
        (format!("{POST}9\r\n123456789\r\n"),413),
        (format!("{POST}2\r\n{{}}\r\n0\r\nx-test: rejected\r\n\r\n"),400),
        (POST.to_owned(),408),
    ] {
        let (fixture,mut client) = Fixture::start(HttpProtocol::Http1).await;
        client.write_all(request.as_bytes()).await.unwrap();
        let head = String::from_utf8(read_http_head(&mut client).await).unwrap();
        assert!(head.starts_with(&format!("HTTP/1.1 {expected} ")), "expected {expected}, got {head}");
        assert!(head.contains("connection: close"));
        assert!(fixture.factory.ordinary.observations.lock().unwrap().is_empty());
        drop(client);
        fixture.finish().await;
    }
}

#[tokio::test]
async fn local_h2_read_and_unframed_post_are_isolated_from_ordinary_traffic_and_backpressure() {
    let (fixture, tls) = Fixture::start(HttpProtocol::Http2).await;
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder.initial_stream_window_size(1024);
    let (mut sender, connection) = builder.handshake(TokioIo::new(tls)).await.unwrap();
    let task = tokio::spawn(connection);

    let get = |path: &str| {
        Request::builder()
            .uri(format!("https://a.example{path}"))
            .body(TestBody::empty())
            .unwrap()
    };
    let read = sender.send_request(get("/local/read")).await.unwrap();
    assert_eq!(read.into_body().collect().await.unwrap().to_bytes(), "ok");
    let stalled = sender.send_request(get("/local/large")).await.unwrap();
    assert_eq!(fixture.factory.permits.available_permits(), 0);

    let (mut tx, body) = TestBody::channel();
    let write = sender.send_request(
        Request::builder()
            .method("POST")
            .uri("https://a.example/local/write")
            .header(AUTHORIZATION, "Basic dTpw")
            .header("origin", "https://a.example")
            .header("content-type", "application/json")
            .body(body)
            .unwrap(),
    );
    tx.send_data(bytes::Bytes::from_static(b"{}"))
        .await
        .unwrap();
    drop(tx);
    assert_eq!(write.await.unwrap().status(), StatusCode::NO_CONTENT);
    assert_eq!(
        sender
            .send_request(get("/ordinary"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let mut ordinary = get("/ordinary");
    ordinary.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!(
            "Bearer {}",
            std::str::from_utf8(ORIGIN_IDENTITY_BEARER_A).unwrap()
        ))
        .unwrap(),
    );
    let response = sender.send_request(ordinary).await.unwrap();
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "stream-body"
    );
    assert_eq!(
        fixture.factory.ordinary.observations.lock().unwrap().len(),
        1
    );
    assert_eq!(fixture.factory.permits.available_permits(), 0);
    drop(
        tokio::time::timeout(Duration::from_secs(4), fixture.factory.permits.acquire())
            .await
            .unwrap()
            .unwrap(),
    );
    assert!(stalled.into_body().collect().await.is_err());
    let read = sender.send_request(get("/local/read")).await.unwrap();
    assert_eq!(read.into_body().collect().await.unwrap().to_bytes(), "ok");
    drop(sender);
    task.abort();
    fixture.finish().await;
}

#[tokio::test(start_paused = true)]
async fn local_h1_stalled_socket_expires_and_releases_owner() {
    let (factory, upgrades) = Fixture::resources();
    let config = ListenerConfig::origin_http(
        HttpProtocolSet::new(vec![HttpProtocol::Http1]).unwrap(),
        ListenerIdentityContract::disabled(),
        None,
        crate::ListenerLimits::new(1, 1, Duration::from_secs(30)).unwrap(),
    )
    .unwrap();
    let (_shutdown, rx) = tokio::sync::watch::channel(false);
    let (mut client, io) = tokio::io::duplex(512);
    let connection = tokio::spawn(serve_http_io(HttpConnectionInput {
        io: Box::new(io),
        protocol: HttpProtocol::Http1,
        authority: Arc::new(ConnectionAuthority::OriginHttp),
        listener_transport: config.transport(),
        config,
        services: SharedHttpServices {
            http_bearer_admission: disabled_http_bearer_admission(),
            factory: factory.clone(),
            upgrade_runtime: upgrades.clone(),
            connect_mitm_tls: None,
        },
        projection: local_projection(),
        identity: BoundIdentity::disabled(),
        execution_context: None,
        shutdown: ConnectionShutdown::test(rx),
        session_cancellation: None,
    }));
    client
        .write_all(b"GET /local/large HTTP/1.1\r\nHost: a.example\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_head(&mut client)
            .await
            .starts_with(b"HTTP/1.1 200 ")
    );
    assert_eq!(factory.permits.available_permits(), 0);
    tokio::time::advance(Duration::from_millis(1999)).await;
    assert!(!connection.is_finished());
    assert_eq!(factory.permits.available_permits(), 0);
    tokio::time::advance(Duration::from_millis(2)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(10), connection)
            .await
            .unwrap()
            .unwrap(),
        ConnectionEnd::Cancelled
    );
    assert_eq!(factory.permits.available_permits(), 1);
    upgrades.shutdown_and_wait(None).await;
}
