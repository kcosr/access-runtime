use super::*;

fn result_error<T, E: Copy>(result: &Result<T, E>) -> E {
    match result {
        Ok(_) => panic!("operation unexpectedly succeeded"),
        Err(error) => *error,
    }
}

#[test]
fn normalized_paths_enforce_the_exact_lexical_contract() {
    let valid = NormalizedUnixSocketPath::new("/run/access-flow/traffic.sock").unwrap();
    assert_eq!(valid.as_str(), "/run/access-flow/traffic.sock");
    assert_eq!(valid.len(), 29);
    assert!(!valid.is_empty());

    for (path, expected) in [
        ("relative.sock", UnixSocketPathError::NotAbsolute),
        ("/", UnixSocketPathError::Root),
        ("/run/socket/", UnixSocketPathError::TrailingSeparator),
        ("/run//socket", UnixSocketPathError::EmptyComponent),
        (
            "/run/./socket",
            UnixSocketPathError::CurrentDirectoryComponent,
        ),
        (
            "/run/../socket",
            UnixSocketPathError::ParentDirectoryComponent,
        ),
        ("/run/\0socket", UnixSocketPathError::ContainsNul),
    ] {
        assert_eq!(result_error(&NormalizedUnixSocketPath::new(path)), expected);
    }

    let exact = format!("/{}", "a".repeat(MAX_NORMALIZED_UNIX_SOCKET_PATH_BYTES - 1));
    assert_eq!(
        NormalizedUnixSocketPath::new(&exact).unwrap().len(),
        MAX_NORMALIZED_UNIX_SOCKET_PATH_BYTES
    );
    let oversized = format!("/{exact}");
    assert_eq!(
        result_error(&NormalizedUnixSocketPath::new(&oversized)),
        UnixSocketPathError::TooLong
    );
}

#[test]
fn normalized_path_limits_count_utf8_bytes() {
    let component = "\u{00e9}".repeat(2047);
    let exact = format!("/{component}x");
    assert_eq!(exact.len(), MAX_NORMALIZED_UNIX_SOCKET_PATH_BYTES);
    assert!(NormalizedUnixSocketPath::new(&exact).is_ok());

    let oversized = format!("{exact}x");
    assert_eq!(
        result_error(&NormalizedUnixSocketPath::new(&oversized)),
        UnixSocketPathError::TooLong
    );
}

#[test]
fn socket_modes_require_canonical_four_digit_octal() {
    assert_eq!(UnixSocketMode::parse("0600").unwrap().get(), 0o600);
    assert_eq!(UnixSocketMode::parse("0620").unwrap().get(), 0o620);
    assert_eq!(UnixSocketMode::parse("0000").unwrap().get(), 0);
    assert_eq!(UnixSocketMode::parse("0777").unwrap().get(), 0o777);

    for invalid in ["600", "00600", "0800", "0x600", " 600", "0600\n"] {
        assert_eq!(UnixSocketMode::parse(invalid), Err(UnixSocketModeError));
    }
}

#[test]
fn linux_execution_capacity_is_host_independent_and_exact() {
    let exact = UnixAccessFlowEndpoint::new(
        NormalizedUnixSocketPath::new(&format!(
            "/{}",
            "a".repeat(LINUX_UNIX_SOCKET_PATH_BYTES - 1)
        ))
        .unwrap(),
    );
    assert_eq!(exact.path().len(), LINUX_UNIX_SOCKET_PATH_BYTES);
    assert_eq!(exact.validate_for(UnixExecutionTarget::Linux), Ok(()));

    let oversized = UnixAccessFlowEndpoint::new(
        NormalizedUnixSocketPath::new(&format!("/{exact}x", exact = "a".repeat(106))).unwrap(),
    );
    assert_eq!(oversized.path().len(), LINUX_UNIX_SOCKET_PATH_BYTES + 1);
    assert_eq!(
        oversized.validate_for(UnixExecutionTarget::Linux),
        Err(UnixEndpointExecutionError::PathTooLong)
    );
}

#[test]
fn current_platform_capability_matches_compilation_target() {
    let expected = if cfg!(unix) {
        UnixAccessFlowCapability::Supported
    } else {
        UnixAccessFlowCapability::Unsupported
    };
    assert_eq!(unix_access_flow_capability(), expected);
}

#[cfg(not(unix))]
#[test]
fn non_unix_activation_paths_are_deterministically_unsupported() {
    let endpoint = UnixAccessFlowEndpoint::new(
        NormalizedUnixSocketPath::new("/run/access-flow/traffic.sock").unwrap(),
    );
    assert_eq!(
        endpoint.validate_for(UnixExecutionTarget::Current),
        Err(UnixEndpointExecutionError::UnsupportedPlatform)
    );
    assert_eq!(
        UnixAccessFlowConnector::new().resource_projection(&endpoint),
        Err(AccessFlowChannelFailure::UnsupportedPlatform)
    );
    assert_eq!(
        result_error(&UnixAccessFlowListenerAdapter::unsupported_activation()),
        UnixListenerAcceptError::UnsupportedPlatform
    );
    assert_eq!(
        unix_peer_uid_capability(),
        UnixPeerUidCapability::Unsupported
    );
}

#[cfg(unix)]
mod unix {
    use super::*;
    use access_async_contracts::BoxAccessFuture;
    use access_flow::{
        AccessFlowAcceptor, AccessFlowAdmission, AccessFlowAdmissionInput,
        AccessFlowAdmissionOutcome, AccessFlowAllowedPresentations, AccessFlowDestination,
        AccessFlowIngressOrigin, AccessFlowPreface, EstablishedAccessFlowChannel,
        write_access_flow_preface,
    };
    use access_identity::{IdentityPresentation, SensitiveBearer};
    use std::convert::Infallible;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::num::NonZeroU16;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);
    const CONFORMANCE_BEARER: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "access-flow-unix-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn socket(&self) -> PathBuf {
            self.0.join("flow.sock")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone, Default)]
    struct TestCancellation {
        cancelled: Arc<AtomicBool>,
        notify: Arc<tokio::sync::Notify>,
    }

    impl TestCancellation {
        fn cancel(&self) {
            self.cancelled.store(true, Ordering::Release);
            self.notify.notify_waiters();
        }
    }

    impl AccessCancellation for TestCancellation {
        fn is_cancelled(&self) -> bool {
            self.cancelled.load(Ordering::Acquire)
        }

        fn cancelled(&self) -> BoxAccessFuture<'_, ()> {
            Box::pin(async move {
                loop {
                    let notified = self.notify.notified();
                    if self.is_cancelled() {
                        return;
                    }
                    notified.await;
                }
            })
        }
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }

    fn endpoint(path: &Path) -> UnixAccessFlowEndpoint {
        UnixAccessFlowEndpoint::new(NormalizedUnixSocketPath::new(path.to_str().unwrap()).unwrap())
    }

    struct CapturePeerUid;

    impl AccessFlowAdmission<UnixChannelPeer> for CapturePeerUid {
        type Facts = Option<u32>;
        type Error = io::Error;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, UnixChannelPeer>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(async move {
                Ok(AccessFlowAdmissionOutcome::new(
                    input.channel_facts.uid(),
                    input.execution_context.cloned(),
                ))
            })
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PresentationFacts {
        BearerExactMatch,
    }

    struct CapturePresentation;

    impl<C> AccessFlowAdmission<C> for CapturePresentation {
        type Facts = PresentationFacts;
        type Error = Infallible;

        fn admit<'a>(
            &'a self,
            input: AccessFlowAdmissionInput<'a, C>,
        ) -> BoxAccessFuture<'a, Result<AccessFlowAdmissionOutcome<Self::Facts>, Self::Error>>
        {
            Box::pin(async move {
                let IdentityPresentation::Bearer(bearer) = input.presentation else {
                    panic!("required bearer presentation was not supplied");
                };
                assert!(
                    bearer.expose(|bytes| bytes == CONFORMANCE_BEARER),
                    "admission received different bearer bytes"
                );
                Ok(AccessFlowAdmissionOutcome::new(
                    PresentationFacts::BearerExactMatch,
                    input.execution_context.cloned(),
                ))
            })
        }
    }

    #[tokio::test]
    async fn prebound_listener_creates_peer_facts_and_passes_only_established_channel() {
        let directory = TestDirectory::new();
        let path = directory.socket();
        let listener = UnixListener::bind(&path).unwrap();
        let adapter =
            UnixAccessFlowListenerAdapter::from_prebound(listener, Duration::from_secs(1)).unwrap();
        let cancellation = TestCancellation::default();

        let mut client = UnixStream::connect(&path).await.unwrap();
        AccessFlowPreface::new(
            AccessFlowDestination::new("127.0.0.1".parse().unwrap(), 80).unwrap(),
            IdentityPresentation::Disabled,
            None,
        )
        .write_to(&mut client)
        .await
        .unwrap();

        let accepted_channel = adapter.accept(&cancellation).await.unwrap();
        let admission_deadline = accepted_channel.admission_deadline();
        assert!(admission_deadline > Instant::now());
        let (channel, exact_deadline) = accepted_channel.into_access_flow();
        assert_eq!(exact_deadline, admission_deadline);
        let accepted = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(true, false, false).unwrap(),
            access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(80).unwrap()]).unwrap(),
        )
        .accept(channel, admission_deadline, &cancellation, &CapturePeerUid)
        .await
        .unwrap();

        assert_eq!(
            accepted.channel_peer().uid_capability(),
            UnixPeerUidCapability::Available
        );
        assert_eq!(
            *accepted.admission(),
            Some(rustix::process::geteuid().as_raw())
        );
        assert_eq!(
            accepted.ingress_origin(),
            AccessFlowIngressOrigin::LocalWorkstation
        );
    }

    #[tokio::test]
    async fn duplex_and_real_unix_adapter_accept_identical_flow_and_application_bytes() {
        let destination = AccessFlowDestination::new(Ipv4Addr::new(192, 0, 2, 10), 443).unwrap();
        let application = b"non-http application bytes";
        let acceptor = AccessFlowAcceptor::new(
            AccessFlowAllowedPresentations::new(false, false, true).unwrap(),
            access_flow::AccessFlowPortPolicy::only([NonZeroU16::new(443).unwrap()]).unwrap(),
        );
        let cancellation = TestCancellation::default();

        let (mut memory_client, memory_server) = tokio::io::duplex(256);
        write_access_flow_preface(
            &mut memory_client,
            destination,
            &IdentityPresentation::Bearer(SensitiveBearer::new(CONFORMANCE_BEARER).unwrap()),
            None,
        )
        .await
        .unwrap();
        memory_client.write_all(application).await.unwrap();
        memory_client.shutdown().await.unwrap();
        let memory_channel = EstablishedAccessFlowChannel::new(
            memory_server,
            (),
            AccessFlowIngressOrigin::LocalWorkstation,
        );
        let memory_accepted = acceptor
            .accept(
                memory_channel,
                deadline(),
                &cancellation,
                &CapturePresentation,
            )
            .await
            .unwrap();
        let memory_destination = memory_accepted.destination();
        let memory_facts = *memory_accepted.admission();
        assert_eq!(memory_facts, PresentationFacts::BearerExactMatch);
        assert_eq!(
            memory_accepted.ingress_origin(),
            AccessFlowIngressOrigin::LocalWorkstation
        );
        let mut memory_application = Vec::new();
        memory_accepted
            .into_parts()
            .io
            .read_to_end(&mut memory_application)
            .await
            .unwrap();

        let directory = TestDirectory::new();
        let path = directory.socket();
        let listener = UnixListener::bind(&path).unwrap();
        let adapter =
            UnixAccessFlowListenerAdapter::from_prebound(listener, Duration::from_secs(1)).unwrap();
        let endpoint = endpoint(&path);
        let connector = UnixAccessFlowConnector::new();
        let connect = connector.connect(
            &endpoint,
            AccessFlowConnectContext::new(deadline(), &cancellation),
        );
        let (connected, accepted_channel) = tokio::join!(connect, adapter.accept(&cancellation));
        let mut unix_client = connected.unwrap();
        write_access_flow_preface(
            &mut unix_client,
            destination,
            &IdentityPresentation::Bearer(SensitiveBearer::new(CONFORMANCE_BEARER).unwrap()),
            None,
        )
        .await
        .unwrap();
        unix_client.write_all(application).await.unwrap();
        unix_client.shutdown().await.unwrap();
        let accepted_channel = accepted_channel.unwrap();
        let (unix_channel, unix_deadline) = accepted_channel.into_access_flow();
        let unix_accepted = acceptor
            .accept(
                unix_channel,
                unix_deadline,
                &cancellation,
                &CapturePresentation,
            )
            .await
            .unwrap();
        let unix_destination = unix_accepted.destination();
        let unix_facts = unix_accepted.admission();
        assert_eq!(*unix_facts, memory_facts);
        assert_eq!(
            unix_accepted.ingress_origin(),
            AccessFlowIngressOrigin::LocalWorkstation
        );
        let mut unix_application = Vec::new();
        unix_accepted
            .into_parts()
            .io
            .read_to_end(&mut unix_application)
            .await
            .unwrap();

        assert_eq!(unix_destination, memory_destination);
        assert_eq!(unix_application, memory_application);
        assert_eq!(unix_application, application);
    }

    #[tokio::test]
    async fn listener_wait_is_cancelled_without_consuming_admission_timeout() {
        let directory = TestDirectory::new();
        let listener = UnixListener::bind(directory.socket()).unwrap();
        let adapter =
            UnixAccessFlowListenerAdapter::from_prebound(listener, Duration::from_secs(1)).unwrap();
        let cancellation = TestCancellation::default();

        let trigger = cancellation.clone();
        let cancelling = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            trigger.cancel();
        });
        assert_eq!(
            result_error(&adapter.accept(&cancellation).await),
            UnixListenerAcceptError::Cancelled
        );
        cancelling.await.unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn listener_accept_classifies_linux_transients_and_bounds_descriptor_backoff() {
        for errno in [
            rustix::io::Errno::INTR,
            rustix::io::Errno::CONNABORTED,
            rustix::io::Errno::PROTO,
            rustix::io::Errno::NETDOWN,
            rustix::io::Errno::NOPROTOOPT,
            rustix::io::Errno::HOSTDOWN,
            rustix::io::Errno::NONET,
            rustix::io::Errno::HOSTUNREACH,
            rustix::io::Errno::OPNOTSUPP,
            rustix::io::Errno::NETUNREACH,
        ] {
            assert_eq!(
                accept_error_disposition(
                    &io::Error::from_raw_os_error(errno.raw_os_error()),
                    &mut AcceptResourceBackoff::new(),
                ),
                UnixAcceptErrorDisposition::Retry
            );
        }

        let mut resource_backoff = AcceptResourceBackoff::new();
        for expected in [10, 20, 40, 80, 160] {
            assert_eq!(
                accept_error_disposition(
                    &io::Error::from_raw_os_error(rustix::io::Errno::MFILE.raw_os_error()),
                    &mut resource_backoff,
                ),
                UnixAcceptErrorDisposition::RetryAfter(Duration::from_millis(expected))
            );
        }
        assert_eq!(
            accept_error_disposition(
                &io::Error::from_raw_os_error(rustix::io::Errno::NFILE.raw_os_error()),
                &mut resource_backoff,
            ),
            UnixAcceptErrorDisposition::Fatal(UnixListenerAcceptError::ResourceExhausted)
        );
        assert_eq!(
            accept_error_disposition(
                &io::Error::from_raw_os_error(rustix::io::Errno::INVAL.raw_os_error()),
                &mut AcceptResourceBackoff::new(),
            ),
            UnixAcceptErrorDisposition::Fatal(UnixListenerAcceptError::Unavailable)
        );
    }

    #[tokio::test(start_paused = true)]
    #[cfg(target_os = "linux")]
    async fn listener_accept_retries_transients_and_reports_persistent_resource_exhaustion() {
        let cancellation = TestCancellation::default();
        let mut transient_calls = 0_u8;
        let accepted = run_accept_until(&cancellation, || {
            transient_calls += 1;
            std::future::ready(if transient_calls == 1 {
                Err(io::Error::from_raw_os_error(
                    rustix::io::Errno::CONNABORTED.raw_os_error(),
                ))
            } else {
                Ok(7_u8)
            })
        })
        .await
        .unwrap();
        assert_eq!(accepted, 7);
        assert_eq!(transient_calls, 2);

        let error = run_accept_until::<(), _, _>(&cancellation, || {
            std::future::ready(Err(io::Error::from_raw_os_error(
                rustix::io::Errno::MFILE.raw_os_error(),
            )))
        })
        .await
        .unwrap_err();
        assert_eq!(error, UnixListenerAcceptError::ResourceExhausted);
    }

    #[tokio::test(start_paused = true)]
    #[cfg(target_os = "linux")]
    async fn listener_descriptor_backoff_is_cancellation_aware() {
        let cancellation = TestCancellation::default();
        let trigger = cancellation.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            trigger.cancel();
        });
        let error = run_accept_until::<(), _, _>(&cancellation, || {
            std::future::ready(Err(io::Error::from_raw_os_error(
                rustix::io::Errno::MFILE.raw_os_error(),
            )))
        })
        .await
        .unwrap_err();
        assert_eq!(error, UnixListenerAcceptError::Cancelled);
    }

    #[tokio::test]
    async fn listener_adapter_rejects_zero_admission_timeout() {
        let directory = TestDirectory::new();
        let listener = UnixListener::bind(directory.socket()).unwrap();
        assert_eq!(
            result_error(&UnixAccessFlowListenerAdapter::from_prebound(
                listener,
                Duration::ZERO,
            )),
            UnixListenerAdapterConfigError
        );
    }

    #[tokio::test]
    async fn pathname_loss_fails_closed_and_replacement_is_used_by_later_connects() {
        let directory = TestDirectory::new();
        let path = directory.socket();
        let first_listener = UnixListener::bind(&path).unwrap();
        let endpoint = endpoint(&path);
        let connector = UnixAccessFlowConnector::new();
        let cancellation = TestCancellation::default();

        let first_connect = connector.connect(
            &endpoint,
            AccessFlowConnectContext::new(deadline(), &cancellation),
        );
        let (first, accepted) = tokio::join!(first_connect, first_listener.accept());
        assert!(first.is_ok());
        assert!(accepted.is_ok());

        drop(first_listener);
        fs::remove_file(&path).unwrap();
        assert_eq!(
            result_error(
                &connector
                    .connect(
                        &endpoint,
                        AccessFlowConnectContext::new(deadline(), &cancellation),
                    )
                    .await
            ),
            AccessFlowChannelFailure::Unavailable
        );

        let replacement = UnixListener::bind(&path).unwrap();
        let replacement_connect = connector.connect(
            &endpoint,
            AccessFlowConnectContext::new(deadline(), &cancellation),
        );
        let (connected, accepted) = tokio::join!(replacement_connect, replacement.accept());
        assert!(connected.is_ok());
        assert!(accepted.is_ok());
    }

    #[test]
    fn connector_projection_is_exact_and_has_no_capacity_pool() {
        let endpoint = endpoint(Path::new("/run/access-flow/transparent-http.sock"));
        let projection = UnixAccessFlowConnector::new()
            .resource_projection(&endpoint)
            .unwrap();
        assert_eq!(projection.connecting_descriptors, 1);
        assert_eq!(projection.active_descriptors, 1);
        assert_eq!(projection.connecting_bytes, UNIX_CONNECT_SETUP_BYTES);
        assert_eq!(projection.active_bytes, 0);
    }

    #[tokio::test]
    async fn connector_pre_cancel_does_not_attempt_path_connection() {
        let directory = TestDirectory::new();
        let missing = endpoint(&directory.socket());
        let cancellation = TestCancellation::default();
        cancellation.cancel();

        assert_eq!(
            result_error(
                &UnixAccessFlowConnector::new()
                    .connect(
                        &missing,
                        AccessFlowConnectContext::new(deadline(), &cancellation),
                    )
                    .await
            ),
            AccessFlowChannelFailure::Cancelled
        );
    }

    #[tokio::test]
    async fn connector_expired_deadline_does_not_attempt_path_connection() {
        let directory = TestDirectory::new();
        let missing = endpoint(&directory.socket());
        let cancellation = TestCancellation::default();

        assert_eq!(
            result_error(
                &UnixAccessFlowConnector::new()
                    .connect(
                        &missing,
                        AccessFlowConnectContext::new(Instant::now(), &cancellation),
                    )
                    .await
            ),
            AccessFlowChannelFailure::DeadlineExceeded
        );
    }

    #[tokio::test]
    async fn stream_delegates_half_close() {
        let directory = TestDirectory::new();
        let path = directory.socket();
        let listener = UnixListener::bind(&path).unwrap();
        let cancellation = TestCancellation::default();
        let endpoint = endpoint(&path);
        let connector = UnixAccessFlowConnector::new();

        let connecting = connector.connect(
            &endpoint,
            AccessFlowConnectContext::new(deadline(), &cancellation),
        );
        let (stream, accepted) = tokio::join!(connecting, listener.accept());
        let mut stream = stream.unwrap();
        let (mut peer, _) = accepted.unwrap();

        stream.write_all(b"done").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut bytes)
            .await
            .unwrap();
        assert_eq!(bytes, b"done");
    }
}
