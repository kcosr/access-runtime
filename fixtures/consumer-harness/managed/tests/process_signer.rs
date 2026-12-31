//! Separate-process proof for the transport-neutral managed signer API.

use std::env;
use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_access_mitm::{
    CaIdentity, CaSigner, CaSignerFuture, CaSignerHandle, ISSUANCE_BINDING_BYTES,
    IssuedLeafCertificate, LeafSigningRequest, MAX_CA_CHAIN_CERTIFICATES, MAX_CA_CHAIN_DER_BYTES,
    MAX_CERTIFICATE_DER_BYTES, MAX_LEAF_SPKI_DER_BYTES, MitmError, MitmIdentityManager, MitmLimits,
    MitmWallClock,
};
use http_access_types::CanonicalHost;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::EncodePrivateKey;
use x509_cert::SubjectPublicKeyInfo;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{self, Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier};
use x509_cert::der::{DateTime, Decode, Encode};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName, SubjectKeyIdentifier,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use x509_cert::time::{Time, Validity};

const CHILD_ADDRESS_ENV: &str = "HTTP_ACCESS_MITM_TEST_CHILD_ADDRESS";
const CHILD_TOKEN_ENV: &str = "HTTP_ACCESS_MITM_TEST_CHILD_TOKEN";
const CHILD_TOKEN: &[u8] = b"managed-signer-process-proof-v1";
const INIT_FRAME: u8 = 1;
const REQUEST_FRAME: u8 = 2;
const RESPONSE_FRAME: u8 = 3;
const MAX_FRAME_BYTES: usize = 512 * 1024;
const MAX_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const CA_NOT_BEFORE: i64 = 1_700_000_000;
const CA_NOT_AFTER: i64 = 2_000_000_000;
const TEST_NOW: i64 = 1_800_000_000;
const SERVER_AUTH_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");

#[derive(Clone, Copy)]
struct FixedClock;

impl MitmWallClock for FixedClock {
    fn unix_seconds(&self) -> Result<i64, MitmError> {
        Ok(TEST_NOW)
    }
}

struct ProcessSigner {
    stream: Arc<Mutex<TcpStream>>,
    capture: Arc<Mutex<Vec<u8>>>,
}

impl CaSigner for ProcessSigner {
    fn sign(&self, request: LeafSigningRequest) -> CaSignerFuture<'_> {
        let stream = Arc::clone(&self.stream);
        let capture = Arc::clone(&self.capture);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let payload = encode_request(&request)?;
                let mut stream = stream.lock().map_err(|_| MitmError::SignerFailed)?;
                write_captured_frame(&mut stream, &payload, &capture)
                    .map_err(|_| MitmError::SignerFailed)?;
                let response = read_captured_frame(&mut stream, &capture)
                    .map_err(|_| MitmError::SignerFailed)?;
                decode_response(&response)
            })
            .await
            .map_err(|_| MitmError::SignerFailed)?
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_signer_process_round_trip_transfers_no_ca_private_key() {
    if env::var_os(CHILD_ADDRESS_ENV).is_some() {
        child_signer_main();
        return;
    }

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind child signer listener");
    listener
        .set_nonblocking(true)
        .expect("make child signer listener nonblocking");
    let address = listener.local_addr().expect("read child signer address");
    let mut child = spawn_child(address.to_string());
    let mut stream = accept_child(&listener, &mut child);
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("bound parent reads");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("bound parent writes");

    let capture = Arc::new(Mutex::new(Vec::new()));
    let init = read_captured_frame(&mut stream, &capture).expect("read bounded child init frame");
    let chain = decode_init(&init).expect("decode exact child init frame");
    let ca_identity = CaIdentity::from_der_chain(chain).expect("validate child CA identity");
    let expected_ca_id = ca_identity.id();
    let expected_ca_chain = ca_identity.certificate_chain_der().to_vec();

    let signer = Arc::new(ProcessSigner {
        stream: Arc::new(Mutex::new(stream)),
        capture: Arc::clone(&capture),
    });
    let manager = MitmIdentityManager::new_managed_with_clock(
        ca_identity,
        CaSignerHandle::new(signer),
        MitmLimits::new(4).expect("valid test cache limit"),
        Arc::new(FixedClock),
    );
    let host = CanonicalHost::new("managed-process.test").expect("canonical test host");
    let identity = manager
        .identity_for_host(host.clone(), Instant::now() + IO_TIMEOUT)
        .await
        .expect("manager validates child-issued leaf");
    assert_eq!(identity.host(), &host);
    assert_eq!(identity.ca_identity_id(), expected_ca_id);
    assert_eq!(identity.ca_certificate_chain_der(), expected_ca_chain);
    assert!(!identity.leaf_certificate_der().is_empty());
    manager.shutdown_and_join().await;
    drop(manager);

    let status = child.wait().expect("wait for child signer process");
    assert!(status.success(), "child signer process failed: {status}");

    let capture = capture.lock().expect("wire capture lock");
    assert!(capture.len() <= MAX_CAPTURE_BYTES);
    assert!(!contains_subslice(
        &capture,
        concat!("-----BEGIN PRIVATE ", "KEY-----").as_bytes()
    ));
    assert!(!contains_subslice(
        &capture,
        concat!("-----BEGIN EC PRIVATE ", "KEY-----").as_bytes()
    ));
}

fn spawn_child(address: String) -> Child {
    Command::new(env::current_exe().expect("locate integration-test binary"))
        .arg("--exact")
        .arg("managed_signer_process_round_trip_transfers_no_ca_private_key")
        .arg("--nocapture")
        .env(CHILD_ADDRESS_ENV, address)
        .env(
            CHILD_TOKEN_ENV,
            String::from_utf8_lossy(CHILD_TOKEN).as_ref(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child signer test process")
}

fn accept_child(listener: &TcpListener, child: &mut Child) -> TcpStream {
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                assert!(peer.ip().is_loopback(), "child signer must use loopback");
                return stream;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    child.try_wait().expect("poll child signer").is_none(),
                    "child signer exited before connecting"
                );
                assert!(
                    Instant::now() < deadline,
                    "child signer connection timed out"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("accept child signer connection: {error}"),
        }
    }
}

fn child_signer_main() {
    assert_eq!(
        env::var(CHILD_TOKEN_ENV)
            .expect("child token is present")
            .as_bytes(),
        CHILD_TOKEN
    );
    let address = env::var(CHILD_ADDRESS_ENV).expect("child address is present");
    let mut stream = TcpStream::connect(address).expect("connect to parent test process");
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .expect("bound child reads");
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .expect("bound child writes");

    let signing_key = SigningKey::generate();
    let private_key_der = signing_key
        .to_pkcs8_der()
        .expect("encode child-only CA private key");
    let raw_private_key = signing_key.to_bytes();
    let subject = Name::from_str("CN=managed process test CA").expect("valid test CA subject");
    let ca_der = build_ca_certificate(&subject, &signing_key);
    let chain = vec![ca_der];
    let ca_identity =
        CaIdentity::from_der_chain(chain.clone()).expect("validate child-owned CA identity");

    let init = encode_init(&chain).expect("encode bounded init frame");
    write_private_key_free_frame(
        &mut stream,
        &init,
        private_key_der.as_bytes(),
        raw_private_key.as_ref(),
    )
    .expect("write child init frame");

    let request_frame = read_frame(&mut stream).expect("read bounded request frame");
    ensure_private_key_free(
        &request_frame,
        private_key_der.as_bytes(),
        raw_private_key.as_ref(),
    )
    .expect("request wire contains no child CA private key");
    let request = decode_request(&request_frame).expect("decode exact request frame");
    assert_eq!(request.ca_identity_id, *ca_identity.id().as_bytes());
    LeafSigningRequest::new(
        &ca_identity,
        request.host.clone(),
        request.leaf_spki_der.clone(),
        request.not_before,
        request.not_after,
        request.binding,
    )
    .expect("child accepts only a semantically checked leaf request");
    let leaf_der = build_leaf_certificate(&subject, &signing_key, &request);
    let response = encode_response(&request, &leaf_der, &chain).expect("encode bounded response");
    write_private_key_free_frame(
        &mut stream,
        &response,
        private_key_der.as_bytes(),
        raw_private_key.as_ref(),
    )
    .expect("write child response frame");
}

struct WireRequest {
    ca_identity_id: [u8; 32],
    host: CanonicalHost,
    leaf_spki_der: Vec<u8>,
    not_before: i64,
    not_after: i64,
    binding: [u8; ISSUANCE_BINDING_BYTES],
}

fn encode_init(chain: &[Vec<u8>]) -> io::Result<Vec<u8>> {
    let mut payload = vec![INIT_FRAME];
    put_bytes(&mut payload, CHILD_TOKEN)?;
    put_chain(&mut payload, chain)?;
    bounded_payload(payload)
}

fn decode_init(payload: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut cursor = Cursor::new(payload);
    expect_tag(&mut cursor, INIT_FRAME)?;
    let token = take_bytes(&mut cursor, CHILD_TOKEN.len())?;
    if token != CHILD_TOKEN {
        return Err(invalid_data());
    }
    let chain = take_chain(&mut cursor)?;
    expect_end(&cursor)?;
    Ok(chain)
}

fn encode_request(request: &LeafSigningRequest) -> Result<Vec<u8>, MitmError> {
    let mut payload = vec![REQUEST_FRAME];
    payload.extend_from_slice(request.ca_identity_id().as_bytes());
    put_bytes(&mut payload, request.canonical_host().as_str().as_bytes())
        .map_err(|_| MitmError::SignerFailed)?;
    put_bytes(&mut payload, request.leaf_spki_der()).map_err(|_| MitmError::SignerFailed)?;
    payload.extend_from_slice(&request.not_before_unix_seconds().to_be_bytes());
    payload.extend_from_slice(&request.not_after_unix_seconds().to_be_bytes());
    payload.extend_from_slice(request.request_binding());
    bounded_payload(payload).map_err(|_| MitmError::SignerFailed)
}

fn decode_request(payload: &[u8]) -> io::Result<WireRequest> {
    let mut cursor = Cursor::new(payload);
    expect_tag(&mut cursor, REQUEST_FRAME)?;
    let ca_identity_id = take_array(&mut cursor)?;
    let host_bytes = take_bytes(&mut cursor, 253)?;
    let host_text = std::str::from_utf8(&host_bytes).map_err(|_| invalid_data())?;
    let host = CanonicalHost::new(host_text).map_err(|_| invalid_data())?;
    let leaf_spki_der = take_bytes(&mut cursor, MAX_LEAF_SPKI_DER_BYTES)?;
    SubjectPublicKeyInfo::from_der(&leaf_spki_der).map_err(|_| invalid_data())?;
    let not_before = i64::from_be_bytes(take_array(&mut cursor)?);
    let not_after = i64::from_be_bytes(take_array(&mut cursor)?);
    if not_before < CA_NOT_BEFORE || not_after > CA_NOT_AFTER || not_after <= not_before {
        return Err(invalid_data());
    }
    let binding = take_array(&mut cursor)?;
    expect_end(&cursor)?;
    Ok(WireRequest {
        ca_identity_id,
        host,
        leaf_spki_der,
        not_before,
        not_after,
        binding,
    })
}

fn encode_response(
    request: &WireRequest,
    leaf_der: &[u8],
    chain: &[Vec<u8>],
) -> io::Result<Vec<u8>> {
    let mut payload = vec![RESPONSE_FRAME];
    payload.extend_from_slice(&request.ca_identity_id);
    put_bytes(&mut payload, leaf_der)?;
    put_chain(&mut payload, chain)?;
    payload.extend_from_slice(&request.binding);
    bounded_payload(payload)
}

fn decode_response(payload: &[u8]) -> Result<IssuedLeafCertificate, MitmError> {
    let mut cursor = Cursor::new(payload);
    expect_tag(&mut cursor, RESPONSE_FRAME).map_err(|_| MitmError::SignerFailed)?;
    let ca_identity_id = take_array(&mut cursor).map_err(|_| MitmError::SignerFailed)?;
    let leaf_der =
        take_bytes(&mut cursor, MAX_CERTIFICATE_DER_BYTES).map_err(|_| MitmError::SignerFailed)?;
    let chain = take_chain(&mut cursor).map_err(|_| MitmError::SignerFailed)?;
    let binding = take_array(&mut cursor).map_err(|_| MitmError::SignerFailed)?;
    expect_end(&cursor).map_err(|_| MitmError::SignerFailed)?;

    let claimed_id = CaIdentity::from_der_chain(chain.clone())?.id();
    if claimed_id.as_bytes() != &ca_identity_id {
        return Err(MitmError::CaIdentityMismatch);
    }
    IssuedLeafCertificate::new(claimed_id, leaf_der, chain, binding)
}

/// The child signer's certificate profiles: a CA with a subject key
/// identifier and critical CA constraints and usage, and a server leaf with
/// critical constraints, usage, and serverAuth extended usage plus a
/// non-critical subject alternative name.
enum ProcessProfile {
    Ca {
        subject: Name,
    },
    ServerLeaf {
        issuer: Name,
        subject: Name,
        host: GeneralName,
    },
}

impl BuilderProfile for ProcessProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        match self {
            Self::Ca { .. } => subject.clone(),
            Self::ServerLeaf { issuer, .. } => issuer.clone(),
        }
    }

    fn get_subject(&self) -> Name {
        match self {
            Self::Ca { subject } | Self::ServerLeaf { subject, .. } => subject.clone(),
        }
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let extensions = match self {
            Self::Ca { .. } => vec![
                (false, &SubjectKeyIdentifier::try_from(spk)?).to_extension(subject, &[])?,
                (
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: None,
                    },
                )
                    .to_extension(subject, &[])?,
                (true, &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign))
                    .to_extension(subject, &[])?,
            ],
            Self::ServerLeaf { host, .. } => vec![
                (
                    true,
                    &BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    },
                )
                    .to_extension(subject, &[])?,
                (true, &KeyUsage(KeyUsages::DigitalSignature.into())).to_extension(subject, &[])?,
                (true, &ExtendedKeyUsage(vec![SERVER_AUTH_OID])).to_extension(subject, &[])?,
                (false, &SubjectAltName(vec![host.clone()])).to_extension(subject, &[])?,
            ],
        };
        Ok(extensions)
    }
}

fn build_ca_certificate(subject: &Name, signing_key: &SigningKey) -> Vec<u8> {
    CertificateBuilder::new(
        ProcessProfile::Ca {
            subject: subject.clone(),
        },
        SerialNumber::from(1_u32),
        validity(CA_NOT_BEFORE, CA_NOT_AFTER),
        SubjectPublicKeyInfo::from_key(signing_key.verifying_key())
            .expect("encode child CA public key"),
    )
    .expect("construct child CA certificate")
    .build::<_, DerSignature>(signing_key)
    .expect("sign child CA certificate")
    .to_der()
    .expect("encode child CA certificate")
}

fn build_leaf_certificate(
    issuer: &Name,
    signing_key: &SigningKey,
    request: &WireRequest,
) -> Vec<u8> {
    let public_key = SubjectPublicKeyInfo::from_der(&request.leaf_spki_der)
        .expect("request SPKI was checked while decoding");
    CertificateBuilder::new(
        ProcessProfile::ServerLeaf {
            issuer: issuer.clone(),
            subject: Name::from_str(&format!("CN={}", request.host.as_str()))
                .expect("canonical host forms a valid test subject"),
            host: general_name(&request.host),
        },
        SerialNumber::from(2_u32),
        validity(request.not_before, request.not_after),
        public_key,
    )
    .expect("construct child leaf certificate")
    .build::<_, DerSignature>(signing_key)
    .expect("sign child leaf certificate")
    .to_der()
    .expect("encode child leaf certificate")
}

fn validity(not_before: i64, not_after: i64) -> Validity {
    let to_time = |unix_seconds: i64| {
        let seconds = u64::try_from(unix_seconds).expect("positive test timestamp");
        Time::from(
            DateTime::from_unix_duration(Duration::from_secs(seconds))
                .expect("test timestamp is encodable"),
        )
    };
    Validity::new(to_time(not_before), to_time(not_after))
}

fn general_name(host: &CanonicalHost) -> GeneralName {
    match host.as_str().parse::<IpAddr>() {
        Ok(ip) => GeneralName::from(ip),
        Err(_) => {
            GeneralName::DnsName(Ia5String::new(host.as_str()).expect("canonical DNS host is IA5"))
        }
    }
}

fn write_private_key_free_frame(
    stream: &mut TcpStream,
    payload: &[u8],
    private_key_der: &[u8],
    raw_private_key: &[u8],
) -> io::Result<()> {
    let frame = frame_bytes(payload)?;
    ensure_private_key_free(&frame, private_key_der, raw_private_key)?;
    stream.write_all(&frame)
}

fn ensure_private_key_free(
    bytes: &[u8],
    private_key_der: &[u8],
    raw_private_key: &[u8],
) -> io::Result<()> {
    if contains_subslice(bytes, private_key_der)
        || contains_subslice(bytes, raw_private_key)
        || contains_subslice(bytes, b"PRIVATE KEY")
    {
        return Err(invalid_data());
    }
    Ok(())
}

fn write_captured_frame(
    stream: &mut TcpStream,
    payload: &[u8],
    capture: &Mutex<Vec<u8>>,
) -> io::Result<()> {
    let frame = frame_bytes(payload)?;
    append_capture(capture, &frame)?;
    stream.write_all(&frame)
}

fn read_captured_frame(stream: &mut TcpStream, capture: &Mutex<Vec<u8>>) -> io::Result<Vec<u8>> {
    let (payload, frame) = read_frame_and_bytes(stream)?;
    append_capture(capture, &frame)?;
    Ok(payload)
}

fn read_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    read_frame_and_bytes(stream).map(|(payload, _)| payload)
}

fn read_frame_and_bytes(stream: &mut TcpStream) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut length_bytes = [0_u8; 4];
    stream.read_exact(&mut length_bytes)?;
    let length = usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_| invalid_data())?;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(invalid_data());
    }
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload)?;
    let mut frame = length_bytes.to_vec();
    frame.extend_from_slice(&payload);
    Ok((payload, frame))
}

fn frame_bytes(payload: &[u8]) -> io::Result<Vec<u8>> {
    let payload = bounded_payload(payload.to_vec())?;
    let length = u32::try_from(payload.len()).map_err(|_| invalid_data())?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn bounded_payload(payload: Vec<u8>) -> io::Result<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(invalid_data());
    }
    Ok(payload)
}

fn append_capture(capture: &Mutex<Vec<u8>>, frame: &[u8]) -> io::Result<()> {
    let mut capture = capture.lock().map_err(|_| invalid_data())?;
    let new_length = capture
        .len()
        .checked_add(frame.len())
        .ok_or_else(invalid_data)?;
    if new_length > MAX_CAPTURE_BYTES {
        return Err(invalid_data());
    }
    capture.extend_from_slice(frame);
    Ok(())
}

fn put_chain(payload: &mut Vec<u8>, chain: &[Vec<u8>]) -> io::Result<()> {
    if chain.is_empty() || chain.len() > MAX_CA_CHAIN_CERTIFICATES {
        return Err(invalid_data());
    }
    let total = chain.iter().try_fold(0_usize, |sum, certificate| {
        sum.checked_add(certificate.len()).ok_or_else(invalid_data)
    })?;
    if total > MAX_CA_CHAIN_DER_BYTES {
        return Err(invalid_data());
    }
    payload.push(u8::try_from(chain.len()).map_err(|_| invalid_data())?);
    for certificate in chain {
        if certificate.is_empty() || certificate.len() > MAX_CERTIFICATE_DER_BYTES {
            return Err(invalid_data());
        }
        put_bytes(payload, certificate)?;
    }
    Ok(())
}

fn take_chain(cursor: &mut Cursor<&[u8]>) -> io::Result<Vec<Vec<u8>>> {
    let count = usize::from(take_u8(cursor)?);
    if count == 0 || count > MAX_CA_CHAIN_CERTIFICATES {
        return Err(invalid_data());
    }
    let mut total = 0_usize;
    let mut chain = Vec::with_capacity(count);
    for _ in 0..count {
        let certificate = take_bytes(cursor, MAX_CERTIFICATE_DER_BYTES)?;
        total = total
            .checked_add(certificate.len())
            .ok_or_else(invalid_data)?;
        if total > MAX_CA_CHAIN_DER_BYTES {
            return Err(invalid_data());
        }
        chain.push(certificate);
    }
    Ok(chain)
}

fn put_bytes(payload: &mut Vec<u8>, bytes: &[u8]) -> io::Result<()> {
    let length = u32::try_from(bytes.len()).map_err(|_| invalid_data())?;
    payload.extend_from_slice(&length.to_be_bytes());
    payload.extend_from_slice(bytes);
    Ok(())
}

fn take_bytes(cursor: &mut Cursor<&[u8]>, maximum: usize) -> io::Result<Vec<u8>> {
    let length =
        usize::try_from(u32::from_be_bytes(take_array(cursor)?)).map_err(|_| invalid_data())?;
    if length == 0 || length > maximum {
        return Err(invalid_data());
    }
    let mut bytes = vec![0_u8; length];
    cursor.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn expect_tag(cursor: &mut Cursor<&[u8]>, expected: u8) -> io::Result<()> {
    if take_u8(cursor)? != expected {
        return Err(invalid_data());
    }
    Ok(())
}

fn take_u8(cursor: &mut Cursor<&[u8]>) -> io::Result<u8> {
    let mut value = [0_u8; 1];
    cursor.read_exact(&mut value)?;
    Ok(value[0])
}

fn take_array<const N: usize>(cursor: &mut Cursor<&[u8]>) -> io::Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    cursor.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn expect_end(cursor: &Cursor<&[u8]>) -> io::Result<()> {
    if usize::try_from(cursor.position()).map_err(|_| invalid_data())? != cursor.get_ref().len() {
        return Err(invalid_data());
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn invalid_data() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid managed signer test frame",
    )
}
