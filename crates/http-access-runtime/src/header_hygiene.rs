//! Transport-neutral HTTP header hygiene and request-target preparation.

use std::collections::BTreeSet;
use std::fmt;

use http_access_types::{
    CanonicalUrl, DirectConnectTarget, HTTP_IDENTITY_TOKEN_HEADER, HeaderField, HeaderName,
    HeaderValue, HttpMethod, HttpProtocol, HttpScheme, HttpVersion, Route, UpgradeProtocol,
};

/// Maximum fields accepted by one header-hygiene operation.
pub const MAX_HEADER_HYGIENE_FIELDS: usize = 4_096;
/// Maximum aggregate name and value bytes accepted by one operation.
pub const MAX_HEADER_HYGIENE_BYTES: usize = 1024 * 1024;
/// Maximum canonical request-target bytes duplicated during preparation.
pub const MAX_REQUEST_TARGET_BYTES: usize = 1024 * 1024;

/// Validates an exact header field-count and name/value-byte projection.
///
/// This supports secret-bearing product adapters without copying credential
/// values into neutral header storage.
///
/// # Errors
///
/// Rejects projections above the shared field or byte limits.
pub fn validate_header_projection(
    field_count: usize,
    name_value_bytes: usize,
) -> Result<(), HeaderHygieneError> {
    if field_count > MAX_HEADER_HYGIENE_FIELDS || name_value_bytes > MAX_HEADER_HYGIENE_BYTES {
        return Err(HeaderHygieneError::LimitExceeded);
    }
    Ok(())
}

/// Parses `Connection` nominations safe to consume before full sanitation.
///
/// Callers provide borrowed values from the complete raw request head. The
/// result contains only checked, lowercase names that are not shared
/// hop/control fields and never retains any field value bytes. Runtime-owned
/// fields such as `connection`, `te`, and `upgrade` remain for the full shared
/// sanitizer to validate and consume.
///
/// # Errors
///
/// Rejects projections above the shared limits, nomination amplification,
/// empty nominations, malformed nominations, or non-token nominations.
pub fn prepartition_connection_nominations<'a>(
    connection_values: impl IntoIterator<Item = &'a [u8]>,
) -> Result<BTreeSet<HeaderName>, HeaderHygieneError> {
    let mut tokens = parse_bounded_connection_nominations(connection_values)?;
    tokens.retain(|name| !is_hop_by_hop(name.as_str()));
    Ok(tokens)
}

/// Canonical lowercase names of caller-credential fields consumed before
/// neutral header conversion.
pub const PREPARTITION_CALLER_CREDENTIAL_HEADERS: &[&str] = &["proxy-authorization"];

/// Reports whether a caller-credential field must be consumed before neutral
/// header conversion but after sensitive-presence capture.
///
/// This keeps unconditional caller authentication semantics shared-owned while
/// allowing product adapters to drop the original transport value without
/// copying it into neutral storage.
#[must_use]
pub fn is_prepartition_caller_credential_header(name: &str) -> bool {
    PREPARTITION_CALLER_CREDENTIAL_HEADERS
        .iter()
        .any(|expected| name.eq_ignore_ascii_case(expected))
}

fn parse_bounded_connection_nominations<'a>(
    connection_values: impl IntoIterator<Item = &'a [u8]>,
) -> Result<BTreeSet<HeaderName>, HeaderHygieneError> {
    let mut field_count = 0usize;
    let mut name_value_bytes = 0usize;
    let mut tokens = BTreeSet::new();
    for value in connection_values {
        field_count = field_count
            .checked_add(1)
            .ok_or(HeaderHygieneError::LimitExceeded)?;
        name_value_bytes = name_value_bytes
            .checked_add("connection".len())
            .and_then(|bytes| bytes.checked_add(value.len()))
            .ok_or(HeaderHygieneError::LimitExceeded)?;
        validate_header_projection(field_count, name_value_bytes)?;

        for token in value.split(|byte| *byte == b',') {
            let token = trim_http_ows(token);
            if token.is_empty() || !token.iter().copied().all(is_token_byte) {
                return Err(HeaderHygieneError::InvalidConnection);
            }
            let lower = token.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
            let lower =
                String::from_utf8(lower).map_err(|_| HeaderHygieneError::InvalidConnection)?;
            let name = HeaderName::new(lower).map_err(|_| HeaderHygieneError::InvalidConnection)?;
            if !tokens.contains(&name) && tokens.len() == MAX_HEADER_HYGIENE_FIELDS {
                return Err(HeaderHygieneError::LimitExceeded);
            }
            tokens.insert(name);
        }
    }
    Ok(tokens)
}

/// Sanitized header preparation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HeaderHygieneError {
    /// The field count, aggregate bytes, or request target exceed the contract.
    LimitExceeded,
    /// The ingress HTTP version cannot use this operation.
    UnsupportedVersion,
    /// CONNECT requires its dedicated ingress path.
    ConnectUnsupported,
    /// A non-CONNECT request reached the CONNECT ingress path.
    ConnectRequired,
    /// A strict `Connection` field contains an invalid nominated name.
    InvalidConnection,
    /// HTTP/2 `TE` contains a value other than `trailers`.
    InvalidTe,
    /// The HTTP upgrade handshake is malformed or inconsistent.
    InvalidUpgrade,
    /// An ordinary send received a request that requires upgrade execution.
    UpgradeUnsupported,
    /// Trusted changes introduced a forbidden hop-by-hop or trailer field.
    Unsanitized,
}

impl fmt::Display for HeaderHygieneError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LimitExceeded => "request preparation limit exceeded",
            Self::UnsupportedVersion => "unsupported HTTP version",
            Self::ConnectUnsupported => "CONNECT requires the dedicated ingress path",
            Self::ConnectRequired => "the dedicated CONNECT path requires CONNECT",
            Self::InvalidConnection => "invalid Connection field nomination",
            Self::InvalidTe => "HTTP/2 TE fields may contain only trailers",
            Self::InvalidUpgrade => "invalid HTTP upgrade handshake",
            Self::UpgradeUnsupported => "HTTP upgrade requires the dedicated executor",
            Self::Unsanitized => "trusted changes introduced a forbidden header field",
        })
    }
}

impl std::error::Error for HeaderHygieneError {}

/// One neutral request head after attacker-controlled hop fields are removed.
#[derive(Debug)]
pub struct SanitizedRequestHead {
    ingress_version: HttpVersion,
    method: HttpMethod,
    headers: Vec<HeaderField>,
    upgrade_protocol: Option<UpgradeProtocol>,
}

impl SanitizedRequestHead {
    /// Returns the accepted ingress protocol version.
    #[must_use]
    pub const fn ingress_version(&self) -> HttpVersion {
        self.ingress_version
    }

    /// Returns the canonical request method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// Returns sanitized fields in canonical name order.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.headers
    }

    /// Returns mutable sanitized fields for trusted end-to-end changes.
    ///
    /// Outbound preparation rechecks bounds and rejects hop-by-hop additions.
    #[must_use]
    pub fn headers_mut(&mut self) -> &mut Vec<HeaderField> {
        &mut self.headers
    }

    /// Returns the exact case-preserving upgrade protocol, when present.
    #[must_use]
    pub const fn upgrade_protocol(&self) -> Option<&UpgradeProtocol> {
        self.upgrade_protocol.as_ref()
    }
}

/// One neutral outer CONNECT control head after hop fields are removed.
///
/// This type cannot enter ordinary request preparation:
///
/// ```compile_fail
/// use http_access_runtime::{
///     prepare_request_head, sanitize_connect_request_head,
/// };
/// use http_access_types::{HttpMethod, HttpProtocol, HttpVersion, Route};
/// use http_access_url::canonicalize_http_url;
///
/// let connect = sanitize_connect_request_head(
///     HttpVersion::Http11,
///     HttpMethod::new("CONNECT").unwrap(),
///     Vec::new(),
/// )
/// .unwrap();
/// let origin = canonicalize_http_url("https://example.com/").unwrap();
/// let _ = prepare_request_head(connect, &origin, &Route::direct_origin(), HttpProtocol::Http1);
/// ```
#[derive(Debug)]
pub struct SanitizedConnectRequestHead {
    ingress_version: HttpVersion,
    method: HttpMethod,
    headers: Vec<HeaderField>,
}

impl SanitizedConnectRequestHead {
    /// Returns the accepted ingress protocol version.
    #[must_use]
    pub const fn ingress_version(&self) -> HttpVersion {
        self.ingress_version
    }

    /// Returns the canonical CONNECT method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// Returns sanitized control fields in canonical name order.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.headers
    }
}

/// The derived outbound request-target representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreparedRequestTargetForm {
    /// HTTP/1.1 origin-form path and query.
    Http1Origin,
    /// HTTP/1.1 absolute-form canonical URL.
    Http1Absolute,
    /// HTTP/2 canonical scheme, authority, and path evidence.
    Http2,
}

/// A checked outbound target derived from the origin, route, and protocol.
pub struct PreparedRequestTarget {
    form: PreparedRequestTargetForm,
    rendered: String,
    path_and_query: String,
}

impl fmt::Debug for PreparedRequestTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedRequestTarget")
            .field("form", &self.form)
            .field("rendered", &"<redacted>")
            .field("path_and_query", &"<redacted>")
            .finish()
    }
}

impl PreparedRequestTarget {
    /// Returns the required wire representation.
    #[must_use]
    pub const fn form(&self) -> PreparedRequestTargetForm {
        self.form
    }

    /// Returns the target string for the product HTTP adapter.
    ///
    /// HTTP/2 returns checked absolute URL evidence so the adapter can derive
    /// pseudo-fields without accepting caller-selected authority evidence. A
    /// named direct endpoint contributes its actual transport scheme and any
    /// checked upstream authority while the logical policy URL remains
    /// unchanged.
    #[must_use]
    pub fn rendered(&self) -> &str {
        &self.rendered
    }

    /// Returns the canonical path and optional query.
    #[must_use]
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }
}

/// One checked outbound request head with a derived target and protocol.
#[derive(Debug)]
pub struct PreparedRequestHead {
    method: HttpMethod,
    protocol: HttpProtocol,
    target: PreparedRequestTarget,
    headers: Vec<HeaderField>,
    upgrade_protocol: Option<UpgradeProtocol>,
}

impl PreparedRequestHead {
    /// Returns the canonical method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// Returns the selected outbound protocol.
    #[must_use]
    pub const fn protocol(&self) -> HttpProtocol {
        self.protocol
    }

    /// Returns the derived request target.
    #[must_use]
    pub const fn target(&self) -> &PreparedRequestTarget {
        &self.target
    }

    /// Returns prepared fields in canonical name order.
    #[must_use]
    pub fn headers(&self) -> &[HeaderField] {
        &self.headers
    }

    /// Returns the exact upgrade protocol restored by the dedicated path.
    #[must_use]
    pub const fn upgrade_protocol(&self) -> Option<&UpgradeProtocol> {
        self.upgrade_protocol.as_ref()
    }

    /// Consumes the head into its neutral parts.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        HttpMethod,
        HttpProtocol,
        PreparedRequestTarget,
        Vec<HeaderField>,
        Option<UpgradeProtocol>,
    ) {
        (
            self.method,
            self.protocol,
            self.target,
            self.headers,
            self.upgrade_protocol,
        )
    }
}

/// Removes attacker-controlled hop-by-hop fields from an ordinary request.
///
/// Upgrade intent is captured before the fields are removed.
///
/// # Errors
///
/// Rejects CONNECT, malformed `Connection`/upgrade evidence, invalid HTTP/2
/// `TE`, unsupported versions, or bounded-input violations.
pub fn sanitize_request_head(
    ingress_version: HttpVersion,
    method: HttpMethod,
    mut headers: Vec<HeaderField>,
) -> Result<SanitizedRequestHead, HeaderHygieneError> {
    if method.as_str() == "CONNECT" {
        return Err(HeaderHygieneError::ConnectUnsupported);
    }
    check_fields(&headers)?;
    sort_fields(&mut headers);
    if ingress_version == HttpVersion::Http2 {
        validate_h2_te(&headers)?;
    }
    let connection_tokens = strict_connection_tokens(&headers)?;
    let upgrade_protocol = extract_upgrade(ingress_version, &headers, &connection_tokens)?;
    strip_hop_by_hop(&mut headers, ingress_version == HttpVersion::Http2);
    Ok(SanitizedRequestHead {
        ingress_version,
        method,
        headers,
        upgrade_protocol,
    })
}

/// Sanitizes one outer HTTP/1 CONNECT control head.
///
/// # Errors
///
/// Rejects non-CONNECT methods, HTTP/2, upgrade evidence, malformed
/// `Connection` fields, or bounded-input violations.
pub fn sanitize_connect_request_head(
    ingress_version: HttpVersion,
    method: HttpMethod,
    mut headers: Vec<HeaderField>,
) -> Result<SanitizedConnectRequestHead, HeaderHygieneError> {
    if method.as_str() != "CONNECT" {
        return Err(HeaderHygieneError::ConnectRequired);
    }
    if ingress_version == HttpVersion::Http2 {
        return Err(HeaderHygieneError::UnsupportedVersion);
    }
    check_fields(&headers)?;
    sort_fields(&mut headers);
    let connection_tokens = strict_connection_tokens(&headers)?;
    if extract_upgrade(ingress_version, &headers, &connection_tokens)?.is_some() {
        return Err(HeaderHygieneError::InvalidUpgrade);
    }
    strip_hop_by_hop(&mut headers, false);
    Ok(SanitizedConnectRequestHead {
        ingress_version,
        method,
        headers,
    })
}

/// Prepares one ordinary outbound request head.
///
/// Target form is derived from the checked route and canonical origin.
///
/// # Errors
///
/// Rejects captured upgrade intent, invalid trusted `TE`, trusted hop fields,
/// or bounded-input violations.
pub fn prepare_request_head(
    sanitized: SanitizedRequestHead,
    origin: &CanonicalUrl,
    route: &Route,
    protocol: HttpProtocol,
) -> Result<PreparedRequestHead, HeaderHygieneError> {
    if sanitized.upgrade_protocol.is_some() {
        return Err(HeaderHygieneError::UpgradeUnsupported);
    }
    prepare_head(sanitized, origin, route, protocol, None)
}

/// Prepares one dedicated outbound HTTP/1.1 upgrade request head.
///
/// # Errors
///
/// Rejects non-HTTP/1 selection, missing or malformed upgrade intent, trusted
/// hop fields, invalid trusted `TE`, or bounded-input violations.
pub fn prepare_upgrade_request_head(
    sanitized: SanitizedRequestHead,
    origin: &CanonicalUrl,
    route: &Route,
    protocol: HttpProtocol,
) -> Result<PreparedRequestHead, HeaderHygieneError> {
    if protocol != HttpProtocol::Http1 {
        return Err(HeaderHygieneError::InvalidUpgrade);
    }
    let upgrade = sanitized
        .upgrade_protocol
        .clone()
        .ok_or(HeaderHygieneError::InvalidUpgrade)?;
    prepare_head(sanitized, origin, route, protocol, Some(upgrade))
}

/// Removes hop-by-hop and nominated fields from response headers or trailers.
///
/// Malformed response `Connection` nominations are ignored while all known
/// hop fields are still removed, preserving the established fail-safe cleanup.
///
/// # Errors
///
/// Rejects only bounded-input violations.
pub fn sanitize_response_headers(
    mut headers: Vec<HeaderField>,
) -> Result<Vec<HeaderField>, HeaderHygieneError> {
    check_fields(&headers)?;
    sort_fields(&mut headers);
    strip_hop_by_hop(&mut headers, false);
    Ok(headers)
}

/// Removes hop-by-hop and nominated trailer fields without changing wire order.
///
/// # Errors
///
/// Rejects bounded-input violations and fields forbidden in response trailers.
pub fn sanitize_response_trailers(
    mut trailers: Vec<HeaderField>,
) -> Result<Vec<HeaderField>, HeaderHygieneError> {
    check_fields(&trailers)?;
    if trailers
        .iter()
        .any(|field| response_trailer_name_is_semantically_forbidden(field.name().as_str()))
    {
        return Err(HeaderHygieneError::Unsanitized);
    }
    strip_hop_by_hop_preserving_order(&mut trailers);
    Ok(trailers)
}

pub(crate) fn response_trailer_name_is_forbidden(name: &str) -> bool {
    is_hop_by_hop(name) || response_trailer_name_is_semantically_forbidden(name)
}

fn response_trailer_name_is_semantically_forbidden(name: &str) -> bool {
    matches!(
        name,
        "authorization"
            | HTTP_IDENTITY_TOKEN_HEADER
            | "x-aw-identity-token-sha256"
            | "x-aw-proxy-authorization"
            | "proxy-authorization"
            | "host"
            | "content-length"
            | "content-encoding"
            | "cache-control"
            | "content-range"
            | "content-type"
            | "max-forwards"
            | "cookie"
            | "set-cookie"
    )
}

/// Validates a switching-protocol response and emits its canonical handshake.
///
/// # Errors
///
/// Rejects non-101 status, malformed `Connection`/`Upgrade` evidence, protocol
/// mismatch, or bounded-input violations.
pub fn prepare_upgrade_response_headers(
    status: u16,
    mut headers: Vec<HeaderField>,
    request_protocol: &UpgradeProtocol,
) -> Result<Vec<HeaderField>, HeaderHygieneError> {
    if status != 101 {
        return Err(HeaderHygieneError::InvalidUpgrade);
    }
    check_fields(&headers)?;
    sort_fields(&mut headers);
    let connection_tokens = strict_connection_tokens(&headers)?;
    if !contains_name(&connection_tokens, "upgrade") {
        return Err(HeaderHygieneError::InvalidUpgrade);
    }
    let response_protocol = single_upgrade_protocol(&headers)?;
    if !response_protocol
        .as_str()
        .eq_ignore_ascii_case(request_protocol.as_str())
    {
        return Err(HeaderHygieneError::InvalidUpgrade);
    }
    strip_hop_by_hop(&mut headers, false);
    headers.push(field("connection", b"upgrade")?);
    headers.push(field("upgrade", request_protocol.as_str().as_bytes())?);
    sort_fields(&mut headers);
    check_fields(&headers)?;
    Ok(headers)
}

fn prepare_head(
    mut sanitized: SanitizedRequestHead,
    origin: &CanonicalUrl,
    route: &Route,
    protocol: HttpProtocol,
    upgrade_protocol: Option<UpgradeProtocol>,
) -> Result<PreparedRequestHead, HeaderHygieneError> {
    if origin.as_str().len() > MAX_REQUEST_TARGET_BYTES {
        return Err(HeaderHygieneError::LimitExceeded);
    }
    check_fields(&sanitized.headers)?;
    sort_fields(&mut sanitized.headers);
    let use_http2 = protocol == HttpProtocol::Http2;
    if use_http2 {
        validate_h2_te(&sanitized.headers)?;
        normalize_h2_te(&mut sanitized.headers);
    } else if te_is_trailers_only(&sanitized.headers) {
        remove_name(&mut sanitized.headers, "te");
    }
    if sanitized.headers.iter().any(|field| {
        field.name().as_str() == HTTP_IDENTITY_TOKEN_HEADER
            || is_hop_by_hop(field.name().as_str())
                && !(use_http2
                    && field.name().as_str() == "te"
                    && te_is_trailers_only(&sanitized.headers))
    }) {
        return Err(HeaderHygieneError::Unsanitized);
    }
    remove_name(&mut sanitized.headers, "host");

    let path_and_query = canonical_path_and_query(origin);
    let (form, rendered) = if use_http2 {
        (
            PreparedRequestTargetForm::Http2,
            render_http2_target(origin, route)?,
        )
    } else if matches!(
        route,
        Route::GenericParent { .. } | Route::AclProxyParent { .. }
    ) && origin.scheme() == HttpScheme::Http
    {
        sanitized
            .headers
            .push(field("host", upstream_authority(origin, route).as_bytes())?);
        (
            PreparedRequestTargetForm::Http1Absolute,
            origin.as_str().to_owned(),
        )
    } else {
        sanitized
            .headers
            .push(field("host", upstream_authority(origin, route).as_bytes())?);
        (
            PreparedRequestTargetForm::Http1Origin,
            path_and_query.clone(),
        )
    };

    if let Some(protocol_value) = &upgrade_protocol {
        sanitized.headers.push(field("connection", b"upgrade")?);
        sanitized
            .headers
            .push(field("upgrade", protocol_value.as_str().as_bytes())?);
    }
    sort_fields(&mut sanitized.headers);
    check_fields(&sanitized.headers)?;
    Ok(PreparedRequestHead {
        method: sanitized.method,
        protocol,
        target: PreparedRequestTarget {
            form,
            rendered,
            path_and_query,
        },
        headers: sanitized.headers,
        upgrade_protocol,
    })
}

fn render_http2_target(origin: &CanonicalUrl, route: &Route) -> Result<String, HeaderHygieneError> {
    let scheme = match route.direct_target() {
        Some(DirectConnectTarget::Endpoint(endpoint)) => endpoint.transport().scheme(),
        Some(DirectConnectTarget::SelectedPoolMember(selected)) => {
            selected.endpoint().transport().scheme()
        }
        Some(DirectConnectTarget::Origin) | None => origin.scheme(),
    };
    let authority = upstream_authority(origin, route);
    if scheme == origin.scheme() && authority == origin.authority().as_str() {
        return Ok(origin.as_str().to_owned());
    }
    let path_and_query = canonical_path_and_query(origin);
    let rendered = format!("{}://{}{}", scheme.as_str(), authority, path_and_query);
    if rendered.len() > MAX_REQUEST_TARGET_BYTES {
        return Err(HeaderHygieneError::LimitExceeded);
    }
    Ok(rendered)
}

fn upstream_authority<'a>(origin: &'a CanonicalUrl, route: &'a Route) -> &'a str {
    match route.direct_target() {
        Some(DirectConnectTarget::Endpoint(endpoint)) => endpoint
            .upstream_authority()
            .map_or(origin.authority().as_str(), |authority| {
                authority.host().as_str()
            }),
        Some(DirectConnectTarget::SelectedPoolMember(selected)) => selected
            .endpoint()
            .upstream_authority()
            .map_or(origin.authority().as_str(), |authority| {
                authority.host().as_str()
            }),
        Some(DirectConnectTarget::Origin) | None => origin.authority().as_str(),
    }
}

fn extract_upgrade(
    version: HttpVersion,
    headers: &[HeaderField],
    connection_tokens: &BTreeSet<HeaderName>,
) -> Result<Option<UpgradeProtocol>, HeaderHygieneError> {
    let has_upgrade = headers
        .iter()
        .any(|field| field.name().as_str() == "upgrade");
    let nominated = contains_name(connection_tokens, "upgrade");
    if !has_upgrade && !nominated {
        return Ok(None);
    }
    if version != HttpVersion::Http11 || !has_upgrade || !nominated {
        return Err(HeaderHygieneError::InvalidUpgrade);
    }
    single_upgrade_protocol(headers).map(Some)
}

fn single_upgrade_protocol(headers: &[HeaderField]) -> Result<UpgradeProtocol, HeaderHygieneError> {
    let mut values = headers
        .iter()
        .filter(|field| field.name().as_str() == "upgrade");
    let value = values.next().ok_or(HeaderHygieneError::InvalidUpgrade)?;
    if values.next().is_some() {
        return Err(HeaderHygieneError::InvalidUpgrade);
    }
    let rendered = std::str::from_utf8(value.value().as_bytes())
        .map_err(|_| HeaderHygieneError::InvalidUpgrade)?;
    UpgradeProtocol::new(rendered.to_owned()).map_err(|_| HeaderHygieneError::InvalidUpgrade)
}

fn strict_connection_tokens(
    headers: &[HeaderField],
) -> Result<BTreeSet<HeaderName>, HeaderHygieneError> {
    parse_bounded_connection_nominations(
        headers
            .iter()
            .filter(|field| field.name().as_str() == "connection")
            .map(|field| field.value().as_bytes()),
    )
}

enum TolerantConnectionTokens {
    Complete(BTreeSet<HeaderName>),
    Saturated,
}

fn tolerant_connection_tokens(headers: &[HeaderField]) -> TolerantConnectionTokens {
    let mut tokens = BTreeSet::new();
    for token in headers
        .iter()
        .filter(|field| field.name().as_str() == "connection")
        .flat_map(|field| field.value().as_bytes().split(|byte| *byte == b','))
    {
        let token = trim_http_ows(token);
        if token.is_empty() || !token.iter().copied().all(is_token_byte) {
            continue;
        }
        let lower = token.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
        let Some(name) = String::from_utf8(lower)
            .ok()
            .and_then(|value| HeaderName::new(value).ok())
        else {
            continue;
        };
        if !tokens.contains(&name) && tokens.len() == MAX_HEADER_HYGIENE_FIELDS {
            return TolerantConnectionTokens::Saturated;
        }
        tokens.insert(name);
    }
    TolerantConnectionTokens::Complete(tokens)
}

fn strip_hop_by_hop(headers: &mut Vec<HeaderField>, retain_h2_trailers: bool) {
    let retain_h2_trailers = retain_h2_trailers && te_is_trailers_only(headers);
    let TolerantConnectionTokens::Complete(nominations) = tolerant_connection_tokens(headers)
    else {
        headers.clear();
        return;
    };
    headers.retain(|field| {
        (retain_h2_trailers && field.name().as_str() == "te")
            || (!is_hop_by_hop(field.name().as_str()) && !nominations.contains(field.name()))
    });
    if retain_h2_trailers {
        remove_name(headers, "te");
        if let Ok(te) = field("te", b"trailers") {
            headers.push(te);
        }
    }
    sort_fields(headers);
}

fn strip_hop_by_hop_preserving_order(headers: &mut Vec<HeaderField>) {
    let TolerantConnectionTokens::Complete(nominations) = tolerant_connection_tokens(headers)
    else {
        headers.clear();
        return;
    };
    headers.retain(|field| {
        !is_hop_by_hop(field.name().as_str()) && !nominations.contains(field.name())
    });
}

fn validate_h2_te(headers: &[HeaderField]) -> Result<(), HeaderHygieneError> {
    let has_te = headers.iter().any(|field| field.name().as_str() == "te");
    if has_te && !te_is_trailers_only(headers) {
        return Err(HeaderHygieneError::InvalidTe);
    }
    Ok(())
}

fn normalize_h2_te(headers: &mut Vec<HeaderField>) {
    if te_is_trailers_only(headers) {
        remove_name(headers, "te");
        headers
            .push(field("te", b"trailers").expect("the static TE field is a checked HTTP field"));
        sort_fields(headers);
    }
}

fn te_is_trailers_only(headers: &[HeaderField]) -> bool {
    let mut saw = false;
    for value in headers
        .iter()
        .filter(|field| field.name().as_str() == "te")
        .map(|field| field.value().as_bytes())
    {
        let Ok(value) = std::str::from_utf8(value) else {
            return false;
        };
        for token in value.split(',') {
            saw = true;
            if !token
                .trim_matches([' ', '\t'])
                .eq_ignore_ascii_case("trailers")
            {
                return false;
            }
        }
    }
    saw
}

fn check_fields(headers: &[HeaderField]) -> Result<(), HeaderHygieneError> {
    let bytes = headers.iter().try_fold(0_usize, |total, field| {
        total
            .checked_add(field.name().as_str().len())?
            .checked_add(field.value().as_bytes().len())
    });
    validate_header_projection(
        headers.len(),
        bytes.ok_or(HeaderHygieneError::LimitExceeded)?,
    )
}

fn field(name: &str, value: &[u8]) -> Result<HeaderField, HeaderHygieneError> {
    let name = HeaderName::new(name.to_owned()).map_err(|_| HeaderHygieneError::Unsanitized)?;
    let value = HeaderValue::new(value.to_vec()).map_err(|_| HeaderHygieneError::Unsanitized)?;
    Ok(HeaderField::new(name, value))
}

fn canonical_path_and_query(origin: &CanonicalUrl) -> String {
    origin.query().map_or_else(
        || origin.path().to_owned(),
        |query| format!("{}?{query}", origin.path()),
    )
}

fn sort_fields(headers: &mut [HeaderField]) {
    headers.sort_by(|left, right| left.name().cmp(right.name()));
}

fn remove_name(headers: &mut Vec<HeaderField>, name: &str) {
    headers.retain(|field| field.name().as_str() != name);
}

fn contains_name(names: &BTreeSet<HeaderName>, expected: &str) -> bool {
    names.iter().any(|name| name.as_str() == expected)
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn trim_http_ows(mut value: &[u8]) -> &[u8] {
    while value
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[1..];
    }
    while value
        .last()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[..value.len() - 1];
    }
    value
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_access_conformance::{
        FixtureHttpVersion, RawField, TranslationErrorCode, TranslationOutcome,
        load_translation_suite,
    };
    use http_access_url::canonicalize_http_url;
    use std::fmt::Write as _;

    fn method(value: &str) -> HttpMethod {
        HttpMethod::new(value).unwrap()
    }

    fn fields(values: &[(&str, &[u8])]) -> Vec<HeaderField> {
        values
            .iter()
            .map(|(name, value)| field(name, value).unwrap())
            .collect()
    }

    #[test]
    fn exact_header_projection_boundaries_are_public_and_stable() {
        assert_eq!(
            validate_header_projection(MAX_HEADER_HYGIENE_FIELDS, MAX_HEADER_HYGIENE_BYTES),
            Ok(())
        );
        assert_eq!(
            validate_header_projection(MAX_HEADER_HYGIENE_FIELDS + 1, 0),
            Err(HeaderHygieneError::LimitExceeded)
        );
        assert_eq!(
            validate_header_projection(0, MAX_HEADER_HYGIENE_BYTES + 1),
            Err(HeaderHygieneError::LimitExceeded)
        );
    }

    #[test]
    fn prepartition_nominations_are_checked_and_leave_shared_control_for_sanitation() {
        let nominations = prepartition_connection_nominations([
            b" Authorization, Connection, Upgrade, TE, X-Internal ".as_slice(),
            b"authorization".as_slice(),
        ])
        .unwrap();
        let names = nominations
            .iter()
            .map(HeaderName::as_str)
            .collect::<Vec<_>>();
        assert_eq!(names, ["authorization", "x-internal"]);
        assert_eq!(
            prepartition_connection_nominations([b"authorization,,x-internal".as_slice()]),
            Err(HeaderHygieneError::InvalidConnection)
        );
    }

    #[test]
    fn prepartition_nominations_enforce_their_own_exact_projection_before_parsing() {
        let exact_fields = std::iter::repeat_n(b"x".as_slice(), MAX_HEADER_HYGIENE_FIELDS);
        assert_eq!(
            prepartition_connection_nominations(exact_fields.clone())
                .unwrap()
                .len(),
            1
        );
        let field_over = std::iter::repeat_n(b"x".as_slice(), MAX_HEADER_HYGIENE_FIELDS + 1);
        assert_eq!(
            prepartition_connection_nominations(field_over),
            Err(HeaderHygieneError::LimitExceeded)
        );
        let malformed_field_over = std::iter::repeat_n(b"x".as_slice(), MAX_HEADER_HYGIENE_FIELDS)
            .chain(std::iter::once(b",".as_slice()));
        assert_eq!(
            prepartition_connection_nominations(malformed_field_over),
            Err(HeaderHygieneError::LimitExceeded)
        );

        let exact_value_len = MAX_HEADER_HYGIENE_BYTES - "connection".len();
        let mut exact_value = Vec::with_capacity(exact_value_len + 1);
        let full_tokens = exact_value_len / 257;
        let final_token_len = exact_value_len % 257;
        for _ in 0..full_tokens {
            exact_value.extend(std::iter::repeat_n(b'a', 256));
            exact_value.push(b',');
        }
        exact_value.extend(std::iter::repeat_n(b'b', final_token_len));
        assert_eq!(exact_value.len(), exact_value_len);
        assert_eq!(
            prepartition_connection_nominations(std::iter::once(exact_value.as_slice()))
                .unwrap()
                .len(),
            2
        );
        exact_value.push(b'x');
        assert_eq!(
            prepartition_connection_nominations(std::iter::once(exact_value.as_slice())),
            Err(HeaderHygieneError::LimitExceeded)
        );
    }

    #[test]
    fn connection_nomination_count_is_bounded_independently_of_wire_bytes() {
        let mut value = (0..MAX_HEADER_HYGIENE_FIELDS)
            .map(|index| format!("x{index:x}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(value.len() < MAX_HEADER_HYGIENE_BYTES - "connection".len());
        assert_eq!(
            prepartition_connection_nominations([value.as_bytes()])
                .unwrap()
                .len(),
            MAX_HEADER_HYGIENE_FIELDS
        );
        write!(&mut value, ",x{MAX_HEADER_HYGIENE_FIELDS:x}").unwrap();
        assert_eq!(
            prepartition_connection_nominations([value.as_bytes()]),
            Err(HeaderHygieneError::LimitExceeded)
        );
        assert!(matches!(
            sanitize_request_head(
                HttpVersion::Http11,
                method("GET"),
                vec![field("connection", value.as_bytes()).unwrap()],
            ),
            Err(HeaderHygieneError::LimitExceeded)
        ));
    }

    #[test]
    fn caller_credential_classification_is_shared_and_exact() {
        assert!(is_prepartition_caller_credential_header(
            "Proxy-Authorization"
        ));
        assert!(!is_prepartition_caller_credential_header("authorization"));
        assert!(!is_prepartition_caller_credential_header(
            "proxy-authenticate"
        ));
    }

    fn value<'a>(headers: &'a [HeaderField], name: &str) -> Option<&'a [u8]> {
        headers
            .iter()
            .find(|field| field.name().as_str() == name)
            .map(|field| field.value().as_bytes())
    }

    #[test]
    fn request_hygiene_derives_h1_and_h2_targets() {
        let origin =
            canonicalize_http_url("https://EXAMPLE.com:8443/a%2fb/../c?project=group%2fproject")
                .unwrap();
        let sanitized = sanitize_request_head(
            HttpVersion::Http11,
            method("GET"),
            fields(&[
                ("host", b"client.example"),
                ("connection", b"keep-alive, x-private"),
                ("x-private", b"remove"),
                ("authorization", b"Bearer secret"),
            ]),
        )
        .unwrap();
        let prepared = prepare_request_head(
            sanitized,
            &origin,
            &Route::direct_origin(),
            HttpProtocol::Http1,
        )
        .unwrap();
        assert_eq!(
            prepared.target().form(),
            PreparedRequestTargetForm::Http1Origin
        );
        assert_eq!(prepared.target().rendered(), "/c?project=group%2Fproject");
        assert_eq!(
            value(prepared.headers(), "host"),
            Some(b"example.com:8443".as_slice())
        );
        assert!(value(prepared.headers(), "connection").is_none());
        assert!(value(prepared.headers(), "x-private").is_none());

        let parent = Route::GenericParent {
            target: canonicalize_http_url("http://parent.example/").unwrap(),
            security: http_access_types::TransportSecurity::Cleartext,
        };
        let sanitized = sanitize_request_head(
            HttpVersion::Http11,
            method("GET"),
            fields(&[("host", b"client.example")]),
        )
        .unwrap();
        let clear_origin = canonicalize_http_url("http://example.com/a?q=1").unwrap();
        let prepared =
            prepare_request_head(sanitized, &clear_origin, &parent, HttpProtocol::Http1).unwrap();
        assert_eq!(
            prepared.target().form(),
            PreparedRequestTargetForm::Http1Absolute
        );
        assert_eq!(prepared.target().rendered(), clear_origin.as_str());

        let sanitized = sanitize_request_head(
            HttpVersion::Http11,
            method("GET"),
            fields(&[("host", b"client.example")]),
        )
        .unwrap();
        let prepared = prepare_request_head(
            sanitized,
            &origin,
            &Route::direct_origin(),
            HttpProtocol::Http2,
        )
        .unwrap();
        assert_eq!(prepared.target().form(), PreparedRequestTargetForm::Http2);
        assert_eq!(prepared.target().rendered(), origin.as_str());
        assert!(value(prepared.headers(), "host").is_none());
    }

    #[test]
    fn direct_endpoint_route_keeps_logical_http_authority_and_target() {
        let origin =
            canonicalize_http_url("https://logical.example:9443/v1/items?limit=10").unwrap();
        let endpoint = http_access_types::DirectConnectEndpoint::new(
            http_access_types::CanonicalHost::new("physical.example").unwrap(),
            std::num::NonZeroU16::new(8443).unwrap(),
        )
        .unwrap();
        let route = Route::direct_endpoint(http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new("logical-backend").unwrap(),
            endpoint,
            http_access_types::DirectEndpointTransport::Https,
            None,
        ));

        let h1 = prepare_request_head(
            sanitize_request_head(
                HttpVersion::Http11,
                method("GET"),
                fields(&[("host", b"attacker.example")]),
            )
            .unwrap(),
            &origin,
            &route,
            HttpProtocol::Http1,
        )
        .unwrap();
        assert_eq!(h1.target().form(), PreparedRequestTargetForm::Http1Origin);
        assert_eq!(h1.target().rendered(), "/v1/items?limit=10");
        assert_eq!(
            value(h1.headers(), "host"),
            Some(b"logical.example:9443".as_slice())
        );

        let h2 = prepare_request_head(
            sanitize_request_head(HttpVersion::Http2, method("GET"), Vec::new()).unwrap(),
            &origin,
            &route,
            HttpProtocol::Http2,
        )
        .unwrap();
        assert_eq!(h2.target().form(), PreparedRequestTargetForm::Http2);
        assert_eq!(h2.target().rendered(), origin.as_str());
        assert!(value(h2.headers(), "host").is_none());
    }

    #[test]
    fn direct_endpoint_upstream_authority_controls_h1_h2_and_upgrade_only() {
        let origin =
            canonicalize_http_url("https://logical.example:9443/socket?version=1").unwrap();
        let endpoint = http_access_types::NamedDirectConnectEndpoint::new(
            http_access_types::DirectEndpointId::new("virtual-backend").unwrap(),
            http_access_types::DirectConnectEndpoint::new(
                http_access_types::CanonicalHost::new("192.0.2.20").unwrap(),
                std::num::NonZeroU16::new(8443).unwrap(),
            )
            .unwrap(),
            http_access_types::DirectEndpointTransport::Https,
            Some(
                http_access_types::DirectEndpointUpstreamAuthority::new(
                    http_access_types::CanonicalHost::new("upstream.example").unwrap(),
                )
                .unwrap(),
            ),
        );
        let route = Route::direct_endpoint(endpoint);

        let h1 = prepare_request_head(
            sanitize_request_head(HttpVersion::Http11, method("GET"), Vec::new()).unwrap(),
            &origin,
            &route,
            HttpProtocol::Http1,
        )
        .unwrap();
        assert_eq!(h1.target().rendered(), "/socket?version=1");
        assert_eq!(
            value(h1.headers(), "host"),
            Some(b"upstream.example".as_slice())
        );

        let h2 = prepare_request_head(
            sanitize_request_head(HttpVersion::Http2, method("GET"), Vec::new()).unwrap(),
            &origin,
            &route,
            HttpProtocol::Http2,
        )
        .unwrap();
        assert_eq!(
            h2.target().rendered(),
            "https://upstream.example/socket?version=1"
        );

        let upgrade = prepare_upgrade_request_head(
            sanitize_request_head(
                HttpVersion::Http11,
                method("GET"),
                fields(&[("connection", b"upgrade"), ("upgrade", b"websocket")]),
            )
            .unwrap(),
            &origin,
            &route,
            HttpProtocol::Http1,
        )
        .unwrap();
        assert_eq!(
            value(upgrade.headers(), "host"),
            Some(b"upstream.example".as_slice())
        );

        let cleartext_route =
            Route::direct_endpoint(http_access_types::NamedDirectConnectEndpoint::new(
                http_access_types::DirectEndpointId::new("cleartext-virtual-backend").unwrap(),
                http_access_types::DirectConnectEndpoint::new(
                    http_access_types::CanonicalHost::new("192.0.2.20").unwrap(),
                    std::num::NonZeroU16::new(8080).unwrap(),
                )
                .unwrap(),
                http_access_types::DirectEndpointTransport::Http,
                Some(
                    http_access_types::DirectEndpointUpstreamAuthority::new(
                        http_access_types::CanonicalHost::new("cleartext.example").unwrap(),
                    )
                    .unwrap(),
                ),
            ));
        let cleartext_h1 = prepare_request_head(
            sanitize_request_head(HttpVersion::Http11, method("GET"), Vec::new()).unwrap(),
            &origin,
            &cleartext_route,
            HttpProtocol::Http1,
        )
        .unwrap();
        assert_eq!(
            value(cleartext_h1.headers(), "host"),
            Some(b"cleartext.example".as_slice())
        );
        let cleartext_h2 = prepare_request_head(
            sanitize_request_head(HttpVersion::Http2, method("GET"), Vec::new()).unwrap(),
            &origin,
            &cleartext_route,
            HttpProtocol::Http2,
        )
        .unwrap();
        assert_eq!(
            cleartext_h2.target().rendered(),
            "http://cleartext.example/socket?version=1"
        );
        assert_eq!(
            origin.as_str(),
            "https://logical.example:9443/socket?version=1"
        );
    }

    #[test]
    fn direct_endpoint_h2_scheme_uses_actual_transport_for_all_logical_combinations() {
        for (logical_scheme, transport, expected_scheme) in [
            (
                HttpScheme::Http,
                http_access_types::DirectEndpointTransport::Http,
                "http",
            ),
            (
                HttpScheme::Http,
                http_access_types::DirectEndpointTransport::Https,
                "https",
            ),
            (
                HttpScheme::Https,
                http_access_types::DirectEndpointTransport::Http,
                "http",
            ),
            (
                HttpScheme::Https,
                http_access_types::DirectEndpointTransport::Https,
                "https",
            ),
        ] {
            let origin = CanonicalUrl::new(
                logical_scheme,
                http_access_types::CanonicalAuthority::new(
                    logical_scheme,
                    http_access_types::CanonicalHost::new("logical.example").unwrap(),
                    9443,
                )
                .unwrap(),
                "/v1/items",
                Some("limit=10".to_owned()),
            )
            .unwrap();
            let route = Route::direct_endpoint(http_access_types::NamedDirectConnectEndpoint::new(
                http_access_types::DirectEndpointId::new(format!("{expected_scheme}-backend"))
                    .unwrap(),
                http_access_types::DirectConnectEndpoint::new(
                    http_access_types::CanonicalHost::new("physical.example").unwrap(),
                    std::num::NonZeroU16::new(8443).unwrap(),
                )
                .unwrap(),
                transport,
                None,
            ));
            let h1 = prepare_request_head(
                sanitize_request_head(HttpVersion::Http11, method("GET"), Vec::new()).unwrap(),
                &origin,
                &route,
                HttpProtocol::Http1,
            )
            .unwrap();
            assert_eq!(h1.target().rendered(), "/v1/items?limit=10");
            assert_eq!(
                value(h1.headers(), "host"),
                Some(b"logical.example:9443".as_slice())
            );

            let prepared = prepare_request_head(
                sanitize_request_head(HttpVersion::Http2, method("GET"), Vec::new()).unwrap(),
                &origin,
                &route,
                HttpProtocol::Http2,
            )
            .unwrap();

            assert_eq!(
                prepared.target().rendered(),
                format!("{expected_scheme}://logical.example:9443/v1/items?limit=10")
            );
        }
    }

    #[test]
    fn h2_te_is_strict_and_protocol_translation_is_exact() {
        let origin = canonicalize_http_url("https://example.com/resource").unwrap();
        let sanitized = sanitize_request_head(
            HttpVersion::Http2,
            method("GET"),
            fields(&[("te", b" Trailers "), ("x-end", b"ok")]),
        )
        .unwrap();
        let prepared = prepare_request_head(
            sanitized,
            &origin,
            &Route::direct_origin(),
            HttpProtocol::Http2,
        )
        .unwrap();
        assert_eq!(
            value(prepared.headers(), "te"),
            Some(b"trailers".as_slice())
        );

        assert_eq!(
            sanitize_request_head(
                HttpVersion::Http2,
                method("GET"),
                fields(&[("te", b"trailers, gzip")]),
            )
            .err(),
            Some(HeaderHygieneError::InvalidTe)
        );

        let sanitized = sanitize_request_head(
            HttpVersion::Http2,
            method("GET"),
            fields(&[("te", b"trailers")]),
        )
        .unwrap();
        let prepared = prepare_request_head(
            sanitized,
            &origin,
            &Route::direct_origin(),
            HttpProtocol::Http1,
        )
        .unwrap();
        assert!(value(prepared.headers(), "te").is_none());

        let mut sanitized =
            sanitize_request_head(HttpVersion::Http11, method("GET"), Vec::new()).unwrap();
        sanitized.headers_mut().push(field("te", b"gzip").unwrap());
        assert_eq!(
            prepare_request_head(
                sanitized,
                &origin,
                &Route::direct_origin(),
                HttpProtocol::Http1
            )
            .err(),
            Some(HeaderHygieneError::Unsanitized)
        );
    }

    #[test]
    fn attacker_nominations_precede_trusted_changes_and_hop_injection_fails() {
        let origin = canonicalize_http_url("http://example.com/").unwrap();
        let mut sanitized = sanitize_request_head(
            HttpVersion::Http11,
            method("GET"),
            fields(&[("connection", b"x-injected"), ("x-injected", b"attacker")]),
        )
        .unwrap();
        assert!(value(sanitized.headers(), "x-injected").is_none());
        sanitized
            .headers_mut()
            .push(field("x-injected", b"trusted").unwrap());
        let prepared = prepare_request_head(
            sanitized,
            &origin,
            &Route::direct_origin(),
            HttpProtocol::Http1,
        )
        .unwrap();
        assert_eq!(
            value(prepared.headers(), "x-injected"),
            Some(b"trusted".as_slice())
        );

        let mut sanitized =
            sanitize_request_head(HttpVersion::Http11, method("GET"), Vec::new()).unwrap();
        sanitized
            .headers_mut()
            .push(field("connection", b"close").unwrap());
        assert_eq!(
            prepare_request_head(
                sanitized,
                &origin,
                &Route::direct_origin(),
                HttpProtocol::Http1
            )
            .err(),
            Some(HeaderHygieneError::Unsanitized)
        );
    }

    #[test]
    fn upgrades_preserve_request_spelling_and_validate_response() {
        let origin = canonicalize_http_url("https://example.com/socket").unwrap();
        let sanitized = sanitize_request_head(
            HttpVersion::Http11,
            method("GET"),
            fields(&[
                ("connection", b"Upgrade, x-private"),
                ("upgrade", b"WebSocket/13"),
                ("x-private", b"remove"),
            ]),
        )
        .unwrap();
        assert_eq!(
            sanitized.upgrade_protocol().unwrap().as_str(),
            "WebSocket/13"
        );
        let prepared = prepare_upgrade_request_head(
            sanitized,
            &origin,
            &Route::direct_origin(),
            HttpProtocol::Http1,
        )
        .unwrap();
        assert_eq!(
            value(prepared.headers(), "connection"),
            Some(b"upgrade".as_slice())
        );
        assert_eq!(
            value(prepared.headers(), "upgrade"),
            Some(b"WebSocket/13".as_slice())
        );

        let response = prepare_upgrade_response_headers(
            101,
            fields(&[
                ("connection", b"x-private, Upgrade"),
                ("upgrade", b"websocket/13"),
                ("x-private", b"remove"),
            ]),
            prepared.upgrade_protocol().unwrap(),
        )
        .unwrap();
        assert_eq!(value(&response, "connection"), Some(b"upgrade".as_slice()));
        assert_eq!(
            value(&response, "upgrade"),
            Some(b"WebSocket/13".as_slice())
        );
        assert!(value(&response, "x-private").is_none());

        let sanitized = sanitize_request_head(
            HttpVersion::Http11,
            method("GET"),
            fields(&[("connection", b"upgrade"), ("upgrade", b"websocket")]),
        )
        .unwrap();
        assert_eq!(
            prepare_request_head(
                sanitized,
                &origin,
                &Route::direct_origin(),
                HttpProtocol::Http1
            )
            .err(),
            Some(HeaderHygieneError::UpgradeUnsupported)
        );
        assert_eq!(
            prepare_upgrade_response_headers(
                200,
                fields(&[("connection", b"upgrade"), ("upgrade", b"websocket")]),
                prepared.upgrade_protocol().unwrap(),
            )
            .err(),
            Some(HeaderHygieneError::InvalidUpgrade)
        );
        assert_eq!(
            prepare_upgrade_response_headers(
                101,
                fields(&[("connection", b"upgrade"), ("upgrade", b"other")]),
                prepared.upgrade_protocol().unwrap(),
            )
            .err(),
            Some(HeaderHygieneError::InvalidUpgrade)
        );
    }

    #[test]
    fn connect_and_connection_token_errors_fail_closed() {
        assert_eq!(
            sanitize_request_head(HttpVersion::Http11, method("CONNECT"), Vec::new()).err(),
            Some(HeaderHygieneError::ConnectUnsupported)
        );
        assert!(
            sanitize_connect_request_head(
                HttpVersion::Http11,
                method("CONNECT"),
                fields(&[("connection", b"keep-alive")]),
            )
            .is_ok()
        );
        assert_eq!(
            sanitize_connect_request_head(HttpVersion::Http2, method("CONNECT"), Vec::new()).err(),
            Some(HeaderHygieneError::UnsupportedVersion)
        );
        assert_eq!(
            sanitize_request_head(
                HttpVersion::Http11,
                method("GET"),
                fields(&[("connection", b"keep-alive,,x-private")]),
            )
            .err(),
            Some(HeaderHygieneError::InvalidConnection)
        );
        assert_eq!(trim_http_ows(b" \tupgrade\t "), b"upgrade");
        assert_eq!(
            trim_http_ows(b"\xc2\xa0upgrade\xc2\xa0"),
            b"\xc2\xa0upgrade\xc2\xa0"
        );
    }

    #[test]
    fn response_cleanup_tolerates_bad_nominations_and_bounds_are_enforced() {
        let response = sanitize_response_headers(fields(&[
            ("connection", b"bad token, x-private"),
            ("x-private", b"remove"),
            ("proxy-authenticate", b"secret"),
            ("x-end", b"visible"),
        ]))
        .unwrap();
        assert!(value(&response, "connection").is_none());
        assert!(value(&response, "proxy-authenticate").is_none());
        assert!(value(&response, "x-private").is_none());
        assert_eq!(value(&response, "x-end"), Some(b"visible".as_slice()));

        let too_many = (0..=MAX_HEADER_HYGIENE_FIELDS)
            .map(|_| field("x", b"").unwrap())
            .collect();
        assert_eq!(
            sanitize_response_headers(too_many).err(),
            Some(HeaderHygieneError::LimitExceeded)
        );

        let oversized = format!(
            "http://example.com/{}",
            "a".repeat(MAX_REQUEST_TARGET_BYTES)
        );
        let origin = canonicalize_http_url(&oversized).unwrap();
        let sanitized =
            sanitize_request_head(HttpVersion::Http11, method("GET"), Vec::new()).unwrap();
        assert_eq!(
            prepare_request_head(
                sanitized,
                &origin,
                &Route::direct_origin(),
                HttpProtocol::Http1
            )
            .err(),
            Some(HeaderHygieneError::LimitExceeded)
        );
    }

    #[test]
    fn response_nomination_amplification_drops_all_fields_on_saturation() {
        let mut connection = (0..MAX_HEADER_HYGIENE_FIELDS)
            .map(|index| format!("x{index:x}"))
            .collect::<Vec<_>>()
            .join(",");
        let response = sanitize_response_headers(vec![
            field("connection", connection.as_bytes()).unwrap(),
            field("x-end", b"visible").unwrap(),
        ])
        .unwrap();
        assert_eq!(value(&response, "x-end"), Some(b"visible".as_slice()));

        write!(&mut connection, ",x{MAX_HEADER_HYGIENE_FIELDS:x}").unwrap();
        let response = sanitize_response_headers(vec![
            field("connection", connection.as_bytes()).unwrap(),
            field("x-end", b"must-not-survive").unwrap(),
        ])
        .unwrap();
        assert_eq!(response, [] as [http_access_types::HeaderField; 0]);
    }

    #[test]
    fn prepared_target_debug_redacts_path_and_query() {
        let origin =
            canonicalize_http_url("https://example.com/private/path?token=secret").unwrap();
        let sanitized =
            sanitize_request_head(HttpVersion::Http11, method("GET"), Vec::new()).unwrap();
        let prepared = prepare_request_head(
            sanitized,
            &origin,
            &Route::direct_origin(),
            HttpProtocol::Http1,
        )
        .unwrap();
        let debug = format!("{prepared:?}");
        assert!(!debug.contains("private"));
        assert!(!debug.contains("secret"));
        assert!(debug.contains("<redacted>"));
    }

    fn fixture_version(version: FixtureHttpVersion) -> HttpVersion {
        match version {
            FixtureHttpVersion::Http10 => HttpVersion::Http10,
            FixtureHttpVersion::Http11 => HttpVersion::Http11,
            FixtureHttpVersion::Http2 => HttpVersion::Http2,
        }
    }

    fn fixture_protocol(version: FixtureHttpVersion) -> HttpProtocol {
        match version {
            FixtureHttpVersion::Http10 | FixtureHttpVersion::Http11 => HttpProtocol::Http1,
            FixtureHttpVersion::Http2 => HttpProtocol::Http2,
        }
    }

    fn fixture_fields(values: &[RawField]) -> Vec<HeaderField> {
        values
            .iter()
            .map(|field| {
                HeaderField::new(
                    HeaderName::new(String::from_utf8(field.name_hex.as_bytes().to_vec()).unwrap())
                        .unwrap(),
                    HeaderValue::new(field.value_hex.as_bytes().to_vec()).unwrap(),
                )
            })
            .collect()
    }

    fn raw_fields(values: &[HeaderField]) -> Vec<(Vec<u8>, Vec<u8>)> {
        values
            .iter()
            .map(|field| {
                (
                    field.name().as_str().as_bytes().to_vec(),
                    field.value().as_bytes().to_vec(),
                )
            })
            .collect()
    }

    #[test]
    fn translation_matches_the_shared_fixture_corpus() {
        for case in load_translation_suite().unwrap().into_cases() {
            let origin = canonicalize_http_url(&case.input.target).unwrap();
            let actual = sanitize_request_head(
                fixture_version(case.input.from),
                method(&case.input.method),
                fixture_fields(&case.input.fields),
            )
            .and_then(|sanitized| {
                prepare_request_head(
                    sanitized,
                    &origin,
                    &Route::direct_origin(),
                    fixture_protocol(case.input.to),
                )
            });
            match (actual, case.expected) {
                (Ok(actual), TranslationOutcome::Accepted { value }) => {
                    assert_eq!(
                        actual.target().path_and_query(),
                        value.target,
                        "{}",
                        case.id
                    );
                    let expected = value
                        .fields
                        .iter()
                        .map(|field| {
                            (
                                field.name_hex.as_bytes().to_vec(),
                                field.value_hex.as_bytes().to_vec(),
                            )
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(raw_fields(actual.headers()), expected, "{}", case.id);
                    assert_eq!(case.input.body_hex, value.body_hex, "{}", case.id);
                    assert_eq!(case.input.trailers, value.trailers, "{}", case.id);
                }
                (
                    Err(HeaderHygieneError::InvalidTe),
                    TranslationOutcome::Rejected {
                        error: TranslationErrorCode::InvalidTeField,
                    },
                ) => {}
                (actual, expected) => panic!("{}: {actual:?} did not match {expected:?}", case.id),
            }
        }
    }
}
