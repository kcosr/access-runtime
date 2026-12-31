use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use http_access_types::{CanonicalAuthority, CanonicalHost, CanonicalUrl, HttpScheme};
use idna::domain_to_ascii_strict;
use regex::Regex;

/// The executable normalization contract implemented by this crate.
pub const NORMALIZATION_CONTRACT_VERSION: u16 = 2;

/// A sanitized URL normalization failure.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    /// The input was not an absolute HTTP URL or a valid request-target part.
    #[error("invalid absolute HTTP/HTTPS URL")]
    Parse,
    /// Only HTTP and HTTPS schemes are accepted.
    #[error("URL scheme must be http or https")]
    Scheme,
    /// User information is forbidden.
    #[error("URL userinfo is not allowed")]
    UserInfo,
    /// Fragments are forbidden.
    #[error("URL fragments are not allowed")]
    Fragment,
    /// The host was missing or invalid.
    #[error("URL is missing a valid host")]
    Host,
    /// A port was missing, zero, or invalid.
    #[error("URL port must be a nonzero integer")]
    Port,
    /// A percent escape was malformed.
    #[error("URL contains an invalid percent escape")]
    PercentEscape,
    /// A raw or decoded component byte was forbidden.
    #[error("URL contains a forbidden raw component byte")]
    ComponentByte,
    /// A path could acquire a second meaning if decoded again.
    #[error("invalid_url_ambiguous_double_encoding")]
    AmbiguousDoubleEncoding,
    /// A URL pattern was invalid.
    #[error("invalid URL pattern")]
    Pattern,
}

/// Canonicalizes an absolute HTTP or HTTPS URL.
///
/// ```
/// use http_access_url::canonicalize_http_url;
///
/// let url = canonicalize_http_url("https://EXAMPLE.com:443/%7eme").unwrap();
/// assert_eq!(url.as_str(), "https://example.com/~me");
/// assert!(canonicalize_http_url("https://example.com/%252f").is_err());
/// ```
///
/// # Errors
///
/// Returns a sanitized [`UrlError`] when the input violates the normalization
/// contract.
pub fn canonicalize_http_url(raw: &str) -> Result<CanonicalUrl, UrlError> {
    if raw.trim() != raw || raw.contains('\\') || raw.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(UrlError::ComponentByte);
    }
    if raw.contains('#') {
        return Err(UrlError::Fragment);
    }
    let (raw_scheme, remainder) = raw.split_once("://").ok_or(UrlError::Parse)?;
    let scheme = parse_scheme(raw_scheme)?;
    let authority_end = remainder.find(['/', '?']).unwrap_or(remainder.len());
    let raw_authority = &remainder[..authority_end];
    if raw_authority.is_empty() {
        return Err(UrlError::Host);
    }
    if raw_authority.contains('@') {
        return Err(UrlError::UserInfo);
    }
    let authority = canonicalize_http_authority(scheme, raw_authority)?;
    canonicalize_target_parts(scheme, authority, &remainder[authority_end..])
}

/// Canonicalizes an HTTP authority for `scheme`.
///
/// # Errors
///
/// Returns a sanitized [`UrlError`] when the authority has an invalid host,
/// port, delimiter, or forbidden component.
pub fn canonicalize_http_authority(
    scheme: HttpScheme,
    raw: &str,
) -> Result<CanonicalAuthority, UrlError> {
    if raw.contains('@') {
        return Err(UrlError::UserInfo);
    }
    if raw.contains('#') {
        return Err(UrlError::Fragment);
    }
    if raw.trim() != raw
        || raw.is_empty()
        || raw.contains(['/', '?', '\\'])
        || raw.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(UrlError::Host);
    }

    let (raw_host, authored_port) = split_authority(raw)?;
    let host = canonical_host(raw_host)?;
    CanonicalAuthority::new(
        scheme,
        CanonicalHost::new(host).map_err(|_| UrlError::Host)?,
        authored_port.unwrap_or_else(|| scheme.default_port()),
    )
    .map_err(|_| UrlError::Host)
}

pub(crate) fn authority_has_explicit_port(raw: &str) -> Result<bool, UrlError> {
    split_authority(raw).map(|(_, port)| port.is_some())
}

/// Canonicalizes a TLS server name without accepting an authority or IP-literal brackets.
///
/// # Errors
///
/// Returns a sanitized [`UrlError`] when the value is not a canonicalizable DNS
/// server name or IP address.
pub fn canonicalize_tls_server_name(raw: &str) -> Result<CanonicalHost, UrlError> {
    if raw.trim() != raw
        || raw.is_empty()
        || raw.contains(['/', '?', '#', '\\', '@', '[', ']'])
        || raw.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(UrlError::Host);
    }
    if raw.contains(':') {
        let address = raw.parse::<Ipv6Addr>().map_err(|_| UrlError::Host)?;
        if is_deprecated_ipv4_compatible(address) {
            return Err(UrlError::Host);
        }
        let canonical = address
            .to_ipv4_mapped()
            .map_or_else(|| address.to_string(), |mapped| mapped.to_string());
        return CanonicalHost::new(canonical).map_err(|_| UrlError::Host);
    }
    CanonicalHost::new(canonical_host(raw)?).map_err(|_| UrlError::Host)
}

/// Canonicalizes a URL assembled from already separated protocol fields.
///
/// # Errors
///
/// Returns a sanitized [`UrlError`] when either separated component violates
/// the normalization contract.
pub fn canonicalize_http_url_from_parts(
    scheme: HttpScheme,
    raw_authority: &str,
    raw_path_and_query: &str,
) -> Result<CanonicalUrl, UrlError> {
    let authority = canonicalize_http_authority(scheme, raw_authority)?;
    canonicalize_target_parts(scheme, authority, raw_path_and_query)
}

fn canonicalize_target_parts(
    scheme: HttpScheme,
    authority: CanonicalAuthority,
    raw_target: &str,
) -> Result<CanonicalUrl, UrlError> {
    if raw_target.contains('#') {
        return Err(UrlError::Fragment);
    }
    let target = if raw_target.is_empty() {
        "/"
    } else {
        raw_target
    };
    let (raw_path, raw_query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let path = normalize_path(raw_path)?;
    let query = raw_query
        .map(|query| normalize_component(query, ComponentKind::Query))
        .transpose()?;
    CanonicalUrl::new(scheme, authority, path, query).map_err(|_| UrlError::Parse)
}

/// A compiled canonical URL glob.
#[derive(Debug, Clone)]
pub struct CompiledUrlPattern {
    authored: String,
    match_all: bool,
    scheme: HttpScheme,
    port: u16,
    host: HostPattern,
    path_pattern: Option<String>,
    path: Regex,
    query: Option<Regex>,
}

#[derive(Debug, Clone)]
enum HostPattern {
    Exact(String),
    Labels {
        patterns: Vec<HostLabelPattern>,
        has_recursive: bool,
    },
}

#[derive(Debug, Clone)]
enum HostLabelPattern {
    Exact(String),
    One,
    Recursive,
    Local(Regex),
}

impl CompiledUrlPattern {
    /// Compiles a URL glob. `**` alone matches every canonical URL.
    ///
    /// # Errors
    ///
    /// Returns a sanitized [`UrlError`] when the pattern is not a supported
    /// canonical component-aware glob.
    pub fn compile(raw: &str) -> Result<Self, UrlError> {
        if raw == "**" {
            let empty_path = Regex::new("^$").map_err(|_| UrlError::Pattern)?;
            return Ok(Self {
                authored: raw.to_owned(),
                match_all: true,
                scheme: HttpScheme::Http,
                port: 80,
                host: HostPattern::Exact(String::new()),
                path_pattern: None,
                path: empty_path,
                query: None,
            });
        }
        if raw.is_empty() || raw.contains('\\') || raw.bytes().any(|b| b.is_ascii_control()) {
            return Err(UrlError::Pattern);
        }
        if raw.contains('#') {
            return Err(UrlError::Fragment);
        }
        let (raw_scheme, remainder) = raw.split_once("://").ok_or(UrlError::Parse)?;
        if raw_scheme.contains('*') {
            return Err(UrlError::Pattern);
        }
        let scheme = parse_scheme(raw_scheme)?;
        let authority_end = remainder.find(['/', '?']).unwrap_or(remainder.len());
        let raw_authority = &remainder[..authority_end];
        if raw_authority.is_empty() {
            return Err(UrlError::Host);
        }
        if raw_authority.contains('@') {
            return Err(UrlError::UserInfo);
        }
        let (raw_host, authored_port) = split_authority(raw_authority)?;
        let host = compile_host_pattern(raw_host)?;
        let target = &remainder[authority_end..];
        let (raw_path, raw_query) = match target.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (target, None),
        };
        let path_pattern =
            normalize_pattern_path(if raw_path.is_empty() { "/" } else { raw_path })?;
        let path = compile_component_glob(&path_pattern, ComponentKind::Path)?;
        let query = raw_query
            .map(|query| {
                normalize_component(query, ComponentKind::Query)
                    .and_then(|query| compile_component_glob(&query, ComponentKind::Query))
            })
            .transpose()?;
        Ok(Self {
            authored: raw.to_owned(),
            match_all: false,
            scheme,
            port: authored_port.unwrap_or_else(|| scheme.default_port()),
            host,
            path_pattern: Some(path_pattern),
            path,
            query,
        })
    }

    /// Tests a canonical URL against this pattern.
    #[must_use]
    pub fn is_match(&self, url: &CanonicalUrl) -> bool {
        self.match_all
            || (self.scheme == url.scheme()
                && self.port == url.authority().effective_port()
                && self.host.is_match(url.authority().host().as_str())
                && self.path.is_match(url.path())
                && match (&self.query, url.query()) {
                    (None, _) => true,
                    (Some(pattern), Some(query)) => pattern.is_match(query),
                    (Some(_), None) => false,
                })
    }

    /// Returns the pattern exactly as authored.
    #[must_use]
    pub fn authored(&self) -> &str {
        &self.authored
    }

    /// Returns the normalized path component pattern.
    ///
    /// The whole-pattern `**` has no individual path component and returns
    /// `None`.
    #[must_use]
    pub fn path_pattern(&self) -> Option<&str> {
        self.path_pattern.as_deref()
    }

    /// Returns the exact HTTP scheme constrained by this pattern.
    ///
    /// The whole-pattern `**` matches both supported schemes and returns
    /// `None`.
    #[must_use]
    pub const fn scheme(&self) -> Option<HttpScheme> {
        if self.match_all {
            None
        } else {
            Some(self.scheme)
        }
    }
}

impl HostPattern {
    fn is_match(&self, host: &str) -> bool {
        match self {
            Self::Exact(expected) => expected == host,
            Self::Labels {
                patterns,
                has_recursive,
            } => {
                if host.parse::<IpAddr>().is_ok() {
                    return false;
                }
                if !has_recursive {
                    let labels = host.split('.');
                    return patterns.len() == labels.clone().count()
                        && patterns
                            .iter()
                            .zip(labels)
                            .all(|(pattern, label)| host_label_matches(pattern, label));
                }
                let labels: Vec<&str> = host.split('.').collect();
                let width = labels.len() + 1;
                let mut memo = vec![None; (patterns.len() + 1) * width];
                match_host_labels(patterns, &labels, 0, 0, width, &mut memo)
            }
        }
    }
}

fn host_label_matches(pattern: &HostLabelPattern, label: &str) -> bool {
    match pattern {
        HostLabelPattern::Exact(expected) => expected == label,
        HostLabelPattern::One => true,
        HostLabelPattern::Local(regex) => regex.is_match(label),
        HostLabelPattern::Recursive => false,
    }
}

fn match_host_labels(
    patterns: &[HostLabelPattern],
    labels: &[&str],
    pattern_index: usize,
    label_index: usize,
    width: usize,
    memo: &mut [Option<bool>],
) -> bool {
    let memo_index = pattern_index * width + label_index;
    if let Some(result) = memo[memo_index] {
        return result;
    }
    let result = if pattern_index == patterns.len() {
        label_index == labels.len()
    } else {
        match &patterns[pattern_index] {
            HostLabelPattern::Recursive => ((label_index + 1)..=labels.len()).any(|next| {
                match_host_labels(patterns, labels, pattern_index + 1, next, width, memo)
            }),
            pattern if label_index < labels.len() => {
                host_label_matches(pattern, labels[label_index])
                    && match_host_labels(
                        patterns,
                        labels,
                        pattern_index + 1,
                        label_index + 1,
                        width,
                        memo,
                    )
            }
            _ => false,
        }
    };
    memo[memo_index] = Some(result);
    result
}

fn parse_scheme(raw: &str) -> Result<HttpScheme, UrlError> {
    match raw.to_ascii_lowercase().as_str() {
        "http" => Ok(HttpScheme::Http),
        "https" => Ok(HttpScheme::Https),
        _ => Err(UrlError::Scheme),
    }
}

fn canonical_host(raw: &str) -> Result<String, UrlError> {
    let host = raw.strip_suffix('.').unwrap_or(raw);
    if host.is_empty() {
        return Err(UrlError::Host);
    }
    if let Some(literal) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let address = literal.parse::<Ipv6Addr>().map_err(|_| UrlError::Host)?;
        if is_deprecated_ipv4_compatible(address) {
            return Err(UrlError::Host);
        }
        return Ok(address
            .to_ipv4_mapped()
            .map_or_else(|| address.to_string(), |mapped| mapped.to_string()));
    }
    if host.contains(':') {
        return Err(UrlError::Host);
    }
    if is_strict_ipv4_shape(host) {
        return host
            .parse::<Ipv4Addr>()
            .map(|address| address.to_string())
            .map_err(|_| UrlError::Host);
    }
    if is_legacy_ipv4_spelling(host) {
        return Err(UrlError::Host);
    }
    let domain = domain_to_ascii_strict(host)
        .map_err(|_| UrlError::Host)?
        .to_ascii_lowercase();
    validate_dns_name(&domain)?;
    Ok(domain)
}

fn is_deprecated_ipv4_compatible(address: Ipv6Addr) -> bool {
    let octets = address.octets();
    octets[..12].iter().all(|octet| *octet == 0)
        && address != Ipv6Addr::UNSPECIFIED
        && address != Ipv6Addr::LOCALHOST
}

fn is_strict_ipv4_shape(host: &str) -> bool {
    host.split('.').count() == 4
        && host
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn is_legacy_ipv4_spelling(host: &str) -> bool {
    let parts: Vec<_> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let Some(numbers) = parts
        .iter()
        .map(|part| parse_legacy_ipv4_number(part))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    if numbers[..numbers.len() - 1]
        .iter()
        .any(|number| *number > 255)
    {
        return false;
    }
    numbers[numbers.len() - 1] < (1u64 << (8 * (5 - numbers.len())))
}

fn parse_legacy_ipv4_number(raw: &str) -> Option<u64> {
    let (digits, radix) =
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (hex, 16)
        } else if raw.len() > 1 && raw.starts_with('0') {
            (&raw[1..], 8)
        } else {
            (raw, 10)
        };
    if digits.is_empty() {
        return (raw == "0").then_some(0);
    }
    u64::from_str_radix(digits, radix).ok()
}

fn validate_dns_name(host: &str) -> Result<(), UrlError> {
    if host.is_empty() || host.len() > 253 {
        return Err(UrlError::Host);
    }
    host.split('.').try_for_each(validate_dns_label)
}

fn validate_dns_label(label: &str) -> Result<(), UrlError> {
    let bytes = label.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
    {
        return Err(UrlError::Host);
    }
    Ok(())
}

fn split_authority(authority: &str) -> Result<(&str, Option<u16>), UrlError> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or(UrlError::Host)?;
        let host = &authority[..=end];
        let suffix = &authority[end + 1..];
        return if suffix.is_empty() {
            Ok((host, None))
        } else {
            Ok((
                host,
                Some(parse_port(suffix.strip_prefix(':').ok_or(UrlError::Port)?)?),
            ))
        };
    }
    if authority.matches(':').count() > 1 {
        return Err(UrlError::Host);
    }
    match authority.rsplit_once(':') {
        Some((host, raw_port)) => Ok((host, Some(parse_port(raw_port)?))),
        None => Ok((authority, None)),
    }
}

fn parse_port(raw: &str) -> Result<u16, UrlError> {
    if raw.contains('*') {
        return Err(UrlError::Pattern);
    }
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(UrlError::Port);
    }
    match raw.parse::<u16>() {
        Ok(0) | Err(_) => Err(UrlError::Port),
        Ok(port) => Ok(port),
    }
}

fn compile_host_pattern(raw: &str) -> Result<HostPattern, UrlError> {
    if !raw.contains('*') {
        return Ok(HostPattern::Exact(canonical_host(raw)?));
    }
    if raw.starts_with('[') || is_ipv4_shaped_glob(raw) {
        return Err(UrlError::Pattern);
    }
    let host = raw.strip_suffix('.').unwrap_or(raw);
    if host.is_empty() || host.len() > 253 {
        return Err(UrlError::Host);
    }
    let mut patterns = Vec::new();
    let mut canonical_length = 0usize;
    for raw_label in host.split('.') {
        if raw_label.is_empty() {
            return Err(UrlError::Host);
        }
        let (label, length) = match raw_label {
            "*" => (HostLabelPattern::One, 1),
            "**" => (HostLabelPattern::Recursive, 1),
            label if label.contains("**") => return Err(UrlError::Pattern),
            label if label.contains('*') => (
                HostLabelPattern::Local(compile_local_label(label)?),
                label.len(),
            ),
            label => {
                let label = canonical_literal_label(label)?;
                let length = label.len();
                (HostLabelPattern::Exact(label), length)
            }
        };
        patterns.push(label);
        canonical_length = canonical_length
            .checked_add(length)
            .and_then(|length| length.checked_add(usize::from(patterns.len() > 1)))
            .ok_or(UrlError::Host)?;
    }
    if canonical_length > 253 {
        return Err(UrlError::Host);
    }
    let has_recursive = patterns
        .iter()
        .any(|p| matches!(p, HostLabelPattern::Recursive));
    Ok(HostPattern::Labels {
        patterns,
        has_recursive,
    })
}

fn is_ipv4_shaped_glob(host: &str) -> bool {
    let labels: Vec<_> = host.split('.').collect();
    (1..=4).contains(&labels.len())
        && host.contains('*')
        && host.bytes().any(|byte| byte.is_ascii_digit())
        && labels.iter().all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'*')
        })
}

fn canonical_literal_label(raw: &str) -> Result<String, UrlError> {
    let label = domain_to_ascii_strict(raw).map_err(|_| UrlError::Host)?;
    if label.contains('.') {
        return Err(UrlError::Host);
    }
    let label = label.to_ascii_lowercase();
    validate_dns_label(&label)?;
    Ok(label)
}

fn compile_local_label(raw: &str) -> Result<Regex, UrlError> {
    if !raw.is_ascii()
        || raw.len() > 63
        || raw.bytes().any(|byte| {
            !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'*')
        })
    {
        return Err(UrlError::Pattern);
    }
    Regex::new(&format!("^{}$", glob_regex(raw, "[^.]*", "[^.]*"))).map_err(|_| UrlError::Pattern)
}

#[derive(Debug, Clone, Copy)]
enum ComponentKind {
    Path,
    Query,
}

fn compile_component_glob(raw: &str, kind: ComponentKind) -> Result<Regex, UrlError> {
    let (single, recursive) = match kind {
        ComponentKind::Path => ("[^/]*", ".*"),
        ComponentKind::Query => ("[^&]*", ".*"),
    };
    let expression = if matches!(kind, ComponentKind::Path) && raw.ends_with("/**") {
        let base = &raw[..raw.len() - 3];
        format!("{}(?:/.*)?", glob_regex(base, single, recursive))
    } else {
        glob_regex(raw, single, recursive)
    };
    Regex::new(&format!("^{expression}$")).map_err(|_| UrlError::Pattern)
}

fn normalize_pattern_path(path: &str) -> Result<String, UrlError> {
    let normalized = normalize_component(path, ComponentKind::Path)?;
    if !normalized.starts_with('/') {
        return Err(UrlError::Parse);
    }
    if normalized
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(UrlError::Pattern);
    }
    Ok(normalized)
}

fn glob_regex(raw: &str, single: &str, recursive: &str) -> String {
    let mut expression = String::new();
    let mut literals = String::new();
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'*' {
            expression.push_str(&regex::escape(&literals));
            literals.clear();
            if index + 1 < bytes.len() && bytes[index + 1] == b'*' {
                expression.push_str(recursive);
                index += 2;
            } else {
                expression.push_str(single);
                index += 1;
            }
        } else {
            literals.push(bytes[index] as char);
            index += 1;
        }
    }
    expression.push_str(&regex::escape(&literals));
    expression
}

fn normalize_path(path: &str) -> Result<String, UrlError> {
    let normalized = normalize_component(
        if path.is_empty() { "/" } else { path },
        ComponentKind::Path,
    )?;
    if !normalized.starts_with('/') {
        return Err(UrlError::Parse);
    }
    let mut segments = Vec::new();
    let count = normalized.split('/').count();
    for (index, segment) in normalized.split('/').enumerate() {
        let last = index + 1 == count;
        match segment {
            "." => {
                if last {
                    segments.push("");
                }
            }
            ".." => {
                if segments.len() > 1 {
                    segments.pop();
                }
                if last {
                    segments.push("");
                }
            }
            segment => segments.push(segment),
        }
    }
    let result = segments.join("/");
    Ok(if result.is_empty() {
        "/".to_owned()
    } else {
        result
    })
}

fn normalize_component(component: &str, kind: ComponentKind) -> Result<String, UrlError> {
    let bytes = component.as_bytes();
    let mut normalized = String::with_capacity(component.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' || byte.is_ascii_control() {
            return Err(UrlError::ComponentByte);
        }
        if byte != b'%' {
            if byte.is_ascii() && is_allowed_raw_component_byte(byte, kind) {
                normalized.push(byte as char);
            } else {
                normalized.push('%');
                normalized.push(hex_digit(byte >> 4));
                normalized.push(hex_digit(byte & 0x0f));
            }
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len() {
            return Err(UrlError::PercentEscape);
        }
        let high = hex_value(bytes[index + 1]).ok_or(UrlError::PercentEscape)?;
        let low = hex_value(bytes[index + 2]).ok_or(UrlError::PercentEscape)?;
        let decoded = (high << 4) | low;
        if decoded == 0 || decoded == b'\\' || decoded.is_ascii_control() {
            return Err(UrlError::ComponentByte);
        }
        if matches!(kind, ComponentKind::Path)
            && decoded == b'%'
            && index + 4 < bytes.len()
            && hex_value(bytes[index + 3]).is_some()
            && hex_value(bytes[index + 4]).is_some()
        {
            return Err(UrlError::AmbiguousDoubleEncoding);
        }
        if is_unreserved(decoded) {
            normalized.push(decoded as char);
        } else {
            normalized.push('%');
            normalized.push(hex_digit(high));
            normalized.push(hex_digit(low));
        }
        index += 3;
    }
    if matches!(kind, ComponentKind::Path) && contains_ambiguous_percent_shape(&normalized) {
        return Err(UrlError::AmbiguousDoubleEncoding);
    }
    Ok(normalized)
}

fn is_allowed_raw_component_byte(byte: u8, kind: ComponentKind) -> bool {
    is_unreserved(byte)
        || matches!(
            byte,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
        || byte == b'/'
        || (matches!(kind, ComponentKind::Query) && byte == b'?')
}

fn contains_ambiguous_percent_shape(value: &str) -> bool {
    let bytes = value.as_bytes();
    (0..bytes.len().saturating_sub(4)).any(|index| {
        bytes[index] == b'%'
            && bytes[index + 1..index + 3].eq_ignore_ascii_case(b"25")
            && hex_value(bytes[index + 3]).is_some()
            && hex_value(bytes[index + 4]).is_some()
    })
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_digit(value: u8) -> char {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    HEX[value as usize] as char
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, url: &str) -> bool {
        CompiledUrlPattern::compile(pattern)
            .unwrap()
            .is_match(&canonicalize_http_url(url).unwrap())
    }

    #[test]
    fn canonicalizes_scheme_authority_path_and_query_once() {
        let url =
            canonicalize_http_url("https://EXAMPLE.com.:443/a/%2e%2e/admin/%7eme/%3a?q=%61&x=%2f")
                .unwrap();
        assert_eq!(url.as_str(), "https://example.com/admin/~me/%3A?q=a&x=%2F");
        assert_eq!(url.authority().as_str(), "example.com");
        assert_eq!(url.path(), "/admin/~me/%3A");
        assert_eq!(url.query(), Some("q=a&x=%2F"));
    }

    #[test]
    fn preserves_encoded_delimiters_and_rejects_ambiguous_inputs() {
        let url = canonicalize_http_url("https://example.com/a%2fb%3fc%23d").unwrap();
        assert_eq!(url.path(), "/a%2Fb%3Fc%23d");
        for raw in [
            "https://example.com/a\\b",
            "https://example.com/a\u{1}b",
            "https://example.com/a%5cb",
            "https://example.com/a%01b",
            "https://example.com/a%255cb",
            "https://example.com/a%252Fb",
            "https://example.com/a%25%32%46b",
        ] {
            assert!(canonicalize_http_url(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn accepts_synthetic_workos_shaped_nested_query_state() {
        let raw = "https://api.workos.com/sso/authorize?state=%257B%2522nonce%2522%253A%2522regression-nonce%2522%257D";
        let url = canonicalize_http_url(raw).expect("nested query encoding is opaque");

        assert_eq!(url.as_str(), raw);
        assert_eq!(
            url.query(),
            Some("state=%257B%2522nonce%2522%253A%2522regression-nonce%2522%257D")
        );
    }

    #[test]
    fn canonicalizes_fragmented_nested_query_encoding() {
        let url = canonicalize_http_url(
            "https://example.test/oauth/callback?state=%25%37%42%25%32%32nonce%25%32%32%25%33%41ok%25%37%44",
        )
        .expect("fragmented nested query encoding is valid");

        assert_eq!(
            url.as_str(),
            "https://example.test/oauth/callback?state=%257B%2522nonce%2522%253Aok%257D"
        );
    }

    #[test]
    fn query_patterns_accept_and_match_nested_encoding_exactly() {
        assert!(matches(
            "https://example.test/oauth/callback?state=%25%37%42%25%32%32nonce%25%32%32%25%33%41ok%25%37%44",
            "https://example.test/oauth/callback?state=%257B%2522nonce%2522%253Aok%257D"
        ));
        assert!(!matches(
            "https://example.test/oauth/callback?state=%257B%2522nonce%2522%253Aok%257D",
            "https://example.test/oauth/callback?state=%257B%2522nonce%2522%253Ano%257D"
        ));
    }

    #[test]
    fn paths_still_reject_nested_encoding() {
        for raw in [
            "https://example.test/%252Fadmin",
            "https://example.test/%25%32%46admin",
            "https://example.test/a%255Cb",
        ] {
            assert_eq!(
                canonicalize_http_url(raw),
                Err(UrlError::AmbiguousDoubleEncoding),
                "{raw}"
            );
        }
        assert!(matches!(
            CompiledUrlPattern::compile("https://example.test/%252Fadmin"),
            Err(UrlError::AmbiguousDoubleEncoding)
        ));
    }

    #[test]
    fn canonicalizes_hosts_and_ports() {
        let idna = canonicalize_http_url("HTTPS://B\u{dc}CHER.example.:443/").unwrap();
        assert_eq!(idna.authority().host().as_str(), "xn--bcher-kva.example");
        assert_eq!(idna.authority().as_str(), "xn--bcher-kva.example");
        let mapped = canonicalize_http_url("http://[::ffff:127.0.0.1]:80/").unwrap();
        assert_eq!(mapped.authority().host().as_str(), "127.0.0.1");
        let v6 = canonicalize_http_url("https://[2001:0db8::1]:8443/").unwrap();
        assert_eq!(v6.authority().as_str(), "[2001:db8::1]:8443");
        assert_eq!(
            canonicalize_http_url("http://example.test:00080/")
                .unwrap()
                .as_str(),
            "http://example.test/"
        );
        assert_eq!(
            canonicalize_http_url("https://example.test:+443/"),
            Err(UrlError::Port)
        );
        for raw in ["http://127.1/", "http://0177.0.0.1/", "http://0x7f000001/"] {
            assert_eq!(canonicalize_http_url(raw), Err(UrlError::Host), "{raw}");
        }
    }

    #[test]
    fn canonicalizes_tls_dns_and_ip_server_names() {
        assert_eq!(
            canonicalize_tls_server_name("2001:0db8::1")
                .unwrap()
                .as_str(),
            "2001:db8::1"
        );
        assert_eq!(
            canonicalize_tls_server_name("::ffff:192.0.2.9")
                .unwrap()
                .as_str(),
            "192.0.2.9"
        );
        for raw in [
            "[2001:db8::1]",
            "example.test:443",
            "2001:db8::1%eth0",
            "::192.0.2.9",
        ] {
            assert_eq!(canonicalize_tls_server_name(raw), Err(UrlError::Host));
        }
    }

    #[test]
    fn explicit_default_port_has_one_canonical_identity() {
        let implicit = canonicalize_http_url("https://example.com/path").unwrap();
        let explicit = canonicalize_http_url("https://example.com:443/path").unwrap();
        assert_eq!(implicit, explicit);
        assert_eq!(implicit.as_str(), "https://example.com/path");
        assert_eq!(explicit.as_str(), implicit.as_str());
    }

    #[test]
    fn matches_safe_host_and_component_globs() {
        assert!(matches(
            "https://api.*.example.com/v1/**",
            "https://api.us.example.com/v1"
        ));
        assert!(matches(
            "https://**.example.com/**",
            "https://a.b.example.com/x/y"
        ));
        assert!(!matches(
            "https://*.example.com/**",
            "https://a.b.example.com/x"
        ));
        assert!(matches(
            "https://pre*post.example.com/items/*",
            "https://pre-mid-post.example.com/items/1"
        ));
        assert!(!matches(
            "https://*.example.com/a/*",
            "https://x.example.com/a/b/c"
        ));
        assert!(CompiledUrlPattern::compile("https://127.*.0.1/**").is_err());
    }

    #[test]
    fn exposes_normalized_component_constraints() {
        let pattern = CompiledUrlPattern::compile("https://example.test/a/%7eb/**?next=//x")
            .expect("valid component-aware pattern");
        assert_eq!(pattern.path_pattern(), Some("/a/~b/**"));
        assert_eq!(pattern.scheme(), Some(HttpScheme::Https));
        let match_all = CompiledUrlPattern::compile("**").expect("whole-pattern wildcard");
        assert_eq!(match_all.path_pattern(), None);
        assert_eq!(match_all.scheme(), None);
    }

    #[test]
    fn error_is_copy_closed_and_sanitized() {
        fn assert_copy<T: Copy + Eq>() {}
        assert_copy::<UrlError>();
        let input = "https://user:secret@example.com/";
        let error = canonicalize_http_url(input).unwrap_err();
        assert!(!error.to_string().contains(input));
    }
}
