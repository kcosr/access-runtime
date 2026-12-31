//! Private parent-hop credential publication and bounded HTTP challenge parsing.

use super::{
    AclProxyParentPresentation, AclProxyParentPresentationHandle, ForwardingError,
    SensitiveHeaderValueOwner, header_usage,
};
use base64::Engine;
use http::{HeaderMap, HeaderValue};
use http_access_types::{CredentialTransportRequirement, Route, TlsTrust, TransportSecurity};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Authentication behavior for a parent CONNECT request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParentProxyConnectMode {
    /// Answer a Basic challenge with one authenticated CONNECT on a fresh connection.
    Challenge,
    /// Send Basic credentials on the first CONNECT without retrying a rejection.
    Preemptive,
}

/// Sanitized rejection of an invalid parent credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("invalid parent proxy credential")]
pub struct ParentProxyCredentialError;

/// Sanitized classification of a parent proxy authentication failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParentAuthenticationFailure {
    /// No standard credential is configured for the parent.
    NotConfigured,
    /// The parent challenged an already authenticated request.
    CredentialsRejected,
    /// The parent did not offer a supported authentication scheme.
    SchemeUnsupported,
    /// Challenge fields were missing, malformed, or outside bounded limits.
    MalformedChallenge,
}

/// Move-only Basic credential owned by one activated forwarding generation.
pub struct ParentProxyBasicAuthentication {
    value: Arc<Zeroizing<Vec<u8>>>,
    mode: ParentProxyConnectMode,
    transport: CredentialTransportRequirement,
}

impl ParentProxyBasicAuthentication {
    /// Renders a username and password without retaining the unencoded password.
    ///
    /// Text is encoded as supplied UTF-8. A username cannot contain a colon.
    ///
    /// # Errors
    /// Rejects empty, oversized, non-UTF-8, or control-containing credentials.
    pub fn new(
        username: &str,
        password: &[u8],
        mode: ParentProxyConnectMode,
        transport: CredentialTransportRequirement,
    ) -> Result<Self, ParentProxyCredentialError> {
        if username.is_empty()
            || username.len() > 256
            || username.contains(':')
            || username.chars().any(char::is_control)
            || password.is_empty()
            || password.len() > 4096
            || std::str::from_utf8(password)
                .map_or(true, |password| password.chars().any(char::is_control))
        {
            return Err(ParentProxyCredentialError);
        }
        let mut clear = Zeroizing::new(Vec::with_capacity(username.len() + 1 + password.len()));
        clear.extend_from_slice(username.as_bytes());
        clear.push(b':');
        clear.extend_from_slice(password);
        let encoded_len =
            base64::encoded_len(clear.len(), true).ok_or(ParentProxyCredentialError)?;
        let mut value = Zeroizing::new(vec![0; 6 + encoded_len]);
        value[..6].copy_from_slice(b"Basic ");
        base64::engine::general_purpose::STANDARD
            .encode_slice(&clear, &mut value[6..])
            .map_err(|_| ParentProxyCredentialError)?;
        Ok(Self {
            value: Arc::new(value),
            mode,
            transport,
        })
    }

    /// Returns retained sensitive bytes for candidate resource accounting.
    #[must_use]
    pub fn retained_secret_bytes(&self) -> usize {
        self.value.len()
    }
}

/// Exactly one authentication mechanism for the configured parent hop.
pub enum ParentProxyAuthentication {
    /// The existing ACL-specific parent identity presentation.
    AclProxy(AclProxyParentPresentation),
    /// Standard HTTP Basic proxy authentication.
    Basic(ParentProxyBasicAuthentication),
}

impl ParentProxyAuthentication {
    /// Returns retained sensitive bytes for candidate resource accounting.
    #[must_use]
    pub fn retained_secret_bytes(&self) -> usize {
        match self {
            Self::AclProxy(value) => value.retained_secret_bytes(),
            Self::Basic(value) => value.retained_secret_bytes(),
        }
    }

    pub(super) fn allows(&self, route: &Route) -> bool {
        match (self, route) {
            (Self::AclProxy(_), Route::AclProxyParent { .. }) => true,
            (
                Self::Basic(value),
                Route::AclProxyParent { security, .. } | Route::GenericParent { security, .. },
            ) => {
                value.transport == CredentialTransportRequirement::CleartextAllowed
                    || matches!(security, TransportSecurity::Tls(intent) if intent.trust() != &TlsTrust::Insecure)
            }
            _ => false,
        }
    }

    pub(super) fn handle(&self) -> ParentProxyAuthenticationHandle {
        match self {
            Self::AclProxy(value) => {
                ParentProxyAuthenticationHandle::AclProxy(value.handle.clone())
            }
            Self::Basic(value) => ParentProxyAuthenticationHandle::Basic(Arc::clone(&value.value)),
        }
    }

    pub(super) fn challenge_connect(&self) -> bool {
        matches!(self, Self::Basic(value) if value.mode == ParentProxyConnectMode::Challenge)
    }
}

#[derive(Clone)]
pub(crate) enum ParentProxyAuthenticationHandle {
    AclProxy(AclProxyParentPresentationHandle),
    Basic(Arc<Zeroizing<Vec<u8>>>),
}

impl ParentProxyAuthenticationHandle {
    pub(super) fn is_basic(&self) -> bool {
        matches!(self, Self::Basic(_))
    }

    pub(super) fn validate_projection(&self, headers: &HeaderMap) -> Result<(), ForwardingError> {
        let (count, bytes) = header_usage(headers)?;
        self.validate_projected_usage(headers, count, bytes)
    }

    pub(super) fn validate_projected_usage(
        &self,
        headers: &HeaderMap,
        count: usize,
        bytes: usize,
    ) -> Result<(), ForwardingError> {
        match self {
            Self::AclProxy(value) => value.validate_projected_usage(headers, count, bytes),
            Self::Basic(value) => {
                if headers.contains_key(http::header::PROXY_AUTHORIZATION) {
                    return Err(ForwardingError::Header);
                }
                let count = count.checked_add(1).ok_or(ForwardingError::Limit)?;
                let bytes = bytes
                    .checked_add("proxy-authorization".len())
                    .and_then(|bytes| bytes.checked_add(value.len()))
                    .ok_or(ForwardingError::Limit)?;
                crate::validate_header_projection(count, bytes).map_err(|_| ForwardingError::Limit)
            }
        }
    }

    pub(super) fn publish(&self, headers: &mut HeaderMap) -> Result<(), ForwardingError> {
        match self {
            Self::AclProxy(value) => value.publish(headers),
            Self::Basic(value) => {
                self.validate_projection(headers)?;
                headers.try_reserve(1).map_err(|_| ForwardingError::Limit)?;
                let owner = SensitiveHeaderValueOwner(Zeroizing::new(value.as_slice().to_vec()));
                let mut header = HeaderValue::from_maybe_shared(bytes::Bytes::from_owner(owner))
                    .map_err(|_| ForwardingError::Header)?;
                header.set_sensitive(true);
                headers
                    .try_insert(http::header::PROXY_AUTHORIZATION, header)
                    .map_err(|_| ForwardingError::Limit)?;
                Ok(())
            }
        }
    }
}

/// Classify only the immediate parent's 407, without retaining challenge text.
pub(super) fn classify_challenge(
    headers: &HeaderMap,
    configured: bool,
) -> ParentAuthenticationFailure {
    match basic_challenge(headers) {
        Err(()) => ParentAuthenticationFailure::MalformedChallenge,
        Ok(_) if !configured => ParentAuthenticationFailure::NotConfigured,
        Ok(false) => ParentAuthenticationFailure::SchemeUnsupported,
        Ok(true) => ParentAuthenticationFailure::CredentialsRejected,
    }
}

fn token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn utf8_charset(value: &[u8]) -> bool {
    let mut bytes = value.iter().copied();
    for expected in b"utf-8" {
        let Some(mut actual) = bytes.next() else {
            return false;
        };
        if actual == b'\\' {
            let Some(escaped) = bytes.next() else {
                return false;
            };
            actual = escaped;
        }
        if actual.to_ascii_lowercase() != *expected {
            return false;
        }
    }
    bytes.next().is_none()
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Parser<'a> {
    fn ows(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\t'))
        {
            self.pos += 1;
        }
    }
    fn empty_list_members(&mut self) {
        self.ows();
        while self.bytes.get(self.pos) == Some(&b',') {
            self.pos += 1;
            self.ows();
        }
    }
    fn token(&mut self) -> Result<&'a [u8], ()> {
        let start = self.pos;
        while self.bytes.get(self.pos).is_some_and(|b| token(*b)) {
            self.pos += 1;
        }
        if start == self.pos {
            Err(())
        } else {
            Ok(&self.bytes[start..self.pos])
        }
    }
    fn value(&mut self) -> Result<&'a [u8], ()> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return self.token();
        }
        self.pos += 1;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let value = &self.bytes[start..self.pos];
                self.pos += 1;
                return Ok(value);
            }
            if b == b'\\' {
                self.pos += 1;
                let escaped = *self.bytes.get(self.pos).ok_or(())?;
                if escaped < 0x20 && escaped != b'\t' || escaped == 0x7f {
                    return Err(());
                }
            } else if b < 0x20 && b != b'\t' || b == 0x7f {
                return Err(());
            }
            self.pos += 1;
        }
        Err(())
    }
    fn parameters(&mut self, basic: bool) -> Result<bool, ()> {
        let mut realm = false;
        let mut charset = false;
        for param in 0..=32 {
            if param == 32 {
                return Err(());
            }
            let name = self.token()?;
            self.ows();
            if self.bytes.get(self.pos) != Some(&b'=') {
                return Err(());
            }
            self.pos += 1;
            self.ows();
            let value = self.value()?;
            if basic && name.eq_ignore_ascii_case(b"realm") {
                if realm {
                    return Err(());
                }
                realm = true;
            }
            if basic && name.eq_ignore_ascii_case(b"charset") {
                if charset || !utf8_charset(value) {
                    return Err(());
                }
                charset = true;
            }
            self.ows();
            if self.pos == self.bytes.len() {
                break;
            }
            if self.bytes[self.pos] != b',' {
                return Err(());
            }
            let comma = self.pos;
            self.empty_list_members();
            if self.pos == self.bytes.len() {
                break;
            }
            let next = self.pos;
            self.token()?;
            self.ows();
            if self.bytes.get(self.pos) != Some(&b'=') {
                self.pos = comma;
                break;
            }
            self.pos = next;
        }
        Ok(realm)
    }
}

// Full challenge boundaries are parsed so a comma inside a quoted realm or an
// auth-param named Basic cannot be mistaken for an offered Basic scheme.
fn basic_challenge(headers: &HeaderMap) -> Result<bool, ()> {
    let mut bytes = 0_usize;
    let mut fields = 0;
    let mut challenges = 0;
    let mut supported = false;
    for field in headers.get_all(http::header::PROXY_AUTHENTICATE) {
        fields += 1;
        bytes = bytes.checked_add(field.as_bytes().len()).ok_or(())?;
        if fields > 16 || bytes > 8192 {
            return Err(());
        }
        let mut parser = Parser {
            bytes: field.as_bytes(),
            pos: 0,
        };
        parser.empty_list_members();
        while parser.pos < parser.bytes.len() {
            challenges += 1;
            if challenges > 32 {
                return Err(());
            }
            let basic = parser.token()?.eq_ignore_ascii_case(b"basic");
            let mut realm = false;
            if parser.pos < parser.bytes.len() && parser.bytes[parser.pos] != b',' {
                if parser.bytes[parser.pos] != b' ' {
                    return Err(());
                }
                parser.ows();
                // token68 is permitted for other schemes (e.g. Negotiate).
                let rest = &parser.bytes[parser.pos..];
                let segment = rest.split(|b| *b == b',').next().ok_or(())?;
                let segment = segment.trim_ascii();
                let base = segment
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(b))
                    .count();
                if base > 0 && segment[base..].iter().all(|b| *b == b'=') {
                    if basic {
                        return Err(());
                    }
                    parser.pos += rest.iter().position(|b| *b == b',').unwrap_or(rest.len());
                } else if parser.pos < parser.bytes.len() && parser.bytes[parser.pos] != b',' {
                    realm = parser.parameters(basic)?;
                }
            }
            if basic {
                if !realm {
                    return Err(());
                }
                supported = true;
            }
            parser.ows();
            if parser.pos == parser.bytes.len() {
                break;
            }
            if parser.bytes[parser.pos] != b',' {
                return Err(());
            }
            parser.empty_list_members();
        }
    }
    if challenges == 0 {
        Err(())
    } else {
        Ok(supported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenges_respect_scheme_boundaries_and_limits() {
        for (value, expected) in [
            ("Basic realm=\"proxy\"", Ok(true)),
            ("bAsIc realm=\"a,b\", charset=\"UTF-8\"", Ok(true)),
            ("Basic realm=\"proxy\", charset=\"UTF\\-8\"", Ok(true)),
            (", , Basic realm=\"proxy\",, charset=\"UTF-8\", ,", Ok(true)),
            (", ,", Err(())),
            ("Negotiate, Basic realm=\"proxy\"", Ok(true)),
            ("Negotiate abc==, Basic realm=\"proxy\"", Ok(true)),
            ("Digest realm=\"Basic\", nonce=\"a,b\"", Ok(false)),
            ("Digest realm=\"x\", Basic=\"param\"", Ok(false)),
            ("Basic", Err(())),
            ("Basic realm=\"unterminated", Err(())),
            ("Basic realm=\"x\", realm=\"y\"", Err(())),
            ("Basic realm=\"x\", charset=\"latin1\"", Err(())),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::PROXY_AUTHENTICATE,
                HeaderValue::from_str(value).unwrap(),
            );
            assert_eq!(basic_challenge(&headers), expected, "{value}");
        }
        let headers = HeaderMap::new();
        assert_eq!(basic_challenge(&headers), Err(()));
        let mut headers = HeaderMap::new();
        headers.append(
            http::header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Digest realm=\"first\", nonce=\"a,b\""),
        );
        headers.append(
            http::header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"second\""),
        );
        assert_eq!(basic_challenge(&headers), Ok(true));
        headers.append(
            http::header::PROXY_AUTHENTICATE,
            HeaderValue::from_static(""),
        );
        assert_eq!(basic_challenge(&headers), Ok(true));

        let mut headers = HeaderMap::new();
        for _ in 0..16 {
            headers.append(
                http::header::PROXY_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"proxy\""),
            );
        }
        assert_eq!(basic_challenge(&headers), Ok(true));
        headers.append(
            http::header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"proxy\""),
        );
        assert_eq!(basic_challenge(&headers), Err(()));

        let mut headers = HeaderMap::new();
        // Nine individually small fields exceed the aggregate 8 KiB budget.
        let field =
            HeaderValue::from_str(&format!("Basic realm=\"{}\"", "x".repeat(1000))).unwrap();
        for _ in 0..8 {
            headers.append(http::header::PROXY_AUTHENTICATE, field.clone());
        }
        assert_eq!(basic_challenge(&headers), Ok(true));
        headers.append(http::header::PROXY_AUTHENTICATE, field);
        assert_eq!(basic_challenge(&headers), Err(()));
        headers.insert(
            http::header::PROXY_AUTHENTICATE,
            HeaderValue::from_str(&format!("Basic realm=\"{}\"", "x".repeat(8192))).unwrap(),
        );
        assert_eq!(basic_challenge(&headers), Err(()));
    }
}
