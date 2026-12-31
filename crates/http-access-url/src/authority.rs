use http_access_types::{
    CanonicalAuthority, CanonicalHost, CanonicalUrl, HttpScheme, HttpVersion, IngressMode,
};

use crate::url::authority_has_explicit_port;
use crate::{
    UrlError, canonicalize_http_authority, canonicalize_http_url, canonicalize_http_url_from_parts,
};

/// A sanitized request-authority reconciliation failure.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityError {
    /// The request target could not be canonicalized.
    #[error("invalid request target: {0}")]
    InvalidRequestTarget(UrlError),
    /// The request target form does not belong to this ingress mode and version.
    #[error("request target has the wrong form for this listener")]
    RequestTargetForm,
    /// The request target scheme conflicts with the ingress contract.
    #[error("request target has the wrong scheme for this listener")]
    SchemeMismatch,
    /// Required authority evidence is missing.
    #[error("required authority is missing")]
    MissingAuthority,
    /// An ordinary Host field is required and missing.
    #[error("Host header is missing")]
    MissingHost,
    /// More than one ordinary Host field was supplied.
    #[error("Host header is duplicated")]
    DuplicateHost,
    /// An authority field is invalid.
    #[error("authority is invalid")]
    InvalidAuthority,
    /// Ordinary canonical authority evidence does not agree.
    #[error("authority sources conflict")]
    AuthorityMismatch,
    /// TLS server-name evidence does not agree with the request authority.
    #[error("TLS server name conflicts with request authority")]
    TlsServerNameMismatch,
    /// Inner request authority does not agree with the outer CONNECT target.
    #[error("outer CONNECT authority conflicts with inner request")]
    OuterConnectMismatch,
    /// Request authority does not agree with the intercepted destination port.
    #[error("request authority conflicts with destination port")]
    DestinationPortMismatch,
    /// An outer CONNECT target omitted its required explicit port.
    #[error("CONNECT requires an explicit nonzero port")]
    MissingConnectPort,
    /// Outer CONNECT is only supported for HTTP/1.
    #[error("CONNECT is not supported for this HTTP version")]
    UnsupportedConnectVersion,
    /// CONNECT was supplied to ordinary request reconciliation.
    #[error("CONNECT must use the dedicated CONNECT reconciliation path")]
    ConnectMethod,
    /// TLS SNI is required and missing.
    #[error("TLS SNI is missing")]
    MissingSni,
    /// A transparent destination port is absent or zero.
    #[error("transparent destination port must be nonzero")]
    InvalidDestinationPort,
}

/// Whether protocol evidence carries the CONNECT method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestMethod {
    /// The CONNECT method.
    Connect,
    /// Any method other than CONNECT.
    Other,
}

/// Raw request-target evidence after transport framing has been validated.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RequestTargetEvidence<'a> {
    /// HTTP/1 origin-form path and query.
    Http1Origin {
        /// The origin-form path and optional query.
        path_and_query: &'a str,
    },
    /// HTTP/1 absolute-form URL.
    Http1Absolute {
        /// The absolute HTTP or HTTPS URL.
        url: &'a str,
    },
    /// HTTP/1 authority-form target, reserved for outer CONNECT.
    Http1Authority {
        /// The authority-form host and explicit port.
        authority: &'a str,
    },
    /// Required HTTP/2 pseudo-field values.
    Http2 {
        /// The `:scheme` value.
        scheme: &'a str,
        /// The `:authority` value.
        authority: &'a str,
        /// The `:path` value.
        path_and_query: &'a str,
    },
}

/// Transport-neutral evidence used to reconcile an ordinary intercepted request.
#[derive(Clone, Copy)]
pub struct RequestAuthorityEvidence<'a> {
    /// The configured ingress behavior.
    pub ingress_mode: IngressMode,
    /// The framed HTTP version.
    pub version: HttpVersion,
    /// Whether the method is CONNECT.
    pub method: RequestMethod,
    /// The framed request-target evidence.
    pub target: RequestTargetEvidence<'a>,
    /// Ordinary Host fields in their received order.
    pub hosts: &'a [&'a str],
    /// The canonical outer CONNECT authority for inner MITM traffic.
    pub connect_authority: Option<&'a CanonicalAuthority>,
    /// TLS SNI, when observed.
    pub sni: Option<&'a CanonicalHost>,
    /// The intercepted destination port. Required and nonzero for transparent
    /// HTTP and HTTPS; the request authority's effective port must match it.
    /// An omitted authority port means the scheme default, not this value.
    /// Explicit proxy and origin ingress do not use this evidence.
    pub destination_port: Option<u16>,
}

/// Transport-neutral evidence for an outer CONNECT request.
#[derive(Clone, Copy)]
pub struct ConnectTargetEvidence<'a> {
    /// The framed HTTP version.
    pub version: HttpVersion,
    /// The request method.
    pub method: RequestMethod,
    /// The framed request target.
    pub target: RequestTargetEvidence<'a>,
    /// Ordinary Host fields in their received order.
    pub hosts: &'a [&'a str],
}

/// The canonical identity and forwarding spelling of an ordinary request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRequestTarget {
    url: CanonicalUrl,
}

impl CanonicalRequestTarget {
    /// Returns the canonical absolute URL.
    #[must_use]
    pub fn url(&self) -> &CanonicalUrl {
        &self.url
    }

    /// Returns the canonical ordinary Host field value.
    #[must_use]
    pub fn host_header(&self) -> &str {
        self.url.authority().as_str()
    }

    /// Returns the canonical origin-form request target.
    #[must_use]
    pub fn path_and_query(&self) -> String {
        match self.url.query() {
            Some(query) => format!("{}?{query}", self.url.path()),
            None => self.url.path().to_owned(),
        }
    }
}

/// The canonical identity of an outer CONNECT tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalConnectTarget {
    authority: CanonicalAuthority,
    url: CanonicalUrl,
}

impl CanonicalConnectTarget {
    /// Returns the canonical target authority.
    #[must_use]
    pub fn authority(&self) -> &CanonicalAuthority {
        &self.authority
    }

    /// Returns the canonical HTTPS root URL used for policy identity.
    #[must_use]
    pub fn url(&self) -> &CanonicalUrl {
        &self.url
    }

    /// Returns authority-form with an explicit port for forwarding CONNECT.
    #[must_use]
    pub fn authority_form(&self) -> &str {
        self.authority.connect_authority()
    }
}

/// Reconciles protocol evidence for a supported ingress mode.
///
/// # Errors
///
/// Returns an [`AuthorityError`] when required evidence is absent, invalid, in
/// the wrong protocol form, or disagrees after canonicalization.
pub fn reconcile_request_target(
    evidence: RequestAuthorityEvidence<'_>,
) -> Result<CanonicalRequestTarget, AuthorityError> {
    if evidence.method == RequestMethod::Connect {
        return Err(AuthorityError::ConnectMethod);
    }
    ensure_version_form(evidence.version, evidence.target)?;
    let canonical = match evidence.ingress_mode {
        IngressMode::ExplicitHttp | IngressMode::ExplicitHttps => {
            reconcile_explicit(evidence.target, evidence.hosts)?
        }
        IngressMode::TransparentHttp => reconcile_transparent_http(
            evidence.version,
            evidence.target,
            evidence.hosts,
            evidence.destination_port,
        )?,
        IngressMode::ConnectMitmInner => reconcile_connect_inner(
            evidence.version,
            evidence.target,
            evidence.hosts,
            evidence
                .connect_authority
                .ok_or(AuthorityError::MissingAuthority)?,
            evidence.sni,
        )?,
        IngressMode::TransparentHttps => reconcile_transparent_https(
            evidence.version,
            evidence.target,
            evidence.hosts,
            evidence.destination_port,
            evidence.sni,
        )?,
        IngressMode::OriginHttp => reconcile_origin(
            HttpScheme::Http,
            evidence.version,
            evidence.target,
            evidence.hosts,
        )?,
        IngressMode::OriginHttps => reconcile_origin(
            HttpScheme::Https,
            evidence.version,
            evidence.target,
            evidence.hosts,
        )?,
    };
    Ok(CanonicalRequestTarget { url: canonical })
}

/// Reconciles the HTTP/1 authority target and exactly one Host of outer CONNECT.
///
/// # Errors
///
/// Returns an [`AuthorityError`] unless the request is HTTP/1 CONNECT with an
/// explicit nonzero port and exactly one equal Host field.
pub fn reconcile_connect_target(
    evidence: ConnectTargetEvidence<'_>,
) -> Result<CanonicalConnectTarget, AuthorityError> {
    if evidence.method != RequestMethod::Connect {
        return Err(AuthorityError::RequestTargetForm);
    }
    if evidence.version == HttpVersion::Http2 {
        return Err(AuthorityError::UnsupportedConnectVersion);
    }
    let RequestTargetEvidence::Http1Authority { authority: raw } = evidence.target else {
        return Err(AuthorityError::RequestTargetForm);
    };
    if !authority_has_explicit_port(raw).map_err(|_| AuthorityError::InvalidAuthority)? {
        return Err(AuthorityError::MissingConnectPort);
    }
    let authority = canonicalize_http_authority(HttpScheme::Https, raw)
        .map_err(|_| AuthorityError::InvalidAuthority)?;
    let host =
        read_host(evidence.hosts, HttpScheme::Https, true)?.ok_or(AuthorityError::MissingHost)?;
    require_equal(Some(&host), &authority)?;
    let url = canonicalize_http_url_from_parts(HttpScheme::Https, authority.as_str(), "/")
        .map_err(AuthorityError::InvalidRequestTarget)?;
    Ok(CanonicalConnectTarget { authority, url })
}

/// Requires an observed SNI value, when present, to match an outer CONNECT host.
///
/// # Errors
///
/// Returns an [`AuthorityError`] when present SNI is invalid or disagrees with
/// the canonical CONNECT host.
pub fn reconcile_connect_sni(
    target: &CanonicalConnectTarget,
    sni: Option<&CanonicalHost>,
) -> Result<(), AuthorityError> {
    let Some(sni) = sni else {
        return Ok(());
    };
    if sni != target.authority.host() {
        return Err(AuthorityError::TlsServerNameMismatch);
    }
    Ok(())
}

fn reconcile_explicit(
    target: RequestTargetEvidence<'_>,
    hosts: &[&str],
) -> Result<CanonicalUrl, AuthorityError> {
    let canonical = match target {
        RequestTargetEvidence::Http1Absolute { url } => {
            canonicalize_http_url(url).map_err(AuthorityError::InvalidRequestTarget)?
        }
        RequestTargetEvidence::Http2 {
            scheme,
            authority,
            path_and_query,
        } => absolute_from_pseudo(scheme, authority, path_and_query)?,
        _ => return Err(AuthorityError::RequestTargetForm),
    };
    let host = read_host(hosts, canonical.scheme(), false)?;
    require_equal(host.as_ref(), canonical.authority())?;
    Ok(canonical)
}

fn reconcile_transparent_http(
    version: HttpVersion,
    target: RequestTargetEvidence<'_>,
    hosts: &[&str],
    destination_port: Option<u16>,
) -> Result<CanonicalUrl, AuthorityError> {
    let canonical = if version == HttpVersion::Http2 {
        let RequestTargetEvidence::Http2 {
            scheme,
            authority,
            path_and_query,
        } = target
        else {
            return Err(AuthorityError::RequestTargetForm);
        };
        let canonical = absolute_from_pseudo(scheme, authority, path_and_query)?;
        if canonical.scheme() != HttpScheme::Http {
            return Err(AuthorityError::SchemeMismatch);
        }
        let host = read_host(hosts, HttpScheme::Http, false)?;
        require_equal(host.as_ref(), canonical.authority())?;
        canonical
    } else {
        let RequestTargetEvidence::Http1Origin { path_and_query } = target else {
            return Err(AuthorityError::RequestTargetForm);
        };
        require_origin_path(path_and_query)?;
        let host = read_host(hosts, HttpScheme::Http, true)?.ok_or(AuthorityError::MissingHost)?;
        canonicalize_http_url_from_parts(HttpScheme::Http, host.as_str(), path_and_query)
            .map_err(AuthorityError::InvalidRequestTarget)?
    };
    let destination_port = destination_port
        .filter(|port| *port != 0)
        .ok_or(AuthorityError::InvalidDestinationPort)?;
    if canonical.authority().effective_port() != destination_port {
        return Err(AuthorityError::DestinationPortMismatch);
    }
    Ok(canonical)
}

fn reconcile_origin(
    expected_scheme: HttpScheme,
    version: HttpVersion,
    target: RequestTargetEvidence<'_>,
    hosts: &[&str],
) -> Result<CanonicalUrl, AuthorityError> {
    match version {
        HttpVersion::Http10 => Err(AuthorityError::RequestTargetForm),
        HttpVersion::Http11 => {
            let RequestTargetEvidence::Http1Origin { path_and_query } = target else {
                return Err(AuthorityError::RequestTargetForm);
            };
            require_origin_path(path_and_query)?;
            let host =
                read_host(hosts, expected_scheme, true)?.ok_or(AuthorityError::MissingHost)?;
            canonicalize_http_url_from_parts(expected_scheme, host.as_str(), path_and_query)
                .map_err(AuthorityError::InvalidRequestTarget)
        }
        HttpVersion::Http2 => {
            let RequestTargetEvidence::Http2 {
                scheme,
                authority,
                path_and_query,
            } = target
            else {
                return Err(AuthorityError::RequestTargetForm);
            };
            let canonical = absolute_from_pseudo(scheme, authority, path_and_query)?;
            if canonical.scheme() != expected_scheme {
                return Err(AuthorityError::SchemeMismatch);
            }
            let host = read_host(hosts, expected_scheme, false)?;
            require_equal(host.as_ref(), canonical.authority())?;
            Ok(canonical)
        }
    }
}

fn reconcile_connect_inner(
    version: HttpVersion,
    target: RequestTargetEvidence<'_>,
    hosts: &[&str],
    outer: &CanonicalAuthority,
    sni: Option<&CanonicalHost>,
) -> Result<CanonicalUrl, AuthorityError> {
    if let Some(sni) = sni
        && sni != outer.host()
    {
        return Err(AuthorityError::TlsServerNameMismatch);
    }
    if version == HttpVersion::Http2 {
        let RequestTargetEvidence::Http2 {
            scheme,
            authority,
            path_and_query,
        } = target
        else {
            return Err(AuthorityError::RequestTargetForm);
        };
        let canonical = absolute_from_pseudo(scheme, authority, path_and_query)?;
        if canonical.scheme() != HttpScheme::Https {
            return Err(AuthorityError::SchemeMismatch);
        }
        require_equal_with(
            Some(canonical.authority()),
            outer,
            AuthorityError::OuterConnectMismatch,
        )?;
        let host = read_host(hosts, HttpScheme::Https, false)?;
        require_equal_with(host.as_ref(), outer, AuthorityError::OuterConnectMismatch)?;
        return Ok(canonical);
    }

    let host = read_host(hosts, HttpScheme::Https, true)?.ok_or(AuthorityError::MissingHost)?;
    require_equal_with(Some(&host), outer, AuthorityError::OuterConnectMismatch)?;
    match target {
        RequestTargetEvidence::Http1Origin { path_and_query } => {
            require_origin_path(path_and_query)?;
            canonicalize_http_url_from_parts(HttpScheme::Https, outer.as_str(), path_and_query)
                .map_err(AuthorityError::InvalidRequestTarget)
        }
        RequestTargetEvidence::Http1Absolute { url } => {
            let canonical =
                canonicalize_http_url(url).map_err(AuthorityError::InvalidRequestTarget)?;
            if canonical.scheme() != HttpScheme::Https {
                return Err(AuthorityError::SchemeMismatch);
            }
            require_equal_with(
                Some(canonical.authority()),
                outer,
                AuthorityError::OuterConnectMismatch,
            )?;
            Ok(canonical)
        }
        _ => Err(AuthorityError::RequestTargetForm),
    }
}

fn reconcile_transparent_https(
    version: HttpVersion,
    target: RequestTargetEvidence<'_>,
    hosts: &[&str],
    destination_port: Option<u16>,
    sni: Option<&CanonicalHost>,
) -> Result<CanonicalUrl, AuthorityError> {
    let destination_port = destination_port
        .filter(|port| *port != 0)
        .ok_or(AuthorityError::InvalidDestinationPort)?;
    let sni_host = sni.ok_or(AuthorityError::MissingSni)?;
    let primary = canonicalize_http_authority(
        HttpScheme::Https,
        &format!("{}:{destination_port}", render_host(sni_host.as_str())),
    )
    .map_err(|_| AuthorityError::InvalidDestinationPort)?;

    if version == HttpVersion::Http2 {
        let RequestTargetEvidence::Http2 {
            scheme,
            authority,
            path_and_query,
        } = target
        else {
            return Err(AuthorityError::RequestTargetForm);
        };
        let canonical = absolute_from_pseudo(scheme, authority, path_and_query)?;
        if canonical.scheme() != HttpScheme::Https {
            return Err(AuthorityError::SchemeMismatch);
        }
        require_transparent_tls_equal(canonical.authority(), &primary)?;
        let host = read_host(hosts, HttpScheme::Https, false)?;
        if let Some(host) = host.as_ref() {
            require_transparent_tls_equal(host, &primary)?;
        }
        Ok(canonical)
    } else {
        let RequestTargetEvidence::Http1Origin { path_and_query } = target else {
            return Err(AuthorityError::RequestTargetForm);
        };
        require_origin_path(path_and_query)?;
        let host = read_host(hosts, HttpScheme::Https, true)?.ok_or(AuthorityError::MissingHost)?;
        require_transparent_tls_equal(&host, &primary)?;
        canonicalize_http_url_from_parts(HttpScheme::Https, primary.as_str(), path_and_query)
            .map_err(AuthorityError::InvalidRequestTarget)
    }
}

fn absolute_from_pseudo(
    raw_scheme: &str,
    authority: &str,
    path_and_query: &str,
) -> Result<CanonicalUrl, AuthorityError> {
    let scheme = match raw_scheme.to_ascii_lowercase().as_str() {
        "http" => HttpScheme::Http,
        "https" => HttpScheme::Https,
        _ => return Err(AuthorityError::SchemeMismatch),
    };
    require_origin_path(path_and_query)?;
    canonicalize_http_url_from_parts(scheme, authority, path_and_query)
        .map_err(AuthorityError::InvalidRequestTarget)
}

fn ensure_version_form(
    version: HttpVersion,
    target: RequestTargetEvidence<'_>,
) -> Result<(), AuthorityError> {
    let agrees = matches!(
        (version, target),
        (HttpVersion::Http2, RequestTargetEvidence::Http2 { .. })
            | (
                HttpVersion::Http10 | HttpVersion::Http11,
                RequestTargetEvidence::Http1Origin { .. }
                    | RequestTargetEvidence::Http1Absolute { .. }
                    | RequestTargetEvidence::Http1Authority { .. }
            )
    );
    if agrees {
        Ok(())
    } else {
        Err(AuthorityError::RequestTargetForm)
    }
}

fn require_origin_path(path_and_query: &str) -> Result<(), AuthorityError> {
    if path_and_query.starts_with('/') {
        Ok(())
    } else {
        Err(AuthorityError::RequestTargetForm)
    }
}

fn read_host(
    hosts: &[&str],
    scheme: HttpScheme,
    required: bool,
) -> Result<Option<CanonicalAuthority>, AuthorityError> {
    match hosts {
        [] if required => Err(AuthorityError::MissingHost),
        [] => Ok(None),
        [host] => canonicalize_http_authority(scheme, host)
            .map(Some)
            .map_err(|_| AuthorityError::InvalidAuthority),
        [_, _, ..] => Err(AuthorityError::DuplicateHost),
    }
}

fn require_equal(
    candidate: Option<&CanonicalAuthority>,
    primary: &CanonicalAuthority,
) -> Result<(), AuthorityError> {
    if candidate.is_some_and(|candidate| {
        candidate.host() != primary.host() || candidate.effective_port() != primary.effective_port()
    }) {
        return Err(AuthorityError::AuthorityMismatch);
    }
    Ok(())
}

fn require_equal_with(
    candidate: Option<&CanonicalAuthority>,
    primary: &CanonicalAuthority,
    error: AuthorityError,
) -> Result<(), AuthorityError> {
    if candidate.is_some_and(|candidate| {
        candidate.host() != primary.host() || candidate.effective_port() != primary.effective_port()
    }) {
        return Err(error);
    }
    Ok(())
}

fn require_transparent_tls_equal(
    candidate: &CanonicalAuthority,
    primary: &CanonicalAuthority,
) -> Result<(), AuthorityError> {
    if candidate.host() != primary.host() {
        return Err(AuthorityError::TlsServerNameMismatch);
    }
    if candidate.effective_port() != primary.effective_port() {
        return Err(AuthorityError::DestinationPortMismatch);
    }
    Ok(())
}

fn render_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_HOST: &[&str] = &[];

    fn evidence<'a>(
        ingress_mode: IngressMode,
        version: HttpVersion,
        target: RequestTargetEvidence<'a>,
        hosts: &'a [&'a str],
    ) -> RequestAuthorityEvidence<'a> {
        RequestAuthorityEvidence {
            ingress_mode,
            version,
            method: RequestMethod::Other,
            target,
            hosts,
            connect_authority: None,
            sni: None,
            destination_port: (ingress_mode == IngressMode::TransparentHttp).then_some(80),
        }
    }

    #[test]
    fn explicit_h1_and_h2_use_protocol_authority_and_optional_equal_host() {
        let target = reconcile_request_target(evidence(
            IngressMode::ExplicitHttp,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Absolute {
                url: "HTTPS://EXAMPLE.com.:443/a/../ok?q=%61",
            },
            &["example.com:443"],
        ))
        .unwrap();
        assert_eq!(target.url().as_str(), "https://example.com/ok?q=a");
        assert_eq!(target.host_header(), "example.com");

        let target = reconcile_request_target(evidence(
            IngressMode::ExplicitHttps,
            HttpVersion::Http2,
            RequestTargetEvidence::Http2 {
                scheme: "https",
                authority: "EXAMPLE.com.:443",
                path_and_query: "/a",
            },
            NO_HOST,
        ))
        .unwrap();
        assert_eq!(target.url().as_str(), "https://example.com/a");
    }

    #[test]
    fn host_duplicates_and_conflicts_fail_closed() {
        let duplicate = evidence(
            IngressMode::ExplicitHttp,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Absolute {
                url: "http://one.example/",
            },
            &["one.example", "one.example"],
        );
        assert_eq!(
            reconcile_request_target(duplicate),
            Err(AuthorityError::DuplicateHost)
        );

        let conflict = evidence(
            IngressMode::TransparentHttp,
            HttpVersion::Http2,
            RequestTargetEvidence::Http2 {
                scheme: "http",
                authority: "one.example",
                path_and_query: "/",
            },
            &["two.example"],
        );
        assert_eq!(
            reconcile_request_target(conflict),
            Err(AuthorityError::AuthorityMismatch)
        );
    }

    #[test]
    fn transparent_http_distinguishes_h1_origin_and_h2_pseudo_evidence() {
        let h1 = reconcile_request_target(evidence(
            IngressMode::TransparentHttp,
            HttpVersion::Http10,
            RequestTargetEvidence::Http1Origin {
                path_and_query: "/a/../ok",
            },
            &["EXAMPLE.com.:80"],
        ))
        .unwrap();
        assert_eq!(h1.url().as_str(), "http://example.com/ok");

        let wrong_form = evidence(
            IngressMode::TransparentHttp,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Absolute {
                url: "http://example.com/",
            },
            &["example.com"],
        );
        assert_eq!(
            reconcile_request_target(wrong_form),
            Err(AuthorityError::RequestTargetForm)
        );
    }

    #[test]
    fn transparent_http_and_https_bind_effective_request_ports_for_h1_and_h2() {
        let sni = CanonicalHost::new("example.com").unwrap();
        for (mode, scheme, default_port, alternate_port) in [
            (IngressMode::TransparentHttp, "http", 80, 8080),
            (IngressMode::TransparentHttps, "https", 443, 8443),
        ] {
            for version in [HttpVersion::Http11, HttpVersion::Http2] {
                for (authority_port, destination_port, accepted) in [
                    (None, default_port, true),
                    (Some(default_port), default_port, true),
                    (Some(alternate_port), alternate_port, true),
                    (None, alternate_port, false),
                    (Some(default_port), alternate_port, false),
                    (Some(alternate_port), default_port, false),
                ] {
                    let authority = authority_port.map_or_else(
                        || "example.com".to_owned(),
                        |port| format!("example.com:{port}"),
                    );
                    let hosts = [authority.as_str()];
                    let target = if version == HttpVersion::Http2 {
                        RequestTargetEvidence::Http2 {
                            scheme,
                            authority: &authority,
                            path_and_query: "/api",
                        }
                    } else {
                        RequestTargetEvidence::Http1Origin {
                            path_and_query: "/api",
                        }
                    };
                    let mut input = evidence(mode, version, target, &hosts);
                    input.sni = Some(&sni);
                    input.destination_port = Some(destination_port);
                    let result = reconcile_request_target(input);
                    if accepted {
                        let canonical = result.unwrap();
                        assert_eq!(
                            canonical.url().authority().effective_port(),
                            destination_port
                        );
                        let suffix = if destination_port == default_port {
                            String::new()
                        } else {
                            format!(":{destination_port}")
                        };
                        assert_eq!(
                            canonical.url().as_str(),
                            format!("{scheme}://example.com{suffix}/api")
                        );
                    } else {
                        assert_eq!(result, Err(AuthorityError::DestinationPortMismatch));
                    }
                    for missing in [None, Some(0)] {
                        input.destination_port = missing;
                        assert_eq!(
                            reconcile_request_target(input),
                            Err(AuthorityError::InvalidDestinationPort)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn origin_h1_uses_listener_scheme_and_exactly_one_host() {
        let http = reconcile_request_target(evidence(
            IngressMode::OriginHttp,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Origin {
                path_and_query: "/a/../ok?q=%61",
            },
            &["EXAMPLE.com.:80"],
        ))
        .unwrap();
        assert_eq!(http.url().as_str(), "http://example.com/ok?q=a");

        let mut https_evidence = evidence(
            IngressMode::OriginHttps,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Origin {
                path_and_query: "/secure",
            },
            &["example.com:8443"],
        );
        let unrelated_sni = CanonicalHost::new("unrelated.example").unwrap();
        https_evidence.sni = Some(&unrelated_sni);
        https_evidence.destination_port = Some(9443);
        let https = reconcile_request_target(https_evidence).unwrap();
        assert_eq!(https.url().as_str(), "https://example.com:8443/secure");

        for invalid in [
            evidence(
                IngressMode::OriginHttp,
                HttpVersion::Http10,
                RequestTargetEvidence::Http1Origin {
                    path_and_query: "/",
                },
                &["example.com"],
            ),
            evidence(
                IngressMode::OriginHttp,
                HttpVersion::Http11,
                RequestTargetEvidence::Http1Absolute {
                    url: "http://example.com/",
                },
                &["example.com"],
            ),
            evidence(
                IngressMode::OriginHttp,
                HttpVersion::Http11,
                RequestTargetEvidence::Http1Origin {
                    path_and_query: "*",
                },
                &["example.com"],
            ),
            evidence(
                IngressMode::OriginHttp,
                HttpVersion::Http11,
                RequestTargetEvidence::Http1Authority {
                    authority: "example.com:80",
                },
                &["example.com"],
            ),
        ] {
            assert_eq!(
                reconcile_request_target(invalid),
                Err(AuthorityError::RequestTargetForm)
            );
        }
        assert_eq!(
            reconcile_request_target(evidence(
                IngressMode::OriginHttp,
                HttpVersion::Http11,
                RequestTargetEvidence::Http1Origin {
                    path_and_query: "/",
                },
                NO_HOST,
            )),
            Err(AuthorityError::MissingHost)
        );
        assert_eq!(
            reconcile_request_target(evidence(
                IngressMode::OriginHttp,
                HttpVersion::Http11,
                RequestTargetEvidence::Http1Origin {
                    path_and_query: "/",
                },
                &["example.com", "example.com"],
            )),
            Err(AuthorityError::DuplicateHost)
        );
        assert_eq!(
            reconcile_request_target(evidence(
                IngressMode::OriginHttp,
                HttpVersion::Http11,
                RequestTargetEvidence::Http1Origin {
                    path_and_query: "/",
                },
                &["bad host"],
            )),
            Err(AuthorityError::InvalidAuthority)
        );
    }

    #[test]
    fn origin_h2_requires_expected_scheme_and_reconciles_optional_host() {
        let no_host = reconcile_request_target(evidence(
            IngressMode::OriginHttps,
            HttpVersion::Http2,
            RequestTargetEvidence::Http2 {
                scheme: "https",
                authority: "EXAMPLE.com.:443",
                path_and_query: "/path",
            },
            NO_HOST,
        ))
        .unwrap();
        assert_eq!(no_host.url().as_str(), "https://example.com/path");

        let equal_host = reconcile_request_target(evidence(
            IngressMode::OriginHttp,
            HttpVersion::Http2,
            RequestTargetEvidence::Http2 {
                scheme: "HTTP",
                authority: "example.com:80",
                path_and_query: "/",
            },
            &["EXAMPLE.com."],
        ))
        .unwrap();
        assert_eq!(equal_host.url().as_str(), "http://example.com/");

        assert_eq!(
            reconcile_request_target(evidence(
                IngressMode::OriginHttps,
                HttpVersion::Http2,
                RequestTargetEvidence::Http2 {
                    scheme: "http",
                    authority: "example.com",
                    path_and_query: "/",
                },
                NO_HOST,
            )),
            Err(AuthorityError::SchemeMismatch)
        );
        assert_eq!(
            reconcile_request_target(evidence(
                IngressMode::OriginHttps,
                HttpVersion::Http2,
                RequestTargetEvidence::Http2 {
                    scheme: "https",
                    authority: "example.com",
                    path_and_query: "/",
                },
                &["other.example"],
            )),
            Err(AuthorityError::AuthorityMismatch)
        );
        assert_eq!(
            reconcile_request_target(evidence(
                IngressMode::OriginHttps,
                HttpVersion::Http2,
                RequestTargetEvidence::Http2 {
                    scheme: "https",
                    authority: "example.com",
                    path_and_query: "/",
                },
                &["example.com", "example.com"],
            )),
            Err(AuthorityError::DuplicateHost)
        );
    }

    #[test]
    fn outer_connect_requires_h1_authority_port_and_equal_single_host() {
        let target = reconcile_connect_target(ConnectTargetEvidence {
            version: HttpVersion::Http11,
            method: RequestMethod::Connect,
            target: RequestTargetEvidence::Http1Authority {
                authority: "EXAMPLE.com.:443",
            },
            hosts: &["example.com"],
        })
        .unwrap();
        assert_eq!(target.authority().as_str(), "example.com");
        assert_eq!(target.authority_form(), "example.com:443");

        for error in [
            reconcile_connect_target(ConnectTargetEvidence {
                version: HttpVersion::Http11,
                method: RequestMethod::Connect,
                target: RequestTargetEvidence::Http1Authority {
                    authority: "example.com",
                },
                hosts: &["example.com"],
            }),
            reconcile_connect_target(ConnectTargetEvidence {
                version: HttpVersion::Http2,
                method: RequestMethod::Connect,
                target: RequestTargetEvidence::Http2 {
                    scheme: "https",
                    authority: "example.com:443",
                    path_and_query: "/",
                },
                hosts: &["example.com:443"],
            }),
        ] {
            assert!(error.is_err());
        }
    }

    #[test]
    fn connect_inner_h1_and_h2_reconcile_every_authority_source() {
        let outer = canonicalize_http_authority(HttpScheme::Https, "example.com:8443").unwrap();
        let mut h1 = evidence(
            IngressMode::ConnectMitmInner,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Origin {
                path_and_query: "/a/../ok",
            },
            &["example.com:8443"],
        );
        h1.connect_authority = Some(&outer);
        assert_eq!(
            reconcile_request_target(h1).unwrap().url().as_str(),
            "https://example.com:8443/ok"
        );

        let mut h2 = evidence(
            IngressMode::ConnectMitmInner,
            HttpVersion::Http2,
            RequestTargetEvidence::Http2 {
                scheme: "https",
                authority: "example.com:8443",
                path_and_query: "/",
            },
            &["other.example:8443"],
        );
        h2.connect_authority = Some(&outer);
        assert_eq!(
            reconcile_request_target(h2),
            Err(AuthorityError::OuterConnectMismatch)
        );

        let mut mismatched_sni = evidence(
            IngressMode::ConnectMitmInner,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Origin {
                path_and_query: "/",
            },
            &["example.com:8443"],
        );
        mismatched_sni.connect_authority = Some(&outer);
        let other_sni = CanonicalHost::new("other.example").unwrap();
        mismatched_sni.sni = Some(&other_sni);
        assert_eq!(
            reconcile_request_target(mismatched_sni),
            Err(AuthorityError::TlsServerNameMismatch)
        );
    }

    #[test]
    fn transparent_https_binds_sni_destination_authority_and_host() {
        let mut valid = evidence(
            IngressMode::TransparentHttps,
            HttpVersion::Http2,
            RequestTargetEvidence::Http2 {
                scheme: "https",
                authority: "EXAMPLE.com.:8443",
                path_and_query: "/path",
            },
            &["example.com:8443"],
        );
        let valid_sni = CanonicalHost::new("example.com").unwrap();
        valid.sni = Some(&valid_sni);
        valid.destination_port = Some(8443);
        assert_eq!(
            reconcile_request_target(valid).unwrap().url().as_str(),
            "https://example.com:8443/path"
        );

        let mut missing = evidence(
            IngressMode::TransparentHttps,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Origin {
                path_and_query: "/",
            },
            &["example.com"],
        );
        missing.destination_port = Some(443);
        assert_eq!(
            reconcile_request_target(missing),
            Err(AuthorityError::MissingSni)
        );
    }

    #[test]
    fn authority_error_is_copy_closed_and_sanitized() {
        fn assert_copy<T: Copy + Eq>() {}
        assert_copy::<AuthorityError>();
        let sensitive = "sensitive.example";
        let error = reconcile_request_target(evidence(
            IngressMode::TransparentHttp,
            HttpVersion::Http11,
            RequestTargetEvidence::Http1Origin {
                path_and_query: "/",
            },
            &[sensitive, sensitive],
        ))
        .unwrap_err();
        assert!(!error.to_string().contains(sensitive));
    }
}
