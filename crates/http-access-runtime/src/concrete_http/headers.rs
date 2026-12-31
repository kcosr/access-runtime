use crate::{
    HeaderHygieneError, SanitizedConnectRequestHead, SanitizedRequestHead,
    sanitize_connect_request_head, sanitize_request_head,
};
use http::{HeaderMap, Request, Version};
use http_access_types::{
    HeaderField, HeaderName, HeaderValue, HttpMethod, HttpVersion, ValueError,
};

#[derive(Debug, thiserror::Error)]
pub(crate) enum HeaderAdapterError {
    #[error(transparent)]
    Hygiene(#[from] HeaderHygieneError),
    #[error("the HTTP adapter cannot represent a checked header name")]
    HeaderName,
    #[error("the HTTP adapter cannot represent a checked header value")]
    HeaderValue,
    #[error("request fact allocation failed")]
    Capacity,
    #[error("the HTTP adapter cannot represent this protocol version")]
    Version,
    #[error("request headers contain an invalid checked value")]
    Value(#[from] ValueError),
}

/// One runtime-sanitized request head and its original Hyper-owned transport
/// state. The body and extensions are never polled or copied by this adapter.
pub(crate) struct SanitizedIngressRequest<B> {
    head: SanitizedRequestHead,
    parts: Box<http::request::Parts>,
    body: B,
    downstream_upgrade: Option<hyper::upgrade::OnUpgrade>,
}

/// One runtime-sanitized outer CONNECT head and its original upgrade owner.
pub(crate) struct SanitizedConnectIngressRequest<B> {
    head: SanitizedConnectRequestHead,
    parts: Box<http::request::Parts>,
    body: B,
    downstream_upgrade: hyper::upgrade::OnUpgrade,
}

pub(crate) struct PreparedConcreteRequest<B> {
    pub(crate) head: SanitizedRequestHead,
    pub(crate) parts: Box<http::request::Parts>,
    pub(crate) body: B,
}

impl<B> SanitizedIngressRequest<B> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        Box<http::request::Parts>,
        B,
        SanitizedRequestHead,
        Option<hyper::upgrade::OnUpgrade>,
    ) {
        (self.parts, self.body, self.head, self.downstream_upgrade)
    }
}

impl<B> SanitizedConnectIngressRequest<B> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        Box<http::request::Parts>,
        B,
        SanitizedConnectRequestHead,
        hyper::upgrade::OnUpgrade,
    ) {
        (self.parts, self.body, self.head, self.downstream_upgrade)
    }
}

/// Captures Hyper upgrade ownership before splitting the ingress request and
/// delegates all request-head semantics to the shared runtime.
#[cfg(test)]
pub(crate) fn sanitize_untrusted_ingress_request(
    mut request: Request<http_body_util::Full<bytes::Bytes>>,
) -> Result<SanitizedIngressRequest<http_body_util::Full<bytes::Bytes>>, HeaderAdapterError> {
    let downstream_upgrade = hyper::upgrade::on(&mut request);
    sanitize_untrusted_ingress_request_with_upgrade(request, Some(downstream_upgrade))
        .map_err(|(error, _)| error)
}

pub(crate) fn sanitize_untrusted_ingress_request_with_upgrade<B>(
    request: Request<B>,
    downstream_upgrade: Option<hyper::upgrade::OnUpgrade>,
) -> Result<SanitizedIngressRequest<B>, (HeaderAdapterError, Option<hyper::upgrade::OnUpgrade>)> {
    let sanitized = match sanitize_concrete_request(request) {
        Ok(sanitized) => sanitized,
        Err(error) => return Err((error, downstream_upgrade)),
    };
    let downstream_upgrade = sanitized
        .head
        .upgrade_protocol()
        .is_some()
        .then_some(downstream_upgrade)
        .flatten();
    Ok(SanitizedIngressRequest {
        head: sanitized.head,
        parts: sanitized.parts,
        body: sanitized.body,
        downstream_upgrade,
    })
}

pub(crate) fn sanitize_concrete_request<B>(
    request: Request<B>,
) -> Result<PreparedConcreteRequest<B>, HeaderAdapterError> {
    let (mut parts, body) = request.into_parts();
    let head = sanitize_request_head(
        neutral_version(parts.version)?,
        neutral_method(&parts.method)?,
        neutral_headers(&parts.headers)?,
    )?;
    parts.headers = HeaderMap::new();
    Ok(PreparedConcreteRequest {
        head,
        parts: Box::new(parts),
        body,
    })
}

pub(crate) fn sanitize_untrusted_connect_ingress_request_with_upgrade<B>(
    request: Request<B>,
    downstream_upgrade: hyper::upgrade::OnUpgrade,
) -> Result<SanitizedConnectIngressRequest<B>, (HeaderAdapterError, hyper::upgrade::OnUpgrade)> {
    let (mut parts, body) = request.into_parts();
    let head = match (|| {
        Ok::<_, HeaderAdapterError>(sanitize_connect_request_head(
            neutral_version(parts.version)?,
            neutral_method(&parts.method)?,
            neutral_headers(&parts.headers)?,
        )?)
    })() {
        Ok(head) => head,
        Err(error) => return Err((error, downstream_upgrade)),
    };
    parts.headers = HeaderMap::new();
    Ok(SanitizedConnectIngressRequest {
        head,
        parts: Box::new(parts),
        body,
        downstream_upgrade,
    })
}

pub(crate) fn neutral_version(version: Version) -> Result<HttpVersion, HeaderAdapterError> {
    match version {
        Version::HTTP_10 => Ok(HttpVersion::Http10),
        Version::HTTP_11 => Ok(HttpVersion::Http11),
        Version::HTTP_2 => Ok(HttpVersion::Http2),
        _ => Err(HeaderAdapterError::Version),
    }
}

pub(crate) fn neutral_method(method: &http::Method) -> Result<HttpMethod, HeaderAdapterError> {
    HttpMethod::new(method.as_str()).map_err(Into::into)
}

pub(crate) fn neutral_headers(headers: &HeaderMap) -> Result<Vec<HeaderField>, HeaderAdapterError> {
    let mut names: Vec<_> = headers.keys().cloned().collect();
    names.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
    let mut fields = Vec::new();
    fields
        .try_reserve(headers.len())
        .map_err(|_| HeaderAdapterError::Capacity)?;
    for name in names {
        let checked_name = HeaderName::new(name.as_str())?;
        for value in &headers.get_all(&name) {
            fields.push(HeaderField::new(
                checked_name.clone(),
                HeaderValue::new(value.as_bytes().to_vec())?,
            ));
        }
    }
    Ok(fields)
}

pub(crate) fn concrete_headers(fields: &[HeaderField]) -> Result<HeaderMap, HeaderAdapterError> {
    let mut headers = HeaderMap::new();
    headers
        .try_reserve(fields.len())
        .map_err(|_| HeaderAdapterError::Capacity)?;
    for field in fields {
        let name = http::HeaderName::from_bytes(field.name().as_str().as_bytes())
            .map_err(|_| HeaderAdapterError::HeaderName)?;
        let value = http::HeaderValue::from_bytes(field.value().as_bytes())
            .map_err(|_| HeaderAdapterError::HeaderValue)?;
        headers
            .try_append(name, value)
            .map_err(|_| HeaderAdapterError::Capacity)?;
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use http::header::{CONNECTION, UPGRADE};
    use http_body::Body as _;
    use http_body_util::Full;

    use super::*;

    #[test]
    fn ingress_adapter_preserves_body_extensions_and_upgrade_owner() {
        #[derive(Clone, Copy)]
        struct Marker;

        let mut request = Request::builder()
            .method("GET")
            .version(Version::HTTP_11)
            .header(CONNECTION, "upgrade")
            .header(UPGRADE, "WebSocket")
            .body(Full::new(bytes::Bytes::from_static(b"payload")))
            .unwrap();
        request.extensions_mut().insert(Marker);

        let sanitized = sanitize_untrusted_ingress_request(request).unwrap();
        let (parts, body, head, on_upgrade) = sanitized.into_parts();
        assert_eq!(head.upgrade_protocol().unwrap().as_str(), "WebSocket");
        assert!(parts.extensions.get::<Marker>().is_some());
        assert_eq!(body.size_hint().exact(), Some(7));
        assert!(on_upgrade.is_some());
    }

    #[test]
    fn neutral_product_conversion_preserves_duplicate_order() {
        let mut headers = HeaderMap::new();
        headers.append("x-test", http::HeaderValue::from_static("one"));
        headers.append("x-test", http::HeaderValue::from_static("two"));
        let neutral = neutral_headers(&headers).unwrap();
        let concrete = concrete_headers(&neutral).unwrap();
        let values = concrete
            .get_all("x-test")
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect::<Vec<_>>();
        assert_eq!(values, vec![b"one".as_slice(), b"two".as_slice()]);
    }
}
