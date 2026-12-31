use http::Version;
use http::header::{CONTENT_LENGTH, HeaderMap, TRANSFER_ENCODING};
use http_access_types::{
    BodyFraming, BodyMetadata, CanonicalUrl, HttpMethod, HttpVersion, IngressMode,
    InterceptedRequestFacts, UpgradeIntent, UpgradeProtocol, ValueError,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum FactsError {
    #[error("the ingress HTTP version is unsupported")]
    UnsupportedVersion,
    #[error("request body framing sources conflict")]
    AmbiguousBodyFraming,
    #[error("request contains duplicate Content-Length fields")]
    DuplicateContentLength,
    #[error("request Content-Length is invalid")]
    InvalidContentLength,
    #[error("request Transfer-Encoding is invalid")]
    InvalidTransferEncoding,
    #[error("request facts contain an invalid checked value")]
    Value(#[from] ValueError),
}

pub(crate) struct ValidatedRequestFactShape {
    ingress_mode: IngressMode,
    version: HttpVersion,
    method: HttpMethod,
    url: CanonicalUrl,
    body: BodyMetadata,
    upgrade: Option<UpgradeIntent>,
}

pub(crate) fn http_version(version: Version) -> Result<HttpVersion, FactsError> {
    match version {
        Version::HTTP_10 => Ok(HttpVersion::Http10),
        Version::HTTP_11 => Ok(HttpVersion::Http11),
        Version::HTTP_2 => Ok(HttpVersion::Http2),
        _ => Err(FactsError::UnsupportedVersion),
    }
}

pub(crate) fn body_metadata(
    version: Version,
    headers: &HeaderMap,
) -> Result<BodyMetadata, FactsError> {
    let version = http_version(version)?;
    let content_length = single_content_length(headers)?;
    let transfer_encoding = headers.get_all(TRANSFER_ENCODING);
    let transfer_encoding_count = transfer_encoding.iter().count();

    if content_length.is_some() && transfer_encoding_count != 0 {
        return Err(FactsError::AmbiguousBodyFraming);
    }

    let framing = match version {
        HttpVersion::Http2 => {
            if transfer_encoding_count != 0 {
                return Err(FactsError::InvalidTransferEncoding);
            }
            BodyFraming::Http2Stream
        }
        HttpVersion::Http10 | HttpVersion::Http11 => {
            if transfer_encoding_count != 0 {
                if version != HttpVersion::Http11 || transfer_encoding_count != 1 {
                    return Err(FactsError::InvalidTransferEncoding);
                }
                let value = transfer_encoding
                    .iter()
                    .next()
                    .expect("a nonzero field count has a first value");
                if !value.as_bytes().eq_ignore_ascii_case(b"chunked") {
                    return Err(FactsError::InvalidTransferEncoding);
                }
                BodyFraming::Chunked
            } else if let Some(length) = content_length {
                BodyFraming::ContentLength(length)
            } else {
                BodyFraming::None
            }
        }
    };
    Ok(BodyMetadata::new(framing))
}

pub(crate) fn single_content_length(headers: &HeaderMap) -> Result<Option<u64>, FactsError> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(FactsError::DuplicateContentLength);
    }
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.iter().any(|byte| !byte.is_ascii_digit())
        || (bytes.len() > 1 && bytes[0] == b'0')
    {
        return Err(FactsError::InvalidContentLength);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| FactsError::InvalidContentLength)?;
    text.parse::<u64>()
        .map(Some)
        .map_err(|_| FactsError::InvalidContentLength)
}

pub(crate) fn upgrade_intent(
    intent: Option<&UpgradeProtocol>,
) -> Result<Option<UpgradeIntent>, FactsError> {
    intent
        .map(|intent| {
            let protocol = intent.as_str();
            Ok(if protocol.eq_ignore_ascii_case("websocket") {
                UpgradeIntent::WebSocket
            } else {
                UpgradeIntent::Other(UpgradeProtocol::new(protocol)?)
            })
        })
        .transpose()
}

pub(crate) fn validate_request_fact_shape(
    ingress_mode: IngressMode,
    version: HttpVersion,
    method: &HttpMethod,
    url: CanonicalUrl,
    body: BodyMetadata,
    upgrade: Option<&UpgradeProtocol>,
) -> Result<ValidatedRequestFactShape, FactsError> {
    let method = method.clone();
    let upgrade = upgrade_intent(upgrade)?;
    InterceptedRequestFacts::new(
        ingress_mode,
        version,
        method.clone(),
        url.clone(),
        Vec::new(),
        body,
        upgrade.clone(),
    )?;
    Ok(ValidatedRequestFactShape {
        ingress_mode,
        version,
        method,
        url,
        body,
        upgrade,
    })
}

impl ValidatedRequestFactShape {
    pub(crate) fn into_private_facts(self) -> Result<InterceptedRequestFacts, FactsError> {
        Ok(InterceptedRequestFacts::new(
            self.ingress_mode,
            self.version,
            self.method,
            self.url,
            Vec::new(),
            self.body,
            self.upgrade,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use http::header::{CONNECTION, HeaderValue as HttpHeaderValue, UPGRADE};
    use http::{HeaderMap, Method, Request, Version};
    use http_access_types::{BodyFraming, BodyMetadata, HttpMethod, HttpVersion, IngressMode};
    use http_access_url::canonicalize_http_url;

    use super::*;
    use crate::concrete_http::headers::{
        HeaderAdapterError, PreparedConcreteRequest, concrete_headers, neutral_headers,
        neutral_method, sanitize_concrete_request,
    };
    use crate::test_body::TestBody;

    fn headers(entries: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in entries {
            headers.append(*name, HttpHeaderValue::from_static(value));
        }
        headers
    }

    fn framing(version: Version, entries: &[(&'static str, &'static str)]) -> BodyFraming {
        body_metadata(version, &headers(entries)).unwrap().framing()
    }

    #[test]
    fn versions_and_extension_methods_are_checked() {
        assert_eq!(http_version(Version::HTTP_10).unwrap(), HttpVersion::Http10);
        assert_eq!(http_version(Version::HTTP_11).unwrap(), HttpVersion::Http11);
        assert_eq!(http_version(Version::HTTP_2).unwrap(), HttpVersion::Http2);
        assert_eq!(
            http_version(Version::HTTP_3),
            Err(FactsError::UnsupportedVersion)
        );

        let extension = Method::from_bytes(b"PURGE-CACHE").unwrap();
        assert_eq!(neutral_method(&extension).unwrap().as_str(), "PURGE-CACHE");
        let lowercase = Method::from_bytes(b"custom").unwrap();
        assert!(matches!(
            neutral_method(&lowercase),
            Err(HeaderAdapterError::Value(_))
        ));
    }

    #[test]
    fn body_metadata_distinguishes_none_zero_length_length_chunked_and_h2() {
        assert_eq!(framing(Version::HTTP_11, &[]), BodyFraming::None);
        assert_eq!(
            framing(Version::HTTP_11, &[("content-length", "0")]),
            BodyFraming::ContentLength(0)
        );
        assert_eq!(
            framing(Version::HTTP_10, &[("content-length", "42")]),
            BodyFraming::ContentLength(42)
        );
        assert_eq!(
            framing(Version::HTTP_11, &[("transfer-encoding", "ChUnKeD")]),
            BodyFraming::Chunked
        );
        assert_eq!(
            framing(Version::HTTP_2, &[("content-length", "42")]),
            BodyFraming::Http2Stream
        );
    }

    #[test]
    fn body_metadata_rejects_ambiguous_duplicate_and_invalid_framing() {
        assert_eq!(
            body_metadata(
                Version::HTTP_11,
                &headers(&[("content-length", "4"), ("transfer-encoding", "chunked")])
            ),
            Err(FactsError::AmbiguousBodyFraming)
        );
        assert_eq!(
            body_metadata(
                Version::HTTP_11,
                &headers(&[("content-length", "1"), ("content-length", "1")])
            ),
            Err(FactsError::DuplicateContentLength)
        );
        for value in ["", "01", "+1", "18446744073709551616"] {
            assert_eq!(
                body_metadata(Version::HTTP_11, &headers(&[("content-length", value)])),
                Err(FactsError::InvalidContentLength),
                "{value:?}"
            );
        }
        assert_eq!(
            body_metadata(
                Version::HTTP_10,
                &headers(&[("transfer-encoding", "chunked")])
            ),
            Err(FactsError::InvalidTransferEncoding)
        );
        assert_eq!(
            body_metadata(
                Version::HTTP_11,
                &headers(&[("transfer-encoding", "gzip, chunked")])
            ),
            Err(FactsError::InvalidTransferEncoding)
        );
        assert_eq!(
            body_metadata(
                Version::HTTP_2,
                &headers(&[("transfer-encoding", "chunked")])
            ),
            Err(FactsError::InvalidTransferEncoding)
        );
    }

    #[test]
    fn neutral_headers_sort_names_and_preserve_duplicate_value_order() {
        let headers = headers(&[
            ("z-last", "z"),
            ("x-repeat", "first"),
            ("a-first", "a"),
            ("x-repeat", "second"),
        ]);
        let actual: Vec<_> = neutral_headers(&headers)
            .unwrap()
            .into_iter()
            .map(|field| {
                (
                    field.name().as_str().to_owned(),
                    field.value().as_bytes().to_vec(),
                )
            })
            .collect();
        assert_eq!(
            actual,
            [
                ("a-first".to_owned(), b"a".to_vec()),
                ("x-repeat".to_owned(), b"first".to_vec()),
                ("x-repeat".to_owned(), b"second".to_vec()),
                ("z-last".to_owned(), b"z".to_vec()),
            ]
        );
    }

    #[test]
    fn product_headers_preserve_duplicate_value_order() {
        let neutral = neutral_headers(&headers(&[
            ("x-repeat", "first"),
            ("x-other", "value"),
            ("x-repeat", "second"),
        ]))
        .unwrap();
        let concrete = concrete_headers(&neutral).unwrap();
        let repeated: Vec<_> = concrete
            .get_all("x-repeat")
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect();
        assert_eq!(repeated, [b"first".as_slice(), b"second".as_slice()]);
        assert_eq!(concrete["x-other"], "value");
    }

    fn sanitized_upgrade(protocol: &'static str) -> PreparedConcreteRequest<TestBody> {
        sanitize_concrete_request(
            Request::builder()
                .version(Version::HTTP_11)
                .uri("http://example.test/socket")
                .header(CONNECTION, "upgrade")
                .header(UPGRADE, protocol)
                .body(TestBody::empty())
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn upgrade_intent_distinguishes_websocket_and_other_protocols() {
        let websocket = sanitized_upgrade("WebSocket");
        assert_eq!(
            upgrade_intent(websocket.head.upgrade_protocol()).unwrap(),
            Some(UpgradeIntent::WebSocket)
        );
        let opaque = sanitized_upgrade("test-echo/1");
        assert_eq!(
            upgrade_intent(opaque.head.upgrade_protocol()).unwrap(),
            Some(UpgradeIntent::Other(
                UpgradeProtocol::new("test-echo/1").unwrap()
            ))
        );
        assert_eq!(upgrade_intent(None).unwrap(), None);
    }

    #[test]
    fn assembly_produces_one_complete_checked_facts_value() {
        let sanitized = sanitized_upgrade("websocket");
        let shape = validate_request_fact_shape(
            IngressMode::ExplicitHttp,
            HttpVersion::Http11,
            &HttpMethod::new("GET").unwrap(),
            canonicalize_http_url("http://example.test/socket").unwrap(),
            BodyMetadata::new(BodyFraming::ContentLength(0)),
            sanitized.head.upgrade_protocol(),
        )
        .unwrap();
        let facts = shape.into_private_facts().unwrap();
        assert_eq!(facts.ingress_mode(), IngressMode::ExplicitHttp);
        assert_eq!(facts.version(), HttpVersion::Http11);
        assert_eq!(facts.method().as_str(), "GET");
        assert_eq!(facts.url().as_str(), "http://example.test/socket");
        assert_eq!(facts.body().framing(), BodyFraming::ContentLength(0));
        assert_eq!(facts.upgrade(), Some(&UpgradeIntent::WebSocket));
        assert_eq!(facts.headers(), []);
    }
}
