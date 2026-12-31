use std::fmt;

use super::framing::BodyFraming;
use super::store::{HeadScanError, PARSER_STORE_BYTES, ParserStore, ParserStoreError};

/// Maximum accepted number of HTTP/1 header fields.
pub const MAX_HEADER_FIELDS: usize = 128;
/// Maximum accepted HTTP/1 header field-line length.
pub const MAX_FIELD_LINE_BYTES: usize = 16 * 1024;
/// Maximum accepted HTTP/1 request-target length.
pub const MAX_REQUEST_TARGET_BYTES: usize = 8 * 1024;

/// Result of incrementally parsing an HTTP/1 message head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadParse<T> {
    /// The store does not yet contain a complete head.
    Incomplete,
    /// A complete head was parsed and reclaimed from the store.
    Complete(T),
}

/// Request method classification used by control-plane routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestMethod {
    /// The `GET` method.
    Get,
    /// The `POST` method.
    Post,
    /// Any other method.
    Other,
}

/// A bounded, zeroizing HTTP/1 request target.
#[derive(Clone, Eq, PartialEq)]
pub struct RequestTarget {
    bytes: [u8; MAX_REQUEST_TARGET_BYTES],
    len: usize,
}

impl fmt::Debug for RequestTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestTarget")
            .field("bytes", &"<elided>")
            .field("len", &self.len)
            .finish()
    }
}

impl RequestTarget {
    fn new(input: &[u8]) -> Result<Self, HeadError> {
        if input.len() > MAX_REQUEST_TARGET_BYTES {
            return Err(HeadError::RequestTargetTooLong);
        }
        let mut bytes = [0; MAX_REQUEST_TARGET_BYTES];
        bytes[..input.len()].copy_from_slice(input);
        Ok(Self {
            bytes,
            len: input.len(),
        })
    }

    /// Returns the request-target wire bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for RequestTarget {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
        self.len = 0;
    }
}

/// Classification of request `Content-Type` fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentType {
    /// No `Content-Type` field was present.
    Absent,
    /// Exactly one `application/json` media type was present.
    ApplicationJson,
    /// Exactly one other media type was present.
    Other,
    /// Multiple `Content-Type` fields were present.
    Multiple,
}

/// Parsed metadata from a bounded HTTP/1.1 request head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestHead {
    method: RequestMethod,
    target: RequestTarget,
    content_type: ContentType,
    content_encoding_present: bool,
    expect_present: bool,
    connection_close: bool,
    framing: BodyFraming,
}

impl RequestHead {
    /// Returns the request method classification.
    #[must_use]
    pub fn method(&self) -> RequestMethod {
        self.method
    }

    /// Returns the bounded request target.
    #[must_use]
    pub fn target(&self) -> &RequestTarget {
        &self.target
    }

    /// Returns the request content-type classification.
    #[must_use]
    pub fn content_type(&self) -> ContentType {
        self.content_type
    }

    /// Reports whether a `Content-Encoding` field was present.
    #[must_use]
    pub fn content_encoding_present(&self) -> bool {
        self.content_encoding_present
    }

    /// Reports whether an `Expect` field was present.
    #[must_use]
    pub fn expect_present(&self) -> bool {
        self.expect_present
    }

    /// Reports whether connection metadata selects close semantics.
    #[must_use]
    pub fn connection_close(&self) -> bool {
        self.connection_close
    }

    /// Returns the selected entity framing.
    #[must_use]
    pub fn framing(&self) -> BodyFraming {
        self.framing
    }
}

/// Parsed metadata from a bounded HTTP/1.1 response head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseHead {
    status: u16,
    connection_close: bool,
    framing: BodyFraming,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IngressRequestKind {
    Ordinary,
    Upgrade,
    Connect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct IngressRequestHead {
    pub(super) framing: BodyFraming,
    pub(super) kind: IngressRequestKind,
}

impl ResponseHead {
    /// Returns the response status code.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Reports whether connection metadata selects close semantics.
    #[must_use]
    pub fn connection_close(&self) -> bool {
        self.connection_close
    }

    /// Returns the selected entity framing.
    #[must_use]
    pub fn framing(&self) -> BodyFraming {
        self.framing
    }
}

/// Parses and reclaims one complete HTTP/1.1 request head from `store`.
///
/// # Errors
///
/// Returns [`HeadError`] when the complete head is malformed, exceeds a parser
/// bound, uses unsupported framing metadata, or cannot be reclaimed.
pub fn parse_request_head(store: &mut ParserStore) -> Result<HeadParse<RequestHead>, HeadError> {
    parse_request_head_with_fields(store, |_, _| {})
}

/// Parses a request as [`parse_request_head`] does, visiting each field of an
/// accepted head in wire order before reclaiming its storage. The visitor may
/// see sensitive values. Retain only the fields needed by the application.
///
/// # Errors
///
/// Returns [`HeadError`] on the same errors as [`parse_request_head`].
pub fn parse_request_head_with_fields(
    store: &mut ParserStore,
    mut visit: impl FnMut(&str, &[u8]),
) -> Result<HeadParse<RequestHead>, HeadError> {
    let Some(head_len) = complete_head_len(store)? else {
        return Ok(HeadParse::Incomplete);
    };
    validate_field_lines(&store.initialized()[..head_len])?;

    let metadata = {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADER_FIELDS];
        let mut request = httparse::Request::new(&mut headers);
        let parsed = request
            .parse(&store.initialized()[..head_len])
            .map_err(map_parse_error)?;
        if parsed != httparse::Status::Complete(head_len) || request.version != Some(1) {
            return Err(HeadError::Http11Required);
        }
        let method = match request.method.ok_or(HeadError::MalformedHead)? {
            "GET" => RequestMethod::Get,
            "POST" => RequestMethod::Post,
            _ => RequestMethod::Other,
        };
        let target = RequestTarget::new(request.path.ok_or(HeadError::MalformedHead)?.as_bytes())?;
        let summary = summarize_headers(request.headers, MessageKind::Request)?;
        for header in request.headers.iter() {
            visit(header.name, header.value);
        }
        RequestHead {
            method,
            target,
            content_type: summary.content_type,
            content_encoding_present: summary.content_encoding_present,
            expect_present: summary.expect_present,
            connection_close: summary.connection_close,
            framing: summary.framing,
        }
    };
    store.consume_prefix(head_len).map_err(HeadError::Store)?;
    Ok(HeadParse::Complete(metadata))
}

/// Parses and reclaims one complete HTTP/1.1 response head from `store`.
///
/// # Errors
///
/// Returns [`HeadError`] when the complete head is malformed, exceeds a parser
/// bound, is interim, uses unsupported framing metadata, or cannot be reclaimed.
pub fn parse_response_head(store: &mut ParserStore) -> Result<HeadParse<ResponseHead>, HeadError> {
    let Some(head_len) = complete_head_len(store)? else {
        return Ok(HeadParse::Incomplete);
    };
    validate_field_lines(&store.initialized()[..head_len])?;

    let metadata = {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADER_FIELDS];
        let mut response = httparse::Response::new(&mut headers);
        let parsed = response
            .parse(&store.initialized()[..head_len])
            .map_err(map_parse_error)?;
        if parsed != httparse::Status::Complete(head_len) || response.version != Some(1) {
            return Err(HeadError::Http11Required);
        }
        let status = response.code.ok_or(HeadError::MalformedHead)?;
        if (100..200).contains(&status) {
            return Err(HeadError::InterimResponseForbidden);
        }
        let summary = summarize_headers(response.headers, MessageKind::Response)?;
        ResponseHead {
            status,
            connection_close: summary.connection_close,
            framing: summary.framing,
        }
    };
    store.consume_prefix(head_len).map_err(HeadError::Store)?;
    Ok(HeadParse::Complete(metadata))
}

fn complete_head_len(store: &mut ParserStore) -> Result<Option<usize>, HeadError> {
    match store.scan_head_end() {
        Ok(Some(head_len)) if head_len <= PARSER_STORE_BYTES => Ok(Some(head_len)),
        Ok(Some(_)) => Err(HeadError::HeadTooLarge),
        Ok(None) => incomplete_or_too_large(store.initialized_len()),
        Err(HeadScanError::NonCanonicalLineEnding) => Err(HeadError::NonCanonicalLineEnding),
    }
}

fn incomplete_or_too_large(len: usize) -> Result<Option<usize>, HeadError> {
    if len >= PARSER_STORE_BYTES {
        Err(HeadError::HeadTooLarge)
    } else {
        Ok(None)
    }
}

fn validate_field_lines(head: &[u8]) -> Result<(), HeadError> {
    let first_line_end = find_crlf(head, 0).ok_or(HeadError::MalformedHead)?;
    let mut line_start = first_line_end + 2;
    let mut field_count = 0_usize;
    loop {
        let line_end = find_crlf(head, line_start).ok_or(HeadError::MalformedHead)?;
        if line_end == line_start {
            return Ok(());
        }
        let line_bytes = line_end
            .checked_add(2)
            .and_then(|end| end.checked_sub(line_start))
            .ok_or(HeadError::ArithmeticOverflow)?;
        if line_bytes > MAX_FIELD_LINE_BYTES {
            return Err(HeadError::FieldLineTooLong);
        }
        field_count = field_count
            .checked_add(1)
            .ok_or(HeadError::ArithmeticOverflow)?;
        if field_count > MAX_HEADER_FIELDS {
            return Err(HeadError::TooManyFields);
        }
        line_start = line_end + 2;
    }
}

fn find_crlf(input: &[u8], start: usize) -> Option<usize> {
    input[start..]
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|relative| start + relative)
}

#[derive(Clone, Copy)]
enum MessageKind {
    Request,
    Response,
}

struct HeaderSummary {
    content_type: ContentType,
    content_encoding_present: bool,
    expect_present: bool,
    connection_close: bool,
    framing: BodyFraming,
}

fn summarize_headers(
    headers: &[httparse::Header<'_>],
    kind: MessageKind,
) -> Result<HeaderSummary, HeadError> {
    let mut content_length = None;
    let mut transfer_encoding = None;
    let mut content_type = ContentType::Absent;
    let mut content_encoding_present = false;
    let mut expect_present = false;
    let mut connection_close = false;

    for header in headers {
        if header.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HeadError::DuplicateContentLength);
            }
            content_length = Some(parse_content_length(header.value)?);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding.is_some() {
                return Err(HeadError::DuplicateTransferEncoding);
            }
            if !trim_ows(header.value).eq_ignore_ascii_case(b"chunked") {
                return Err(HeadError::UnsupportedTransferCoding);
            }
            transfer_encoding = Some(());
        } else if header.name.eq_ignore_ascii_case("upgrade")
            || header.name.eq_ignore_ascii_case("trailer")
        {
            return Err(HeadError::UpgradeOrTrailersForbidden);
        } else if header.name.eq_ignore_ascii_case("connection") {
            for token in comma_tokens(header.value) {
                if token.eq_ignore_ascii_case(b"upgrade") {
                    return Err(HeadError::UpgradeOrTrailersForbidden);
                }
                if token.eq_ignore_ascii_case(b"close") {
                    connection_close = true;
                }
            }
        } else if header.name.eq_ignore_ascii_case("content-type") {
            content_type = match content_type {
                ContentType::Absent => {
                    if trim_ows(header.value).eq_ignore_ascii_case(b"application/json") {
                        ContentType::ApplicationJson
                    } else {
                        ContentType::Other
                    }
                }
                _ => ContentType::Multiple,
            };
        } else if header.name.eq_ignore_ascii_case("content-encoding") {
            content_encoding_present = true;
        } else if header.name.eq_ignore_ascii_case("expect") {
            expect_present = true;
        }
    }

    if content_length.is_some() && transfer_encoding.is_some() {
        return Err(HeadError::ConflictingFraming);
    }
    let framing = match (content_length, transfer_encoding, kind) {
        (Some(length), None, _) => BodyFraming::ContentLength(length),
        (None, Some(()), _) => BodyFraming::Chunked,
        (None, None, MessageKind::Request) => BodyFraming::None,
        (None, None, MessageKind::Response) => BodyFraming::CloseDelimited,
        (Some(_), Some(()), _) => return Err(HeadError::ConflictingFraming),
    };
    Ok(HeaderSummary {
        content_type,
        content_encoding_present,
        expect_present,
        connection_close,
        framing,
    })
}

pub(super) fn parse_content_length(value: &[u8]) -> Result<u64, HeadError> {
    let value = trim_ows(value);
    if value.is_empty()
        || !value.iter().all(u8::is_ascii_digit)
        || (value.len() > 1 && value[0] == b'0')
    {
        return Err(HeadError::NonCanonicalContentLength);
    }
    value.iter().try_fold(0_u64, |length, byte| {
        length
            .checked_mul(10)
            .and_then(|length| length.checked_add(u64::from(*byte - b'0')))
            .ok_or(HeadError::ArithmeticOverflow)
    })
}

pub(super) fn trim_ows(mut value: &[u8]) -> &[u8] {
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

fn comma_tokens(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|byte| *byte == b',').map(trim_ows)
}

fn map_parse_error(error: httparse::Error) -> HeadError {
    match error {
        httparse::Error::TooManyHeaders => HeadError::TooManyFields,
        _ => HeadError::MalformedHead,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// HTTP/1 message-head parsing failure.
pub enum HeadError {
    /// Parser arithmetic overflowed.
    ArithmeticOverflow,
    /// Message framing fields conflict.
    ConflictingFraming,
    /// More than one `Content-Length` field was present.
    DuplicateContentLength,
    /// More than one `Transfer-Encoding` field was present.
    DuplicateTransferEncoding,
    /// A header field line exceeded [`MAX_FIELD_LINE_BYTES`].
    FieldLineTooLong,
    /// The message head exceeded [`PARSER_STORE_BYTES`].
    HeadTooLarge,
    /// The message was not canonical HTTP/1.1.
    Http11Required,
    /// An interim response was received where a final response is required.
    InterimResponseForbidden,
    /// The message head was malformed.
    MalformedHead,
    /// `Content-Length` was not in canonical decimal form.
    NonCanonicalContentLength,
    /// The message head did not use canonical CRLF line endings.
    NonCanonicalLineEnding,
    /// The request target exceeded [`MAX_REQUEST_TARGET_BYTES`].
    RequestTargetTooLong,
    /// Parser storage failed.
    Store(ParserStoreError),
    /// The message exceeded [`MAX_HEADER_FIELDS`].
    TooManyFields,
    /// Transfer coding other than a single final `chunked` coding was present.
    UnsupportedTransferCoding,
    /// Upgrade metadata or trailers were present even though this parser forbids them.
    UpgradeOrTrailersForbidden,
}

impl fmt::Display for HeadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::ArithmeticOverflow => "HTTP/1 head arithmetic overflow",
            Self::ConflictingFraming => "conflicting HTTP/1 entity framing",
            Self::DuplicateContentLength => "duplicate HTTP/1 Content-Length",
            Self::DuplicateTransferEncoding => "duplicate HTTP/1 Transfer-Encoding",
            Self::FieldLineTooLong => "HTTP/1 field line exceeds 16 KiB",
            Self::HeadTooLarge => "HTTP/1 head exceeds 64 KiB",
            Self::Http11Required => "HTTP/1.1 is required",
            Self::InterimResponseForbidden => "interim HTTP/1 responses are forbidden",
            Self::MalformedHead => "malformed HTTP/1 head",
            Self::NonCanonicalContentLength => "noncanonical HTTP/1 Content-Length",
            Self::NonCanonicalLineEnding => "HTTP/1 head requires exact CRLF line endings",
            Self::RequestTargetTooLong => "HTTP/1 request target exceeds 8 KiB",
            Self::Store(error) => return error.fmt(formatter),
            Self::TooManyFields => "HTTP/1 head exceeds 128 fields",
            Self::UnsupportedTransferCoding => "unsupported HTTP/1 transfer coding",
            Self::UpgradeOrTrailersForbidden => "HTTP/1 Upgrade and trailers are forbidden",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for HeadError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::framing::{BodyFramer, BodyProgress, FramingProcessError};

    #[test]
    fn request_fields_are_visited_once_only_after_the_head_is_accepted() {
        let mut store = ParserStore::try_new().unwrap();
        let mut fields = Vec::new();
        let mut visit = |name: &str, value: &[u8]| fields.push((name.to_owned(), value.to_vec()));
        store
            .append(b"GET / HTTP/1.1\r\nX-Example: one\r\n")
            .unwrap();
        assert_eq!(
            parse_request_head_with_fields(&mut store, &mut visit).unwrap(),
            HeadParse::Incomplete
        );
        store.append(b"X-Example: two\r\n\r\n").unwrap();
        assert!(matches!(
            parse_request_head_with_fields(&mut store, &mut visit),
            Ok(HeadParse::Complete(_))
        ));
        assert!(store.storage_is_zeroed());
        store
            .append(b"GET / HTTP/1.1\r\nContent-Length: ?\r\n\r\n")
            .unwrap();
        assert!(parse_request_head_with_fields(&mut store, &mut visit).is_err());
        assert_eq!(
            fields,
            [
                ("X-Example".to_owned(), b"one".to_vec()),
                ("X-Example".to_owned(), b"two".to_vec())
            ]
        );
    }

    #[test]
    fn webhook_acknowledgement_head_and_framing_are_bounded() {
        let mut store = ParserStore::try_new().unwrap();
        store
            .append(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4;note=safe\r\nbody\r\n0\r\n\r\n")
            .unwrap();
        let HeadParse::Complete(head) = parse_response_head(&mut store).unwrap() else {
            panic!("response head was incomplete");
        };
        assert_eq!(head.status, 200);
        assert_eq!(head.framing, BodyFraming::Chunked);
        assert!(head.connection_close);
        assert_eq!(store.initialized(), b"4;note=safe\r\nbody\r\n0\r\n\r\n");

        let mut body = Vec::new();
        let mut framer = BodyFramer::new(head.framing);
        assert_eq!(
            framer.process(&mut store, false, |bytes| {
                body.extend_from_slice(bytes);
                Ok::<_, ()>(())
            }),
            Ok(BodyProgress::Complete)
        );
        assert_eq!(body, b"body");
        assert!(store.storage_is_zeroed());
    }

    #[test]
    fn json_request_contract_framing_and_parser_bounds() {
        let mut store = ParserStore::try_new().unwrap();
        store
            .append(b"POST /runtime-hook HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 97\r\n\r\n")
            .unwrap();
        let HeadParse::Complete(head) = parse_request_head(&mut store).unwrap() else {
            panic!("request head was incomplete");
        };
        assert_eq!(head.method, RequestMethod::Post);
        assert_eq!(head.target.as_bytes(), b"/runtime-hook");
        assert_eq!(head.content_type, ContentType::ApplicationJson);
        assert_eq!(head.framing, BodyFraming::ContentLength(97));

        for malformed in [
            b"POST / HTTP/1.1\nContent-Length: 1\n\n".as_slice(),
            b"POST / HTTP/1.1\r\nContent-Length: 01\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
                .as_slice(),
            b"POST / HTTP/1.1\r\nTrailer: X-Secret\r\nTransfer-Encoding: chunked\r\n\r\n"
                .as_slice(),
        ] {
            store.wipe();
            store.append(malformed).unwrap();
            assert!(parse_request_head(&mut store).is_err());
        }

        let mut too_many = b"GET / HTTP/1.1\r\n".to_vec();
        for _ in 0..=MAX_HEADER_FIELDS {
            too_many.extend_from_slice(b"X: y\r\n");
        }
        too_many.extend_from_slice(b"\r\n");
        store.wipe();
        store.append(&too_many).unwrap();
        assert_eq!(
            parse_request_head(&mut store),
            Err(HeadError::TooManyFields)
        );

        let _: Option<FramingProcessError<()>> = None;
    }

    #[test]
    fn request_head_limits_accept_exact_boundaries_and_reject_one_more() {
        let exact_fields = request_with_fields(MAX_HEADER_FIELDS);
        let mut store = ParserStore::try_new().unwrap();
        store.append(&exact_fields).unwrap();
        assert!(matches!(
            parse_request_head(&mut store),
            Ok(HeadParse::Complete(_))
        ));

        let too_many_fields = request_with_fields(MAX_HEADER_FIELDS + 1);
        store.wipe();
        store.append(&too_many_fields).unwrap();
        assert_eq!(
            parse_request_head(&mut store),
            Err(HeadError::TooManyFields)
        );

        let exact_field_line = request_with_field_line(MAX_FIELD_LINE_BYTES);
        store.wipe();
        store.append(&exact_field_line).unwrap();
        assert!(matches!(
            parse_request_head(&mut store),
            Ok(HeadParse::Complete(_))
        ));

        let oversized_field_line = request_with_field_line(MAX_FIELD_LINE_BYTES + 1);
        store.wipe();
        store.append(&oversized_field_line).unwrap();
        assert_eq!(
            parse_request_head(&mut store),
            Err(HeadError::FieldLineTooLong)
        );

        let exact_target = request_with_target(MAX_REQUEST_TARGET_BYTES);
        store.wipe();
        store.append(&exact_target).unwrap();
        let HeadParse::Complete(head) = parse_request_head(&mut store).unwrap() else {
            panic!("exact-limit request target was incomplete");
        };
        assert_eq!(head.target.as_bytes().len(), MAX_REQUEST_TARGET_BYTES);

        let oversized_target = request_with_target(MAX_REQUEST_TARGET_BYTES + 1);
        store.wipe();
        store.append(&oversized_target).unwrap();
        assert_eq!(
            parse_request_head(&mut store),
            Err(HeadError::RequestTargetTooLong)
        );
    }

    #[test]
    fn request_anti_smuggling_and_metadata_matrix_is_exact() {
        let cases: &[(&[u8], HeadError)] = &[
            (
                b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
                HeadError::DuplicateContentLength,
            ),
            (
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
                HeadError::DuplicateTransferEncoding,
            ),
            (
                b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
                HeadError::UnsupportedTransferCoding,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                HeadError::ConflictingFraming,
            ),
            (
                b"POST / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n",
                HeadError::UpgradeOrTrailersForbidden,
            ),
            (
                b"POST / HTTP/1.1\r\nConnection: keep-alive, Upgrade\r\n\r\n",
                HeadError::UpgradeOrTrailersForbidden,
            ),
            (b"POST / HTTP/1.0\r\n\r\n", HeadError::Http11Required),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 18446744073709551616\r\n\r\n",
                HeadError::ArithmeticOverflow,
            ),
        ];
        for (wire, expected) in cases {
            let mut store = ParserStore::try_new().unwrap();
            store.append(wire).unwrap();
            assert_eq!(parse_request_head(&mut store), Err(*expected), "{wire:?}");
        }

        let mut full_unterminated = ParserStore::try_new().unwrap();
        full_unterminated
            .append(&vec![b'a'; PARSER_STORE_BYTES])
            .unwrap();
        assert_eq!(
            parse_request_head(&mut full_unterminated),
            Err(HeadError::HeadTooLarge)
        );

        let mut store = ParserStore::try_new().unwrap();
        store
            .append(
                b"POST / HTTP/1.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Encoding: gzip\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n",
            )
            .unwrap();
        let HeadParse::Complete(other_media) = parse_request_head(&mut store).unwrap() else {
            panic!("metadata request was incomplete");
        };
        assert_eq!(other_media.content_type, ContentType::Other);
        assert!(other_media.content_encoding_present);
        assert!(other_media.expect_present);

        store.wipe();
        store
            .append(
                b"POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Type: application/json\r\nContent-Length: 0\r\n\r\n",
            )
            .unwrap();
        let HeadParse::Complete(multiple_media) = parse_request_head(&mut store).unwrap() else {
            panic!("multiple media-type request was incomplete");
        };
        assert_eq!(multiple_media.content_type, ContentType::Multiple);
        assert!(!multiple_media.content_encoding_present);
        assert!(!multiple_media.expect_present);
    }

    #[test]
    fn acknowledgement_response_rejection_matrix_is_exact() {
        let cases: &[(&[u8], HeadError)] = &[
            (
                b"HTTP/1.1 100 Continue\r\n\r\n",
                HeadError::InterimResponseForbidden,
            ),
            (b"HTTP/1.0 200 OK\r\n\r\n", HeadError::Http11Required),
            (
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                HeadError::InterimResponseForbidden,
            ),
            (
                b"HTTP/1.1 200 OK\r\nUpgrade: websocket\r\n\r\n",
                HeadError::UpgradeOrTrailersForbidden,
            ),
            (
                b"HTTP/1.1 200 OK\r\nConnection: keep-alive, upgrade\r\n\r\n",
                HeadError::UpgradeOrTrailersForbidden,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
                HeadError::DuplicateContentLength,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
                HeadError::DuplicateTransferEncoding,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
                HeadError::UnsupportedTransferCoding,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                HeadError::ConflictingFraming,
            ),
        ];
        for (wire, expected) in cases {
            let mut store = ParserStore::try_new().unwrap();
            store.append(wire).unwrap();
            assert_eq!(parse_response_head(&mut store), Err(*expected), "{wire:?}");
        }

        let mut full_unterminated = ParserStore::try_new().unwrap();
        full_unterminated
            .append(&vec![b'a'; PARSER_STORE_BYTES])
            .unwrap();
        assert_eq!(
            parse_response_head(&mut full_unterminated),
            Err(HeadError::HeadTooLarge)
        );
    }

    #[test]
    fn request_target_debug_output_elides_wire_bytes() {
        let target = RequestTarget::new(b"/secret-bearing-target").unwrap();
        let rendered = format!("{target:?}");
        assert!(rendered.contains("<elided>"));
        assert!(rendered.contains("22"));
        assert!(!rendered.contains("secret-bearing-target"));
    }

    #[test]
    fn control_parser_head_reclamation_is_exact() {
        let head = exact_capacity_request_head();
        assert_eq!(head.len(), PARSER_STORE_BYTES);
        let mut store = ParserStore::try_new().unwrap();
        store.append(&head).unwrap();

        let HeadParse::Complete(parsed) = parse_request_head(&mut store).unwrap() else {
            panic!("exact-capacity request head was incomplete");
        };
        assert_eq!(parsed.method, RequestMethod::Post);
        assert_eq!(store.initialized_len(), 0);
        assert!(store.storage_is_zeroed());

        let mut maximum_chunk_line = b"4;edge=".to_vec();
        maximum_chunk_line.extend(std::iter::repeat_n(
            b'a',
            crate::http1::framing::MAX_CHUNK_LINE_BYTES - maximum_chunk_line.len() - 2,
        ));
        maximum_chunk_line.extend_from_slice(b"\r\n");
        assert_eq!(
            maximum_chunk_line.len(),
            crate::http1::framing::MAX_CHUNK_LINE_BYTES
        );
        store.append(&maximum_chunk_line).unwrap();
        store.append(b"body\r\n0\r\n\r\n").unwrap();
        let mut output = Vec::new();
        let mut framer = BodyFramer::new(BodyFraming::Chunked);
        assert_eq!(
            framer.process(&mut store, false, |bytes| {
                output.extend_from_slice(bytes);
                Ok::<_, ()>(())
            }),
            Ok(BodyProgress::Complete)
        );
        assert_eq!(output, b"body");
    }

    #[test]
    fn exact_limit_head_scanning_is_linear_when_fragmented() {
        let head = exact_capacity_request_head();
        let mut store = ParserStore::try_new().unwrap();
        for (index, byte) in head.iter().copied().enumerate() {
            store.append(&[byte]).unwrap();
            let parsed = parse_request_head(&mut store).unwrap();
            if index + 1 == head.len() {
                assert!(matches!(parsed, HeadParse::Complete(_)));
            } else {
                assert_eq!(parsed, HeadParse::Incomplete);
            }
        }
        assert_eq!(store.inspected_head_bytes_for_test(), head.len());
    }

    #[test]
    fn incomplete_head_scan_survives_lazy_store_compaction() {
        let head = exact_capacity_request_head();
        let split = PARSER_STORE_BYTES / 2;
        let discard = vec![b'x'; 1024];
        let mut store = ParserStore::try_new().unwrap();
        store.append(&discard).unwrap();
        store.append(&head[..split]).unwrap();
        store.consume_prefix(discard.len()).unwrap();
        assert_eq!(
            parse_request_head(&mut store).unwrap(),
            HeadParse::Incomplete
        );

        store.append(&head[split..]).unwrap();
        assert!(matches!(
            parse_request_head(&mut store),
            Ok(HeadParse::Complete(_))
        ));
        assert_eq!(store.inspected_head_bytes_for_test(), head.len());
        assert_eq!(store.moved_bytes(), split);
    }

    #[test]
    fn response_without_explicit_length_is_close_delimited() {
        let mut store = ParserStore::try_new().unwrap();
        store
            .append(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbody")
            .unwrap();
        let HeadParse::Complete(head) = parse_response_head(&mut store).unwrap() else {
            panic!("response head was incomplete");
        };
        assert_eq!(head.framing, BodyFraming::CloseDelimited);
        assert_eq!(store.initialized(), b"body");
    }

    fn exact_capacity_request_head() -> Vec<u8> {
        let mut head = b"POST /runtime-hook HTTP/1.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n".to_vec();
        let mut field = 0;
        while PARSER_STORE_BYTES - head.len() > MAX_FIELD_LINE_BYTES + 2 {
            let prefix = format!("X-Pad-{field}: ");
            head.extend_from_slice(prefix.as_bytes());
            head.extend(std::iter::repeat_n(
                b'a',
                MAX_FIELD_LINE_BYTES - prefix.len() - 2,
            ));
            head.extend_from_slice(b"\r\n");
            field += 1;
        }
        let remaining = PARSER_STORE_BYTES - head.len();
        assert!(remaining >= b"X: \r\n\r\n".len());
        head.extend_from_slice(b"X: ");
        head.extend(std::iter::repeat_n(b'b', remaining - b"X: \r\n\r\n".len()));
        head.extend_from_slice(b"\r\n\r\n");
        head
    }

    fn request_with_fields(count: usize) -> Vec<u8> {
        let mut head = b"GET / HTTP/1.1\r\n".to_vec();
        for index in 0..count {
            head.extend_from_slice(format!("X-{index}: value\r\n").as_bytes());
        }
        head.extend_from_slice(b"\r\n");
        head
    }

    fn request_with_field_line(line_bytes: usize) -> Vec<u8> {
        let mut head = b"GET / HTTP/1.1\r\nX: ".to_vec();
        head.extend(std::iter::repeat_n(b'a', line_bytes - b"X: \r\n".len()));
        head.extend_from_slice(b"\r\n\r\n");
        head
    }

    fn request_with_target(target_bytes: usize) -> Vec<u8> {
        let mut head = b"GET /".to_vec();
        head.extend(std::iter::repeat_n(b'a', target_bytes - 1));
        head.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        head
    }
}
