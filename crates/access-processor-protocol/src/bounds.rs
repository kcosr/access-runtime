//! Fixed semantic protocol v2 ceilings and exact value grammars.
//!
//! Negotiated session limits can only lower these ceilings; nothing raises
//! them.

use crate::ProtocolError;

/// Maximum encoded byte length of an identifier.
pub const MAX_IDENTIFIER_LEN: usize = 128;
/// Maximum encoded byte length of a registered code.
pub const MAX_CODE_LEN: usize = 64;
/// Maximum encoded byte length of one selected header value.
pub const MAX_HEADER_VALUE_LEN: usize = 16 * 1024;
/// Maximum encoded byte length of one selected header name.
pub const MAX_HEADER_NAME_LEN: usize = 256;
/// Maximum encoded byte length of a canonical URL.
pub const MAX_URL_LEN: usize = 32 * 1024;
/// Maximum element count of every list.
pub const MAX_LIST_LEN: usize = 256;
/// Maximum JSON metadata byte length.
pub const MAX_METADATA_BYTES: usize = 64 * 1024;
/// Largest JSON-safe unsigned integer (`2^53 - 1`).
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// Maximum aggregate attachment bytes one message can carry: the framing
/// header declares the attachment region in 32 bits, so no negotiated
/// per-attachment or per-message ceiling can exceed it.
pub const MAX_ATTACHMENT_BYTES: u64 = u32::MAX as u64;
/// Maximum encoded byte length of a media type.
pub const MAX_MEDIA_TYPE_LEN: usize = 255;
/// Maximum encoded byte length of a canonical host.
pub const MAX_HOST_LEN: usize = 253;
/// Maximum encoded byte length of an HTTP method token.
pub const MAX_METHOD_LEN: usize = 32;
/// Maximum encoded byte length of a message-encoding or content-coding token.
pub const MAX_CODING_LEN: usize = 64;
/// Exact encoded length of a revision token (128 bits as lowercase hex).
pub const REVISION_TOKEN_LEN: usize = 32;

/// Reports whether `value` is a bounded identifier: 1-128 printable
/// non-space ASCII bytes.
#[must_use]
pub fn is_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_LEN
        && value.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
}

/// Reports whether `value` is a bounded registered code: 1-64 bytes matching
/// `[a-z][a-z0-9_]*`.
#[must_use]
pub fn is_code(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= MAX_CODE_LEN
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Reports whether `value` is a revision token: exactly 32 lowercase hex
/// digits.
#[must_use]
pub fn is_revision_token(value: &str) -> bool {
    value.len() == REVISION_TOKEN_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Reports whether `value` is a JSON-safe unsigned integer.
#[must_use]
pub const fn is_safe_integer(value: u64) -> bool {
    value <= MAX_SAFE_INTEGER
}

/// Reports whether `value` is a positive JSON-safe unsigned integer.
#[must_use]
pub const fn is_positive_safe_integer(value: u64) -> bool {
    value >= 1 && value <= MAX_SAFE_INTEGER
}

/// Reports whether `byte` is an RFC 9110 `tchar`.
#[must_use]
pub const fn is_token_byte(byte: u8) -> bool {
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

/// Reports whether `value` is a bounded lowercase header name token.
#[must_use]
pub fn is_header_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_HEADER_NAME_LEN
        && value
            .bytes()
            .all(|byte| !byte.is_ascii_uppercase() && is_token_byte(byte))
}

/// Reports whether `value` is a bounded header value made of visible ASCII,
/// space, and horizontal tab.
#[must_use]
pub fn is_header_value(value: &str) -> bool {
    value.len() <= MAX_HEADER_VALUE_LEN
        && value
            .bytes()
            .all(|byte| byte == b'\t' || (0x20..=0x7E).contains(&byte))
}

/// Reports whether `value` is a bounded lowercase coding token such as
/// `identity` or `gzip`.
#[must_use]
pub fn is_coding(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CODING_LEN
        && value
            .bytes()
            .all(|byte| !byte.is_ascii_uppercase() && is_token_byte(byte))
}

/// Reports whether `value` is a bounded HTTP method token.
#[must_use]
pub fn is_method(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_METHOD_LEN && value.bytes().all(is_token_byte)
}

/// Reports whether `value` is a bounded `type/subtype` media type without
/// parameters.
#[must_use]
pub fn is_media_type(value: &str) -> bool {
    value.len() <= MAX_MEDIA_TYPE_LEN
        && value
            .split_once('/')
            .is_some_and(|(kind, subtype)| is_coding(kind) && is_coding(subtype))
}

/// Checks the shared list-count ceiling.
///
/// # Errors
///
/// Returns [`ProtocolError::LimitExceeded`] when the list is longer than
/// [`MAX_LIST_LEN`].
pub fn check_list_len<T>(list: &[T]) -> Result<(), ProtocolError> {
    if list.len() > MAX_LIST_LEN {
        return Err(ProtocolError::LimitExceeded);
    }
    Ok(())
}

/// Checks that a bounded identifier is valid.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidIdentifier`] otherwise.
pub fn check_identifier(value: &str) -> Result<(), ProtocolError> {
    if is_identifier(value) {
        Ok(())
    } else {
        Err(ProtocolError::InvalidIdentifier)
    }
}

/// Checks that a bounded registered code is valid.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidCode`] otherwise.
pub fn check_code(value: &str) -> Result<(), ProtocolError> {
    if is_code(value) {
        Ok(())
    } else {
        Err(ProtocolError::InvalidCode)
    }
}

/// Checks a JSON-safe unsigned integer.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidValue`] otherwise.
pub fn check_safe_integer(value: u64) -> Result<(), ProtocolError> {
    if is_safe_integer(value) {
        Ok(())
    } else {
        Err(ProtocolError::InvalidValue)
    }
}

/// Checks a positive JSON-safe unsigned integer.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidValue`] otherwise.
pub fn check_positive_safe_integer(value: u64) -> Result<(), ProtocolError> {
    if is_positive_safe_integer(value) {
        Ok(())
    } else {
        Err(ProtocolError::InvalidValue)
    }
}

/// Checks a bounded ordered header list; repeated names are legal.
///
/// # Errors
///
/// Returns [`ProtocolError::LimitExceeded`] for too many headers and
/// [`ProtocolError::InvalidHeader`] for an invalid name or value.
pub fn check_headers(headers: &[(String, String)]) -> Result<(), ProtocolError> {
    check_list_len(headers)?;
    if headers
        .iter()
        .all(|(name, value)| is_header_name(name) && is_header_value(value))
    {
        Ok(())
    } else {
        Err(ProtocolError::InvalidHeader)
    }
}

/// Checks that `list` has unique elements.
///
/// # Errors
///
/// Returns [`ProtocolError::DuplicateEntry`] when two elements are equal.
pub fn check_unique<T: PartialEq>(list: &[T]) -> Result<(), ProtocolError> {
    for (index, item) in list.iter().enumerate() {
        if list[..index].contains(item) {
            return Err(ProtocolError::DuplicateEntry);
        }
    }
    Ok(())
}
