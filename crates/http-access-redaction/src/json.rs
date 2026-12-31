//! Bounded RFC 8259 JSON string-leaf walker.
//!
//! The walker is purely syntactic. It validates one complete JSON text under
//! explicit depth and node bounds, reports every string *value* to a sink as
//! still-escaped content, and reports every other byte (whitespace, structure,
//! keys, numbers, literals) as verbatim ranges. Rules therefore never see
//! structural bytes or keys, and unchanged content is preserved byte for byte.

use crate::contracts::{BufferFailure, JsonBounds, JsonFault, RedactionError};

/// A consumer of one walk over a JSON text.
pub(crate) trait JsonSink {
    /// Receives bytes that must be reproduced verbatim.
    fn verbatim(&mut self, bytes: &[u8]) -> Result<(), RedactionError>;
    /// Receives one validated string value without its surrounding quotes.
    fn string_value(&mut self, content: &[u8]) -> Result<(), RedactionError>;
}

#[derive(Clone, Copy)]
pub(crate) enum Frame {
    Object,
    Array,
}

#[derive(Clone, Copy)]
enum Expect {
    Value,
    ValueOrEnd,
    KeyOrEnd,
    Key,
    Colon,
    CommaOrEnd,
    End,
}

/// Allocates a container stack for the given bounds.
pub(crate) fn stack_for(bounds: JsonBounds) -> Result<Vec<Frame>, RedactionError> {
    let mut stack = Vec::new();
    stack
        .try_reserve_exact(bounds.max_depth())
        .map_err(|_| BufferFailure::AllocationFailed)?;
    Ok(stack)
}

/// Walks one complete JSON text.
///
/// # Errors
///
/// Returns [`RedactionError::MalformedJson`] for any syntactic, encoding, or
/// bound violation and propagates sink failures unchanged.
#[allow(clippy::too_many_lines)]
pub(crate) fn walk<S: JsonSink>(
    input: &[u8],
    bounds: JsonBounds,
    stack: &mut Vec<Frame>,
    sink: &mut S,
) -> Result<(), RedactionError> {
    stack.clear();
    let mut position = 0usize;
    let mut flushed = 0usize;
    let mut nodes = 0usize;
    let mut expect = Expect::Value;
    loop {
        position = skip_whitespace(input, position);
        if matches!(expect, Expect::End) {
            if position == input.len() {
                break;
            }
            return Err(fault(JsonFault::Syntax));
        }
        let Some(&byte) = input.get(position) else {
            return Err(fault(JsonFault::Syntax));
        };
        match expect {
            Expect::Value | Expect::ValueOrEnd => {
                if byte == b']' && matches!(expect, Expect::ValueOrEnd) {
                    stack.pop();
                    position += 1;
                    expect = after_value(stack);
                    continue;
                }
                nodes = count_node(nodes, bounds)?;
                match byte {
                    b'{' => {
                        push(stack, Frame::Object, bounds)?;
                        position += 1;
                        expect = Expect::KeyOrEnd;
                    }
                    b'[' => {
                        push(stack, Frame::Array, bounds)?;
                        position += 1;
                        expect = Expect::ValueOrEnd;
                    }
                    b'"' => {
                        let end = scan_string(input, position + 1).map_err(fault)?;
                        sink.verbatim(&input[flushed..position])?;
                        sink.string_value(&input[position + 1..end])?;
                        flushed = end + 1;
                        position = end + 1;
                        expect = after_value(stack);
                    }
                    b'-' | b'0'..=b'9' => {
                        position = scan_number(input, position).map_err(fault)?;
                        expect = after_value(stack);
                    }
                    b't' => {
                        position = scan_literal(input, position, b"true").map_err(fault)?;
                        expect = after_value(stack);
                    }
                    b'f' => {
                        position = scan_literal(input, position, b"false").map_err(fault)?;
                        expect = after_value(stack);
                    }
                    b'n' => {
                        position = scan_literal(input, position, b"null").map_err(fault)?;
                        expect = after_value(stack);
                    }
                    _ => return Err(fault(JsonFault::Syntax)),
                }
            }
            Expect::KeyOrEnd | Expect::Key => {
                if byte == b'}' && matches!(expect, Expect::KeyOrEnd) {
                    stack.pop();
                    position += 1;
                    expect = after_value(stack);
                    continue;
                }
                if byte != b'"' {
                    return Err(fault(JsonFault::Syntax));
                }
                nodes = count_node(nodes, bounds)?;
                let end = scan_string(input, position + 1).map_err(fault)?;
                position = end + 1;
                expect = Expect::Colon;
            }
            Expect::Colon => {
                if byte != b':' {
                    return Err(fault(JsonFault::Syntax));
                }
                position += 1;
                expect = Expect::Value;
            }
            Expect::CommaOrEnd => {
                expect = match (stack.last(), byte) {
                    (Some(Frame::Object), b',') => Expect::Key,
                    (Some(Frame::Array), b',') => Expect::Value,
                    (Some(Frame::Object), b'}') | (Some(Frame::Array), b']') => {
                        stack.pop();
                        after_value(stack)
                    }
                    _ => return Err(fault(JsonFault::Syntax)),
                };
                position += 1;
            }
            Expect::End => unreachable!("end is handled before dispatch"),
        }
    }
    sink.verbatim(&input[flushed..])
}

/// Decodes validated string content into `output`, returning the decoded
/// length, which never exceeds the content length.
pub(crate) fn decode_string(content: &[u8], output: &mut [u8]) -> usize {
    let mut source = 0usize;
    let mut target = 0usize;
    while source < content.len() {
        let byte = content[source];
        if byte != b'\\' {
            output[target] = byte;
            target += 1;
            source += 1;
            continue;
        }
        source += 1;
        let escape = content[source];
        source += 1;
        let decoded = match escape {
            b'"' => b'"',
            b'\\' => b'\\',
            b'/' => b'/',
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            _ => {
                let unit = hex4(content, source).expect("validated escape");
                source += 4;
                let scalar = if (0xd800..=0xdbff).contains(&unit) {
                    let low = hex4(content, source + 2).expect("validated surrogate pair");
                    source += 6;
                    0x1_0000 + ((unit - 0xd800) << 10) + (low - 0xdc00)
                } else {
                    unit
                };
                let character = char::from_u32(scalar).expect("validated scalar");
                let encoded = character.encode_utf8(&mut output[target..]);
                target += encoded.len();
                continue;
            }
        };
        output[target] = decoded;
        target += 1;
    }
    target
}

/// Returns the length of `decoded` serialized as JSON string content.
pub(crate) fn escaped_len(decoded: &[u8]) -> Option<usize> {
    decoded
        .iter()
        .map(|byte| escape_len(*byte))
        .try_fold(0usize, usize::checked_add)
}

/// Serializes `decoded` as JSON string content in bounded verbatim runs.
///
/// Quotes and backslashes are escaped with a backslash, the control
/// characters with short escapes use them, every other control character uses
/// `\u00XX`, and all remaining bytes, including non-ASCII UTF-8, are emitted
/// unchanged.
pub(crate) fn write_escaped(
    decoded: &[u8],
    mut write: impl FnMut(&[u8]) -> Result<(), RedactionError>,
) -> Result<(), RedactionError> {
    let mut run_start = 0usize;
    for (index, byte) in decoded.iter().enumerate() {
        if escape_len(*byte) == 1 {
            continue;
        }
        if run_start != index {
            write(&decoded[run_start..index])?;
        }
        run_start = index + 1;
        match byte {
            b'"' => write(b"\\\"")?,
            b'\\' => write(b"\\\\")?,
            0x08 => write(b"\\b")?,
            0x0c => write(b"\\f")?,
            b'\n' => write(b"\\n")?,
            b'\r' => write(b"\\r")?,
            b'\t' => write(b"\\t")?,
            _ => {
                let digits = b"0123456789abcdef";
                let escape = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    digits[usize::from(byte >> 4)],
                    digits[usize::from(byte & 0x0f)],
                ];
                write(&escape)?;
            }
        }
    }
    if run_start != decoded.len() {
        write(&decoded[run_start..])?;
    }
    Ok(())
}

pub(crate) const fn utf8_width(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

const fn escape_len(byte: u8) -> usize {
    match byte {
        b'"' | b'\\' | 0x08 | 0x0c | b'\n' | b'\r' | b'\t' => 2,
        0x00..=0x1f => 6,
        _ => 1,
    }
}

const fn fault(fault: JsonFault) -> RedactionError {
    RedactionError::MalformedJson { fault }
}

fn after_value(stack: &[Frame]) -> Expect {
    if stack.is_empty() {
        Expect::End
    } else {
        Expect::CommaOrEnd
    }
}

fn push(stack: &mut Vec<Frame>, frame: Frame, bounds: JsonBounds) -> Result<(), RedactionError> {
    if stack.len() >= bounds.max_depth() {
        return Err(fault(JsonFault::DepthExceeded));
    }
    stack.push(frame);
    Ok(())
}

fn count_node(nodes: usize, bounds: JsonBounds) -> Result<usize, RedactionError> {
    let next = nodes
        .checked_add(1)
        .filter(|next| *next <= bounds.max_nodes())
        .ok_or(fault(JsonFault::NodeCountExceeded))?;
    Ok(next)
}

fn skip_whitespace(input: &[u8], mut position: usize) -> usize {
    while let Some(b' ' | b'\t' | b'\n' | b'\r') = input.get(position) {
        position += 1;
    }
    position
}

/// Validates string content starting after the opening quote and returns the
/// index of the closing quote.
fn scan_string(input: &[u8], mut position: usize) -> Result<usize, JsonFault> {
    loop {
        let Some(&byte) = input.get(position) else {
            return Err(JsonFault::Syntax);
        };
        match byte {
            b'"' => return Ok(position),
            b'\\' => position = scan_escape(input, position + 1)?,
            0x00..=0x1f => return Err(JsonFault::Syntax),
            0x80..=0xff => {
                let width = utf8_width(byte);
                let end = position
                    .checked_add(width)
                    .filter(|end| width != 0 && *end <= input.len())
                    .ok_or(JsonFault::InvalidUtf8)?;
                if std::str::from_utf8(&input[position..end]).is_err() {
                    return Err(JsonFault::InvalidUtf8);
                }
                position = end;
            }
            _ => position += 1,
        }
    }
}

/// Validates one escape starting after the backslash and returns the index
/// after the complete escape, including a full surrogate pair.
fn scan_escape(input: &[u8], position: usize) -> Result<usize, JsonFault> {
    match input.get(position) {
        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => Ok(position + 1),
        Some(b'u') => {
            let unit = hex4(input, position + 1).ok_or(JsonFault::Syntax)?;
            let next = position + 5;
            match unit {
                0xd800..=0xdbff => {
                    if input.get(next) == Some(&b'\\') && input.get(next + 1) == Some(&b'u') {
                        let low = hex4(input, next + 2).ok_or(JsonFault::Syntax)?;
                        if (0xdc00..=0xdfff).contains(&low) {
                            return Ok(next + 6);
                        }
                    }
                    Err(JsonFault::LoneSurrogate)
                }
                0xdc00..=0xdfff => Err(JsonFault::LoneSurrogate),
                _ => Ok(next),
            }
        }
        _ => Err(JsonFault::Syntax),
    }
}

fn hex4(input: &[u8], position: usize) -> Option<u32> {
    let digits = input.get(position..position.checked_add(4)?)?;
    digits.iter().try_fold(0u32, |value, digit| {
        let digit = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            b'A'..=b'F' => digit - b'A' + 10,
            _ => return None,
        };
        Some((value << 4) | u32::from(digit))
    })
}

fn scan_number(input: &[u8], mut position: usize) -> Result<usize, JsonFault> {
    if input.get(position) == Some(&b'-') {
        position += 1;
    }
    match input.get(position) {
        Some(b'0') => position += 1,
        Some(b'1'..=b'9') => position = scan_digits(input, position),
        _ => return Err(JsonFault::Syntax),
    }
    if input.get(position) == Some(&b'.') {
        position += 1;
        if !matches!(input.get(position), Some(b'0'..=b'9')) {
            return Err(JsonFault::Syntax);
        }
        position = scan_digits(input, position);
    }
    if let Some(b'e' | b'E') = input.get(position) {
        position += 1;
        if let Some(b'+' | b'-') = input.get(position) {
            position += 1;
        }
        if !matches!(input.get(position), Some(b'0'..=b'9')) {
            return Err(JsonFault::Syntax);
        }
        position = scan_digits(input, position);
    }
    Ok(position)
}

fn scan_digits(input: &[u8], mut position: usize) -> usize {
    while let Some(b'0'..=b'9') = input.get(position) {
        position += 1;
    }
    position
}

fn scan_literal(input: &[u8], position: usize, literal: &[u8]) -> Result<usize, JsonFault> {
    let end = position + literal.len();
    if input.get(position..end) == Some(literal) {
        Ok(end)
    } else {
        Err(JsonFault::Syntax)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Collect {
        verbatim: Vec<Vec<u8>>,
        values: Vec<Vec<u8>>,
    }

    impl JsonSink for Collect {
        fn verbatim(&mut self, bytes: &[u8]) -> Result<(), RedactionError> {
            self.verbatim.push(bytes.to_vec());
            Ok(())
        }
        fn string_value(&mut self, content: &[u8]) -> Result<(), RedactionError> {
            self.values.push(content.to_vec());
            Ok(())
        }
    }

    fn run(input: &[u8], depth: usize, nodes: usize) -> Result<Collect, RedactionError> {
        let bounds = JsonBounds::new(depth, nodes).unwrap();
        let mut stack = stack_for(bounds).unwrap();
        let mut sink = Collect {
            verbatim: Vec::new(),
            values: Vec::new(),
        };
        walk(input, bounds, &mut stack, &mut sink).map(|()| sink)
    }

    fn fault_of(input: &[u8], depth: usize, nodes: usize) -> JsonFault {
        match run(input, depth, nodes) {
            Err(RedactionError::MalformedJson { fault }) => fault,
            Err(other) => panic!("unexpected {other:?}"),
            Ok(_) => panic!("unexpectedly accepted {input:?}"),
        }
    }

    #[test]
    fn keys_structure_and_scalars_are_verbatim_and_values_are_leaves() {
        let input = br#" {"key" : ["a\"b", 1.5e-3, true, null, {"k": "v"}], "n": -0} "#;
        let sink = run(input, 8, 64).unwrap();
        assert_eq!(sink.values, vec![b"a\\\"b".to_vec(), b"v".to_vec()]);
        let mut rebuilt = Vec::new();
        let mut values = sink.values.iter();
        for (index, verbatim) in sink.verbatim.iter().enumerate() {
            rebuilt.extend_from_slice(verbatim);
            if index + 1 != sink.verbatim.len() {
                rebuilt.push(b'"');
                rebuilt.extend_from_slice(values.next().unwrap());
                rebuilt.push(b'"');
            }
        }
        assert_eq!(rebuilt, input);
    }

    #[test]
    fn malformed_shapes_are_typed_faults() {
        for input in [
            &b""[..],
            b"   ",
            b"{",
            b"[1,]",
            b"{,}",
            b"{\"a\" 1}",
            b"[1] x",
            b"01",
            b"1.",
            b"1e",
            b"-",
            b"tru",
            b"\"\x01\"",
            b"\"\\x\"",
            b"\"\\u12\"",
            b"\"unterminated",
            b"\xef\xbb\xbf{}",
            b"nul",
            b"{\"a\":1,}",
            b"\"a\" \"b\"",
        ] {
            assert_eq!(fault_of(input, 8, 64), JsonFault::Syntax, "{input:?}");
        }
        assert_eq!(fault_of(b"\"\xff\"", 8, 64), JsonFault::InvalidUtf8);
        assert_eq!(fault_of(b"\"\xe2\x82\"", 8, 64), JsonFault::InvalidUtf8);
        assert_eq!(fault_of(b"\"\\ud800\"", 8, 64), JsonFault::LoneSurrogate);
        assert_eq!(fault_of(b"\"\\udc00\"", 8, 64), JsonFault::LoneSurrogate);
        assert_eq!(
            fault_of(b"\"\\ud800\\u0041\"", 8, 64),
            JsonFault::LoneSurrogate
        );
        assert_eq!(fault_of(b"[[[]]]", 2, 64), JsonFault::DepthExceeded);
        assert_eq!(fault_of(b"[1,2,3]", 8, 3), JsonFault::NodeCountExceeded);
        assert!(run(b"[[[]]]", 3, 64).is_ok());
        assert!(run(b"[1,2,3]", 8, 4).is_ok());
    }

    #[test]
    fn decoding_and_escaping_round_trip() {
        let content = b"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\\u00e9\\ud83d\\ude00\\u0001\xe2\x82\xac";
        let mut buffer = vec![0u8; content.len()];
        let len = decode_string(content, &mut buffer);
        let decoded = &buffer[..len];
        assert_eq!(decoded, "a\"b\\c/d\u{8}\u{c}\n\r\té😀\u{1}€".as_bytes());
        let mut escaped = Vec::new();
        write_escaped(decoded, |bytes| {
            escaped.extend_from_slice(bytes);
            Ok(())
        })
        .unwrap();
        assert_eq!(escaped.len(), escaped_len(decoded).unwrap());
        assert_eq!(
            escaped,
            "a\\\"b\\\\c/d\\b\\f\\n\\r\\té😀\\u0001€".as_bytes()
        );
        let mut again = vec![0u8; escaped.len()];
        let again_len = decode_string(&escaped, &mut again);
        assert_eq!(&again[..again_len], decoded);
    }
}
