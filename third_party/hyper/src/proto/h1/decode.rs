use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_core::ready;
use http::HeaderName;

use super::io::MemRead;
use super::role::DEFAULT_MAX_HEADERS;
use super::DecodedLength;

use self::Kind::{Chunked, Eof, Length};

/// Maximum amount of bytes allowed in chunked extensions.
///
/// This limit is currentlty applied for the entire body, not per chunk.
const CHUNKED_EXTENSIONS_LIMIT: u64 = 1024 * 16;

/// Maximum number of bytes allowed for all trailer fields.
///
/// TODO: remove this when we land `h1_max_header_size` support.
const TRAILER_LIMIT: usize = 1024 * 16;

/// Decoders to handle different Transfer-Encodings.
///
/// If a message body does not include a Transfer-Encoding, it *should*
/// include a Content-Length header.
#[derive(Clone, PartialEq)]
pub(crate) struct Decoder {
    kind: Kind,
}

#[derive(Debug)]
pub(crate) enum DecodedFrame {
    Data(Bytes),
    OrderedTrailers(DecodedTrailers),
}

impl DecodedFrame {
    #[cfg(test)]
    fn into_data(self) -> Result<Bytes, Self> {
        match self {
            Self::Data(data) => Ok(data),
            frame => Err(frame),
        }
    }


    #[cfg(test)]
    fn data_ref(&self) -> Option<&Bytes> {
        match self {
            Self::Data(data) => Some(data),
            Self::OrderedTrailers(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DecodedTrailers {
    pub(crate) lines: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    /// A Reader used when a Content-Length header is passed with a positive integer.
    Length(u64),
    /// A Reader used when Transfer-Encoding is `chunked`.
    Chunked {
        state: ChunkedState,
        chunk_len: u64,
        extensions_cnt: u64,
        trailer_line: Option<Vec<u8>>,
        trailer_allocated_bytes: usize,
        trailers_cnt: usize,
        decoded_trailers: DecodedTrailers,
        trailer_max_headers: usize,
        trailer_max_bytes: usize,
    },
    /// A Reader used for responses that don't indicate a length or chunked.
    ///
    /// The bool tracks when EOF is seen on the transport.
    ///
    /// Note: This should only used for `Response`s. It is illegal for a
    /// `Request` to be made with both `Content-Length` and
    /// `Transfer-Encoding: chunked` missing, as explained from the spec:
    ///
    /// > If a Transfer-Encoding header field is present in a response and
    /// > the chunked transfer coding is not the final encoding, the
    /// > message body length is determined by reading the connection until
    /// > it is closed by the server.  If a Transfer-Encoding header field
    /// > is present in a request and the chunked transfer coding is not
    /// > the final encoding, the message body length cannot be determined
    /// > reliably; the server MUST respond with the 400 (Bad Request)
    /// > status code and then close the connection.
    Eof(bool),
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum ChunkedState {
    Start,
    Size,
    SizeLws,
    Extension,
    SizeLf,
    Body,
    BodyCr,
    BodyLf,
    Trailer,
    TrailerLf,
    EndCr,
    EndLf,
    End,
}

impl Decoder {
    // constructors

    pub(crate) fn length(x: u64) -> Decoder {
        Decoder {
            kind: Kind::Length(x),
        }
    }

    pub(crate) fn chunked(
        trailer_max_headers: Option<usize>,
        trailer_max_bytes: Option<usize>,
    ) -> Decoder {
        Decoder {
            kind: Kind::Chunked {
                state: ChunkedState::new(),
                chunk_len: 0,
                extensions_cnt: 0,
                trailer_line: None,
                trailer_allocated_bytes: 0,
                trailers_cnt: 0,
                decoded_trailers: DecodedTrailers { lines: Vec::new() },
                trailer_max_headers: trailer_max_headers.unwrap_or(DEFAULT_MAX_HEADERS),
                trailer_max_bytes: trailer_max_bytes.unwrap_or(TRAILER_LIMIT),
            },
        }
    }

    pub(crate) fn eof() -> Decoder {
        Decoder {
            kind: Kind::Eof(false),
        }
    }

    pub(super) fn new(
        len: DecodedLength,
        trailer_max_headers: Option<usize>,
        trailer_max_bytes: Option<usize>,
    ) -> Self {
        match len {
            DecodedLength::CHUNKED => {
                Decoder::chunked(trailer_max_headers, trailer_max_bytes)
            }
            DecodedLength::CLOSE_DELIMITED => Decoder::eof(),
            length => Decoder::length(length.danger_len()),
        }
    }

    // methods

    pub(crate) fn is_eof(&self) -> bool {
        matches!(
            self.kind,
            Length(0)
                | Chunked {
                    state: ChunkedState::End,
                    ..
                }
                | Eof(true)
        )
    }

    pub(crate) fn decode<R: MemRead>(
        &mut self,
        cx: &mut Context<'_>,
        body: &mut R,
    ) -> Poll<Result<DecodedFrame, io::Error>> {
        trace!("decode; state={:?}", self.kind);
        match self.kind {
            Length(ref mut remaining) => {
                if *remaining == 0 {
                    Poll::Ready(Ok(DecodedFrame::Data(Bytes::new())))
                } else {
                    let to_read = usize::try_from(*remaining).unwrap_or(usize::MAX);
                    let buf = ready!(body.read_mem(cx, to_read))?;
                    let num = buf.as_ref().len() as u64;
                    if num > *remaining {
                        *remaining = 0;
                    } else if num == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            IncompleteBody,
                        )));
                    } else {
                        *remaining -= num;
                    }
                    Poll::Ready(Ok(DecodedFrame::Data(buf)))
                }
            }
            Chunked {
                ref mut state,
                ref mut chunk_len,
                ref mut extensions_cnt,
                ref mut trailer_line,
                ref mut trailer_allocated_bytes,
                ref mut trailers_cnt,
                ref mut decoded_trailers,
                ref trailer_max_headers,
                ref trailer_max_bytes,
            } => {
                loop {
                    let mut buf = None;
                    // advances the chunked state
                    *state = ready!(state.step(
                        cx,
                        body,
                        StepArgs {
                            chunk_size: chunk_len,
                            extensions_cnt,
                            chunk_buf: &mut buf,
                            trailer_line,
                            trailer_allocated_bytes,
                            trailers_cnt,
                            decoded_trailers,
                            trailer_max_headers: *trailer_max_headers,
                            trailer_max_bytes: *trailer_max_bytes,
                        }
                    ))?;
                    if *state == ChunkedState::End {
                        trace!("end of chunked");

                        if !decoded_trailers.lines.is_empty() {
                            trace!("found trailers");
                            *trailer_allocated_bytes = 0;
                            *trailers_cnt = 0;
                            return Poll::Ready(Ok(DecodedFrame::OrderedTrailers(
                                std::mem::replace(
                                    decoded_trailers,
                                    DecodedTrailers { lines: Vec::new() },
                                ),
                            )));
                        }

                        return Poll::Ready(Ok(DecodedFrame::Data(Bytes::new())));
                    }
                    if let Some(buf) = buf {
                        return Poll::Ready(Ok(DecodedFrame::Data(buf)));
                    }
                }
            }
            Eof(ref mut is_eof) => {
                if *is_eof {
                    Poll::Ready(Ok(DecodedFrame::Data(Bytes::new())))
                } else {
                    // 8192 chosen because its about 2 packets, there probably
                    // won't be that much available, so don't have MemReaders
                    // allocate buffers to big
                    body.read_mem(cx, 8192).map_ok(|slice| {
                        *is_eof = slice.is_empty();
                        DecodedFrame::Data(slice)
                    })
                }
            }
        }
    }

    #[cfg(test)]
    async fn decode_fut<R: MemRead>(&mut self, body: &mut R) -> Result<DecodedFrame, io::Error> {
        futures_util::future::poll_fn(move |cx| self.decode(cx, body)).await
    }
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.kind, f)
    }
}

macro_rules! byte (
    ($rdr:ident, $cx:expr) => ({
        let buf = ready!($rdr.read_mem($cx, 1))?;
        if !buf.is_empty() {
            buf[0]
        } else {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::UnexpectedEof,
                                      "unexpected EOF during chunk size line")));
        }
    })
);

macro_rules! or_overflow {
    ($e:expr) => (
        match $e {
            Some(val) => val,
            None => return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk size: overflow",
            ))),
        }
    )
}

fn reserve_one<T>(values: &mut Vec<T>, allocated: &mut usize, limit: usize) -> io::Result<()> {
    if values.len() < values.capacity() {
        return Ok(());
    }
    let minimum = std::mem::size_of::<T>();
    if allocated
        .checked_add(minimum)
        .is_none_or(|next| next > limit)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk trailer allocation over limit",
        ));
    }
    let old_capacity = values.capacity();
    values.try_reserve_exact(1).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk trailer allocation failed",
        )
    })?;
    let delta = values
        .capacity()
        .saturating_sub(old_capacity)
        .saturating_mul(std::mem::size_of::<T>());
    let next = allocated.checked_add(delta).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk trailer allocation overflow",
        )
    })?;
    *allocated = next;
    if next > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk trailer allocation over limit",
        ));
    }
    Ok(())
}

fn push_byte(
    buffer: &mut Vec<u8>,
    byte: u8,
    allocated: &mut usize,
    limit: usize,
) -> io::Result<()> {
    reserve_one(buffer, allocated, limit)?;
    buffer.push(byte);
    Ok(())
}

struct StepArgs<'a> {
    chunk_size: &'a mut u64,
    chunk_buf: &'a mut Option<Bytes>,
    extensions_cnt: &'a mut u64,
    trailer_line: &'a mut Option<Vec<u8>>,
    trailer_allocated_bytes: &'a mut usize,
    trailers_cnt: &'a mut usize,
    decoded_trailers: &'a mut DecodedTrailers,
    trailer_max_headers: usize,
    trailer_max_bytes: usize,
}

impl ChunkedState {
    fn new() -> ChunkedState {
        ChunkedState::Start
    }
    fn step<R: MemRead>(
        &self,
        cx: &mut Context<'_>,
        body: &mut R,
        StepArgs {
            chunk_size,
            chunk_buf,
            extensions_cnt,
            trailer_line,
            trailer_allocated_bytes,
            trailers_cnt,
            decoded_trailers,
            trailer_max_headers,
            trailer_max_bytes,
        }: StepArgs<'_>,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        use self::ChunkedState::*;
        match *self {
            Start => ChunkedState::read_start(cx, body, chunk_size),
            Size => ChunkedState::read_size(cx, body, chunk_size),
            SizeLws => ChunkedState::read_size_lws(cx, body),
            Extension => ChunkedState::read_extension(cx, body, extensions_cnt),
            SizeLf => ChunkedState::read_size_lf(cx, body, *chunk_size),
            Body => ChunkedState::read_body(cx, body, chunk_size, chunk_buf),
            BodyCr => ChunkedState::read_body_cr(cx, body),
            BodyLf => ChunkedState::read_body_lf(cx, body),
            Trailer => ChunkedState::read_trailer(
                cx,
                body,
                trailer_line,
                trailer_allocated_bytes,
                trailer_max_bytes,
            ),
            TrailerLf => ChunkedState::read_trailer_lf(
                cx,
                body,
                trailer_line,
                trailer_allocated_bytes,
                trailers_cnt,
                decoded_trailers,
                trailer_max_headers,
                trailer_max_bytes,
            ),
            EndCr => ChunkedState::read_end_cr(
                cx,
                body,
                trailer_line,
                trailer_allocated_bytes,
                trailers_cnt,
                trailer_max_headers,
                trailer_max_bytes,
            ),
            EndLf => ChunkedState::read_end_lf(cx, body),
            End => Poll::Ready(Ok(ChunkedState::End)),
        }
    }

    fn read_start<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
        size: &mut u64,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        trace!("Read chunk start");

        let radix = 16;
        match byte!(rdr, cx) {
            b @ b'0'..=b'9' => {
                *size = or_overflow!(size.checked_mul(radix));
                *size = or_overflow!(size.checked_add((b - b'0') as u64));
            }
            b @ b'a'..=b'f' => {
                *size = or_overflow!(size.checked_mul(radix));
                *size = or_overflow!(size.checked_add((b + 10 - b'a') as u64));
            }
            b @ b'A'..=b'F' => {
                *size = or_overflow!(size.checked_mul(radix));
                *size = or_overflow!(size.checked_add((b + 10 - b'A') as u64));
            }
            _ => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid chunk size line: missing size digit",
                )));
            }
        }

        Poll::Ready(Ok(ChunkedState::Size))
    }

    fn read_size<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
        size: &mut u64,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        trace!("Read chunk hex size");

        let radix = 16;
        match byte!(rdr, cx) {
            b @ b'0'..=b'9' => {
                *size = or_overflow!(size.checked_mul(radix));
                *size = or_overflow!(size.checked_add((b - b'0') as u64));
            }
            b @ b'a'..=b'f' => {
                *size = or_overflow!(size.checked_mul(radix));
                *size = or_overflow!(size.checked_add((b + 10 - b'a') as u64));
            }
            b @ b'A'..=b'F' => {
                *size = or_overflow!(size.checked_mul(radix));
                *size = or_overflow!(size.checked_add((b + 10 - b'A') as u64));
            }
            b'\t' | b' ' => return Poll::Ready(Ok(ChunkedState::SizeLws)),
            b';' => return Poll::Ready(Ok(ChunkedState::Extension)),
            b'\r' => return Poll::Ready(Ok(ChunkedState::SizeLf)),
            _ => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid chunk size line: Invalid Size",
                )));
            }
        }
        Poll::Ready(Ok(ChunkedState::Size))
    }
    fn read_size_lws<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        trace!("read_size_lws");
        match byte!(rdr, cx) {
            // LWS can follow the chunk size, but no more digits can come
            b'\t' | b' ' => Poll::Ready(Ok(ChunkedState::SizeLws)),
            b';' => Poll::Ready(Ok(ChunkedState::Extension)),
            b'\r' => Poll::Ready(Ok(ChunkedState::SizeLf)),
            _ => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid chunk size linear white space",
            ))),
        }
    }
    fn read_extension<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
        extensions_cnt: &mut u64,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        trace!("read_extension");
        // We don't care about extensions really at all. Just ignore them.
        // They "end" at the next CRLF.
        //
        // However, some implementations may not check for the CR, so to save
        // them from themselves, we reject extensions containing plain LF as
        // well.
        match byte!(rdr, cx) {
            b'\r' => Poll::Ready(Ok(ChunkedState::SizeLf)),
            b'\n' => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk extension contains newline",
            ))),
            _ => {
                *extensions_cnt += 1;
                if *extensions_cnt >= CHUNKED_EXTENSIONS_LIMIT {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk extensions over limit",
                    )))
                } else {
                    Poll::Ready(Ok(ChunkedState::Extension))
                }
            } // no supported extensions
        }
    }
    fn read_size_lf<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
        size: u64,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        trace!("Chunk size is {:?}", size);
        match byte!(rdr, cx) {
            b'\n' => {
                if size == 0 {
                    Poll::Ready(Ok(ChunkedState::EndCr))
                } else {
                    debug!("incoming chunked header: {0:#X} ({0} bytes)", size);
                    Poll::Ready(Ok(ChunkedState::Body))
                }
            }
            _ => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid chunk size LF",
            ))),
        }
    }

    fn read_body<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
        rem: &mut u64,
        buf: &mut Option<Bytes>,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        trace!("Chunked read, remaining={:?}", rem);

        // cap remaining bytes at the max capacity of usize
        let to_read = usize::try_from(*rem).unwrap_or(usize::MAX);
        let slice = ready!(rdr.read_mem(cx, to_read))?;
        let count = slice.len();

        if count == 0 {
            *rem = 0;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                IncompleteBody,
            )));
        }
        *buf = Some(slice);
        *rem -= count as u64;

        if *rem > 0 {
            Poll::Ready(Ok(ChunkedState::Body))
        } else {
            Poll::Ready(Ok(ChunkedState::BodyCr))
        }
    }
    fn read_body_cr<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        match byte!(rdr, cx) {
            b'\r' => Poll::Ready(Ok(ChunkedState::BodyLf)),
            _ => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid chunk body CR",
            ))),
        }
    }
    fn read_body_lf<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        match byte!(rdr, cx) {
            b'\n' => Poll::Ready(Ok(ChunkedState::Start)),
            _ => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid chunk body LF",
            ))),
        }
    }

    fn read_trailer<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
        trailer_line: &mut Option<Vec<u8>>,
        trailer_allocated_bytes: &mut usize,
        trailer_max_bytes: usize,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        trace!("read_trailer");
        let byte = byte!(rdr, cx);
        push_byte(
            trailer_line.as_mut().expect("trailer line is absent"),
            byte,
            trailer_allocated_bytes,
            trailer_max_bytes,
        )?;

        match byte {
            b'\r' => Poll::Ready(Ok(ChunkedState::TrailerLf)),
            _ => Poll::Ready(Ok(ChunkedState::Trailer)),
        }
    }

    fn read_trailer_lf<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
        trailer_line: &mut Option<Vec<u8>>,
        trailer_allocated_bytes: &mut usize,
        trailers_cnt: &mut usize,
        decoded_trailers: &mut DecodedTrailers,
        trailer_max_headers: usize,
        trailer_max_bytes: usize,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        let byte = byte!(rdr, cx);
        match byte {
            b'\n' => {
                if *trailers_cnt >= trailer_max_headers {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk trailers count overflow",
                    )));
                }
                *trailers_cnt += 1;
                push_byte(
                    trailer_line.as_mut().expect("trailer line is absent"),
                    byte,
                    trailer_allocated_bytes,
                    trailer_max_bytes,
                )?;
                finish_trailer_line(
                    trailer_line,
                    trailer_allocated_bytes,
                    decoded_trailers,
                    trailer_max_bytes,
                )?;
                Poll::Ready(Ok(ChunkedState::EndCr))
            }
            _ => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid trailer end LF",
            ))),
        }
    }

    fn read_end_cr<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
        trailer_line: &mut Option<Vec<u8>>,
        trailer_allocated_bytes: &mut usize,
        trailers_cnt: &mut usize,
        trailer_max_headers: usize,
        trailer_max_bytes: usize,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        let byte = byte!(rdr, cx);
        match byte {
            b'\r' => Poll::Ready(Ok(ChunkedState::EndLf)),
            byte => {
                if *trailers_cnt >= trailer_max_headers {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk trailers count overflow",
                    )));
                }
                match trailer_line {
                    None => {
                        let mut line = Vec::new();
                        push_byte(&mut line, byte, trailer_allocated_bytes, trailer_max_bytes)?;
                        *trailer_line = Some(line);
                    }
                    Some(line) => {
                        push_byte(line, byte, trailer_allocated_bytes, trailer_max_bytes)?;
                    }
                }

                Poll::Ready(Ok(ChunkedState::Trailer))
            }
        }
    }
    fn read_end_lf<R: MemRead>(
        cx: &mut Context<'_>,
        rdr: &mut R,
    ) -> Poll<Result<ChunkedState, io::Error>> {
        let byte = byte!(rdr, cx);
        match byte {
            b'\n' => Poll::Ready(Ok(ChunkedState::End)),
            _ => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid chunk end LF",
            ))),
        }
    }
}

fn finish_trailer_line(
    trailer_line: &mut Option<Vec<u8>>,
    trailer_allocated_bytes: &mut usize,
    decoded_trailers: &mut DecodedTrailers,
    trailer_max_bytes: usize,
) -> io::Result<()> {
    reserve_one(
        &mut decoded_trailers.lines,
        trailer_allocated_bytes,
        trailer_max_bytes,
    )?;
    let line = trailer_line
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing trailer field line"))?;
    let field = line.strip_suffix(b"\r\n").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid trailer field terminator",
        )
    })?;
    let colon = field
        .iter()
        .position(|byte| *byte == b':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid trailer field"))?;
    HeaderName::from_bytes(&field[..colon])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let value = &field[colon + 1..];
    let value = &value[value
        .iter()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count()..];
    let value_end = value
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(0, |index| index + 1);
    if value[..value_end]
        .iter()
        .any(|byte| !matches!(byte, b'\t' | b' '..=b'~' | 0x80..=0xff))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid trailer field value",
        ));
    }
    decoded_trailers.lines.push(line);
    Ok(())
}

#[derive(Debug)]
struct IncompleteBody;

impl fmt::Display for IncompleteBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "end of file before message length reached")
    }
}

impl StdError for IncompleteBody {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rt::{Read, ReadBuf};
    use std::pin::Pin;
    use std::time::Duration;

    impl MemRead for &[u8] {
        fn read_mem(&mut self, _: &mut Context<'_>, len: usize) -> Poll<io::Result<Bytes>> {
            let n = std::cmp::min(len, self.len());
            if n > 0 {
                let (a, b) = self.split_at(n);
                let buf = Bytes::copy_from_slice(a);
                *self = b;
                Poll::Ready(Ok(buf))
            } else {
                Poll::Ready(Ok(Bytes::new()))
            }
        }
    }

    impl MemRead for &mut (dyn Read + Unpin) {
        fn read_mem(&mut self, cx: &mut Context<'_>, len: usize) -> Poll<io::Result<Bytes>> {
            let mut v = vec![0; len];
            let mut buf = ReadBuf::new(&mut v);
            ready!(Pin::new(self).poll_read(cx, buf.unfilled())?);
            Poll::Ready(Ok(Bytes::copy_from_slice(buf.filled())))
        }
    }

    impl MemRead for Bytes {
        fn read_mem(&mut self, _: &mut Context<'_>, len: usize) -> Poll<io::Result<Bytes>> {
            let n = std::cmp::min(len, self.len());
            let ret = self.split_to(n);
            Poll::Ready(Ok(ret))
        }
    }

    /*
    use std::io;
    use std::io::Write;
    use super::Decoder;
    use super::ChunkedState;
    use futures::{Async, Poll};
    use bytes::{BytesMut, Bytes};
    use crate::mock::AsyncIo;
    */

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_chunk_size() {
        use std::io::ErrorKind::{InvalidData, InvalidInput, UnexpectedEof};

        async fn read(s: &str) -> u64 {
            let mut state = ChunkedState::new();
            let rdr = &mut s.as_bytes();
            let mut size = 0;
            let mut ext_cnt = 0;
            let mut trailers_cnt = 0;
            let mut trailer_line = None;
            let mut trailer_allocated_bytes = 0;
            let mut decoded_trailers = DecodedTrailers { lines: Vec::new() };
            loop {
                let result = futures_util::future::poll_fn(|cx| {
                    state.step(
                        cx,
                        rdr,
                        StepArgs {
                            chunk_size: &mut size,
                            extensions_cnt: &mut ext_cnt,
                            chunk_buf: &mut None,
                            trailer_line: &mut trailer_line,
                            trailer_allocated_bytes: &mut trailer_allocated_bytes,
                            trailers_cnt: &mut trailers_cnt,
                            decoded_trailers: &mut decoded_trailers,
                            trailer_max_headers: DEFAULT_MAX_HEADERS,
                            trailer_max_bytes: TRAILER_LIMIT,
                        },
                    )
                })
                .await;
                let desc = format!("read_size failed for {:?}", s);
                state = result.expect(&desc);
                if state == ChunkedState::Body || state == ChunkedState::EndCr {
                    break;
                }
            }
            size
        }

        async fn read_err(s: &str, expected_err: io::ErrorKind) {
            let mut state = ChunkedState::new();
            let rdr = &mut s.as_bytes();
            let mut size = 0;
            let mut ext_cnt = 0;
            let mut trailers_cnt = 0;
            let mut trailer_line = None;
            let mut trailer_allocated_bytes = 0;
            let mut decoded_trailers = DecodedTrailers { lines: Vec::new() };
            loop {
                let result = futures_util::future::poll_fn(|cx| {
                    state.step(
                        cx,
                        rdr,
                        StepArgs {
                            chunk_size: &mut size,
                            extensions_cnt: &mut ext_cnt,
                            chunk_buf: &mut None,
                            trailer_line: &mut trailer_line,
                            trailer_allocated_bytes: &mut trailer_allocated_bytes,
                            trailers_cnt: &mut trailers_cnt,
                            decoded_trailers: &mut decoded_trailers,
                            trailer_max_headers: DEFAULT_MAX_HEADERS,
                            trailer_max_bytes: TRAILER_LIMIT,
                        },
                    )
                })
                .await;
                state = match result {
                    Ok(s) => s,
                    Err(e) => {
                        assert!(
                            expected_err == e.kind(),
                            "Reading {:?}, expected {:?}, but got {:?}",
                            s,
                            expected_err,
                            e.kind()
                        );
                        return;
                    }
                };
                if state == ChunkedState::Body || state == ChunkedState::End {
                    panic!("Was Ok. Expected Err for {:?}", s);
                }
            }
        }

        assert_eq!(1, read("1\r\n").await);
        assert_eq!(1, read("01\r\n").await);
        assert_eq!(0, read("0\r\n").await);
        assert_eq!(0, read("00\r\n").await);
        assert_eq!(10, read("A\r\n").await);
        assert_eq!(10, read("a\r\n").await);
        assert_eq!(255, read("Ff\r\n").await);
        assert_eq!(255, read("Ff   \r\n").await);
        // Missing LF or CRLF
        read_err("F\rF", InvalidInput).await;
        read_err("F", UnexpectedEof).await;
        // Missing digit
        read_err("\r\n\r\n", InvalidInput).await;
        read_err("\r\n", InvalidInput).await;
        // Invalid hex digit
        read_err("X\r\n", InvalidInput).await;
        read_err("1X\r\n", InvalidInput).await;
        read_err("-\r\n", InvalidInput).await;
        read_err("-1\r\n", InvalidInput).await;
        // Acceptable (if not fully valid) extensions do not influence the size
        assert_eq!(1, read("1;extension\r\n").await);
        assert_eq!(10, read("a;ext name=value\r\n").await);
        assert_eq!(1, read("1;extension;extension2\r\n").await);
        assert_eq!(1, read("1;;;  ;\r\n").await);
        assert_eq!(2, read("2; extension...\r\n").await);
        assert_eq!(3, read("3   ; extension=123\r\n").await);
        assert_eq!(3, read("3   ;\r\n").await);
        assert_eq!(3, read("3   ;   \r\n").await);
        // Invalid extensions cause an error
        read_err("1 invalid extension\r\n", InvalidInput).await;
        read_err("1 A\r\n", InvalidInput).await;
        read_err("1;no CRLF", UnexpectedEof).await;
        read_err("1;reject\nnewlines\r\n", InvalidData).await;
        // Overflow
        read_err("f0000000000000003\r\n", InvalidData).await;
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_sized_early_eof() {
        let mut bytes = &b"foo bar"[..];
        let mut decoder = Decoder::length(10);
        assert_eq!(
            decoder
                .decode_fut(&mut bytes)
                .await
                .unwrap()
                .data_ref()
                .unwrap()
                .len(),
            7
        );
        let e = decoder.decode_fut(&mut bytes).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_chunked_early_eof() {
        let mut bytes = &b"\
            9\r\n\
            foo bar\
        "[..];
        let mut decoder = Decoder::chunked(None, None);
        assert_eq!(
            decoder
                .decode_fut(&mut bytes)
                .await
                .unwrap()
                .data_ref()
                .unwrap()
                .len(),
            7
        );
        let e = decoder.decode_fut(&mut bytes).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_chunked_single_read() {
        let mut mock_buf = &b"10\r\n1234567890abcdef\r\n0\r\n"[..];
        let buf = Decoder::chunked(None, None)
            .decode_fut(&mut mock_buf)
            .await
            .expect("decode")
            .into_data()
            .expect("unknown frame type");
        assert_eq!(16, buf.len());
        let result = String::from_utf8(buf.as_ref().to_vec()).expect("decode String");
        assert_eq!("1234567890abcdef", &result);
    }

    #[tokio::test]
    async fn test_read_chunked_with_missing_zero_digit() {
        // After reading a valid chunk, the ending is missing a zero.
        let mut mock_buf = &b"1\r\nZ\r\n\r\n\r\n"[..];
        let mut decoder = Decoder::chunked(None, None);
        let buf = decoder
            .decode_fut(&mut mock_buf)
            .await
            .expect("decode")
            .into_data()
            .expect("unknown frame type");
        assert_eq!("Z", buf);

        let err = decoder
            .decode_fut(&mut mock_buf)
            .await
            .expect_err("decode 2");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn test_read_chunked_extensions_over_limit() {
        // construct a chunked body where each individual chunked extension
        // is totally fine, but combined is over the limit.
        let per_chunk = super::CHUNKED_EXTENSIONS_LIMIT * 2 / 3;
        let mut scratch = vec![];
        for _ in 0..2 {
            scratch.extend(b"1;");
            scratch.extend(b"x".repeat(per_chunk as usize));
            scratch.extend(b"\r\nA\r\n");
        }
        scratch.extend(b"0\r\n\r\n");
        let mut mock_buf = Bytes::from(scratch);

        let mut decoder = Decoder::chunked(None, None);
        let buf1 = decoder
            .decode_fut(&mut mock_buf)
            .await
            .expect("decode1")
            .into_data()
            .expect("unknown frame type");
        assert_eq!(&buf1[..], b"A");

        let err = decoder
            .decode_fut(&mut mock_buf)
            .await
            .expect_err("decode2");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "chunk extensions over limit");
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_chunked_trailer_with_missing_lf() {
        let mut mock_buf = &b"10\r\n1234567890abcdef\r\n0\r\nbad\r\r\n"[..];
        let mut decoder = Decoder::chunked(None, None);
        decoder.decode_fut(&mut mock_buf).await.expect("decode");
        let e = decoder.decode_fut(&mut mock_buf).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_chunked_after_eof() {
        let mut mock_buf = &b"10\r\n1234567890abcdef\r\n0\r\n\r\n"[..];
        let mut decoder = Decoder::chunked(None, None);

        // normal read
        let buf = decoder
            .decode_fut(&mut mock_buf)
            .await
            .unwrap()
            .into_data()
            .expect("unknown frame type");
        assert_eq!(16, buf.len());
        let result = String::from_utf8(buf.as_ref().to_vec()).expect("decode String");
        assert_eq!("1234567890abcdef", &result);

        // eof read
        let buf = decoder
            .decode_fut(&mut mock_buf)
            .await
            .expect("decode")
            .into_data()
            .expect("unknown frame type");
        assert_eq!(0, buf.len());

        // ensure read after eof also returns eof
        let buf = decoder
            .decode_fut(&mut mock_buf)
            .await
            .expect("decode")
            .into_data()
            .expect("unknown frame type");
        assert_eq!(0, buf.len());
    }

    // perform an async read using a custom buffer size and causing a blocking
    // read at the specified byte
    async fn read_async(mut decoder: Decoder, content: &[u8], block_at: usize) -> String {
        let mut outs = Vec::new();

        let mut ins = crate::common::io::Compat::new(if block_at == 0 {
            tokio_test::io::Builder::new()
                .wait(Duration::from_millis(10))
                .read(content)
                .build()
        } else {
            tokio_test::io::Builder::new()
                .read(&content[..block_at])
                .wait(Duration::from_millis(10))
                .read(&content[block_at..])
                .build()
        });

        let mut ins = &mut ins as &mut (dyn Read + Unpin);

        loop {
            let buf = decoder
                .decode_fut(&mut ins)
                .await
                .expect("unexpected decode error")
                .into_data()
                .expect("unexpected frame type");
            if buf.is_empty() {
                break; // eof
            }
            outs.extend(buf.as_ref());
        }

        String::from_utf8(outs).expect("decode String")
    }

    // iterate over the different ways that this async read could go.
    // tests blocking a read at each byte along the content - The shotgun approach
    async fn all_async_cases(content: &str, expected: &str, decoder: Decoder) {
        let content_len = content.len();
        for block_at in 0..content_len {
            let actual = read_async(decoder.clone(), content.as_bytes(), block_at).await;
            assert_eq!(expected, &actual) //, "Failed async. Blocking at {}", block_at);
        }
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_length_async() {
        let content = "foobar";
        all_async_cases(content, content, Decoder::length(content.len() as u64)).await;
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_chunked_async() {
        let content = "3\r\nfoo\r\n3\r\nbar\r\n0\r\n\r\n";
        let expected = "foobar";
        all_async_cases(content, expected, Decoder::chunked(None, None)).await;
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn test_read_eof_async() {
        let content = "foobar";
        all_async_cases(content, content, Decoder::eof()).await;
    }

    #[cfg(all(feature = "nightly", not(miri)))]
    #[bench]
    fn bench_decode_chunked_1kb(b: &mut test::Bencher) {
        let rt = new_runtime();

        const LEN: usize = 1024;
        let mut vec = Vec::new();
        vec.extend(format!("{:x}\r\n", LEN).as_bytes());
        vec.extend(&[0; LEN][..]);
        vec.extend(b"\r\n");
        let content = Bytes::from(vec);

        b.bytes = LEN as u64;

        b.iter(|| {
            let mut decoder = Decoder::chunked(None, None);
            rt.block_on(async {
                let mut raw = content.clone();
                let chunk = decoder
                    .decode_fut(&mut raw)
                    .await
                    .unwrap()
                    .into_data()
                    .unwrap();
                assert_eq!(chunk.len(), LEN);
            });
        });
    }

    #[cfg(all(feature = "nightly", not(miri)))]
    #[bench]
    fn bench_decode_length_1kb(b: &mut test::Bencher) {
        let rt = new_runtime();

        const LEN: usize = 1024;
        let content = Bytes::from(&[0; LEN][..]);
        b.bytes = LEN as u64;

        b.iter(|| {
            let mut decoder = Decoder::length(LEN as u64);
            rt.block_on(async {
                let mut raw = content.clone();
                let chunk = decoder
                    .decode_fut(&mut raw)
                    .await
                    .unwrap()
                    .into_data()
                    .unwrap();
                assert_eq!(chunk.len(), LEN);
            });
        });
    }

    #[cfg(feature = "nightly")]
    fn new_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt build")
    }

    fn trailer_allocation(decoder: &Decoder) -> (usize, usize) {
        match &decoder.kind {
            Kind::Chunked {
                trailer_line,
                trailer_allocated_bytes,
                decoded_trailers,
                ..
            } => {
                let actual = trailer_line.as_ref().map_or(0, Vec::capacity)
                    + decoded_trailers.lines.capacity() * std::mem::size_of::<Vec<u8>>()
                    + decoded_trailers
                        .lines
                        .iter()
                        .map(Vec::capacity)
                        .sum::<usize>();
                (*trailer_allocated_bytes, actual)
            }
            state => panic!("unexpected decoder state: {:?}", state),
        }
    }

    fn retained_trailer_allocation(trailers: &DecodedTrailers) -> usize {
        trailers.lines.capacity() * std::mem::size_of::<Vec<u8>>()
            + trailers.lines.iter().map(Vec::capacity).sum::<usize>()
    }

    #[tokio::test]
    async fn chunked_trailers_preserve_global_duplicate_order() {
        let mut input =
            &b"0\r\nX-Sequence: first\r\nX-Other: middle\r\nX-Sequence: second\r\n\r\n"[..];
        let mut decoder = Decoder::chunked(Some(3), Some(512));
        let DecodedFrame::OrderedTrailers(trailers) =
            decoder.decode_fut(&mut input).await.unwrap()
        else {
            panic!("expected trailers");
        };
        assert_eq!(
            trailers.lines,
            [
                b"X-Sequence: first\r\n".to_vec(),
                b"X-Other: middle\r\n".to_vec(),
                b"X-Sequence: second\r\n".to_vec(),
            ]
        );
    }

    #[tokio::test]
    async fn trailer_count_accepts_exact_and_rejects_one_over_before_retention() {
        let mut exact_input = &b"0\r\nx-a: one\r\n\r\n"[..];
        let mut exact = Decoder::chunked(Some(1), Some(256));
        assert!(matches!(
            exact.decode_fut(&mut exact_input).await.unwrap(),
            DecodedFrame::OrderedTrailers(_)
        ));

        let mut over_input = &b"0\r\nx-a: one\r\nx-b: two\r\n\r\n"[..];
        let mut over = Decoder::chunked(Some(1), Some(256));
        let error = over.decode_fut(&mut over_input).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let (charged, retained) = trailer_allocation(&over);
        assert_eq!(charged, retained);
        match &over.kind {
            Kind::Chunked { trailers_cnt, .. } => assert_eq!(*trailers_cnt, 1),
            state => panic!("unexpected decoder state: {:?}", state),
        }
    }

    #[tokio::test]
    async fn zero_limits_accept_empty_and_reject_first_field_without_allocation() {
        let mut empty_input = &b"0\r\n\r\n"[..];
        let mut empty = Decoder::chunked(Some(0), Some(0));
        assert!(matches!(
            empty.decode_fut(&mut empty_input).await.unwrap(),
            DecodedFrame::Data(ref data) if data.is_empty()
        ));
        assert_eq!(trailer_allocation(&empty), (0, 0));

        let mut field_input = &b"0\r\nx: y\r\n\r\n"[..];
        let mut field = Decoder::chunked(Some(0), Some(0));
        let error = field.decode_fut(&mut field_input).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(trailer_allocation(&field), (0, 0));
    }

    #[tokio::test]
    async fn byte_authority_is_actual_capacity_and_rejects_one_over() {
        let mut discovery_input = &b"0\r\nx-a: one\r\n\r\n"[..];
        let mut discovery = Decoder::chunked(Some(1), Some(256));
        let DecodedFrame::OrderedTrailers(trailers) =
            discovery.decode_fut(&mut discovery_input).await.unwrap()
        else {
            panic!("expected trailers");
        };
        let authority = retained_trailer_allocation(&trailers);

        let mut exact_input = &b"0\r\nx-a: one\r\n\r\n"[..];
        let mut exact = Decoder::chunked(Some(1), Some(authority));
        let DecodedFrame::OrderedTrailers(trailers) =
            exact.decode_fut(&mut exact_input).await.unwrap()
        else {
            panic!("expected trailers");
        };
        assert_eq!(retained_trailer_allocation(&trailers), authority);
        assert_eq!(trailer_allocation(&exact), (0, 0));

        let mut over_input = &b"0\r\nx-a: one\r\n\r\n"[..];
        let mut over = Decoder::chunked(Some(1), Some(authority - 1));
        let error = over.decode_fut(&mut over_input).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let (charged, retained) = trailer_allocation(&over);
        assert_eq!(charged, retained);
    }

    #[tokio::test]
    async fn many_minimal_and_one_long_field_charge_every_capacity() {
        let mut wire = b"0\r\n".to_vec();
        for index in 0..16 {
            wire.extend_from_slice(format!("x-{index}: v\r\n").as_bytes());
        }
        wire.extend_from_slice(b"x-long: ");
        wire.extend(std::iter::repeat(b'z').take(512));
        wire.extend_from_slice(b"\r\n\r\n");

        let mut discovery_input = Bytes::from(wire.clone());
        let mut discovery = Decoder::chunked(Some(17), Some(16 * 1024));
        let DecodedFrame::OrderedTrailers(trailers) =
            discovery.decode_fut(&mut discovery_input).await.unwrap()
        else {
            panic!("expected trailers");
        };
        let authority = retained_trailer_allocation(&trailers);

        let mut exact_input = Bytes::from(wire.clone());
        let mut exact = Decoder::chunked(Some(17), Some(authority));
        let DecodedFrame::OrderedTrailers(trailers) =
            exact.decode_fut(&mut exact_input).await.unwrap()
        else {
            panic!("expected trailers");
        };
        assert_eq!(retained_trailer_allocation(&trailers), authority);

        let mut over_input = Bytes::from(wire);
        let mut over = Decoder::chunked(Some(17), Some(authority - 1));
        let error = over.decode_fut(&mut over_input).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let (charged, retained) = trailer_allocation(&over);
        assert_eq!(charged, retained);
        assert!(retained <= authority - 1);
    }

    #[tokio::test]
    async fn malformed_trailer_field_is_rejected() {
        let mut input = &b"0\r\nnot-a-field\r\n\r\n"[..];
        let mut decoder = Decoder::chunked(Some(1), Some(256));
        let error = decoder.decode_fut(&mut input).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
