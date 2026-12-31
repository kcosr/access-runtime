//! Bounded emission of an already accepted event without a full writer copy.
use super::{
    EventBlock, ForwardingCancellation, SseResponseEventPublication, SseResponseRelayErrorKind,
    SseResponseSink, await_cancelled,
};

type Failure = (SseResponseRelayErrorKind, bool);
const CHUNK_BYTES: usize = 8 * 1024;

pub(super) async fn publish<K: SseResponseSink + ?Sized>(
    block: &EventBlock,
    replacement: Option<&[u8]>,
    cancellation: &ForwardingCancellation,
    sink: &mut K,
    publication: SseResponseEventPublication,
) -> Result<bool, Failure> {
    let mut writer = Writer {
        cancellation,
        sink,
        publication: &publication,
        buffer: [0; CHUNK_BYTES],
        used: 0,
    };
    let result = async {
        for comment in &block.comments {
            writer.line(b":", comment.as_bytes()).await?;
        }
        for (prefix, value) in [
            (b"event:".as_slice(), block.event_type.as_deref()),
            (b"id:".as_slice(), block.id.as_deref()),
            (b"retry:".as_slice(), block.retry.as_deref()),
        ] {
            if let Some(value) = value {
                writer.line(prefix, value.as_bytes()).await?;
            }
        }
        if block.has_data {
            for line in replacement
                .unwrap_or(block.data.as_bytes())
                .split(|byte| *byte == b'\n')
            {
                writer.line(b"data:", line).await?;
            }
        }
        writer.append(b"\n").await?;
        writer.flush().await
    }
    .await;
    if result.is_ok() {
        publication.transfer_complete();
    } else {
        publication.transfer_failed();
    }
    result.map(|()| publication.publication_started())
}

struct Writer<'a, K: SseResponseSink + ?Sized> {
    cancellation: &'a ForwardingCancellation,
    sink: &'a mut K,
    publication: &'a SseResponseEventPublication,
    buffer: [u8; CHUNK_BYTES],
    used: usize,
}
impl<K: SseResponseSink + ?Sized> Drop for Writer<'_, K> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.buffer.zeroize();
    }
}
impl<K: SseResponseSink + ?Sized> Writer<'_, K> {
    async fn line(&mut self, prefix: &[u8], value: &[u8]) -> Result<(), Failure> {
        self.append(prefix).await?;
        self.append(value).await?;
        self.append(b"\n").await
    }
    async fn append(&mut self, mut value: &[u8]) -> Result<(), Failure> {
        while !value.is_empty() {
            let take = value.len().min(CHUNK_BYTES - self.used);
            self.buffer[self.used..self.used + take].copy_from_slice(&value[..take]);
            self.used += take;
            value = &value[take..];
            if self.used == CHUNK_BYTES {
                self.flush().await?;
            }
        }
        Ok(())
    }
    async fn flush(&mut self) -> Result<(), Failure> {
        if self.used == 0 {
            return Ok(());
        }
        let result = await_cancelled(
            self.cancellation,
            self.sink
                .publish_event(&self.buffer[..self.used], self.publication),
        )
        .await;
        let started = self.publication.publication_started();
        match result {
            Ok(Ok(())) if started => {
                self.used = 0;
                Ok(())
            }
            Ok(Ok(())) => Err((SseResponseRelayErrorKind::SinkContractViolation, false)),
            Ok(Err(_)) => Err((SseResponseRelayErrorKind::SinkFailed, started)),
            Err(()) => Err((SseResponseRelayErrorKind::Cancelled, started)),
        }
    }
}
