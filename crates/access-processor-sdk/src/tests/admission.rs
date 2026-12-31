use access_processor_protocol::encode;
use access_rpc_session::{AdmissionDenied, CorrelationId, Frame, FrameKind, Lane, write_frame};
use tokio::io::duplex;

use super::{MAX, active_hello, active_invocation, attachments_for};
use crate::admission::{Pool, ReadOutcome, ReadPools, read_charged_frame};
use crate::frame_limits;

#[test]
fn pools_charge_count_then_exact_bytes() {
    let pool = Pool::new(2, 100);
    assert!(pool.can_hold(100));
    assert!(!pool.can_hold(101));
    let first = pool.try_acquire(60).unwrap();
    assert_eq!(pool.available_count(), 1);
    assert_eq!(pool.available_bytes(), 40);
    assert_eq!(
        pool.try_acquire(50).err(),
        Some(AdmissionDenied::BytesExhausted)
    );
    assert_eq!(pool.available_count(), 1);
    let second = pool.try_acquire(40).unwrap();
    assert_eq!(pool.available_bytes(), 0);
    assert_eq!(
        pool.try_acquire(0).err(),
        Some(AdmissionDenied::CountExhausted)
    );
    drop(first);
    drop(second);
    assert_eq!(pool.available_count(), 2);
    assert_eq!(pool.available_bytes(), 100);

    let count_only = Pool::new(1, 0);
    assert!(count_only.can_hold(u32::MAX));
    let charge = count_only.try_acquire(u32::MAX).unwrap();
    assert_eq!(
        count_only.try_acquire(0).err(),
        Some(AdmissionDenied::CountExhausted)
    );
    drop(charge);
    assert_eq!(count_only.available_count(), 1);
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn charged_reader_refuses_immediately_at_capacity_without_allocating_the_body() {
    let hello = active_hello();
    let limits = frame_limits(&hello.limits).unwrap();
    let invocation = active_invocation("op_a", 1_000);
    let metadata = encode(&invocation, MAX).unwrap();
    let body_len = u32::try_from(metadata.len() + attachments_for(&invocation).len()).unwrap();
    let (mut writer, mut reader) = duplex(1 << 20);
    for id in 1..=3 {
        let frame = Frame::new(
            FrameKind::Invoke,
            Lane::Authorize,
            Some(CorrelationId::new(id).unwrap()),
            metadata.clone(),
            attachments_for(&invocation),
            limits,
        )
        .unwrap();
        write_frame(&mut writer, &frame, limits).await.unwrap();
    }
    let ping = Frame::new(
        FrameKind::Ping,
        Lane::Authorize,
        None,
        Vec::new(),
        Vec::new(),
        limits,
    )
    .unwrap();
    write_frame(&mut writer, &ping, limits).await.unwrap();
    let pools = ReadPools {
        invoke: Some(Pool::new(1, u64::from(body_len) * 2)),
        finalize: None,
    };
    let invoke_pool = pools.invoke.clone().unwrap();
    let ReadOutcome::Frame(first, charge) =
        read_charged_frame(&mut reader, Lane::Authorize, limits, &pools)
            .await
            .unwrap()
    else {
        panic!("frame");
    };
    assert!(first.is_charged());
    assert_eq!(invoke_pool.available_count(), 0);
    assert_eq!(
        invoke_pool.available_bytes(),
        usize::try_from(body_len).unwrap()
    );
    // The frame and the dispatched work share the charge; dropping only the
    // frame releases nothing.
    drop(first);
    assert_eq!(invoke_pool.available_count(), 0);
    // At capacity the next invoke is refused at once: its metadata is read
    // uncharged, its attachments are discarded, nothing is charged, and the
    // control frame behind it stays readable.
    let ReadOutcome::Refused {
        frame: refused,
        attachment_len,
        denied,
    } = read_charged_frame(&mut reader, Lane::Authorize, limits, &pools)
        .await
        .unwrap()
    else {
        panic!("refused");
    };
    assert_eq!(denied, AdmissionDenied::CountExhausted);
    assert_eq!(
        attachment_len,
        body_len - u32::try_from(metadata.len()).unwrap()
    );
    assert!(!refused.is_charged());
    assert_eq!(
        refused.header().correlation_id(),
        Some(CorrelationId::new(2).unwrap())
    );
    assert_eq!(refused.header().attachment_len(), 0);
    assert!(refused.expose_metadata(|bytes| bytes == metadata.as_slice()));
    assert_eq!(invoke_pool.available_count(), 0);
    let ReadOutcome::Refused { frame: third, .. } =
        read_charged_frame(&mut reader, Lane::Authorize, limits, &pools)
            .await
            .unwrap()
    else {
        panic!("refused");
    };
    assert_eq!(
        third.header().correlation_id(),
        Some(CorrelationId::new(3).unwrap())
    );
    let ReadOutcome::Frame(ping, _) =
        read_charged_frame(&mut reader, Lane::Authorize, limits, &pools)
            .await
            .unwrap()
    else {
        panic!("ping");
    };
    assert_eq!(ping.header().kind(), FrameKind::Ping);
    // Releasing the charge reopens admission for a later invoke.
    drop(charge);
    assert_eq!(invoke_pool.available_count(), 1);
    let frame = Frame::new(
        FrameKind::Invoke,
        Lane::Authorize,
        Some(CorrelationId::new(4).unwrap()),
        metadata.clone(),
        attachments_for(&invocation),
        limits,
    )
    .unwrap();
    write_frame(&mut writer, &frame, limits).await.unwrap();
    let ReadOutcome::Frame(fourth, _charge) =
        read_charged_frame(&mut reader, Lane::Authorize, limits, &pools)
            .await
            .unwrap()
    else {
        panic!("frame");
    };
    assert!(fourth.is_charged());
    assert_eq!(invoke_pool.available_count(), 0);
    drop(writer);
    assert!(matches!(
        read_charged_frame(&mut reader, Lane::Authorize, limits, &pools)
            .await
            .unwrap(),
        ReadOutcome::Eof
    ));
}

#[tokio::test(start_paused = true)]
async fn a_body_larger_than_the_whole_byte_budget_is_refused_before_allocation() {
    let hello = active_hello();
    let limits = frame_limits(&hello.limits).unwrap();
    let invocation = active_invocation("op_a", 1_000);
    let metadata = encode(&invocation, MAX).unwrap();
    let (mut writer, mut reader) = duplex(1 << 20);
    let frame = Frame::new(
        FrameKind::Invoke,
        Lane::Authorize,
        Some(CorrelationId::new(1).unwrap()),
        metadata,
        attachments_for(&invocation),
        limits,
    )
    .unwrap();
    write_frame(&mut writer, &frame, limits).await.unwrap();
    let finalize = access_processor_protocol::Finalize::abort(
        "op_a",
        access_processor_protocol::AbortReason::NoResult,
    );
    let frame = Frame::new(
        FrameKind::Finalize,
        Lane::Authorize,
        Some(CorrelationId::new(2).unwrap()),
        encode(&finalize, MAX).unwrap(),
        Vec::new(),
        limits,
    )
    .unwrap();
    write_frame(&mut writer, &frame, limits).await.unwrap();
    let pools = ReadPools {
        invoke: Some(Pool::new(1, 16)),
        finalize: Some(Pool::new(0, 0)),
    };
    let Ok(ReadOutcome::Refused { denied, .. }) =
        read_charged_frame(&mut reader, Lane::Authorize, limits, &pools).await
    else {
        panic!("refused");
    };
    assert_eq!(denied, AdmissionDenied::BytesExhausted);
    assert_eq!(pools.invoke.as_ref().unwrap().available_count(), 1);
    // A finalize beyond the dedicated budget is a fatal admission failure
    // rather than a wait, because the caller's budget bounds it already.
    assert_eq!(
        read_charged_frame(&mut reader, Lane::Authorize, limits, &pools)
            .await
            .err(),
        Some(access_rpc_session::SessionError::AdmissionDenied(
            AdmissionDenied::CountExhausted
        ))
    );
}
