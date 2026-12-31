use super::*;

struct Recording(Arc<Mutex<Vec<PublicationFenceOutcome>>>);
impl PublicationFence for Recording {
    fn publication_outcome(self: Box<Self>, outcome: PublicationFenceOutcome) {
        self.0.lock().unwrap().push(outcome);
    }
}

#[test]
fn attachment_preserves_single_pass_and_rejects_duplicate_without_overwriting() {
    let (budget, _) = BodyBudget::unarmed(BodyRetention::SinglePass);
    let mut request = request_with_chunks(
        Arc::new(FakeClock::new(1, 10)),
        budget.clone(),
        vec![b"body".to_vec()],
        BodyBounds::new(1024, 1024, 512, 0, 0, 100).unwrap(),
    );
    let first = Arc::new(Mutex::new(Vec::new()));
    let duplicate = Arc::new(Mutex::new(Vec::new()));
    let revision = request.revision();
    request
        .attach_forwarding_publication_fence(Box::new(Recording(first.clone())))
        .unwrap();
    assert!(
        request
            .attach_forwarding_publication_fence(Box::new(Recording(duplicate.clone())))
            .is_err()
    );
    assert_eq!(
        *duplicate.lock().unwrap(),
        [PublicationFenceOutcome::NotPublished]
    );
    assert!(first.lock().unwrap().is_empty());
    assert_eq!(request.body_retention(), BodyRetention::SinglePass);
    assert_eq!(request.revision(), revision);
    assert!(!request.body.source_polled);
    assert_eq!(budget.used_bytes(), 0);
    drop(request);
    assert_eq!(
        *first.lock().unwrap(),
        [PublicationFenceOutcome::NotPublished]
    );
}

#[test]
fn expired_attachment_reports_not_published_without_polling() {
    let clock = Arc::new(FakeClock::new(1, 10));
    let mut request = request(clock.clone());
    clock.set_monotonic(1_001);
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    assert!(
        request
            .attach_forwarding_publication_fence(Box::new(Recording(outcomes.clone())))
            .is_err()
    );
    assert_eq!(
        *outcomes.lock().unwrap(),
        [PublicationFenceOutcome::NotPublished]
    );
    assert!(!request.body.source_polled);
}

#[test]
fn tunnel_and_upgrade_attachments_reject_without_polling() {
    for (method, upgrade) in [("CONNECT", None), ("GET", Some(UpgradeIntent::WebSocket))] {
        let mut request = protocol_matrix_request(
            HttpVersion::Http11,
            method,
            upgrade,
            access_identity::IdentityContext::Disabled,
        );
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        assert!(
            request
                .attach_forwarding_publication_fence(Box::new(Recording(outcomes.clone())))
                .is_err()
        );
        assert_eq!(
            *outcomes.lock().unwrap(),
            [PublicationFenceOutcome::NotPublished]
        );
        assert!(!request.body.source_polled);
    }
}
