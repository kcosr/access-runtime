//! Per-stream observation sequence tracking.
//!
//! Each binding subscription to a source attempt or projected observation stream
//! carries one independent sequence
//! space that starts at zero and is contiguous across head, chunks or
//! messages, trailers, and completion. A locally dropped record taints the
//! stream's observation integrity even when a later record would not reveal
//! the gap.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::invocation::ObservationIntegrity;

/// Key of one sequence space.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum SequenceKey {
    /// A streaming source view: `{binding_id, exchange_id, source_attempt_id, direction}`.
    Source {
        /// Negotiated observation binding identifier.
        binding_id: String,
        /// Exchange identifier.
        exchange_id: String,
        /// Source attempt identifier.
        source_attempt_id: String,
        /// Direction, as the event's wire direction.
        direction: crate::session::Direction,
    },
    /// A projected effective view: `{binding_id, exchange_id, observation_stream_id}`.
    Projection {
        /// Negotiated observation binding identifier.
        binding_id: String,
        /// Exchange identifier.
        exchange_id: String,
        /// Observation stream identifier.
        observation_stream_id: String,
    },
}

/// A sequence tracking failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SequenceError {
    /// The record's sequence is ahead of the next expected value.
    Gap,
    /// The record's sequence repeats or precedes an accepted value.
    Regression,
    /// The stream was already completed.
    Completed,
    /// Too many streams are tracked.
    AtCapacity,
}

#[derive(Debug)]
struct StreamState {
    next: u64,
    integrity: ObservationIntegrity,
}

/// Tracks contiguity and integrity for a bounded set of open streams and a
/// same-sized bounded set of recently completed stream keys.
#[derive(Debug)]
pub struct SequenceTracker {
    streams: HashMap<SequenceKey, StreamState>,
    completed: HashSet<SequenceKey>,
    completed_order: VecDeque<SequenceKey>,
    max_streams: usize,
}

impl SequenceTracker {
    /// Creates a tracker that holds at most `max_streams` open streams and
    /// remembers the same number of recently completed keys.
    #[must_use]
    pub fn new(max_streams: usize) -> Self {
        Self {
            streams: HashMap::new(),
            completed: HashSet::new(),
            completed_order: VecDeque::new(),
            max_streams,
        }
    }

    /// Records one delivered record with `sequence` for `key`.
    ///
    /// # Errors
    ///
    /// Returns [`SequenceError::Gap`] when `sequence` skips values (the
    /// stream is then marked `gap` and the record is still accepted as the
    /// new high-water mark), [`SequenceError::Regression`] for a repeated or
    /// earlier value, [`SequenceError::Completed`] after completion, and
    /// [`SequenceError::AtCapacity`] when a new stream cannot be tracked.
    pub fn record(&mut self, key: SequenceKey, sequence: u64) -> Result<(), SequenceError> {
        let outcome = self.check_record(&key, sequence);
        if !matches!(outcome, Ok(()) | Err(SequenceError::Gap)) {
            return outcome;
        }
        let gap = outcome == Err(SequenceError::Gap);
        let state = self.streams.entry(key).or_insert(StreamState {
            next: 0,
            integrity: ObservationIntegrity::Complete,
        });
        state.next = sequence.saturating_add(1);
        if gap {
            state.integrity = ObservationIntegrity::Gap;
            return Err(SequenceError::Gap);
        }
        Ok(())
    }

    /// Checks one record without mutating sequence state.
    ///
    /// This supports transactional callers that must validate sequence order,
    /// enqueue work, and only then commit the sequence transition.
    ///
    /// # Errors
    ///
    /// Returns [`SequenceError::Gap`] when `sequence` skips values,
    /// [`SequenceError::Regression`] when it repeats or precedes an accepted
    /// value, [`SequenceError::Completed`] for a completed key, and
    /// [`SequenceError::AtCapacity`] when a new stream cannot be tracked.
    pub fn check_record(&self, key: &SequenceKey, sequence: u64) -> Result<(), SequenceError> {
        if self.completed.contains(key) {
            return Err(SequenceError::Completed);
        }
        if !self.streams.contains_key(key) && self.streams.len() >= self.max_streams {
            return Err(SequenceError::AtCapacity);
        }
        let next = self.streams.get(key).map_or(0, |state| state.next);
        if sequence < next {
            return Err(SequenceError::Regression);
        }
        if sequence > next {
            return Err(SequenceError::Gap);
        }
        Ok(())
    }

    /// Records that the supplied sequence was dropped before delivery.
    ///
    /// Unlike [`Self::mark_dropped`], this consumes the caller-supplied
    /// sequence high-water exactly, so a skipped sequence cannot be counted
    /// twice during rollback-free admission.
    ///
    /// # Errors
    ///
    /// Returns [`SequenceError::Gap`] after consuming a sequence that skips
    /// values, [`SequenceError::Regression`] when it repeats or precedes an
    /// accepted value, [`SequenceError::Completed`] for a completed key, and
    /// [`SequenceError::AtCapacity`] when a new stream cannot be tracked.
    pub fn record_dropped(
        &mut self,
        key: &SequenceKey,
        sequence: u64,
    ) -> Result<(), SequenceError> {
        let outcome = self.record(key.clone(), sequence);
        if !matches!(outcome, Ok(()) | Err(SequenceError::Gap)) {
            return outcome;
        }
        if let Some(state) = self.streams.get_mut(key) {
            state.integrity = ObservationIntegrity::Gap;
        }
        outcome
    }

    /// Marks that a record for `key` was dropped locally before delivery.
    ///
    /// The dropped record consumes its sequence value so a later record does
    /// not appear contiguous.
    ///
    /// # Errors
    ///
    /// Returns [`SequenceError::AtCapacity`] when a new stream cannot be
    /// tracked and [`SequenceError::Completed`] after completion.
    pub fn mark_dropped(&mut self, key: SequenceKey) -> Result<(), SequenceError> {
        if self.completed.contains(&key) {
            return Err(SequenceError::Completed);
        }
        if !self.streams.contains_key(&key) && self.streams.len() >= self.max_streams {
            return Err(SequenceError::AtCapacity);
        }
        let state = self.streams.entry(key).or_insert(StreamState {
            next: 0,
            integrity: ObservationIntegrity::Complete,
        });
        state.next = state.next.saturating_add(1);
        state.integrity = ObservationIntegrity::Gap;
        Ok(())
    }

    /// Returns the integrity the terminal record must report for `key`.
    #[must_use]
    pub fn integrity(&self, key: &SequenceKey) -> ObservationIntegrity {
        self.streams
            .get(key)
            .map_or(ObservationIntegrity::Complete, |state| state.integrity)
    }

    /// Returns the next expected sequence for `key`.
    #[must_use]
    pub fn next_sequence(&self, key: &SequenceKey) -> u64 {
        self.streams.get(key).map_or(0, |state| state.next)
    }

    /// Returns the last accepted sequence for `key`, if any record was
    /// accepted or dropped.
    #[must_use]
    pub fn last_sequence(&self, key: &SequenceKey) -> Option<u64> {
        self.streams
            .get(key)
            .and_then(|state| state.next.checked_sub(1))
    }

    /// Records the terminal record for `key`, releases the open stream, and
    /// retains a bounded tombstone that rejects immediate key reuse.
    ///
    /// Returns the integrity the terminal record must carry.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`SequenceTracker::record`]; on a gap the
    /// stream is still completed and released.
    pub fn complete(
        &mut self,
        key: &SequenceKey,
        sequence: u64,
    ) -> Result<ObservationIntegrity, SequenceError> {
        let outcome = self.record(key.clone(), sequence);
        match outcome {
            Ok(()) | Err(SequenceError::Gap) => {
                let state = self.streams.remove(key).ok_or(SequenceError::Completed)?;
                self.remember_completed(key.clone());
                Ok(state.integrity)
            }
            Err(error) => Err(error),
        }
    }

    fn remember_completed(&mut self, key: SequenceKey) {
        if self.max_streams == 0 || !self.completed.insert(key.clone()) {
            return;
        }
        self.completed_order.push_back(key);
        if self.completed_order.len() > self.max_streams
            && let Some(evicted) = self.completed_order.pop_front()
        {
            self.completed.remove(&evicted);
        }
    }

    /// Returns the number of open streams.
    #[must_use]
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }
}
