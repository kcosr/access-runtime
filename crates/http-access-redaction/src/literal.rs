use zeroize::Zeroizing;

use crate::contracts::{ActivationError, MAX_MATCHER_SCRATCH_BYTES};

pub(crate) struct PatternRefs<'a>(Box<[&'a [u8]]>);

impl<'a> PatternRefs<'a> {
    pub(crate) fn new(values: Vec<&'a [u8]>) -> Result<Self, ActivationError> {
        if values.capacity() != values.len() {
            return Err(ActivationError::AllocationFailed);
        }
        Ok(Self(values.into_boxed_slice()))
    }

    fn wipe(&mut self) {
        for value in &mut self.0 {
            *value = &[];
        }
        std::hint::black_box(&self.0);
    }
}

impl<'a> std::ops::Deref for PatternRefs<'a> {
    type Target = [&'a [u8]];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for PatternRefs<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for PatternRefs<'_> {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Interval {
    pub(crate) start: usize,
    pub(crate) end: usize,
}

pub(crate) struct LiteralMatcher {
    matcher: Option<AhoCorasick>,
    max_pattern_len: usize,
}

impl LiteralMatcher {
    pub(crate) fn build(
        patterns: PatternRefs<'_>,
        profile: usize,
        budget: usize,
    ) -> Result<(Self, usize), ActivationError> {
        let mut selected = exact_vec::<usize>(patterns.len())?;
        for (ordinal, pattern) in patterns.iter().enumerate() {
            if pattern.is_empty() {
                return Err(ActivationError::MatcherLimit { profile });
            }
            selected.push(ordinal);
        }
        selected.sort_unstable_by(|left, right| patterns[*left].cmp(patterns[*right]));
        selected.dedup_by(|left, right| patterns[*left] == patterns[*right]);
        let max_pattern_len = selected
            .iter()
            .map(|index| patterns[*index].len())
            .max()
            .unwrap_or(0);
        scratch_bytes(max_pattern_len).ok_or(ActivationError::MatcherLimit { profile })?;
        let transient_bytes = patterns
            .len()
            .checked_mul(std::mem::size_of::<&[u8]>())
            .and_then(|references| {
                patterns
                    .len()
                    .checked_mul(std::mem::size_of::<usize>())
                    .and_then(|ordinals| references.checked_add(ordinals))
            })
            .ok_or(ActivationError::MatcherLimit { profile })?;
        let matcher = AhoCorasick::build(patterns, selected, profile, budget, transient_bytes)?;
        let resident = matcher.as_ref().map_or(0, AhoCorasick::resident_bytes);
        Ok((
            Self {
                matcher,
                max_pattern_len,
            },
            resident,
        ))
    }

    pub(crate) fn scratch_bytes(&self) -> usize {
        scratch_bytes(self.max_pattern_len).expect("activation checked matcher scratch")
    }

    pub(crate) fn for_each_match<B: crate::contracts::RedactionBody>(
        &self,
        body: &B,
        mut callback: impl FnMut(Interval) -> Result<(), crate::contracts::RedactionError>,
    ) -> Result<(), crate::contracts::RedactionError> {
        if let Some(matcher) = &self.matcher {
            matcher.for_each_match(body, &mut callback)?;
        }
        Ok(())
    }

    pub(crate) const fn horizon(&self) -> usize {
        self.max_pattern_len
    }
}

pub(crate) fn scratch_bytes(max_pattern_len: usize) -> Option<usize> {
    max_pattern_len
        .checked_mul(2)?
        .checked_mul(std::mem::size_of::<usize>())
        .filter(|bytes| *bytes <= MAX_MATCHER_SCRATCH_BYTES)
}

struct AhoCorasick {
    edge_start: Zeroizing<Box<[usize]>>,
    edge_len: Zeroizing<Box<[usize]>>,
    failure: Zeroizing<Box<[usize]>>,
    output_len: Zeroizing<Box<[usize]>>,
    edge_byte: Zeroizing<Box<[u8]>>,
    edge_target: Zeroizing<Box<[usize]>>,
}

impl AhoCorasick {
    fn build(
        patterns: PatternRefs<'_>,
        selected: Zeroizing<Vec<usize>>,
        profile: usize,
        budget: usize,
        transient_bytes: usize,
    ) -> Result<Option<Self>, ActivationError> {
        if selected.is_empty() {
            return Ok(None);
        }
        let mut state_count = 1usize;
        let mut previous: &[u8] = &[];
        for index in selected.iter() {
            let pattern = patterns[*index];
            let shared = common_prefix_len(previous, pattern);
            state_count = state_count
                .checked_add(pattern.len() - shared)
                .ok_or(ActivationError::MatcherLimit { profile })?;
            previous = pattern;
        }
        let edge_count = state_count - 1;
        let horizon = selected
            .iter()
            .map(|index| patterns[*index].len())
            .max()
            .unwrap_or(0);
        let resident = resident_bytes(state_count, edge_count)
            .ok_or(ActivationError::MatcherLimit { profile })?;
        let build_peak = build_peak_bytes(state_count, edge_count, horizon, transient_bytes)
            .ok_or(ActivationError::MatcherLimit { profile })?;
        if resident > budget || build_peak > budget {
            return Err(ActivationError::MatcherLimit { profile });
        }

        let mut terminal = exact_zeroed::<usize>(state_count)?;
        let mut sources = exact_vec::<usize>(edge_count)?;
        let mut bytes = exact_vec::<u8>(edge_count)?;
        let mut targets = exact_vec::<usize>(edge_count)?;
        let path_capacity = horizon
            .checked_add(1)
            .ok_or(ActivationError::MatcherLimit { profile })?;
        let mut path = exact_vec::<usize>(path_capacity)?;
        path.push(0);
        let mut next_state = 1usize;
        previous = &[];
        for (position, index) in selected.iter().enumerate() {
            let pattern = patterns[*index];
            if position != 0 && pattern == previous {
                continue;
            }
            let shared = common_prefix_len(previous, pattern);
            path.truncate(shared + 1);
            let mut source = *path.last().expect("root path retained");
            for byte in &pattern[shared..] {
                let target = next_state;
                next_state += 1;
                sources.push(source);
                bytes.push(*byte);
                targets.push(target);
                path.push(target);
                source = target;
            }
            terminal[source] = terminal[source].max(pattern.len());
            previous = pattern;
        }
        let mut order = exact_vec::<usize>(edge_count)?;
        order.extend(0..edge_count);
        order.sort_unstable_by_key(|index| (sources[*index], bytes[*index]));
        let mut edge_byte = exact_zeroed::<u8>(edge_count)?;
        let mut edge_target = exact_zeroed::<usize>(edge_count)?;
        let mut edge_start = exact_zeroed::<usize>(state_count)?;
        let mut edge_len = exact_zeroed::<usize>(state_count)?;
        for (target_index, source_index) in order.iter().enumerate() {
            let source = sources[*source_index];
            edge_byte[target_index] = bytes[*source_index];
            edge_target[target_index] = targets[*source_index];
            if edge_len[source] == 0 {
                edge_start[source] = target_index;
            }
            edge_len[source] += 1;
        }
        drop(sources);
        drop(bytes);
        drop(targets);
        drop(path);
        drop(order);
        drop(selected);
        drop(patterns);
        let mut matcher = Self {
            edge_start,
            edge_len,
            failure: exact_zeroed::<usize>(state_count)?,
            output_len: exact_zeroed::<usize>(state_count)?,
            edge_byte,
            edge_target,
        };
        matcher.populate_failure(&terminal)?;
        Ok(Some(matcher))
    }

    fn populate_failure(&mut self, terminal: &[usize]) -> Result<(), ActivationError> {
        let mut queue = exact_vec::<usize>(self.output_len.len())?;
        self.output_len[0] = terminal[0];
        for edge in self.edges(0) {
            let target = self.edge_target[edge];
            self.output_len[target] = terminal[target];
            queue.push(target);
        }
        let mut cursor = 0usize;
        while cursor < queue.len() {
            let source = queue[cursor];
            cursor += 1;
            let source_failure = self.failure[source];
            let edges = self.edges(source);
            for edge in edges {
                let byte = self.edge_byte[edge];
                let target = self.edge_target[edge];
                let mut failure = source_failure;
                while failure != 0 && self.transition(failure, byte).is_none() {
                    failure = self.failure[failure];
                }
                let failure_target = self.transition(failure, byte).unwrap_or(0);
                self.failure[target] = failure_target;
                self.output_len[target] = terminal[target].max(self.output_len[failure_target]);
                queue.push(target);
            }
        }
        Ok(())
    }

    fn for_each_match<B: crate::contracts::RedactionBody>(
        &self,
        body: &B,
        callback: &mut impl FnMut(Interval) -> Result<(), crate::contracts::RedactionError>,
    ) -> Result<(), crate::contracts::RedactionError> {
        let mut state = 0usize;
        let mut index = 0usize;
        for segment in body.segments() {
            for byte in segment? {
                while state != 0 && self.transition(state, *byte).is_none() {
                    state = self.failure[state];
                }
                state = self.transition(state, *byte).unwrap_or(0);
                index += 1;
                let length = self.output_len[state];
                if length != 0 {
                    callback(Interval {
                        start: index - length,
                        end: index,
                    })?;
                }
            }
        }
        Ok(())
    }

    fn transition(&self, state: usize, byte: u8) -> Option<usize> {
        let range = self.edges(state);
        self.edge_byte[range.clone()]
            .binary_search(&byte)
            .ok()
            .map(|offset| self.edge_target[range.start + offset])
    }
    fn edges(&self, state: usize) -> std::ops::Range<usize> {
        self.edge_start[state]..self.edge_start[state] + self.edge_len[state]
    }
    fn resident_bytes(&self) -> usize {
        self.edge_start.len() * std::mem::size_of::<usize>()
            + self.edge_len.len() * std::mem::size_of::<usize>()
            + self.failure.len() * std::mem::size_of::<usize>()
            + self.output_len.len() * std::mem::size_of::<usize>()
            + self.edge_byte.len()
            + self.edge_target.len() * std::mem::size_of::<usize>()
    }

    #[cfg(test)]
    fn zeroize_for_test(&mut self) -> bool {
        use zeroize::Zeroize as _;
        self.edge_start.zeroize();
        self.edge_len.zeroize();
        self.failure.zeroize();
        self.output_len.zeroize();
        self.edge_byte.zeroize();
        self.edge_target.zeroize();
        self.edge_start.iter().all(|value| *value == 0)
            && self.edge_len.iter().all(|value| *value == 0)
            && self.failure.iter().all(|value| *value == 0)
            && self.output_len.iter().all(|value| *value == 0)
            && self.edge_byte.iter().all(|value| *value == 0)
            && self.edge_target.iter().all(|value| *value == 0)
    }
}

fn resident_bytes(states: usize, edges: usize) -> Option<usize> {
    states
        .checked_mul(4)?
        .checked_mul(std::mem::size_of::<usize>())?
        .checked_add(edges)?
        .checked_add(edges.checked_mul(std::mem::size_of::<usize>())?)
}

pub(crate) fn projected_build_bytes(
    states: usize,
    edges: usize,
    horizon: usize,
    pattern_count: usize,
) -> Option<usize> {
    if states == 0 {
        return Some(0);
    }
    let transient = pattern_count
        .checked_mul(std::mem::size_of::<&[u8]>())?
        .checked_add(pattern_count.checked_mul(std::mem::size_of::<usize>())?)?;
    build_peak_bytes(states, edges, horizon, transient)
}

fn build_peak_bytes(
    states: usize,
    edges: usize,
    horizon: usize,
    transient_bytes: usize,
) -> Option<usize> {
    let word = std::mem::size_of::<usize>();
    let trie_peak = states
        .checked_mul(3)?
        .checked_mul(word)?
        .checked_add(edges.checked_mul(4)?.checked_mul(word)?)?
        .checked_add(horizon.checked_add(1)?.checked_mul(word)?)?
        .checked_add(edges.checked_mul(2)?)?;
    let failure_peak =
        resident_bytes(states, edges)?.checked_add(states.checked_mul(2)?.checked_mul(word)?)?;
    Some(trie_peak.checked_add(transient_bytes)?.max(failure_peak))
}

pub(crate) fn common_prefix_len(left: &[u8], right: &[u8]) -> usize {
    left.iter()
        .zip(right)
        .take_while(|(left, right)| left == right)
        .count()
}

fn exact_vec<T: zeroize::Zeroize>(capacity: usize) -> Result<Zeroizing<Vec<T>>, ActivationError> {
    let mut values = Zeroizing::new(Vec::new());
    values
        .try_reserve_exact(capacity)
        .map_err(|_| ActivationError::AllocationFailed)?;
    if values.capacity() != capacity {
        return Err(ActivationError::AllocationFailed);
    }
    Ok(values)
}

fn exact_zeroed<T: Default + Clone + zeroize::Zeroize>(
    len: usize,
) -> Result<Zeroizing<Box<[T]>>, ActivationError> {
    let mut values = exact_vec::<T>(len)?;
    values.resize(len, T::default());
    Ok(Zeroizing::new(
        std::mem::take(&mut *values).into_boxed_slice(),
    ))
}

pub(crate) struct PendingIntervals<Charge: crate::contracts::RedactionMatcherScratch> {
    scratch: Charge,
    head: usize,
    len: usize,
}

impl<Charge: crate::contracts::RedactionMatcherScratch> Drop for PendingIntervals<Charge> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<Charge: crate::contracts::RedactionMatcherScratch> PendingIntervals<Charge> {
    /// Zeroes every retained interval and resets the ring for reuse.
    pub(crate) fn clear(&mut self) {
        while self.len != 0 {
            self.scratch.set_interval(self.head, 0, 0);
            self.head = (self.head + 1) % self.scratch.interval_capacity();
            self.len -= 1;
        }
        self.head = 0;
    }
    pub(crate) fn new(
        capacity: usize,
        charge: Charge,
    ) -> Result<Self, crate::contracts::RedactionError> {
        if charge.interval_capacity() < capacity {
            return Err(crate::contracts::RedactionError::ScratchAllocationFailed);
        }
        Ok(Self {
            scratch: charge,
            head: 0,
            len: 0,
        })
    }
    pub(crate) fn merge(
        &mut self,
        mut interval: Interval,
    ) -> Result<(), crate::contracts::RedactionError> {
        while let Some(existing) = self.back() {
            if existing.end <= interval.start {
                break;
            }
            interval.start = interval.start.min(existing.start);
            self.pop_back();
        }
        if self.len == self.scratch.interval_capacity() {
            return Err(crate::contracts::RedactionError::ScratchAllocationFailed);
        }
        let index = self.index(self.len);
        self.scratch
            .set_interval(index, interval.start, interval.end);
        self.len += 1;
        Ok(())
    }
    pub(crate) fn flush_through(
        &mut self,
        end: usize,
        callback: &mut impl FnMut(Interval) -> Result<(), crate::contracts::RedactionError>,
    ) -> Result<(), crate::contracts::RedactionError> {
        while self.front().is_some_and(|value| value.end <= end) {
            callback(self.pop_front().expect("checked front"))?;
        }
        Ok(())
    }
    pub(crate) fn flush_all(
        &mut self,
        callback: &mut impl FnMut(Interval) -> Result<(), crate::contracts::RedactionError>,
    ) -> Result<(), crate::contracts::RedactionError> {
        while let Some(value) = self.pop_front() {
            callback(value)?;
        }
        Ok(())
    }
    fn front(&self) -> Option<Interval> {
        (self.len != 0).then(|| Interval {
            start: self.scratch.interval(self.head).0,
            end: self.scratch.interval(self.head).1,
        })
    }
    fn back(&self) -> Option<Interval> {
        (self.len != 0).then(|| {
            let i = self.index(self.len - 1);
            let (start, end) = self.scratch.interval(i);
            Interval { start, end }
        })
    }
    fn pop_front(&mut self) -> Option<Interval> {
        let value = self.front()?;
        self.scratch.set_interval(self.head, 0, 0);
        self.head = (self.head + 1) % self.scratch.interval_capacity();
        self.len -= 1;
        if self.len == 0 {
            self.head = 0;
        }
        Some(value)
    }
    fn pop_back(&mut self) {
        let i = self.index(self.len - 1);
        self.scratch.set_interval(i, 0, 0);
        self.len -= 1;
        if self.len == 0 {
            self.head = 0;
        }
    }
    fn index(&self, offset: usize) -> usize {
        (self.head + offset) % self.scratch.interval_capacity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_primitive_arrays_use_the_safe_zeroization_path() {
        let patterns = PatternRefs::new(vec![b"secret".as_slice(), b"token".as_slice()]).unwrap();
        let mut selected = exact_vec(2).unwrap();
        selected.extend([0, 1]);
        let mut matcher = AhoCorasick::build(patterns, selected, 0, 1024 * 1024, 0)
            .unwrap()
            .unwrap();
        assert!(matcher.resident_bytes() > 0);
        assert!(matcher.zeroize_for_test());
    }

    #[test]
    fn construction_pattern_reference_box_is_exact_and_wipeable() {
        let mut references = PatternRefs::new(vec![b"secret".as_slice()]).unwrap();
        assert_eq!(references.len(), 1);
        references.wipe();
        assert!(references.iter().all(|value| value.is_empty()));
    }

    #[test]
    fn construction_peak_is_rejected_even_when_final_resident_fits() {
        let patterns = PatternRefs::new(vec![b"abcd".as_slice()]).unwrap();
        let mut selected = exact_vec(1).unwrap();
        selected.push(0);
        let resident = resident_bytes(5, 4).unwrap();
        assert!(matches!(
            AhoCorasick::build(patterns, selected, 9, resident, 0),
            Err(ActivationError::MatcherLimit { profile: 9 })
        ));
    }
}
