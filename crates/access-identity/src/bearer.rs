//! Move-only sensitive identity presentations.

use zeroize::{Zeroize, Zeroizing};

use crate::IdentityError;

/// Minimum accepted bearer length.
pub const MIN_BEARER_LEN: usize = 32;
/// Maximum accepted bearer length.
pub const MAX_BEARER_LEN: usize = 4096;

/// A validated, move-only bearer held in clearing storage.
///
/// Bytes are available only for the dynamic extent of [`Self::expose`].
pub struct SensitiveBearer(Zeroizing<Vec<u8>>, #[cfg(test)] Option<BearerDropAudit>);

impl SensitiveBearer {
    /// Validates and copies exact bearer bytes into clearing storage.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidBearer`] unless the input contains
    /// 32 through 4096 ASCII RFC 9110 `tchar` bytes.
    pub fn new(value: &[u8]) -> Result<Self, IdentityError> {
        if value.len() < MIN_BEARER_LEN
            || value.len() > MAX_BEARER_LEN
            || !value.iter().copied().all(is_tchar)
        {
            return Err(IdentityError::InvalidBearer);
        }
        Ok(Self(
            Zeroizing::new(value.to_vec()),
            #[cfg(test)]
            None,
        ))
    }

    /// Gives trusted code closure-scoped read access to exact bearer bytes.
    ///
    /// The caller must not retain a copy beyond its necessary operation.
    pub fn expose<T>(&self, operation: impl for<'a> FnOnce(&'a [u8]) -> T) -> T {
        operation(self.0.as_slice())
    }

    /// Returns the checked byte length without exposing bearer material.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Reports whether this bearer is empty.
    ///
    /// Checked bearers are never empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    #[cfg(test)]
    fn for_test_with_drop_audit(value: &[u8], drop_audit: BearerDropAudit) -> Self {
        let mut bearer = Self::new(value).expect("test bearer is valid");
        bearer.1 = Some(drop_audit);
        bearer
    }
}

#[cfg(test)]
#[derive(Clone)]
struct BearerDropAudit(std::sync::Arc<BearerDropAuditState>);

#[cfg(test)]
struct BearerDropAuditState {
    calls: std::sync::atomic::AtomicUsize,
    cleared_bytes: std::sync::atomic::AtomicUsize,
    all_cleared: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl BearerDropAudit {
    fn new() -> Self {
        Self(std::sync::Arc::new(BearerDropAuditState {
            calls: std::sync::atomic::AtomicUsize::new(0),
            cleared_bytes: std::sync::atomic::AtomicUsize::new(0),
            all_cleared: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    fn record(&self, bytes: &[u8]) {
        use std::sync::atomic::Ordering;

        self.0.cleared_bytes.store(bytes.len(), Ordering::Relaxed);
        self.0
            .all_cleared
            .store(bytes.iter().all(|byte| *byte == 0), Ordering::Relaxed);
        self.0.calls.fetch_add(1, Ordering::Release);
    }

    fn observation(&self) -> (usize, usize, bool) {
        use std::sync::atomic::Ordering;

        let calls = self.0.calls.load(Ordering::Acquire);
        (
            calls,
            self.0.cleared_bytes.load(Ordering::Relaxed),
            self.0.all_cleared.load(Ordering::Relaxed),
        )
    }
}

impl Drop for SensitiveBearer {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
        #[cfg(test)]
        if let Some(audit) = &self.1 {
            audit.record(self.0.as_slice());
        }
    }
}

/// A transport-neutral identity presentation.
pub enum IdentityPresentation {
    /// No client identity presentation is carried.
    ///
    /// A server may still derive identity from separately checked, trusted
    /// channel material.
    Disabled,
    /// The caller explicitly presents anonymous identity.
    Anonymous,
    /// The caller presents a validated sensitive bearer.
    Bearer(SensitiveBearer),
}

impl IdentityPresentation {
    /// Returns sensitive bytes retained by this presentation without exposing them.
    #[must_use]
    pub fn retained_secret_bytes(&self) -> usize {
        match self {
            Self::Disabled | Self::Anonymous => 0,
            Self::Bearer(bearer) => bearer.len(),
        }
    }
}

const fn is_tchar(byte: u8) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_accepts_exact_boundaries_and_tchar() {
        assert!(SensitiveBearer::new(&[b'a'; MIN_BEARER_LEN]).is_ok());
        assert!(SensitiveBearer::new(&vec![b'~'; MAX_BEARER_LEN]).is_ok());
        assert!(SensitiveBearer::new(&[b'a'; MIN_BEARER_LEN - 1]).is_err());
        assert!(SensitiveBearer::new(&vec![b'a'; MAX_BEARER_LEN + 1]).is_err());
        let allowed =
            b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let bearer = SensitiveBearer::new(allowed).unwrap();
        assert_eq!(bearer.expose(<[u8]>::len), allowed.len());
    }

    #[test]
    fn bearer_rejects_every_non_tchar_category() {
        for forbidden in [
            b' ', b'\t', b',', b':', b'"', b'/', b'\\', b'(', b')', b'<', b'>', b'?', b'=', b'@',
            b'[', b']', b'{', b'}', 0x7f, b'\r', b'\n', 0,
        ] {
            let mut candidate = vec![b'a'; MIN_BEARER_LEN];
            candidate[7] = forbidden;
            assert_eq!(
                SensitiveBearer::new(&candidate).err(),
                Some(IdentityError::InvalidBearer),
                "accepted byte {forbidden:#04x}"
            );
        }
        let mut non_ascii = vec![b'a'; MIN_BEARER_LEN];
        non_ascii[0] = 0x80;
        assert!(SensitiveBearer::new(&non_ascii).is_err());
    }

    #[test]
    fn bearer_zeroizes_its_complete_live_buffer_before_release() {
        let audit = BearerDropAudit::new();
        let bearer_bytes = [b's'; MIN_BEARER_LEN];
        let bearer = SensitiveBearer::for_test_with_drop_audit(&bearer_bytes, audit.clone());

        assert_eq!(audit.observation(), (0, 0, false));
        drop(bearer);
        assert_eq!(
            audit.observation(),
            (1, bearer_bytes.len(), true),
            "drop must audit the full live buffer after clearing it"
        );
    }
}
