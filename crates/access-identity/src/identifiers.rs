//! Exact validated identity identifiers.

use std::fmt;

use crate::IdentityError;

fn is_common_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

fn is_principal_identifier_byte(byte: u8) -> bool {
    is_common_identifier_byte(byte) || matches!(byte, b'@' | b'+')
}

macro_rules! checked_identifier {
    (
        doc = $doc:literal,
        $name:ident,
        max = $max:expr,
        valid = $valid:path,
        reserve_anonymous = $reserved:expr
    ) => {
        #[doc = $doc]
        #[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(Box<str>);

        impl $name {
            pub(crate) const MAX_LEN: usize = $max;

            /// Checks and owns an identifier.
            ///
            /// # Errors
            ///
            /// Returns a sanitized error when the value is empty, oversized,
            /// non-ASCII, outside the exact grammar, or reserved for anonymous
            /// identity where applicable.
            pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
                let value = value.into();
                if value.is_empty() || value.len() > Self::MAX_LEN || !value.bytes().all($valid) {
                    return Err(IdentityError::InvalidIdentifier);
                }
                if $reserved && value == "anonymous" {
                    return Err(IdentityError::ReservedAnonymous);
                }
                Ok(Self(value.into_boxed_str()))
            }

            /// Returns the exact case-sensitive identifier.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Returns the exact encoded byte length.
            #[must_use]
            pub fn len(&self) -> usize {
                self.0.len()
            }

            /// Reports whether the identifier is empty.
            ///
            /// Checked identifiers are never empty.
            #[must_use]
            pub const fn is_empty(&self) -> bool {
                false
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_tuple(stringify!($name))
                    .field(&self.0)
                    .finish()
            }
        }
    };
}

checked_identifier!(
    doc = "Authority namespace for principals and groups.",
    AuthorityId,
    max = 128,
    valid = is_common_identifier_byte,
    reserve_anonymous = false
);

checked_identifier!(
    doc = "Authority-local principal identifier.",
    PrincipalId,
    max = 256,
    valid = is_principal_identifier_byte,
    reserve_anonymous = true
);

checked_identifier!(
    doc = "Authority-local group identifier.",
    GroupId,
    max = 128,
    valid = is_common_identifier_byte,
    reserve_anonymous = true
);

checked_identifier!(
    doc = "Application-selected resolver audience.",
    IdentityAudience,
    max = 128,
    valid = is_common_identifier_byte,
    reserve_anonymous = false
);

checked_identifier!(
    doc = "Operator-facing static token-record identifier.",
    TokenId,
    max = 128,
    valid = is_common_identifier_byte,
    reserve_anonymous = false
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_identifier_grammars_and_bounds() {
        assert!(AuthorityId::new("A._-09").is_ok());
        assert!(AuthorityId::new("a@b").is_err());
        assert!(AuthorityId::new("x".repeat(128)).is_ok());
        assert!(AuthorityId::new("x".repeat(129)).is_err());

        assert!(PrincipalId::new("User+tag@example.test").is_ok());
        assert!(PrincipalId::new("has/slash").is_err());
        assert!(PrincipalId::new("x".repeat(256)).is_ok());
        assert!(PrincipalId::new("x".repeat(257)).is_err());

        assert_eq!(
            PrincipalId::new("anonymous").unwrap_err(),
            IdentityError::ReservedAnonymous
        );
        assert_eq!(
            GroupId::new("anonymous").unwrap_err(),
            IdentityError::ReservedAnonymous
        );
        assert!(AuthorityId::new("anonymous").is_ok());
        assert_ne!(
            IdentityAudience::new("Case").unwrap(),
            IdentityAudience::new("case").unwrap()
        );
    }
}
