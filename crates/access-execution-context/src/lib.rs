//! Product-neutral checked execution-context values.
//!
//! An execution context is a non-secret operator-defined label carried between
//! trusted access components. This crate owns only the canonical value grammar;
//! products retain configuration, allowlists, authorization, and transport.

use std::error::Error;
use std::fmt::{self, Display, Formatter};

/// Maximum encoded byte length of an execution context.
pub const MAX_EXECUTION_CONTEXT_LEN: usize = 64;

/// A checked canonical execution-context label.
///
/// Values match the exact ASCII grammar `[a-z][a-z0-9_-]{0,63}`. Validation
/// never normalizes case or surrounding whitespace.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ExecutionContext(Box<str>);

impl ExecutionContext {
    /// Checks and owns an execution-context label.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionContextError`] when the value is empty, longer than
    /// [`MAX_EXECUTION_CONTEXT_LEN`], non-ASCII, or outside the exact grammar.
    pub fn new(value: impl Into<String>) -> Result<Self, ExecutionContextError> {
        let value = value.into();
        let mut bytes = value.bytes();
        let valid = value.len() <= MAX_EXECUTION_CONTEXT_LEN
            && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
            && bytes.all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            });
        if !valid {
            return Err(ExecutionContextError);
        }
        Ok(Self(value.into_boxed_str()))
    }

    /// Returns the exact canonical context label.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A sanitized execution-context validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionContextError;

impl Display for ExecutionContextError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid execution context")
    }
}

impl Error for ExecutionContextError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_exact_grammar_and_bounds() {
        for value in ["a", "workstation", "internal-1", "external_test"] {
            let context = ExecutionContext::new(value).expect("context is valid");
            assert_eq!(context.as_str(), value);
        }

        let maximum = format!("a{}", "0".repeat(MAX_EXECUTION_CONTEXT_LEN - 1));
        assert!(ExecutionContext::new(maximum).is_ok());
    }

    #[test]
    fn rejects_values_outside_exact_grammar_or_bound() {
        for value in [
            "",
            "0internal",
            "_internal",
            "-internal",
            "Internal",
            "has space",
            "has.dot",
            "internal/child",
            "é",
        ] {
            assert_eq!(
                ExecutionContext::new(value).unwrap_err(),
                ExecutionContextError,
                "unexpectedly accepted {value:?}"
            );
        }

        let oversized = format!("a{}", "0".repeat(MAX_EXECUTION_CONTEXT_LEN));
        assert_eq!(
            ExecutionContext::new(oversized).unwrap_err(),
            ExecutionContextError
        );
    }

    #[test]
    fn values_are_exact_and_safely_formattable() {
        let context = ExecutionContext::new("external").expect("context is valid");
        assert_eq!(format!("{context:?}"), "ExecutionContext(\"external\")");
        assert_eq!(context.clone(), context);
    }

    #[test]
    fn error_is_sanitized() {
        assert_eq!(
            ExecutionContextError.to_string(),
            "invalid execution context"
        );
    }
}
