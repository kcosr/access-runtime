//! Checked, private subject assertions kept separate from effective identity.

use std::fmt;

use rand::TryRng as _;
use rand::rngs::SysRng;

use crate::{
    AdmittedIdentity, AuthorityId, IdentityBinding, IdentityError, PrincipalKind, PrincipalRef,
    identity_binding,
};

/// An exact asserted subject name, distinct from an authenticated principal ID.
///
/// The value is private admission evidence. It must never be placed in generic
/// diagnostics, capture, audit, or metric labels.
///
/// ```compile_fail
/// use access_identity::AssertedSubjectName;
/// fn requires_display<T: std::fmt::Display>() {}
/// requires_display::<AssertedSubjectName>();
/// ```
/// ```compile_fail
/// use access_identity::AssertedSubjectName;
/// fn requires_serialize<T: serde::Serialize>() {}
/// requires_serialize::<AssertedSubjectName>();
/// ```
/// ```compile_fail
/// use access_identity::AssertedSubjectName;
/// let name = AssertedSubjectName::new("alice").unwrap();
/// let escaped: &str = name.expose(|value| value);
/// ```
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AssertedSubjectName(Box<str>);

impl AssertedSubjectName {
    /// Checks an exact 1–128 byte ASCII `[A-Za-z0-9._@+-]` subject name.
    ///
    /// No whitespace trimming, case folding, or decoding is performed.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the exact grammar or bound is not met.
    pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._@+-".contains(&byte))
        {
            return Err(IdentityError::InvalidAssertedSubject);
        }
        Ok(Self(value.into_boxed_str()))
    }

    /// Exposes the exact name only to a deliberate private admission or
    /// credential-projection operation. Never log or capture this value.
    pub fn expose<T>(&self, operation: impl FnOnce(&str) -> T) -> T {
        operation(&self.0)
    }

    /// Returns the bounded encoded length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Checked asserted names are never empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

impl fmt::Debug for AssertedSubjectName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AssertedSubjectName([REDACTED])")
    }
}

/// Which admitted principal is effective for an assertion-bearing request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssertedSubjectDisposition {
    /// The asserted name was resolved to an admitted human principal.
    Subject,
    /// The admitted service caller remains the effective principal.
    Caller,
}

/// Fresh opaque identity for one published assertion security snapshot.
///
/// Generations are minted for publication changes, not derived from reversible
/// configuration hashes. Reverting a configuration still requires a new value.
#[derive(Clone, Eq, PartialEq)]
pub struct AssertedSubjectGeneration([u8; 32]);

impl AssertedSubjectGeneration {
    /// Mints a fresh generation from the operating-system random source.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if the random source is unavailable.
    pub fn fresh() -> Result<Self, IdentityError> {
        let mut bytes = [0; 32];
        SysRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| IdentityError::RandomSourceUnavailable)?;
        Ok(Self(bytes))
    }

    /// Compares the identity of two published security snapshots.
    #[must_use]
    pub fn same_generation(&self, other: &Self) -> bool {
        self == other
    }

    /// Copies private provenance for canonical request binding. Never log,
    /// capture, or publish these bytes as operational metadata.
    pub fn write_bytes(&self, output: &mut [u8; 32]) {
        output.copy_from_slice(&self.0);
    }

    /// Creates deterministic private provenance only for conformance fixtures.
    #[cfg(feature = "conformance-fixtures")]
    #[must_use]
    pub const fn from_conformance_fixture(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for AssertedSubjectGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AssertedSubjectGeneration([REDACTED])")
    }
}

/// Checked private assertion evidence bound to one exact effective identity.
///
/// The trusted admission adapter certifies name resolution and must retain
/// caller, subject, and security-generation retirement handles separately.
/// This evidence is not itself an identity or an authentication credential.
#[derive(Clone, Eq, PartialEq)]
pub struct AssertedSubjectEvidence {
    caller: PrincipalRef,
    scope: AuthorityId,
    namespace: AuthorityId,
    name: AssertedSubjectName,
    disposition: AssertedSubjectDisposition,
    security_generation: AssertedSubjectGeneration,
    expected_identity_binding: IdentityBinding,
}

impl AssertedSubjectEvidence {
    /// Certifies an assertion against admitted caller and effective identities.
    ///
    /// The scope is a checked identifier for the admission boundary. The caller
    /// must be a service account. Subject disposition requires an
    /// admitted human; caller disposition requires the exact caller identity.
    /// The effective binding is derived here and cannot be supplied separately.
    ///
    /// # Errors
    ///
    /// Returns a sanitized error if identities are incompatible or binding
    /// construction fails.
    pub fn new(
        caller: &AdmittedIdentity,
        effective: &AdmittedIdentity,
        scope: AuthorityId,
        namespace: AuthorityId,
        name: AssertedSubjectName,
        disposition: AssertedSubjectDisposition,
        security_generation: AssertedSubjectGeneration,
    ) -> Result<Self, IdentityError> {
        let caller_identity = caller
            .context()
            .authenticated()
            .filter(|identity| identity.principal().kind() == PrincipalKind::ServiceAccount)
            .ok_or(IdentityError::InvalidAssertion)?;
        let effective_identity = effective
            .context()
            .authenticated()
            .ok_or(IdentityError::InvalidAssertion)?;
        match disposition {
            AssertedSubjectDisposition::Subject
                if effective_identity.principal().kind() == PrincipalKind::User => {}
            AssertedSubjectDisposition::Caller if effective.context() == caller.context() => {}
            _ => return Err(IdentityError::InvalidAssertion),
        }
        Ok(Self {
            caller: caller_identity.principal().clone(),
            scope,
            namespace,
            name,
            disposition,
            security_generation,
            expected_identity_binding: identity_binding(effective.context())
                .map_err(|_| IdentityError::InvalidAssertion)?,
        })
    }

    /// Returns the authenticated service caller.
    #[must_use]
    pub const fn caller(&self) -> &PrincipalRef {
        &self.caller
    }

    /// Returns the checked ingress scope that admitted this assertion.
    #[must_use]
    pub const fn scope(&self) -> &AuthorityId {
        &self.scope
    }

    /// Returns the trusted subject namespace.
    #[must_use]
    pub const fn namespace(&self) -> &AuthorityId {
        &self.namespace
    }

    /// Returns the private, exact asserted name.
    #[must_use]
    pub const fn name(&self) -> &AssertedSubjectName {
        &self.name
    }

    /// Returns how the effective identity was selected.
    #[must_use]
    pub const fn disposition(&self) -> AssertedSubjectDisposition {
        self.disposition
    }

    /// Returns the private security snapshot identity.
    #[must_use]
    pub const fn security_generation(&self) -> &AssertedSubjectGeneration {
        &self.security_generation
    }

    /// Returns the canonical identity binding derived from effective admission.
    #[must_use]
    pub const fn expected_identity_binding(&self) -> &IdentityBinding {
        &self.expected_identity_binding
    }
}

impl fmt::Debug for AssertedSubjectEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AssertedSubjectEvidence([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use access_async_contracts::AccessCancellation;

    use super::*;
    use crate::{AuthenticatedIdentity, PrincipalId, ResolverGeneration};

    struct Unretired;

    impl AccessCancellation for Unretired {
        fn is_cancelled(&self) -> bool {
            false
        }

        fn cancelled(&self) -> access_async_contracts::BoxAccessFuture<'_, ()> {
            Box::pin(std::future::pending())
        }
    }

    fn admission(id: &str, kind: PrincipalKind, generation: u8) -> AdmittedIdentity {
        AdmittedIdentity::authenticated(
            AuthenticatedIdentity::new(
                PrincipalRef::new(
                    AuthorityId::new("local").unwrap(),
                    PrincipalId::new(id).unwrap(),
                    kind,
                ),
                vec![],
                None,
                ResolverGeneration([generation; 32]),
            )
            .unwrap(),
            Arc::new(Unretired),
        )
    }

    #[test]
    fn subject_grammar_is_exact_bounded_and_redacted() {
        for value in ["A._@+-09", "anonymous", &"a".repeat(128)] {
            let checked = AssertedSubjectName::new(value).unwrap();
            assert_eq!(checked.expose(str::to_owned), value);
            assert_eq!(checked.len(), value.len());
            assert!(!checked.is_empty());
        }
        for value in [
            "",
            " alice",
            "alice ",
            "a,b",
            "a/b",
            "a%40b",
            "á",
            &"a".repeat(129),
        ] {
            assert_eq!(
                AssertedSubjectName::new(value),
                Err(IdentityError::InvalidAssertedSubject)
            );
        }
        let sentinel = AssertedSubjectName::new("private-subject-sentinel").unwrap();
        assert!(!format!("{sentinel:?}").contains("private-subject-sentinel"));
        assert_ne!(
            AssertedSubjectName::new("Alice"),
            AssertedSubjectName::new("alice")
        );
    }

    #[test]
    fn evidence_checks_disposition_and_exact_admitted_identity() {
        let caller = admission("launcher", PrincipalKind::ServiceAccount, 1);
        let human = admission("alice", PrincipalKind::User, 1);
        let another_caller = admission("launcher", PrincipalKind::ServiceAccount, 2);
        let build = |caller: &AdmittedIdentity, effective: &AdmittedIdentity, disposition| {
            AssertedSubjectEvidence::new(
                caller,
                effective,
                AuthorityId::new("listener").unwrap(),
                AuthorityId::new("managed").unwrap(),
                AssertedSubjectName::new("private-subject-sentinel").unwrap(),
                disposition,
                AssertedSubjectGeneration([8; 32]),
            )
        };
        let evidence = build(&caller, &human, AssertedSubjectDisposition::Subject).unwrap();
        assert_eq!(
            evidence.expected_identity_binding(),
            &identity_binding(human.context()).unwrap()
        );
        assert!(!format!("{evidence:?}").contains("private-subject-sentinel"));
        assert!(build(&caller, &caller, AssertedSubjectDisposition::Caller).is_ok());
        assert!(build(&caller, &another_caller, AssertedSubjectDisposition::Caller).is_err());
        assert!(build(&caller, &human, AssertedSubjectDisposition::Caller).is_err());
        assert!(build(&human, &human, AssertedSubjectDisposition::Subject).is_err());
        assert!(build(&caller, &caller, AssertedSubjectDisposition::Subject).is_err());
        assert!(
            build(
                &caller,
                &AdmittedIdentity::anonymous(),
                AssertedSubjectDisposition::Subject
            )
            .is_err()
        );
    }

    #[test]
    fn security_generations_are_fresh_and_redacted() {
        let first = AssertedSubjectGeneration::fresh().unwrap();
        let second = AssertedSubjectGeneration::fresh().unwrap();
        assert!(first.same_generation(&first.clone()));
        assert!(!first.same_generation(&second));
        let mut bytes = [0; 32];
        first.write_bytes(&mut bytes);
        assert_ne!(bytes, [0; 32]);
        assert_eq!(
            format!("{first:?}"),
            "AssertedSubjectGeneration([REDACTED])"
        );
    }
}
