//! Product-neutral workload identity values, static resolution, and checked
//! construction of identities for dynamic resolvers.
//!
//! The crate owns identity semantics, not carrier parsing, source loading,
//! application authorization decisions, or transport behavior. Secret-bearing
//! presentations are move-only and expose their bytes only to a caller-supplied
//! closure:
//!
//! ```
//! use access_identity::SensitiveBearer;
//!
//! let bearer = SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF")?;
//! let length = bearer.expose(<[u8]>::len);
//! assert_eq!(length, 32);
//! # Ok::<(), access_identity::IdentityError>(())
//! ```
//!
//! Bearers deliberately provide none of the common ambient extraction or
//! formatting capabilities:
//!
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<SensitiveBearer>();
//! ```
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! fn requires_debug<T: core::fmt::Debug>() {}
//! requires_debug::<SensitiveBearer>();
//! ```
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! fn requires_display<T: core::fmt::Display>() {}
//! requires_display::<SensitiveBearer>();
//! ```
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! fn requires_as_ref<T: AsRef<[u8]>>() {}
//! requires_as_ref::<SensitiveBearer>();
//! ```
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! fn requires_deref<T: core::ops::Deref<Target = [u8]>>() {}
//! requires_deref::<SensitiveBearer>();
//! ```
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! fn requires_equality<T: PartialEq>() {}
//! requires_equality::<SensitiveBearer>();
//! ```
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<SensitiveBearer>();
//! ```
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! fn requires_deserialize<T: for<'de> serde::Deserialize<'de>>() {}
//! requires_deserialize::<SensitiveBearer>();
//! ```
//! Closure-scoped exposure cannot return a borrowed view:
//!
//! ```compile_fail
//! use access_identity::SensitiveBearer;
//! let bearer = SensitiveBearer::new(b"abcdefghijklmnopqrstuvwxyzABCDEF").unwrap();
//! let leaked: &[u8] = bearer.expose(|bytes| bytes);
//! ```
//!
//! Admitted identities are likewise move-only capabilities:
//!
//! ```compile_fail
//! use access_identity::AdmittedIdentity;
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<AdmittedIdentity>();
//! ```
//! ```compile_fail
//! use access_identity::AdmittedIdentity;
//! fn requires_debug<T: core::fmt::Debug>() {}
//! requires_debug::<AdmittedIdentity>();
//! ```
//! ```compile_fail
//! use access_identity::AdmittedIdentity;
//! fn requires_equality<T: PartialEq>() {}
//! requires_equality::<AdmittedIdentity>();
//! ```
//! ```compile_fail
//! use access_identity::AdmittedIdentity;
//! fn requires_default<T: Default>() {}
//! requires_default::<AdmittedIdentity>();
//! ```
//! ```compile_fail
//! use access_identity::AdmittedIdentity;
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<AdmittedIdentity>();
//! ```
//! ```compile_fail
//! use access_identity::AdmittedIdentity;
//! fn requires_deserialize<T: for<'de> serde::Deserialize<'de>>() {}
//! requires_deserialize::<AdmittedIdentity>();
//! ```
//!
//! A dynamic resolver establishes identity facts per presentation instead of
//! from an immutable catalog. It mints each identity within declared size
//! ceilings, with a product stamp that distinguishes its security facts and
//! an optional opaque product attachment:
//!
//! ```
//! use std::sync::Arc;
//!
//! use access_identity::{
//!     AuthenticatedIdentity, AuthorityId, DynamicIdentityLimits, GroupId, GroupRef,
//!     IdentityAttachment, IdentityContext, IdentityStamp, PrincipalId, PrincipalKind,
//!     PrincipalRef, ResourceProjection, identity_binding,
//! };
//!
//! struct ProductFacts(u32);
//!
//! let authority = AuthorityId::new("workloads")?;
//! let limits = DynamicIdentityLimits::new(authority.clone(), 64, 8, 32)?;
//! let mint = |stamp: [u8; 32], facts: u32| {
//!     AuthenticatedIdentity::dynamic(
//!         PrincipalRef::new(authority.clone(), PrincipalId::new("builder")?, PrincipalKind::User),
//!         vec![GroupRef::new(authority.clone(), GroupId::new("engineering")?)],
//!         None,
//!         IdentityStamp::new(stamp),
//!         Some(IdentityAttachment::new(Arc::new(ProductFacts(facts)))),
//!         &limits,
//!     )
//! };
//! let first = IdentityContext::Authenticated(mint([1; 32], 7)?);
//! let second = IdentityContext::Authenticated(mint([2; 32], 9)?);
//!
//! // The stamp alone separates the two identities and their bindings.
//! assert_ne!(first, second);
//! assert_ne!(identity_binding(&first)?, identity_binding(&second)?);
//!
//! // The attachment is read back wherever the checked context is available.
//! let facts = first
//!     .authenticated()
//!     .and_then(AuthenticatedIdentity::attachment)
//!     .and_then(IdentityAttachment::downcast_ref::<ProductFacts>);
//! assert_eq!(facts.map(|facts| facts.0), Some(7));
//!
//! // Resource admission uses the declared ceilings.
//! let resources = ResourceProjection::default().with_dynamic_identities(&limits);
//! assert_eq!(
//!     resources.max_provider_projection_bytes,
//!     limits.max_provider_projection_bytes()
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! An attachment payload must be unwind-safe through shared references, the
//! only access an attachment grants, so identities stay unwind-safe without
//! assertions. A payload that states the property is accepted:
//!
//! ```
//! use std::any::Any;
//! use std::panic::RefUnwindSafe;
//! use std::sync::Arc;
//!
//! use access_identity::IdentityAttachment;
//!
//! let payload: Box<dyn Any + Send + Sync + RefUnwindSafe> = Box::new(7_u32);
//! let attachment = IdentityAttachment::new(Arc::new(payload));
//! assert!(
//!     attachment
//!         .downcast_ref::<Box<dyn Any + Send + Sync + RefUnwindSafe>>()
//!         .is_some()
//! );
//! ```
//!
//! The same payload without the property, which could be left half-updated
//! by a caught panic, is rejected:
//!
//! ```compile_fail,E0277
//! use std::any::Any;
//! use std::sync::Arc;
//!
//! use access_identity::IdentityAttachment;
//!
//! let payload: Box<dyn Any + Send + Sync> = Box::new(7_u32);
//! let attachment = IdentityAttachment::new(Arc::new(payload));
//! ```
//!
//! Attachments and stamps stay opaque outside the product that supplied them:
//!
//! ```compile_fail
//! use access_identity::IdentityAttachment;
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<IdentityAttachment>();
//! ```
//! ```compile_fail
//! use access_identity::IdentityAttachment;
//! fn requires_display<T: core::fmt::Display>() {}
//! requires_display::<IdentityAttachment>();
//! ```
//! ```compile_fail
//! use access_identity::IdentityAttachment;
//! fn requires_equality<T: PartialEq>() {}
//! requires_equality::<IdentityAttachment>();
//! ```
//! ```compile_fail
//! use access_identity::IdentityStamp;
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<IdentityStamp>();
//! ```
//! ```compile_fail
//! use access_identity::IdentityStamp;
//! fn requires_display<T: core::fmt::Display>() {}
//! requires_display::<IdentityStamp>();
//! ```
//! ```compile_fail
//! use access_identity::AuthenticatedIdentity;
//! fn requires_serialize<T: serde::Serialize>() {}
//! requires_serialize::<AuthenticatedIdentity>();
//! ```

mod asserted_subject;
mod bearer;
mod context;
mod identifiers;
mod resolver;

pub use asserted_subject::{
    AssertedSubjectDisposition, AssertedSubjectEvidence, AssertedSubjectGeneration,
    AssertedSubjectName,
};
pub use bearer::{IdentityPresentation, MAX_BEARER_LEN, MIN_BEARER_LEN, SensitiveBearer};
pub use context::{
    ANONYMOUS_IDENTITY_BINDING_FIXTURE, AdmittedIdentity, AuthenticatedIdentity,
    DISABLED_IDENTITY_BINDING_FIXTURE, DynamicIdentityLimits, GroupRef, IdentityAttachment,
    IdentityAttribution, IdentityBinding, IdentityBindingError, IdentityContext, IdentityExpiry,
    IdentityStamp, IdentityState, IdentitySubject, PrincipalKind, PrincipalRef,
    ProviderIdentityProjection, ProviderPrincipalProjection, ResolverGeneration,
    ResourceProjection, VerifiedBearerFingerprint, authenticated_identity_binding_fixture,
    identity_binding,
};
#[cfg(feature = "conformance-fixtures")]
pub use context::{
    authenticated_identity_context_fixture,
    authenticated_identity_context_generation_mutation_fixture,
};
pub use identifiers::{AuthorityId, GroupId, IdentityAudience, PrincipalId, TokenId};
pub use resolver::{
    IdentityFingerprintKey, IdentityResolver, IdentityTokenHash, ResolveError, StaticGroup,
    StaticPrincipal, StaticResolver, StaticResolverBuilder, StaticToken, StaticTokenHash,
    project_static_resolver_resources,
};

use std::fmt;

/// A sanitized identity-value or resolver-construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum IdentityError {
    /// A checked identifier did not match its exact grammar or bound.
    InvalidIdentifier,
    /// The reserved `anonymous` identifier was used as a principal or group.
    ReservedAnonymous,
    /// A bearer did not match the shared bounded RFC 9110 `tchar` grammar.
    InvalidBearer,
    /// An asserted subject name did not match its exact grammar or bound.
    InvalidAssertedSubject,
    /// Asserted subject evidence did not match the admitted identities.
    InvalidAssertion,
    /// A portable identity-token hash was not in its canonical format.
    InvalidTokenHash,
    /// A collection or identifier exceeded a hard bound or a declared
    /// ceiling, or a declared ceiling was outside its hard range.
    LimitExceeded,
    /// A duplicate checked record was supplied.
    DuplicateRecord,
    /// A referenced principal does not exist.
    UnknownPrincipal,
    /// Values from different identity authorities were combined.
    AuthorityMismatch,
    /// An expiry was before the epoch, already elapsed, or not representable.
    InvalidExpiry,
    /// Checked resource arithmetic overflowed.
    ResourceOverflow,
    /// The operating-system random source failed.
    RandomSourceUnavailable,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidIdentifier => "invalid identity identifier",
            Self::ReservedAnonymous => "reserved anonymous identity identifier",
            Self::InvalidBearer => "invalid bearer presentation",
            Self::InvalidAssertedSubject => "invalid asserted subject name",
            Self::InvalidAssertion => "invalid asserted subject evidence",
            Self::InvalidTokenHash => "invalid identity token hash",
            Self::LimitExceeded => "identity limit exceeded",
            Self::DuplicateRecord => "duplicate identity record",
            Self::UnknownPrincipal => "identity record references an unknown principal",
            Self::AuthorityMismatch => "identity authorities do not match",
            Self::InvalidExpiry => "invalid identity expiry",
            Self::ResourceOverflow => "identity resource projection overflow",
            Self::RandomSourceUnavailable => "identity random source unavailable",
        })
    }
}

impl std::error::Error for IdentityError {}
