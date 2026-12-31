use http_access_types::CredentialRef;

use crate::{BoxCredentialFuture, CredentialDescriptor, CredentialError};

/// Readiness of an optional credential lifecycle adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialReadiness {
    /// The adapter can serve lifecycle operations.
    Ready,
    /// The adapter is unavailable and callers must fail closed.
    Unavailable,
}

/// Neutral non-secret lifecycle state for one exact reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CredentialLifecycleState {
    /// The exact descriptor is active.
    Active(CredentialDescriptor),
    /// The exact reference was revoked.
    Revoked(CredentialRef),
}

/// Optional neutral lifecycle contract implemented by product storage adapters.
pub trait CredentialLifecycleStore: Send + Sync {
    /// Reports fail-closed adapter readiness.
    fn readiness(&self) -> CredentialReadiness;

    /// Reads one exact reference without listing or searching.
    fn inspect<'a>(
        &'a self,
        reference: &'a CredentialRef,
    ) -> BoxCredentialFuture<'a, Result<Option<CredentialLifecycleState>, CredentialError>>;

    /// Provisions one previously absent exact descriptor.
    fn provision(
        &self,
        descriptor: CredentialDescriptor,
    ) -> BoxCredentialFuture<'_, Result<(), CredentialError>>;

    /// Compares the current version and rotates to one exact next descriptor.
    fn rotate<'a>(
        &'a self,
        current: &'a CredentialRef,
        next: CredentialDescriptor,
    ) -> BoxCredentialFuture<'a, Result<(), CredentialError>>;

    /// Compares and revokes one exact active reference.
    fn revoke<'a>(
        &'a self,
        current: &'a CredentialRef,
    ) -> BoxCredentialFuture<'a, Result<(), CredentialError>>;
}
