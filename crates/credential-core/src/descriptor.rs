use std::fmt;

use http_access_types::{
    CredentialMutation, CredentialMutationKind, CredentialRef, CredentialTransportRequirement,
    HeaderName,
};

use crate::{CredentialError, MAX_CREDENTIAL_MATERIAL_BYTES};

/// Runtime trust profile permitted to use a credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialProfile {
    /// Process-trusted standalone runtime.
    StandaloneTrusted,
    /// Fail-closed managed host enforcer.
    HostEnforcer,
}

/// Exact presentation purpose of credential material.
#[derive(Clone, Eq, PartialEq)]
pub enum CredentialPurpose {
    /// Bearer material for `Authorization`.
    Bearer,
    /// Password material for Basic `Authorization`.
    BasicPassword,
    /// Raw material for one exact checked custom field.
    CustomHeader(HeaderName),
}

impl fmt::Debug for CredentialPurpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer => formatter.write_str("Bearer"),
            Self::BasicPassword => formatter.write_str("BasicPassword"),
            Self::CustomHeader(name) => formatter.debug_tuple("CustomHeader").field(name).finish(),
        }
    }
}

/// Checked maximum raw and resolver-staging payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialLimits {
    maximum_material_bytes: usize,
    maximum_resolver_staging_bytes: usize,
}

impl CredentialLimits {
    /// Creates checked nonzero material and bounded staging limits.
    ///
    /// # Errors
    ///
    /// Rejects zero or over-ceiling material and over-ceiling staging.
    pub const fn new(
        maximum_material_bytes: usize,
        maximum_resolver_staging_bytes: usize,
    ) -> Result<Self, CredentialError> {
        if maximum_material_bytes == 0
            || maximum_material_bytes > MAX_CREDENTIAL_MATERIAL_BYTES
            || maximum_resolver_staging_bytes > MAX_CREDENTIAL_MATERIAL_BYTES + 3
        {
            return Err(CredentialError::ResourceLimit);
        }
        Ok(Self {
            maximum_material_bytes,
            maximum_resolver_staging_bytes,
        })
    }
    /// Returns the raw material ceiling.
    #[must_use]
    pub const fn maximum_material_bytes(self) -> usize {
        self.maximum_material_bytes
    }
    /// Returns transient resolver staging payload.
    #[must_use]
    pub const fn maximum_resolver_staging_bytes(self) -> usize {
        self.maximum_resolver_staging_bytes
    }
}

/// Non-secret exact snapshot descriptor.
#[derive(Clone, Eq, PartialEq)]
pub struct CredentialDescriptor {
    reference: CredentialRef,
    purpose: CredentialPurpose,
    transport_requirement: CredentialTransportRequirement,
    profile: CredentialProfile,
    limits: CredentialLimits,
}

impl CredentialDescriptor {
    /// Creates one checked descriptor.
    ///
    /// # Errors
    ///
    /// Rejects a forbidden custom credential destination.
    pub fn new(
        reference: CredentialRef,
        purpose: CredentialPurpose,
        transport_requirement: CredentialTransportRequirement,
        profile: CredentialProfile,
        limits: CredentialLimits,
    ) -> Result<Self, CredentialError> {
        if let CredentialPurpose::CustomHeader(name) = &purpose {
            CredentialMutation::custom_header(
                name.clone(),
                reference.clone(),
                transport_requirement,
            )
            .map_err(|_| CredentialError::InvalidContract)?;
        }
        Ok(Self {
            reference,
            purpose,
            transport_requirement,
            profile,
            limits,
        })
    }
    /// Returns the exact snapshot reference.
    #[must_use]
    pub const fn reference(&self) -> &CredentialRef {
        &self.reference
    }
    /// Returns the presentation purpose.
    #[must_use]
    pub const fn purpose(&self) -> &CredentialPurpose {
        &self.purpose
    }
    /// Returns the minimum origin transport required for publication.
    #[must_use]
    pub const fn transport_requirement(&self) -> CredentialTransportRequirement {
        self.transport_requirement
    }
    /// Returns the permitted runtime profile.
    #[must_use]
    pub const fn profile(&self) -> CredentialProfile {
        self.profile
    }
    /// Returns resource limits.
    #[must_use]
    pub const fn limits(&self) -> CredentialLimits {
        self.limits
    }

    pub(crate) fn accepts(&self, mutation: &CredentialMutation) -> bool {
        if mutation.credential() != &self.reference
            || mutation.transport_requirement() != self.transport_requirement
        {
            return false;
        }
        matches!(
            (&self.purpose, mutation.kind()),
            (CredentialPurpose::Bearer, CredentialMutationKind::Bearer(_))
                | (
                    CredentialPurpose::BasicPassword,
                    CredentialMutationKind::Basic { .. }
                )
        ) || matches!(
            (&self.purpose, mutation.kind()),
            (CredentialPurpose::CustomHeader(expected), CredentialMutationKind::CustomHeader { name, .. }) if expected == name
        )
    }
}

impl fmt::Debug for CredentialDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialDescriptor")
            .field("reference", &self.reference)
            .field("purpose", &self.purpose)
            .field("transport_requirement", &self.transport_requirement)
            .field("profile", &self.profile)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
