use std::fmt;

use crate::contracts::RepresentationClass;
use crate::engine::RedactionProfile;

/// A compiled native-redaction plan keyed by representation class.
///
/// Each class maps to at most one activated profile whose declared
/// representation class is that key, so a JSON or text profile can never be
/// selected for protobuf or binary WebSocket bytes. A class without a mapping
/// receives no native pass; that absence is reported by [`Self::unmapped`]
/// and by the `Debug` rendering so a compiled security plan can show it.
#[derive(Clone)]
pub struct NativeRedactionSet {
    profiles: [Option<RedactionProfile>; RepresentationClass::ALL.len()],
}

/// A closed failure while building a [`NativeRedactionSet`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum NativeRedactionSetError {
    /// The profile was compiled for a different representation class.
    #[error("redaction profile was not compiled for representation class {class}")]
    ClassMismatch {
        /// The class the profile was mapped under.
        class: RepresentationClass,
    },
    /// The class was mapped more than once.
    #[error("representation class {class} is mapped more than once")]
    DuplicateClass {
        /// The repeated class.
        class: RepresentationClass,
    },
}

impl NativeRedactionSet {
    /// Builds a plan from `(class, profile)` mappings.
    ///
    /// # Errors
    ///
    /// Returns [`NativeRedactionSetError::ClassMismatch`] when a profile's
    /// representation class differs from its key and
    /// [`NativeRedactionSetError::DuplicateClass`] for a repeated key.
    pub fn new(
        entries: impl IntoIterator<Item = (RepresentationClass, RedactionProfile)>,
    ) -> Result<Self, NativeRedactionSetError> {
        let mut set = Self::empty();
        for (class, profile) in entries {
            if profile.representation().class() != class {
                return Err(NativeRedactionSetError::ClassMismatch { class });
            }
            let slot = &mut set.profiles[class.ordinal()];
            if slot.is_some() {
                return Err(NativeRedactionSetError::DuplicateClass { class });
            }
            *slot = Some(profile);
        }
        Ok(set)
    }

    /// Builds a plan with no native pass for any class.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            profiles: std::array::from_fn(|_| None),
        }
    }

    /// Returns the profile compiled for `class`, if one is mapped.
    #[must_use]
    pub fn profile(&self, class: RepresentationClass) -> Option<&RedactionProfile> {
        self.profiles[class.ordinal()].as_ref()
    }

    /// Returns every class with a native pass in stable plan order.
    pub fn mapped(&self) -> impl Iterator<Item = RepresentationClass> + '_ {
        RepresentationClass::ALL
            .into_iter()
            .filter(|class| self.profile(*class).is_some())
    }

    /// Returns every class without a native pass in stable plan order.
    pub fn unmapped(&self) -> impl Iterator<Item = RepresentationClass> + '_ {
        RepresentationClass::ALL
            .into_iter()
            .filter(|class| self.profile(*class).is_none())
    }

    /// Checks that every required class has a native pass.
    ///
    /// # Errors
    ///
    /// Returns the first required class without a mapping, so a policy that
    /// demands deterministic coverage for every selected payload profile can
    /// fail compilation.
    pub fn require(
        &self,
        classes: impl IntoIterator<Item = RepresentationClass>,
    ) -> Result<(), RepresentationClass> {
        classes
            .into_iter()
            .find(|class| self.profile(*class).is_none())
            .map_or(Ok(()), Err)
    }
}

impl fmt::Debug for NativeRedactionSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut plan = formatter.debug_struct("NativeRedactionSet");
        for class in RepresentationClass::ALL {
            match self.profile(class) {
                Some(profile) => plan.field(&class.to_string(), profile.reference()),
                None => plan.field(&class.to_string(), &"none"),
            };
        }
        plan.finish()
    }
}
