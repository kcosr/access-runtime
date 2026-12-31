//! Unsupported-platform boundary for path-bearing trusted storage.

use std::fs::File;
use std::path::Path;

use super::StorageError;

pub(super) fn open_identity_files(
    _certificate_path: &Path,
    _private_key_path: &Path,
) -> Result<(File, File), StorageError> {
    Err(StorageError::UnsupportedPlatform)
}

pub(super) fn open_or_create_private_root(_path: &Path) -> Result<File, StorageError> {
    Err(StorageError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_path_storage_fails_before_path_io() {
        let missing = Path::new("Z:\\this-path-must-not-be-inspected\\identity.pem");
        assert_eq!(
            crate::storage::TrustedIdentityFiles::open(missing, missing).unwrap_err(),
            StorageError::UnsupportedPlatform
        );
        assert_eq!(
            crate::storage::PrivateStorageRoot::open_or_create(missing).unwrap_err(),
            StorageError::UnsupportedPlatform
        );
    }
}
