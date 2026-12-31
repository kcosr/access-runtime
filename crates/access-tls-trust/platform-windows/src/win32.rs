//! Audited Win32 implementation behind the crate's safe facade.

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, GENERIC_ALL, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
    LocalFree, OBJ_CASE_INSENSITIVE, STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::Globalization::{LCMAP_UPPERCASE, LCMapStringEx, LOCALE_NAME_INVARIANT};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetTokenInformation,
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_BASIC_INFO, FILE_CASE_SENSITIVE_INFO, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_READ, FILE_STANDARD_INFO, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA, FileAttributeTagInfo, FileBasicInfo, FileCaseSensitiveInfo, FileIdInfo,
    FileStandardInfo, GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW,
    OPEN_EXISTING, READ_CONTROL, ReadFile, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_CS_FLAG_CASE_SENSITIVE_DIR,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::{SourceError, ValidatedPath};

const DOS_DEVICE_PREFIX: &[u16] = &[92, 92, 63, 92];
const MAX_FINAL_PATH_U16: usize = 32_767;
const READ_CHUNK_BYTES: usize = 64 * 1024;

const RISKY_FILE_RIGHTS: u32 = GENERIC_ALL
    | GENERIC_WRITE
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES;

pub(crate) struct StableFile(OwnedHandle);

impl StableFile {
    fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.0.as_raw_handle()
    }
}

impl std::fmt::Debug for StableFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("StableFile([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StableIdentity {
    volume: u64,
    file: [u8; 16],
    attributes: u32,
    creation_time: i64,
    last_write_time: i64,
    change_time: i64,
    links: u32,
    pub(crate) length: u64,
}

pub(crate) struct OpenedSource {
    pub(crate) file: StableFile,
    pub(crate) identity: StableIdentity,
    pub(crate) canonical_locator: Vec<u8>,
}

pub(crate) fn validate_authored_path(
    path: &Path,
    max_locator_bytes: usize,
    max_components: usize,
) -> Result<ValidatedPath, SourceError> {
    let original = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let normalized = normalize_local_drive(&original, max_components)?;
    let locator = utf16le(&normalized, max_locator_bytes)?;
    Ok(ValidatedPath {
        path: PathBuf::from(std::ffi::OsString::from_wide(&normalized)),
        locator: locator.into_boxed_slice(),
        max_locator_bytes,
        max_components,
    })
}

fn normalize_local_drive(original: &[u16], max_components: usize) -> Result<Vec<u16>, SourceError> {
    if original.len() < 4
        || !is_ascii_drive(original[0])
        || original[1] != u16::from(b':')
        || !is_separator(original[2])
        || original[3..].iter().all(|unit| is_separator(*unit))
    {
        return Err(SourceError::InvalidPath);
    }
    let mut normalized = Vec::with_capacity(original.len());
    normalized.push(ascii_drive_uppercase(original[0]));
    normalized.push(u16::from(b':'));
    normalized.push(u16::from(b'\\'));
    let mut component_count = 0_usize;
    let mut start = 3_usize;
    for index in 3..=original.len() {
        let separator = index == original.len() || is_separator(original[index]);
        if !separator {
            if original[index] == 0
                || original[index] < 32
                || matches!(
                    original[index],
                    value if value == u16::from(b':')
                        || value == u16::from(b'<')
                        || value == u16::from(b'>')
                        || value == u16::from(b'"')
                        || value == u16::from(b'|')
                        || value == u16::from(b'?')
                        || value == u16::from(b'*')
                )
            {
                return Err(SourceError::InvalidPath);
            }
            continue;
        }
        if index == start {
            return Err(SourceError::InvalidPath);
        }
        let component = &original[start..index];
        if component == [u16::from(b'.')] || component == [u16::from(b'.'), u16::from(b'.')] {
            return Err(SourceError::InvalidPath);
        }
        if component.last() == Some(&u16::from(b'.'))
            || component.last() == Some(&u16::from(b' '))
            || is_reserved_dos_name(component)
        {
            return Err(SourceError::InvalidPath);
        }
        component_count = component_count
            .checked_add(1)
            .ok_or(SourceError::ResourceLimit)?;
        if component_count > max_components {
            return Err(SourceError::ResourceLimit);
        }
        normalized.extend_from_slice(component);
        if index != original.len() {
            normalized.push(u16::from(b'\\'));
        }
        start = index.saturating_add(1);
    }
    Ok(normalized)
}

fn is_separator(unit: u16) -> bool {
    unit == u16::from(b'\\') || unit == u16::from(b'/')
}

fn ascii_drive_uppercase(unit: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
        unit - u16::from(b'a' - b'A')
    } else {
        unit
    }
}

fn is_ascii_drive(unit: u16) -> bool {
    (u16::from(b'a')..=u16::from(b'z')).contains(&unit)
        || (u16::from(b'A')..=u16::from(b'Z')).contains(&unit)
}

fn is_reserved_dos_name(component: &[u16]) -> bool {
    let stem = component
        .split(|unit| *unit == u16::from(b'.'))
        .next()
        .unwrap_or(component);
    let stem = stem
        .iter()
        .copied()
        .map(ascii_drive_uppercase)
        .collect::<Vec<_>>();
    matches!(
        stem.as_slice(),
        [67, 79, 78] | [80, 82, 78] | [65, 85, 88] | [78, 85, 76]
    ) || matches!(
        stem.as_slice(),
        [67, 79, 77, 49..=57] | [76, 80, 84, 49..=57]
    )
}

fn utf16le(value: &[u16], max_bytes: usize) -> Result<Vec<u8>, SourceError> {
    let length = value
        .len()
        .checked_mul(2)
        .ok_or(SourceError::ResourceLimit)?;
    if length > max_bytes {
        return Err(SourceError::ResourceLimit);
    }
    let mut bytes = Vec::with_capacity(length);
    for unit in value {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(bytes)
}

pub(crate) fn open_validated_path(
    validated: &ValidatedPath,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<OpenedSource, SourceError> {
    let wide = validated.path.as_os_str().encode_wide().collect::<Vec<_>>();
    if cancelled() {
        return Err(SourceError::Cancelled);
    }
    let mut current = open_path(&wide[..3])?;
    inspect_component(&current, true)?;
    validate_case_insensitive(&current)?;
    validate_custody(&current, true)?;

    let boundaries = wide
        .iter()
        .enumerate()
        .skip(3)
        .filter_map(|(index, unit)| (*unit == u16::from(b'\\')).then_some(index))
        .chain(std::iter::once(wide.len()));
    let mut start = 3_usize;
    for boundary in boundaries {
        if cancelled() {
            return Err(SourceError::Cancelled);
        }
        let is_leaf = boundary == wide.len();
        let directory = !is_leaf;
        let child = open_relative(&current, &wide[start..boundary], directory)?;
        inspect_component(&child, directory)?;
        if directory {
            validate_case_insensitive(&child)?;
        }
        validate_custody(&child, directory)?;
        current = child;
        start = boundary.saturating_add(1);
    }
    let file = current;
    let identity = inspect_leaf(&file, usize::MAX)?;
    let canonical_locator =
        canonical_locator(&file, validated.max_locator_bytes, validated.max_components)?;
    Ok(OpenedSource {
        file,
        identity,
        canonical_locator,
    })
}

fn open_relative(
    parent: &StableFile,
    component: &[u16],
    directory: bool,
) -> Result<StableFile, SourceError> {
    let byte_length = component
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|length| u16::try_from(length).ok())
        .ok_or(SourceError::ResourceLimit)?;
    let name = UNICODE_STRING {
        Length: byte_length,
        MaximumLength: byte_length,
        Buffer: component.as_ptr().cast_mut(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>())
            .map_err(|_| SourceError::ResourceLimit)?,
        RootDirectory: parent.raw(),
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut raw = INVALID_HANDLE_VALUE;
    let mut status = IO_STATUS_BLOCK::default();
    let create_options = FILE_OPEN_REPARSE_POINT
        | FILE_SYNCHRONOUS_IO_NONALERT
        | if directory {
            FILE_DIRECTORY_FILE
        } else {
            FILE_NON_DIRECTORY_FILE
        };
    // SAFETY: The component and object-attribute storage remain live for the
    // call. `RootDirectory` is a live retained parent handle. On success the
    // returned handle is transferred exactly once to `OwnedHandle`.
    let result = unsafe {
        NtCreateFile(
            &raw mut raw,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            &raw const attributes,
            &raw mut status,
            null(),
            0,
            FILE_SHARE_READ,
            FILE_OPEN,
            create_options,
            null(),
            0,
        )
    };
    if result != STATUS_SUCCESS || raw == INVALID_HANDLE_VALUE {
        return Err(SourceError::Untrusted);
    }
    // SAFETY: `NtCreateFile` returned a new valid owned handle and this is the
    // sole ownership transfer.
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
    Ok(StableFile(owned))
}

fn open_path(path: &[u16]) -> Result<StableFile, SourceError> {
    let mut nul_terminated = Vec::with_capacity(path.len() + 1);
    nul_terminated.extend_from_slice(path);
    nul_terminated.push(0);
    // SAFETY: The pointer is NUL-terminated and valid for the duration of the
    // call. A successful owned handle is transferred exactly once to
    // `OwnedHandle`, which closes it on every subsequent path.
    let raw = unsafe {
        CreateFileW(
            nul_terminated.as_ptr(),
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(SourceError::Untrusted);
    }
    // SAFETY: `CreateFileW` returned a new valid owned handle and this is the
    // sole ownership transfer.
    let owned = unsafe { OwnedHandle::from_raw_handle(raw) };
    Ok(StableFile(owned))
}

fn inspect_component(file: &StableFile, directory: bool) -> Result<(), SourceError> {
    let tag: FILE_ATTRIBUTE_TAG_INFO = query(file, FileAttributeTagInfo)?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(SourceError::Untrusted);
    }
    let standard: FILE_STANDARD_INFO = query(file, FileStandardInfo)?;
    if standard.Directory != directory {
        return Err(SourceError::Untrusted);
    }
    // SAFETY: `file.raw()` is a live owned handle.
    if unsafe { GetFileType(file.raw()) } != FILE_TYPE_DISK {
        return Err(SourceError::Untrusted);
    }
    Ok(())
}

fn validate_case_insensitive(file: &StableFile) -> Result<(), SourceError> {
    let information: FILE_CASE_SENSITIVE_INFO = query(file, FileCaseSensitiveInfo)?;
    if information.Flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0 {
        return Err(SourceError::Untrusted);
    }
    Ok(())
}

pub(crate) fn inspect_leaf(
    file: &StableFile,
    max_file_bytes: usize,
) -> Result<StableIdentity, SourceError> {
    inspect_component(file, false)?;
    validate_custody(file, false)?;
    let id: FILE_ID_INFO = query(file, FileIdInfo)?;
    let basic: FILE_BASIC_INFO = query(file, FileBasicInfo)?;
    let standard: FILE_STANDARD_INFO = query(file, FileStandardInfo)?;
    if standard.NumberOfLinks != 1 || standard.DeletePending {
        return Err(SourceError::Untrusted);
    }
    let length = u64::try_from(standard.EndOfFile).map_err(|_| SourceError::Untrusted)?;
    if length == 0 {
        return Err(SourceError::Empty);
    }
    if length > u64::try_from(max_file_bytes).map_err(|_| SourceError::ResourceLimit)? {
        return Err(SourceError::ResourceLimit);
    }
    Ok(StableIdentity {
        volume: id.VolumeSerialNumber,
        file: id.FileId.Identifier,
        attributes: basic.FileAttributes,
        creation_time: basic.CreationTime,
        last_write_time: basic.LastWriteTime,
        change_time: basic.ChangeTime,
        links: standard.NumberOfLinks,
        length,
    })
}

fn query<T: Default>(file: &StableFile, class: i32) -> Result<T, SourceError> {
    let mut information = T::default();
    let size = u32::try_from(size_of::<T>()).map_err(|_| SourceError::ResourceLimit)?;
    // SAFETY: `information` is valid writable storage of exactly `size` bytes,
    // and `file.raw()` is a live handle.
    let success = unsafe {
        GetFileInformationByHandleEx(
            file.raw(),
            class,
            (&raw mut information).cast::<c_void>(),
            size,
        )
    };
    if success == 0 {
        return Err(SourceError::Untrusted);
    }
    Ok(information)
}

pub(crate) fn read_bounded(
    file: &StableFile,
    expected_length: u64,
    max_file_bytes: usize,
    buffer: &mut Vec<u8>,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<(), SourceError> {
    let expected = usize::try_from(expected_length).map_err(|_| SourceError::ResourceLimit)?;
    if expected > max_file_bytes {
        return Err(SourceError::ResourceLimit);
    }
    buffer.resize(expected, 0);
    let mut offset = 0_usize;
    loop {
        if cancelled() {
            buffer.clear();
            return Err(SourceError::Cancelled);
        }
        let remaining = buffer.len().saturating_sub(offset);
        if remaining == 0 {
            break;
        }
        let chunk = remaining.min(READ_CHUNK_BYTES);
        let mut read = 0_u32;
        // SAFETY: The destination slice is initialized writable storage of
        // `chunk` bytes, the count fits `u32`, and the handle remains alive.
        let success = unsafe {
            ReadFile(
                file.raw(),
                buffer[offset..].as_mut_ptr(),
                u32::try_from(chunk).map_err(|_| SourceError::ResourceLimit)?,
                &raw mut read,
                null_mut(),
            )
        };
        if success == 0 {
            buffer.clear();
            return Err(SourceError::Untrusted);
        }
        if read == 0 {
            break;
        }
        offset = offset
            .checked_add(usize::try_from(read).map_err(|_| SourceError::ResourceLimit)?)
            .ok_or(SourceError::ResourceLimit)?;
    }
    buffer.truncate(offset);
    if u64::try_from(offset).map_err(|_| SourceError::ResourceLimit)? != expected_length {
        buffer.clear();
        return Err(SourceError::Untrusted);
    }
    Ok(())
}

fn canonical_locator(
    file: &StableFile,
    max_locator_bytes: usize,
    max_components: usize,
) -> Result<Vec<u8>, SourceError> {
    // SAFETY: Null output with zero size is the documented size query.
    let required = unsafe { GetFinalPathNameByHandleW(file.raw(), null_mut(), 0, 0) };
    let required = usize::try_from(required).map_err(|_| SourceError::ResourceLimit)?;
    if required == 0 || required > MAX_FINAL_PATH_U16 {
        return Err(SourceError::Untrusted);
    }
    let mut path = vec![0_u16; required + 1];
    // SAFETY: `path` is writable for its full reported capacity.
    let written = unsafe {
        GetFinalPathNameByHandleW(
            file.raw(),
            path.as_mut_ptr(),
            u32::try_from(path.len()).map_err(|_| SourceError::ResourceLimit)?,
            0,
        )
    };
    let written = usize::try_from(written).map_err(|_| SourceError::ResourceLimit)?;
    if written == 0 || written >= path.len() {
        return Err(SourceError::Untrusted);
    }
    path.truncate(written);
    let path = path
        .strip_prefix(DOS_DEVICE_PREFIX)
        .ok_or(SourceError::Untrusted)?;
    let normalized = normalize_local_drive(path, max_components)?;
    let folded = invariant_uppercase(&normalized)?;
    utf16le(&folded, max_locator_bytes)
}

fn invariant_uppercase(value: &[u16]) -> Result<Vec<u16>, SourceError> {
    let input_length = i32::try_from(value.len()).map_err(|_| SourceError::ResourceLimit)?;
    // SAFETY: The input pointer and explicit length describe a valid slice;
    // null output with zero length requests the required destination length.
    let required = unsafe {
        LCMapStringEx(
            LOCALE_NAME_INVARIANT,
            LCMAP_UPPERCASE,
            value.as_ptr(),
            input_length,
            null_mut(),
            0,
            null(),
            null(),
            0,
        )
    };
    if required <= 0 {
        return Err(SourceError::Untrusted);
    }
    let mut output =
        vec![0_u16; usize::try_from(required).map_err(|_| SourceError::ResourceLimit)?];
    // SAFETY: `output` is writable for `required` UTF-16 code units and all
    // other pointers remain valid for the call.
    let written = unsafe {
        LCMapStringEx(
            LOCALE_NAME_INVARIANT,
            LCMAP_UPPERCASE,
            value.as_ptr(),
            input_length,
            output.as_mut_ptr(),
            required,
            null(),
            null(),
            0,
        )
    };
    if written != required {
        return Err(SourceError::Untrusted);
    }
    Ok(output)
}

fn validate_custody(file: &StableFile, directory: bool) -> Result<(), SourceError> {
    let service_sid = effective_service_sid()?;
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: All output pointers are valid, the handle remains alive, and the
    // returned descriptor is released by `LocalDescriptor`.
    let status = unsafe {
        GetSecurityInfo(
            file.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut descriptor,
        )
    };
    if status != 0 || descriptor.is_null() {
        return Err(SourceError::Untrusted);
    }
    let _descriptor = LocalDescriptor(descriptor);
    let service_sid = service_sid.as_ptr().cast_mut().cast::<c_void>();
    if owner.is_null() || dacl.is_null() || !trusted_sid(owner, service_sid) {
        return Err(SourceError::Untrusted);
    }
    let ace_count = unsafe { (*dacl).AceCount };
    for index in 0..u32::from(ace_count) {
        let mut ace = null_mut();
        // SAFETY: `dacl` belongs to the live security descriptor and `index`
        // is bounded by its reported ACE count.
        if unsafe { GetAce(dacl, index, &raw mut ace) } == 0 || ace.is_null() {
            return Err(SourceError::Untrusted);
        }
        // SAFETY: `GetAce` returned a pointer to at least an ACE header.
        let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        match u32::from(header.AceType) {
            ACCESS_DENIED_ACE_TYPE => {}
            ACCESS_ALLOWED_ACE_TYPE => {
                if usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() {
                    return Err(SourceError::Untrusted);
                }
                // SAFETY: The ACE type and size establish this layout.
                let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
                let risky = RISKY_FILE_RIGHTS | if directory { FILE_DELETE_CHILD } else { 0 };
                if allowed.Mask & risky != 0 {
                    let sid = (&raw const allowed.SidStart).cast_mut().cast::<c_void>();
                    if !trusted_sid(sid, service_sid) {
                        return Err(SourceError::Untrusted);
                    }
                }
            }
            _ => return Err(SourceError::Untrusted),
        }
    }
    Ok(())
}

fn trusted_sid(candidate: PSID, service: PSID) -> bool {
    // SAFETY: All SID pointers originate from validated token or security
    // descriptor buffers whose lifetimes cover these calls.
    unsafe {
        EqualSid(candidate, service) != 0
            || IsWellKnownSid(candidate, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(candidate, WinLocalSystemSid) != 0
    }
}

fn effective_service_sid() -> Result<Vec<u8>, SourceError> {
    let mut token = null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle and `token` is a
    // valid output location.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(SourceError::Untrusted);
    }
    // SAFETY: A successful call returned a new owned token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut required = 0_u32;
    // SAFETY: Null output with zero length is the documented size query.
    let first = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            null_mut(),
            0,
            &raw mut required,
        )
    };
    // SAFETY: No memory is dereferenced; this reads the thread-local error
    // immediately after the failed size query.
    if first != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || required == 0 {
        return Err(SourceError::Untrusted);
    }
    let required_bytes = usize::try_from(required).map_err(|_| SourceError::ResourceLimit)?;
    let words = required_bytes
        .checked_add(size_of::<usize>() - 1)
        .ok_or(SourceError::ResourceLimit)?
        / size_of::<usize>();
    let mut token_user = vec![0_usize; words];
    // SAFETY: `token_user` is writable for the reported required byte count.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            token_user.as_mut_ptr().cast(),
            u32::try_from(required_bytes).map_err(|_| SourceError::ResourceLimit)?,
            &raw mut required,
        )
    } == 0
    {
        return Err(SourceError::Untrusted);
    }
    // SAFETY: Successful `TokenUser` query initializes a `TOKEN_USER` header
    // at the start of the aligned allocation. The SID is copied before the
    // token-information buffer is dropped.
    let user = unsafe { &*token_user.as_ptr().cast::<TOKEN_USER>() };
    copy_sid(user.User.Sid)
}

fn copy_sid(sid: PSID) -> Result<Vec<u8>, SourceError> {
    if sid.is_null() {
        return Err(SourceError::Untrusted);
    }
    // A SID's first byte is the revision and second byte is subauthority count.
    // The validated token API guarantees the pointer is readable.
    let count = unsafe { *sid.cast::<u8>().add(1) };
    let length = 8_usize
        .checked_add(
            usize::from(count)
                .checked_mul(4)
                .ok_or(SourceError::ResourceLimit)?,
        )
        .ok_or(SourceError::ResourceLimit)?;
    let mut copy = vec![0_u8; length];
    // SAFETY: A token SID is at least the computed standard SID length, and
    // `copy` is valid writable storage of that exact length.
    unsafe {
        std::ptr::copy_nonoverlapping(sid.cast::<u8>(), copy.as_mut_ptr(), length);
    }
    Ok(copy)
}

struct LocalDescriptor(*mut c_void);

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        // SAFETY: `GetSecurityInfo` allocated this non-null descriptor with
        // `LocalAlloc`; ownership is released exactly once here.
        let _ = unsafe { LocalFree(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::{SourceError, normalize_local_drive, utf16le};

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().collect()
    }

    #[test]
    fn normalizes_drive_and_separators_only() {
        assert_eq!(
            normalize_local_drive(&wide("c:/Private/ca.pem"), 2),
            Ok(wide("C:\\Private\\ca.pem"))
        );
    }

    #[test]
    fn rejects_unsupported_or_noncanonical_paths() {
        for invalid in [
            r"\\server\share\ca.pem",
            r"\\?\C:\Private\ca.pem",
            r"C:\",
            r"C:\Private\\ca.pem",
            r"C:\Private\.\ca.pem",
            r"C:\Private\..\ca.pem",
            r"C:\Private\ca.pem:stream",
            r"C:\Private.\ca.pem",
            r"C:\Private\ca.pem ",
            r"C:\Private\NUL.pem",
            r"\Private\ca.pem",
            r"C:Private\ca.pem",
        ] {
            assert_eq!(
                normalize_local_drive(&wide(invalid), 32),
                Err(SourceError::InvalidPath),
                "{invalid}"
            );
        }
    }

    #[test]
    fn enforces_component_and_locator_bounds() {
        assert_eq!(
            normalize_local_drive(&wide(r"C:\one\two"), 1),
            Err(SourceError::ResourceLimit)
        );
        assert_eq!(
            utf16le(&wide(r"C:\one"), 2),
            Err(SourceError::ResourceLimit)
        );
    }
}
