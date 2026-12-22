//! Installer-owned namespace validation. A successful check is a directory
//! handle, not authority to use arbitrary path-based journal operations.
//! The controller gets the expected file ID through trusted provisioning,
//! never by observing and immediately trusting the directory at startup.
use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, RawHandle},
    },
    path::{Path, PathBuf},
    ptr::null_mut,
    slice,
};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, LocalFree},
    Security::{
        ACL,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorControl,
        INHERITED_ACE, IsValidAcl, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
        SE_DACL_PROTECTED,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_TRAVERSE, FILE_TYPE_DISK, GetDriveTypeW,
        GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
        GetVolumeInformationByHandleW, READ_CONTROL,
    },
};

const SYSTEM_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINS_SID: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
const INHERIT: u8 = OBJECT_INHERIT_ACE as u8 | CONTAINER_INHERIT_ACE as u8;
const DRIVE_FIXED: u32 = 3;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JournalDirId {
    pub(crate) volume_serial: u32,
    pub(crate) file_index: u64,
}

pub(crate) struct TrustedJournalDir {
    directory: File,
    // Pin each ancestor without write/delete sharing for this handle's lifetime.
    _ancestors: Vec<File>,
    identity: JournalDirId,
    volume_anchor: String,
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Restrict the installer contract to literal DOS drive paths and bounded
/// ASCII names; no aliases, generic user-supplied paths, or device syntax.
fn literal_prefixes(path: &Path) -> io::Result<Vec<PathBuf>> {
    let spelling = path
        .to_str()
        .filter(|path| path.is_ascii() && path.len() <= 240)
        .ok_or_else(|| unsupported("expected a bounded literal Legacy journal directory"))?;
    let bytes = spelling.as_bytes();
    if bytes.len() <= 3 || !bytes[0].is_ascii_alphabetic() || &bytes[1..3] != b":\\" {
        return Err(unsupported(
            "expected an absolute DOS Legacy journal directory",
        ));
    }
    let mut prefix = spelling[..3].to_owned();
    let mut paths = vec![PathBuf::from(&prefix)];
    for (index, component) in spelling[3..].split('\\').enumerate() {
        if index == 16
            || component.is_empty()
            || component.ends_with('.')
            || component.ends_with(' ')
            || !component
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" _-.".contains(&b))
        {
            return Err(unsupported(
                "unsupported Legacy journal directory path component",
            ));
        }
        let device = component
            .split('.')
            .next()
            .unwrap()
            .trim_end()
            .to_ascii_uppercase();
        if matches!(device.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (device.len() == 4
                && (device.starts_with("COM") || device.starts_with("LPT"))
                && device.as_bytes()[3].is_ascii_digit())
        {
            return Err(unsupported("device name in Legacy journal directory path"));
        }
        if index != 0 {
            prefix.push('\\');
        }
        prefix.push_str(component);
        paths.push(PathBuf::from(&prefix));
    }
    Ok(paths)
}

fn inspect_directory(file: &File, path: &Path) -> io::Result<JournalDirId> {
    let handle = file.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file handle and output storage are valid for the calls.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(unsupported(
            "Legacy journal requires disk directory handles",
        ));
    }
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    if file_index == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(denied(
            "Legacy journal namespace contains a reparse, non-directory, or unstable ID",
        ));
    }
    let mut name = [0u16; 256];
    // Query the normalized DOS name for the open handle, not for the input.
    // Reject alternate paths and redirected drive letters as well as junctions.
    let len = unsafe { GetFinalPathNameByHandleW(handle, name.as_mut_ptr(), name.len() as u32, 0) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let matches = (len as usize) < name.len()
        && String::from_utf16(&name[..len as usize]).is_ok_and(|observed| {
            observed.strip_prefix(r"\\?\").is_some_and(|value| {
                value.eq_ignore_ascii_case(path.to_str().expect("checked literal path"))
            })
        });
    if !matches {
        return Err(denied(
            "Legacy journal namespace is not the canonical DOS path",
        ));
    }
    Ok(JournalDirId {
        volume_serial: info.dwVolumeSerialNumber,
        file_index,
    })
}

fn sid_is_trusted(sid: &[u8]) -> bool {
    sid == SYSTEM_SID || sid == ADMINS_SID
}

#[derive(Clone, Copy)]
enum AclScope {
    Directory,
    Record,
    TrustedInstall { volume_root: bool },
}

fn inspect_ace(ace: &[u8], scope: AclScope) -> io::Result<bool> {
    let [kind, flags, _, _, a, b, c, d, sid @ ..] = ace else {
        return Err(denied("truncated Legacy journal ACE"));
    };
    let mask = u32::from_le_bytes([*a, *b, *c, *d]);
    let allowed_flags = match scope {
        AclScope::Directory => INHERIT,
        AclScope::Record => INHERITED_ACE as u8,
        AclScope::TrustedInstall { volume_root } => {
            check_install_ace(*kind, *flags, mask, sid, volume_root)?;
            return Ok(false);
        }
    };
    if *kind != ACCESS_ALLOWED_ACE_TYPE
        || (*flags != 0 && *flags != allowed_flags)
        || mask == 0
        || mask & !FILE_ALL_ACCESS != 0
        || !sid_is_trusted(sid)
    {
        return Err(denied(
            "Legacy journal ACL grants access to untrusted principals or uses unsupported ACEs",
        ));
    }
    Ok(mask == FILE_ALL_ACCESS
        && (matches!(scope, AclScope::Record) || *flags == INHERIT)
        && sid == SYSTEM_SID)
}

fn install_sid_is_trusted(sid: &[u8]) -> bool {
    // NT SERVICE\TrustedInstaller, in binary SID form.
    const TRUSTED_INSTALLER: &[u8] = &[
        1, 6, 0, 0, 0, 0, 0, 5, 80, 0, 0, 0, 181, 137, 251, 56, 25, 132, 194, 203, 92, 108, 35,
        109, 87, 0, 119, 110, 192, 2, 100, 135,
    ];
    sid_is_trusted(sid) || sid == TRUSTED_INSTALLER
}

fn check_install_ace(
    kind: u8,
    flags: u8,
    mask: u32,
    sid: &[u8],
    volume_root: bool,
) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::{GENERIC_ALL, GENERIC_WRITE},
        Security::INHERIT_ONLY_ACE,
        Storage::FileSystem::{
            DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
            FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
        },
    };

    // Inherit-only and access-denied entries grant no rights on this object.
    if flags & INHERIT_ONLY_ACE as u8 != 0 || kind == 1 {
        return Ok(());
    }
    let mut modifying = DELETE
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | FILE_WRITE_EA
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE;
    // Windows can allow standard users to create siblings at a volume root.
    // Write and delete rights on the existing Program Files entry are checked
    // at that entry, with delete-child rights separately checked at the root.
    if !volume_root {
        modifying |= FILE_WRITE_DATA | FILE_APPEND_DATA;
    }
    if kind != ACCESS_ALLOWED_ACE_TYPE || (mask & modifying != 0 && !install_sid_is_trusted(sid)) {
        return Err(denied(
            "Legacy application installation path allows untrusted modification",
        ));
    }
    Ok(())
}

struct SecurityDescriptor(*mut c_void);

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: descriptor allocation is owned by this value.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Validates the security of an already anchored record handle. The caller
/// checks record type, link count and reparse attributes on the same handle.
pub(crate) fn verify_record_security(file: &File) -> io::Result<()> {
    inspect_security(file, AclScope::Record)
}

pub(crate) fn verify_trusted_install_security(file: &File, volume_root: bool) -> io::Result<()> {
    inspect_security(file, AclScope::TrustedInstall { volume_root })
}

fn inspect_security(file: &File, scope: AclScope) -> io::Result<()> {
    let mut owner = null_mut();
    let mut dacl = null_mut();
    let mut descriptor = SecurityDescriptor(null_mut());
    // SAFETY: the handle and output pointers are valid and returned pointers
    // are interior to the LocalFree-owned descriptor.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor.0,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    // SAFETY: successful GetSecurityInfo returned self-contained descriptor data.
    unsafe { inspect_descriptor(descriptor.0, owner, dacl, scope) }
}

/// The pointers must come from one valid live Windows security descriptor.
unsafe fn inspect_descriptor(
    descriptor: *mut c_void,
    owner: *mut c_void,
    dacl: *mut ACL,
    scope: AclScope,
) -> io::Result<()> {
    let mut control = 0;
    let mut revision = 0;
    if descriptor.is_null()
        || owner.is_null()
        || dacl.is_null()
        || unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0
        || (matches!(scope, AclScope::Directory) && control & SE_DACL_PROTECTED == 0)
        || unsafe { IsValidAcl(dacl) } == 0
    {
        return Err(denied(
            "Legacy journal requires a valid non-null DACL (protected on directories)",
        ));
    }
    use windows_sys::Win32::Security::{GetLengthSid, IsValidSid};
    // SAFETY: the owner is in the live descriptor. Validate before reading its length.
    if unsafe { IsValidSid(owner) } == 0 {
        return Err(denied("invalid Legacy owner SID"));
    }
    let owner = unsafe { slice::from_raw_parts(owner.cast(), GetLengthSid(owner) as usize) };
    let install = matches!(scope, AclScope::TrustedInstall { .. });
    if install {
        if !install_sid_is_trusted(owner) {
            return Err(denied(
                "untrusted owner on a Legacy application installation path",
            ));
        }
    } else if !sid_is_trusted(owner) {
        return Err(denied(
            "Legacy journal owner must be SYSTEM or Builtin Administrators",
        ));
    }
    let mut has_system_access = false;
    for index in 0..unsafe { (*dacl).AceCount } {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, u32::from(index), &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: IsValidAcl validated these AceSize extents within the ACL.
        let size = unsafe { ace.cast::<u8>().add(2).cast::<u16>().read_unaligned() };
        has_system_access |= inspect_ace(
            unsafe { slice::from_raw_parts(ace.cast(), size as usize) },
            scope,
        )?;
    }
    if !install && !has_system_access {
        return Err(denied(
            "Legacy journal requires a SYSTEM full-control ACE (inheritable on directories)",
        ));
    }
    Ok(())
}

impl TrustedJournalDir {
    pub(crate) fn open(path: &Path, expected: JournalDirId) -> io::Result<Self> {
        Self::open_impl(path, Some(expected))
    }

    /// Bootstrap only from the installer's fixed OS-known directory.
    pub(crate) fn open_installation_root(path: &Path) -> io::Result<Self> {
        Self::open_impl(path, None)
    }

    fn open_impl(path: &Path, expected: Option<JournalDirId>) -> io::Result<Self> {
        let prefixes = literal_prefixes(path)?;
        let root: Vec<_> = prefixes[0]
            .to_str()
            .unwrap()
            .encode_utf16()
            .chain([0])
            .collect();
        // SAFETY: root is a NUL-terminated literal DOS drive path.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            return Err(unsupported("Legacy journal requires a fixed local drive"));
        }
        let mut handles = Vec::with_capacity(prefixes.len());
        let mut volume = None;
        let mut identity = None;
        for (index, prefix) in prefixes.iter().enumerate() {
            let last = index + 1 == prefixes.len();
            let handle = OpenOptions::new()
                .access_mode(
                    FILE_READ_ATTRIBUTES
                        | if last {
                            READ_CONTROL | FILE_TRAVERSE
                        } else {
                            0
                        },
                )
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(prefix)?;
            let actual = inspect_directory(&handle, prefix)?;
            if last && expected.is_some_and(|expected| actual != expected)
                || volume.is_some_and(|serial| serial != actual.volume_serial)
            {
                return Err(denied(
                    "Legacy journal directory identity differs from the installer binding",
                ));
            }
            volume = Some(actual.volume_serial);
            if last {
                identity = Some(actual);
            }
            handles.push(handle);
        }
        let directory = handles
            .pop()
            .expect("literal path has at least one component");
        let mut filesystem = [0u16; 16];
        // SAFETY: directory and the output filesystem buffer are live.
        if unsafe {
            GetVolumeInformationByHandleW(
                directory.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                filesystem.as_mut_ptr(),
                filesystem.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if filesystem[..5] != [78, 84, 70, 83, 0] {
            return Err(unsupported("Legacy journal requires NTFS"));
        }
        inspect_security(&directory, AclScope::Directory)?;
        Ok(Self {
            volume_anchor: volume_anchor(&directory)?,
            directory,
            identity: identity.expect("last component verified"),
            _ancestors: handles,
        })
    }

    pub(crate) fn volume_serial(&self) -> u32 {
        self.identity.volume_serial
    }

    /// Use the already verified, pinned ProgramData ancestor of the installation.
    /// No caller-provided directory or path-based reopen is allowed here.
    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn program_data_anchor(&self) -> io::Result<BorrowedHandle<'_>> {
        let path = crate::legacy_installation::program_data()?;
        let parent = self._ancestors.iter().rev().nth(1)
            .ok_or_else(|| denied("missing pinned ProgramData ancestor"))?;
        if inspect_directory(parent, &path)?.volume_serial != self.volume_serial() {
            return Err(denied("unexpected ProgramData volume"));
        }
        Ok(parent.as_handle())
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn identity(&self) -> JournalDirId {
        self.identity
    }

    pub(crate) fn volume_guid(&self) -> &str {
        &self.volume_anchor
    }

    pub(crate) fn on_same_volume(&self, file: &File) -> io::Result<bool> {
        Ok(self
            .volume_anchor
            .eq_ignore_ascii_case(&volume_anchor(file)?))
    }
}

fn volume_anchor(file: &File) -> io::Result<String> {
    use windows_sys::Win32::Storage::FileSystem::VOLUME_NAME_GUID;
    let mut name = [0u16; 1024];
    // SAFETY: valid already-held file handle and output buffer.
    let count = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            name.as_mut_ptr(),
            name.len() as u32,
            VOLUME_NAME_GUID,
        )
    };
    if count == 0 {
        return Err(io::Error::last_os_error());
    }
    if count as usize >= name.len() {
        return Err(unsupported(
            "Legacy file volume identity exceeds supported bounds",
        ));
    }
    let name = String::from_utf16(&name[..count as usize])
        .map_err(|_| unsupported("Legacy requires a canonical volume identity"))?;
    let (volume, tail) = name
        .split_once("}\\")
        .ok_or_else(|| unsupported("Legacy requires a canonical local volume GUID"))?;
    let guid = volume
        .strip_prefix(r"\\?\Volume{")
        .ok_or_else(|| unsupported("Legacy requires a fixed volume GUID"))?;
    if guid.len() != 36
        || !guid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        || tail.contains(':')
    {
        return Err(unsupported(
            "Legacy refuses ambiguous volume identity or alternate stream",
        ));
    }
    Ok(guid.to_owned())
}

impl AsHandle for TrustedJournalDir {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.directory.as_handle()
    }
}

impl AsRawHandle for TrustedJournalDir {
    fn as_raw_handle(&self) -> RawHandle {
        self.directory.as_raw_handle()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    };

    fn check_sddl(spelling: &str, scope: AclScope) -> io::Result<()> {
        let sddl: Vec<_> = spelling.encode_utf16().chain([0]).collect();
        let mut descriptor = SecurityDescriptor(null_mut());
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        // SAFETY: Windows builds the descriptor into one allocation, whose
        // interior owner/DACL pointers are extracted while it is live.
        unsafe {
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor.0,
                    null_mut(),
                ),
                0,
                "invalid fixture SDDL: {spelling}",
            );
            assert_ne!(
                GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted),
                0,
            );
            assert_ne!(
                GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted),
                0,
            );
            inspect_descriptor(descriptor.0, owner, dacl, scope)
        }
    }

    #[test]
    fn installer_directory_rejects_alias_and_ambiguous_path_spellings() {
        let prefixes = literal_prefixes(Path::new(r"C:\ProgramData\HyperShell\Legacy")).unwrap();
        assert_eq!(prefixes.len(), 4);
        assert_eq!(prefixes[0], Path::new(r"C:\"));
        for path in [
            r"C:relative\Legacy",
            r"C:\ProgramData/Legacy",
            r"\\server\share\Legacy",
            r"\\?\C:\ProgramData\Legacy",
            r"C:\ProgramData\..\Legacy",
            r"C:\ProgramData\LPT1.ext",
            r"C:\ProgramData\Legacy.",
            r"C:\ProgramData\Legacy ",
            r"C:\ProgramData\Legacy:stream",
            r"C:\ProgramData\\Legacy",
            r"C:\PROGRAM~1\Legacy",
        ] {
            assert!(literal_prefixes(Path::new(path)).is_err(), "{path}");
        }
    }

    #[test]
    fn installer_descriptor_excludes_untrusted_access_and_inheritance() {
        assert!(
            check_sddl(
                "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
                AclScope::Directory
            )
            .is_ok()
        );
        assert!(check_sddl("O:BAD:P(A;OICI;FA;;;SY)(A;;FA;;;BA)", AclScope::Directory).is_ok());
        for description in [
            "O:WDD:P(A;OICI;FA;;;SY)",                   // owner replacement
            "O:SYD:(A;OICI;FA;;;SY)",                    // inherits from parent
            "O:SYD:P(A;;FA;;;SY)",                       // no means for children to inherit
            "O:SYD:P(A;OICI;FA;;;SY)(A;;FR;;;WD)",       // even public read is outside the contract
            "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FW;;;AU)",   // untrusted inheritance
            "O:SYD:P(A;OICI;FA;;;SY)(A;OICIIO;FA;;;BA)", // avoid alternate ACE semantics
            "O:SYD:P",                                   // missing usable ACL
            "O:SY",                                      // missing DACL
        ] {
            assert!(
                check_sddl(description, AclScope::Directory).is_err(),
                "{description}"
            );
        }
    }

    #[test]
    fn trusted_install_acl_allows_read_and_only_volume_root_sibling_creation() {
        let install = AclScope::TrustedInstall { volume_root: false };
        let volume = AclScope::TrustedInstall { volume_root: true };
        assert!(check_sddl("O:BAD:(A;;FA;;;SY)(A;;FRFX;;;BU)", install).is_ok());
        let add_subdirectory = "O:BAD:(A;;FA;;;SY)(A;;0x4;;;BU)";
        assert!(check_sddl(add_subdirectory, volume).is_ok());
        assert!(check_sddl(add_subdirectory, install).is_err());
        for spelling in [
            "O:BAD:(A;;FA;;;SY)(A;;0x40;;;BU)", // FILE_DELETE_CHILD
            "O:BAD:(A;;FA;;;SY)(A;;WD;;;BU)",   // WRITE_DAC
            "O:WDD:(A;;FA;;;SY)",               // untrusted owner
        ] {
            assert!(check_sddl(spelling, volume).is_err(), "{spelling}");
            assert!(check_sddl(spelling, install).is_err(), "{spelling}");
        }
    }

    #[test]
    fn record_descriptor_allows_trusted_inheritance_but_not_untrusted_owner_or_acl() {
        for description in [
            "O:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)",
            "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
        ] {
            assert!(
                check_sddl(description, AclScope::Record).is_ok(),
                "{description}"
            );
        }
        for description in [
            "O:WDD:AI(A;ID;FA;;;SY)",
            "O:SYD:AI(A;ID;FA;;;SY)(A;ID;FR;;;WD)",
            "O:SYD:AI(A;ID;FA;;;SY)(A;IDIO;FA;;;BA)",
            "O:SYD:AI(A;ID;FA;;;BA)",
            "O:SYD:P(A;OICI;FA;;;SY)",
        ] {
            assert!(
                check_sddl(description, AclScope::Record).is_err(),
                "{description}"
            );
        }
    }
}
