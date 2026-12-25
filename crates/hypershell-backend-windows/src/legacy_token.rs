//! Token construction for the explicit Codex-compatible legacy write policy.
//! This neither provisions users nor launches a process. In particular, it
//! is not an offline or default-deny filesystem boundary.
use std::{
    io,
    mem::{offset_of, size_of},
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    Security::{
        CreateRestrictedToken, GetTokenInformation, TokenElevation, TokenGroups,
        TokenIntegrityLevel, TokenIsAppContainer, TokenLogonSid, TokenPrimary, TokenRestrictedSids,
        TokenType, TokenUser, DISABLE_MAX_PRIVILEGE, LUA_TOKEN, PSID, SID_AND_ATTRIBUTES,
        TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_USER, WRITE_RESTRICTED,
    },
};

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn logon_sid_text(token: BorrowedHandle<'_>) -> io::Result<String> {
    let logon = query(token, TokenLogonSid)?;
    let entries = logon.groups()?;
    let [entry] = entries.as_slice() else {
        return Err(invalid("expected exactly one Legacy logon SID"));
    };
    let sid = logon.sid(entry.Sid)?;
    if sid.len() != 20 || !sid.starts_with(&[1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0]) {
        return Err(invalid("invalid Legacy logon SID"));
    }
    let high = u32::from_le_bytes(sid[12..16].try_into().unwrap());
    let low = u32::from_le_bytes(sid[16..20].try_into().unwrap());
    Ok(format!("S-1-5-5-{high}-{low}"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LegacyWritePolicy {
    /// Windows may permit existing World-authorized writes. Explicit deny
    /// policies, filesystem preparation, and networking are caller duties.
    CodexCompatible,
}

/// Derive an owned primary token. The caller must supply the trusted,
/// provisioned standard account SID (not learn it from the supplied handle)
/// and an unshared, freshly generated cryptographically random capability.
/// The base must allow token queries and duplication; launch permissions
/// are subject to the base handle's access mask.
pub(crate) fn create_task_token(
    base: BorrowedHandle<'_>,
    expected_account_sid: &[u8],
    task_capability: [u32; 4],
    policy: LegacyWritePolicy,
) -> io::Result<OwnedHandle> {
    if !domain_account_sid(expected_account_sid) || task_capability == [0; 4] {
        return Err(invalid(
            "invalid provisioned account SID or task capability",
        ));
    }

    let LegacyWritePolicy::CodexCompatible = policy;
    if scalar(base, TokenType)? != TokenPrimary as u32
        || scalar(base, TokenElevation)? != 0
        || scalar(base, TokenIsAppContainer)? != 0
        || !query(base, TokenRestrictedSids)?.groups()?.is_empty()
    {
        return Err(invalid("expected a fresh standard primary token"));
    }

    let user = query(base, TokenUser)?;
    let user_ptr = user.read::<TOKEN_USER>(0)?.User.Sid;
    if user.sid(user_ptr)? != expected_account_sid {
        return Err(invalid("base token is not the provisioned account"));
    }

    let groups = query(base, TokenGroups)?;
    // Reject split administrative tokens too, including deny-only membership.
    let administrators = RawSid::new(5, [32, 544]);
    let base_groups = groups.groups()?;
    for group in &base_groups {
        if groups.sid(group.Sid)? == administrators.bytes() {
            return Err(invalid(
                "the provisioned account must not be an administrator",
            ));
        }
    }

    let logon = query(base, TokenLogonSid)?;
    let logon_entries = logon.groups()?;
    let [entry] = logon_entries.as_slice() else {
        return Err(invalid("expected exactly one logon SID"));
    };
    let logon_ptr = entry.Sid;
    let logon_sid = logon.sid(logon_ptr)?;
    if !logon_sid.starts_with(&[1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0])
        || !base_groups.iter().any(|group| {
            group.Attributes & 0xc000_0000 == 0xc000_0000
                && groups.sid(group.Sid).is_ok_and(|sid| sid == logon_sid)
        })
    {
        return Err(invalid("invalid logon SID"));
    }

    let integrity = query(base, TokenIntegrityLevel)?;
    let integrity_ptr = integrity.read::<TOKEN_MANDATORY_LABEL>(0)?.Label.Sid;
    let integrity_sid = integrity.sid(integrity_ptr)?;
    if integrity_sid != RawSid::new(16, [0x2000]).bytes() {
        return Err(invalid("expected the qualified Medium integrity level"));
    }

    let task = RawSid::new(9, task_capability);
    let world = RawSid::new(1, [0]);
    let entries =
        [task.as_ptr(), logon_ptr, user_ptr, world.as_ptr()].map(|sid| SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: 0,
        });
    let mut raw_output = null_mut();
    // SAFETY: the queried buffers, constructed SIDs, entries and handle
    // remain live across the call. Windows returns a new owned token.
    if unsafe {
        CreateRestrictedToken(
            base.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED,
            0,
            null(),
            0,
            null(),
            entries.len() as u32,
            entries.as_ptr(),
            &mut raw_output,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if raw_output.is_null() {
        return Err(invalid("CreateRestrictedToken produced no token"));
    }
    // SAFETY: success transferred a non-null token handle to this function.
    let output = unsafe { OwnedHandle::from_raw_handle(raw_output) };
    let restricted = query(output.as_handle(), TokenRestrictedSids)?;
    let output_groups = restricted.groups()?;
    let expected = [task.bytes(), logon_sid, expected_account_sid, world.bytes()];
    if output_groups.len() != expected.len() {
        return Err(invalid("write-restricted SID count changed"));
    }
    for sid in expected {
        if !output_groups
            .iter()
            .any(|entry| restricted.sid(entry.Sid).is_ok_and(|actual| actual == sid))
        {
            return Err(invalid("write-restricted SID list changed"));
        }
    }
    let output_user = query(output.as_handle(), TokenUser)?;
    let output_integrity = query(output.as_handle(), TokenIntegrityLevel)?;
    if scalar(output.as_handle(), TokenType)? != TokenPrimary as u32
        || scalar(output.as_handle(), TokenElevation)? != 0
        || output_user.sid(output_user.read::<TOKEN_USER>(0)?.User.Sid)? != expected_account_sid
        || output_integrity.sid(output_integrity.read::<TOKEN_MANDATORY_LABEL>(0)?.Label.Sid)?
            != integrity_sid
    {
        return Err(invalid("derived token changed account, type or integrity"));
    }
    Ok(output)
}

use std::os::windows::io::AsHandle;

pub(crate) fn is_local_system(token: BorrowedHandle<'_>) -> io::Result<bool> {
    let result = query(token, TokenUser)?;
    let sid = result.sid(result.read::<TOKEN_USER>(0)?.User.Sid)?;
    Ok(sid == RawSid::new(5, [18]).bytes())
}

pub(crate) fn verify_user_sid(token: BorrowedHandle<'_>, expected: &[u8; 28]) -> io::Result<()> {
    let info = query(token, TokenUser)?;
    if info.sid(info.read::<TOKEN_USER>(0)?.User.Sid)? != expected {
        return Err(invalid("unexpected Legacy token user SID"));
    }
    Ok(())
}

/// Must receive the OS-authenticated local transport token, not request data.
pub(crate) fn verify_installed_caller(
    token: BorrowedHandle<'_>,
    expected: &[u8; 28],
) -> io::Result<()> {
    verify_user_sid(token, expected)?;
    let level = query(token, TokenIntegrityLevel)?;
    let label = level.sid(level.read::<TOKEN_MANDATORY_LABEL>(0)?.Label.Sid)?;
    let integrity = label
        .get(8..12)
        .map(|rid| u32::from_le_bytes(rid.try_into().unwrap()));
    if !label.starts_with(&[1, 1, 0, 0, 0, 0, 0, 16])
        || !integrity.is_some_and(|rid| rid >= 0x2000)
        || scalar(token, TokenIsAppContainer)? != 0
        || !query(token, TokenRestrictedSids)?.groups()?.is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not the installed unrestricted Legacy caller",
        ));
    }
    Ok(())
}

fn domain_account_sid(sid: &[u8]) -> bool {
    sid.len() == 28 && sid.starts_with(&[1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0])
}

#[repr(C)]
struct RawSid<const N: usize> {
    revision: u8,
    count: u8,
    authority: [u8; 6],
    subauthorities: [u32; N],
}

impl<const N: usize> RawSid<N> {
    fn new(authority: u8, subauthorities: [u32; N]) -> Self {
        assert!(N <= 15);
        Self {
            revision: 1,
            count: N as u8,
            authority: [0, 0, 0, 0, 0, authority],
            subauthorities,
        }
    }

    fn as_ptr(&self) -> PSID {
        std::ptr::from_ref(self).cast_mut().cast()
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the header is 8 initialized bytes, followed by initialized
        // u32s on little-endian Windows; no padding is included.
        unsafe { std::slice::from_raw_parts(std::ptr::from_ref(self).cast(), 8 + 4 * N) }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn scalar(token: BorrowedHandle<'_>, class: TOKEN_INFORMATION_CLASS) -> io::Result<u32> {
    // TokenType, TokenElevation and TokenIsAppContainer are DWORD outputs.
    // TokenElevation on supported Windows can return ERROR_BAD_LENGTH for a
    // zero-length probe; query it without a preliminary allocation request.
    let mut value = 0u32;
    let mut used = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            (&mut value as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut used,
        )
    } == 0
    {
        return Err(io::Error::other(format!(
            "GetTokenInformation scalar {class}: {}",
            io::Error::last_os_error()
        )));
    }
    if used != size_of::<u32>() as u32 {
        return Err(invalid("unexpected scalar token information length"));
    }
    Ok(value)
}

struct TokenInfo {
    storage: Vec<usize>,
    used: usize,
}
impl TokenInfo {
    fn bytes(&self) -> &[u8] {
        // SAFETY: backing storage was zero-initialized, and used <= capacity.
        unsafe { std::slice::from_raw_parts(self.storage.as_ptr().cast(), self.used) }
    }

    fn read<T: Copy>(&self, offset: usize) -> io::Result<T> {
        let end = offset
            .checked_add(size_of::<T>())
            .ok_or_else(|| invalid("token information size overflow"))?;
        let slice = self
            .bytes()
            .get(offset..end)
            .ok_or_else(|| invalid("short token information buffer"))?;
        // SAFETY: private callers use only Windows FFI integer/pointer PODs.
        Ok(unsafe { slice.as_ptr().cast::<T>().read_unaligned() })
    }

    fn sid(&self, sid: PSID) -> io::Result<&[u8]> {
        let bytes = self.bytes();
        let offset = (sid as usize)
            .checked_sub(bytes.as_ptr() as usize)
            .ok_or_else(|| invalid("SID outside token buffer"))?;
        let slice = bytes
            .get(offset..)
            .ok_or_else(|| invalid("SID outside token buffer"))?;
        if slice.len() < 8 || slice[0] != 1 || slice[1] > 15 {
            return Err(invalid("malformed SID in token buffer"));
        }
        slice
            .get(..8 + 4 * usize::from(slice[1]))
            .ok_or_else(|| invalid("truncated SID in token buffer"))
    }

    fn groups(&self) -> io::Result<Vec<SID_AND_ATTRIBUTES>> {
        let count = self.read::<u32>(0)? as usize;
        let start = offset_of!(TOKEN_GROUPS, Groups);
        let stride = size_of::<SID_AND_ATTRIBUTES>();
        if count > self.used.saturating_sub(start) / stride {
            return Err(invalid("invalid token groups list length"));
        }
        (0..count).map(|i| self.read(start + i * stride)).collect()
    }
}

fn query(token: BorrowedHandle<'_>, class: TOKEN_INFORMATION_CLASS) -> io::Result<TokenInfo> {
    let mut required = 0;
    // SAFETY: the first call only obtains the buffer size. The second supplies
    // an aligned initialized buffer for that many bytes.
    if unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut required) }
        == 0
    {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(io::Error::other(format!(
                "GetTokenInformation class {class}, size query ({required}): {error}"
            )));
        }
    }
    if !(4..=128 * 1024).contains(&required) {
        return Err(invalid("unexpected token information size"));
    }
    let mut storage = vec![0usize; (required as usize).div_ceil(size_of::<usize>())];
    let capacity = required;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            storage.as_mut_ptr().cast(),
            capacity,
            &mut required,
        )
    } == 0
    {
        return Err(io::Error::other(format!(
            "GetTokenInformation class {class}, read ({capacity}/{required}): {}",
            io::Error::last_os_error()
        )));
    }
    if required > capacity {
        return Err(invalid("Windows returned oversized token information"));
    }
    Ok(TokenInfo {
        storage,
        used: required as usize,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_construction_has_exact_layout() {
        assert_eq!(
            RawSid::new(1, [0]).bytes(),
            b"\x01\x01\0\0\0\0\0\x01\0\0\0\0"
        );
        assert_eq!(
            RawSid::new(9, [0x1234_5678, 3, 2, 1]).bytes(),
            b"\x01\x04\0\0\0\0\0\x09\x78\x56\x34\x12\x03\0\0\0\x02\0\0\0\x01\0\0\0"
        );
    }

    #[test]
    fn refuses_non_account_sids() {
        assert!(domain_account_sid(
            RawSid::new(5, [21, 1, 2, 3, 1000]).bytes()
        ));
        assert!(!domain_account_sid(RawSid::new(5, [32, 544]).bytes()));
        assert!(!domain_account_sid(RawSid::new(5, [18]).bytes()));
        assert!(!domain_account_sid(
            RawSid::new(9, [21, 1, 2, 3, 1000]).bytes()
        ));
    }

    #[test]
    fn token_info_rejects_out_of_range_sid_and_group_count() {
        let storage = vec![usize::MAX; 4];
        let info = TokenInfo { used: 8, storage };
        assert!(info.sid(std::ptr::null_mut()).is_err());
        assert!(info.sid(info.storage.as_ptr().cast_mut().cast()).is_err());
        assert!(info.groups().is_err());
    }
}
