//! Installer-owned worker credential, protected for the LocalSystem service
//! and bound to the fixed SAM SID. Never part of argv, environment, or IPC.
use crate::{
    legacy_identity,
    legacy_journal_dir::{TrustedJournalDir, verify_record_security},
    legacy_journal_io::{JournalOpen, open_worker_secret},
    legacy_token,
};
use std::{
    io::{self, Read, Write},
    os::windows::io::{AsHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    slice,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_TOKEN, LocalFree},
    Security::{
        Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
        LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW, TOKEN_QUERY,
    },
    System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
};

const MAX_SEALED: u64 = 8192;
const MAX_PASSWORD: usize = 128;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid protected Legacy worker credential",
    )
}

pub(crate) fn require_system() -> io::Result<()> {
    let mut raw = null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) } != 0 {
        drop(unsafe { OwnedHandle::from_raw_handle(raw) });
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy credential access while impersonating",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_TOKEN as i32) {
        return Err(error);
    }
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    if !legacy_token::is_local_system(token.as_handle())? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy credential access requires LocalSystem",
        ));
    }
    Ok(())
}

struct DpapiBuffer(CRYPT_INTEGER_BLOB);
impl DpapiBuffer {
    fn bytes(&self) -> io::Result<&[u8]> {
        if self.0.pbData.is_null() || self.0.cbData == 0 || u64::from(self.0.cbData) > MAX_SEALED {
            return Err(invalid());
        }
        // SAFETY: DPAPI returned an initialized owned array of cbData bytes.
        Ok(unsafe { slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) })
    }
}
impl Drop for DpapiBuffer {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: buffer is from DPAPI and must be released with LocalFree.
            unsafe {
                for i in 0..self.0.cbData as usize {
                    self.0.pbData.add(i).write_volatile(0);
                }
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}
struct Password([u16; MAX_PASSWORD + 1]);
impl Drop for Password {
    fn drop(&mut self) {
        for word in &mut self.0 {
            unsafe { std::ptr::write_volatile(word, 0) };
        }
    }
}
fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr().cast_mut(),
    }
}
fn entropy(sid: &[u8; 28]) -> Vec<u8> {
    [b"hypershell/local-worker/v1\0".as_slice(), sid.as_slice()].concat()
}

pub(crate) fn persist_worker(
    root: &TrustedJournalDir,
    account: &str,
    expected_sid: &str,
    password: &[u16],
) -> io::Result<()> {
    require_system()?;
    let sid = legacy_identity::verify_local_account(account, expected_sid)?;
    if password.is_empty() || password.len() > MAX_PASSWORD || password.contains(&0) {
        return Err(invalid());
    }
    // SAFETY: initialized UTF-16 storage. CryptProtectData reads it only.
    let bytes = unsafe { slice::from_raw_parts(password.as_ptr().cast(), password.len() * 2) };
    let mut sealed = DpapiBuffer(CRYPT_INTEGER_BLOB::default());
    let extra = entropy(&sid);
    if unsafe {
        CryptProtectData(
            &blob(bytes),
            null(),
            &blob(&extra),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut sealed.0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut file = open_worker_secret(root.as_handle(), JournalOpen::CreateNew)?;
    verify_record_security(&file)?;
    file.write_all(sealed.bytes()?)?;
    file.sync_all()
}

pub(crate) fn logon_worker(
    root: &TrustedJournalDir,
    account: &str,
    expected_sid: &str,
) -> io::Result<OwnedHandle> {
    require_system()?;
    let sid = legacy_identity::verify_local_account(account, expected_sid)?;
    let file = open_worker_secret(root.as_handle(), JournalOpen::Read)?;
    verify_record_security(&file)?;
    let mut ciphertext = Vec::new();
    file.take(MAX_SEALED + 1).read_to_end(&mut ciphertext)?;
    if ciphertext.is_empty() || ciphertext.len() as u64 > MAX_SEALED {
        return Err(invalid());
    }
    let extra = entropy(&sid);
    let mut decrypted = DpapiBuffer(CRYPT_INTEGER_BLOB::default());
    if unsafe {
        CryptUnprotectData(
            &blob(&ciphertext),
            null_mut(),
            &blob(&extra),
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut decrypted.0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let bytes = decrypted.bytes()?;
    if bytes.len() % 2 != 0 || bytes.len() / 2 > MAX_PASSWORD {
        return Err(invalid());
    }
    let mut password = Password([0; MAX_PASSWORD + 1]);
    for (word, bytes) in password.0.iter_mut().zip(bytes.chunks_exact(2)) {
        *word = u16::from_le_bytes([bytes[0], bytes[1]]);
        if *word == 0 {
            return Err(invalid());
        }
    }
    drop(decrypted);
    let user: Vec<u16> = account.encode_utf16().chain([0]).collect();
    let domain = [b'.' as u16, 0];
    let mut raw = null_mut();
    if unsafe {
        LogonUserW(
            user.as_ptr(),
            domain.as_ptr(),
            password.0.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &mut raw,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if raw.is_null() {
        return Err(invalid());
    }
    // SAFETY: LogonUserW returned a new primary token owned by this caller.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    legacy_token::verify_user_sid(token.as_handle(), &sid)?;
    Ok(token)
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn logon_denied(error: &io::Error) -> bool {
    error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_LOGON_TYPE_NOT_GRANTED as i32)
}
