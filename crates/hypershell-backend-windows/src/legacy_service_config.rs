//! Stage the registered caller's model settings into the job's private home.
//! The broker copies only the caller-owned settings file. Secrets stay out of logs.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Networking::WinSock::{
        GetAddrInfoW, WSAStartup, ADDRINFOW, AF_INET, SOCKADDR_IN, SOCK_STREAM, WSADATA,
    },
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        GetLengthSid, IsValidSid, OWNER_SECURITY_INFORMATION, PSID,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ,
    },
    System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ},
};

const MAX_SETTINGS: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ModelEndpoint {
    pub address: u32,
    pub port: u16,
}

pub(crate) fn stage(scratch: &Path, caller: &[u8; 28]) -> io::Result<Vec<ModelEndpoint>> {
    let Some(source) = caller_settings(caller)? else {
        return Ok(Vec::new());
    };
    let bytes = read_owned_settings(&source, caller)?;
    let endpoints = endpoints(&bytes)?;
    let directory = scratch.join(".cac");
    fs::create_dir(&directory)?;
    fs::write(directory.join("settings.json"), &bytes)?;
    Ok(endpoints)
}

fn caller_settings(caller: &[u8; 28]) -> io::Result<Option<PathBuf>> {
    let profile = profile_directory(caller)?;
    let settings = profile.join(".cac").join("settings.json");
    match fs::symlink_metadata(&settings) {
        Ok(_) => Ok(Some(settings)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn profile_directory(caller: &[u8; 28]) -> io::Result<PathBuf> {
    let sid = sid_text(caller)?;
    let key = wide(&format!(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"
    ));
    let value = wide("ProfileImagePath");
    let mut bytes = 0u32;
    // SAFETY: the query writes only the required byte count.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            null_mut(),
            null_mut(),
            &mut bytes,
        )
    };
    if status != 0 || bytes < 4 || bytes > 1024 || bytes % 2 != 0 {
        return Err(io::Error::other("missing Legacy caller profile"));
    }
    let mut buffer = vec![0u16; (bytes / 2) as usize];
    // SAFETY: buffer holds `bytes` writable bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 {
        return Err(io::Error::other("unreadable Legacy caller profile"));
    }
    let text = String::from_utf16(&buffer)
        .map_err(|_| io::Error::other("invalid Legacy caller profile"))?
        .trim_end_matches('\0')
        .to_owned();
    let path = PathBuf::from(text);
    let metadata = fs::symlink_metadata(&path)?;
    if !path.is_absolute()
        || !metadata.is_dir()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(io::Error::other("untrusted Legacy caller profile"));
    }
    Ok(path)
}

fn read_owned_settings(path: &Path, caller: &[u8; 28]) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() == 0
        || metadata.len() > MAX_SETTINGS
        || owner(&file)? != *caller
    {
        return Err(io::Error::other("untrusted Legacy caller settings"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SETTINGS + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(io::Error::other("Legacy caller settings changed"));
    }
    Ok(bytes)
}

fn owner(file: &File) -> io::Result<[u8; 28]> {
    let mut descriptor = null_mut();
    let mut sid: PSID = null_mut();
    // SAFETY: success returns a LocalFree descriptor and an interior owner SID.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    let _descriptor = Descriptor(descriptor);
    if status != 0 || sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(io::Error::other("missing Legacy settings owner"));
    }
    let length = unsafe { GetLengthSid(sid) };
    if length != 28 {
        return Err(io::Error::other("unexpected Legacy settings owner"));
    }
    let mut owner = [0u8; 28];
    // SAFETY: the SID length was checked against the fixed caller SID size.
    unsafe { std::ptr::copy_nonoverlapping(sid.cast::<u8>(), owner.as_mut_ptr(), 28) };
    Ok(owner)
}

struct Descriptor(*mut core::ffi::c_void);
impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

fn endpoints(bytes: &[u8]) -> io::Result<Vec<ModelEndpoint>> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| io::Error::other("invalid Legacy caller settings"))?;
    let mut found = Vec::new();
    if let Some(providers) = value
        .pointer("/enterprise/providers")
        .and_then(|item| item.as_object())
    {
        for provider in providers.values() {
            if let Some(url) = provider.get("apiBaseUrl").and_then(|item| item.as_str()) {
                found.extend(resolve(url)?);
            }
        }
    }
    found.sort_by_key(|endpoint| (endpoint.address, endpoint.port));
    found.dedup();
    if found.len() > 8 {
        return Err(io::Error::other("too many Legacy model endpoints"));
    }
    Ok(found)
}

fn resolve(url: &str) -> io::Result<Vec<ModelEndpoint>> {
    let (host, port) = https_target(url)?;
    winsock()?;
    let name = wide(&host);
    let service = wide(&port.to_string());
    let hints = ADDRINFOW {
        ai_family: AF_INET as i32,
        ai_socktype: SOCK_STREAM,
        ..Default::default()
    };
    let mut result = null_mut();
    // SAFETY: names are NUL-terminated and the result is freed below.
    let status = unsafe { GetAddrInfoW(name.as_ptr(), service.as_ptr(), &hints, &mut result) };
    let _list = AddrInfo(result);
    if status != 0 || result.is_null() {
        return Err(io::Error::other("unresolved Legacy model endpoint"));
    }
    let mut endpoints = Vec::new();
    let mut current = result;
    while !current.is_null() {
        // SAFETY: GetAddrInfoW returned this node and its sockaddr.
        let info = unsafe { &*current };
        if info.ai_family == AF_INET as i32
            && info.ai_addrlen >= size_of::<SOCKADDR_IN>()
            && !info.ai_addr.is_null()
        {
            let addr = unsafe { &*info.ai_addr.cast::<SOCKADDR_IN>() };
            let raw = unsafe { addr.sin_addr.S_un.S_addr };
            let address = u32::from_be_bytes(raw.to_le_bytes());
            if address != 0 {
                endpoints.push(ModelEndpoint { address, port });
            }
        }
        current = info.ai_next;
    }
    if endpoints.is_empty() {
        return Err(io::Error::other(
            "Legacy model endpoint has no IPv4 address",
        ));
    }
    Ok(endpoints)
}

fn https_target(url: &str) -> io::Result<(String, u16)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| io::Error::other("Legacy model endpoint must use HTTPS"))?;
    if rest.is_empty() || rest.contains('@') || rest.contains('\\') {
        return Err(io::Error::other("invalid Legacy model endpoint"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| io::Error::other("invalid Legacy model port"))?;
            (host, port)
        }
        _ => (authority, 443),
    };
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(io::Error::other("invalid Legacy model host"));
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn winsock() -> io::Result<()> {
    static STATUS: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    let status = STATUS.get_or_init(|| {
        let mut data = WSADATA::default();
        // SAFETY: process-wide Winsock initialization for GetAddrInfoW.
        unsafe { WSAStartup(0x0202, &mut data) }
    });
    if *status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(
            "Winsock unavailable for Legacy model lookup",
        ))
    }
}

struct AddrInfo(*mut ADDRINFOW);
impl Drop for AddrInfo {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Networking::WinSock::FreeAddrInfoW(self.0) };
        }
    }
}

fn sid_text(sid: &[u8; 28]) -> io::Result<String> {
    if sid[0] != 1 || sid[1] != 5 || sid[2..8] != [0, 0, 0, 0, 0, 5] {
        return Err(io::Error::other("invalid Legacy caller SID"));
    }
    let sub =
        |index: usize| u32::from_le_bytes(sid[8 + index * 4..12 + index * 4].try_into().unwrap());
    if sub(0) != 21 {
        return Err(io::Error::other("invalid Legacy caller SID"));
    }
    Ok(format!(
        "S-1-5-21-{}-{}-{}-{}",
        sub(1),
        sub(2),
        sub(3),
        sub(4)
    ))
}

fn wide(value: &str) -> Vec<u16> {
    std::ffi::OsStr::new(value)
        .encode_wide()
        .chain([0])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_model_urls_keep_host_and_port() {
        assert_eq!(
            https_target("https://models.example.test/v1").unwrap(),
            ("models.example.test".into(), 443)
        );
        assert_eq!(
            https_target("https://models.example.test:8443/v1").unwrap(),
            ("models.example.test".into(), 8443)
        );
        assert!(https_target("http://models.example.test/v1").is_err());
        assert!(https_target("https://user@models.example.test/v1").is_err());
    }
}
