//! Best-effort metadata from the supervisor's view, never from a job's environment.
use serde_json::{json, Value};
use std::sync::LazyLock;

#[cfg(unix)]
static UTS: LazyLock<Option<libc::utsname>> = LazyLock::new(|| {
    let mut info = std::mem::MaybeUninit::uninit();
    // SAFETY: uname initializes the full structure on success.
    unsafe { (libc::uname(info.as_mut_ptr()) == 0).then(|| info.assume_init()) }
});

#[cfg(unix)]
fn uts_field(field: fn(&libc::utsname) -> &[libc::c_char]) -> Option<&'static str> {
    let bytes = field(UTS.as_ref()?);
    // SAFETY: uname returns NUL-terminated fields in the immutable cached structure.
    let text = unsafe { std::ffi::CStr::from_ptr(bytes.as_ptr()) }
        .to_str()
        .ok()?;
    (!text.is_empty() && !text.chars().any(char::is_control)).then_some(text)
}

#[cfg(unix)]
pub(super) fn hostname() -> Option<&'static str> {
    uts_field(|u| &u.nodename)
}

#[cfg(windows)]
pub(super) fn hostname() -> Option<&'static str> {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNameDnsHostname, GetComputerNameExW,
    };
    static NAME: LazyLock<Option<String>> = LazyLock::new(|| {
        let mut buf = [0u16; 256];
        let mut len = buf.len() as u32;
        // SAFETY: len is the capacity in UTF-16 units and excludes the NUL on success.
        let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) };
        if ok == 0 || len == 0 {
            return None;
        }
        String::from_utf16(&buf[..len as usize]).ok()
    });
    NAME.as_deref()
}

#[cfg(not(any(unix, windows)))]
pub(super) fn hostname() -> Option<&'static str> {
    None
}

pub(super) fn info(revision: Option<&str>) -> Value {
    let mut info = json!({
        "os": std::env::consts::OS,
        "architecture": std::env::consts::ARCH,
        "hypershell_version": env!("CARGO_PKG_VERSION"),
    });
    if let Some(revision) = revision {
        info["git_revision"] = revision.into();
    }
    #[cfg(unix)]
    {
        if let Some(release) = uts_field(|u| &u.release) {
            info["kernel_release"] = release.into();
        }
        if let Some(machine) = uts_field(|u| &u.machine) {
            info["architecture"] = machine.into();
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(text) = os_release() {
        add_distribution(&mut info, &text);
    }
    info
}

#[cfg(target_os = "linux")]
fn os_release() -> Option<String> {
    use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt};

    let open = |path: &str| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
    };
    let file = open("/etc/os-release")
        .or_else(|_| open("/usr/lib/os-release"))
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    const LIMIT: u64 = 16 * 1024;
    file.take(LIMIT + 1).read_to_string(&mut text).ok()?;
    (text.len() <= LIMIT as usize).then_some(text)
}

#[cfg(any(target_os = "linux", test))]
fn add_distribution(info: &mut Value, text: &str) {
    // Read just these two literal values. Never evaluate shell expressions.
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let field = match key {
            "NAME" => "distribution",
            "VERSION_ID" => "distribution_version",
            _ => continue,
        };
        let value = value.trim();
        let value = match value.chars().next() {
            Some(q @ ('"' | '\'')) => {
                let Some(inner) = value[1..].strip_suffix(q) else {
                    continue;
                };
                inner
            }
            _ => value,
        };
        if !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control) {
            info[field] = value.into();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distribution_reads_only_bounded_literal_fields() {
        let mut info = json!({});
        add_distribution(
            &mut info,
            "NAME=\"Test Linux\"\nVERSION_ID='22.03'\nTOKEN=secret",
        );
        assert_eq!(
            info,
            json!({"distribution":"Test Linux","distribution_version":"22.03"})
        );
        let mut empty = json!({});
        add_distribution(
            &mut empty,
            &format!("NAME={}\nVERSION_ID=\"bad\n", "x".repeat(129)),
        );
        assert_eq!(empty, json!({}));
    }
}
