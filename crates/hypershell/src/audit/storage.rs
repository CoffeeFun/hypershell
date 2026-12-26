//! Locate private per-run logs without granting the workload access to them.
use super::*;
#[cfg(unix)]
use crate::run_cmd::fd_stat;
#[cfg(unix)]
use std::os::{
    fd::{AsRawFd, FromRawFd},
    unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
};
use std::{
    env, fs,
    fs::OpenOptions,
    path::{Component, PathBuf},
    time::{Duration, Instant, SystemTime},
};

#[cfg(unix)]
pub(super) const AUDIT_OPEN_FLAGS: i32 =
    libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;

pub(super) const DEFAULT_LOG: &str = "hypershell_log.jsonl";

// Link count also detects new run directories within one filesystem clock tick.
#[cfg(target_os = "linux")]
pub(super) type RootStamp = (SystemTime, u64, u64);

#[cfg(target_os = "linux")]
pub(super) fn root_stamp(meta: &fs::Metadata) -> Option<RootStamp> {
    Some((meta.modified().ok()?, meta.ino(), meta.nlink()))
}

#[derive(Clone)]
pub(super) struct Destination {
    pub path: PathBuf,
    pub managed: bool,
    #[cfg(target_os = "linux")]
    pub previous_root: Option<RootStamp>,
    #[cfg(unix)]
    parent_id: Option<(u64, u64)>,
}

impl Destination {
    pub fn explicit(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            managed: false,
            #[cfg(target_os = "linux")]
            previous_root: None,
            #[cfg(unix)]
            parent_id: parent_identity(path).ok(),
        }
    }

    pub fn for_run(snapshot: &PolicySnapshot) -> io::Result<Self> {
        let root = default_root().ok_or_else(|| io::Error::other("no audit state directory"))?;
        if snapshot
            .fs()
            .overlaps_writable(&root)
            .map_err(io::Error::other)?
        {
            return Err(io::Error::other("audit directory overlaps writable grant"));
        }
        ensure_private_root(&root)?;
        let time = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let dir = root.join(format!("run-{}-{}", std::process::id(), time.as_nanos()));
        #[cfg(target_os = "linux")]
        let previous_root = root_stamp(&fs::metadata(&root)?);
        private_directory(&dir)?;
        let path = dir.join(DEFAULT_LOG);
        Ok(Self {
            #[cfg(unix)]
            parent_id: Some(parent_identity(&path)?),
            path,
            managed: true,
            #[cfg(target_os = "linux")]
            previous_root,
        })
    }

    /// A changed parent is an error. False means no identity was recorded.
    pub fn check_parent(&self) -> io::Result<bool> {
        #[cfg(unix)]
        if let Some(id) = self.parent_id {
            let actual = parent_identity(&self.path)?;
            if actual != id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "audit directory changed",
                ));
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub fn open(&self) -> io::Result<File> {
        self.check_parent()?;
        if !self.managed {
            // In particular, never open a device or wait for a FIFO reader.
            if fs::symlink_metadata(&self.path).is_ok_and(|m| !m.is_file()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid audit log target",
                ));
            }
            return explicit_audit_file(&self.path);
        }
        create_private_file(&self.path)
    }
}

#[cfg(unix)]
fn explicit_audit_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(AUDIT_OPEN_FLAGS)
        .open(path)?;
    finish_audit_file(file)
}

#[cfg(windows)]
fn explicit_audit_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn finish_audit_file(mut file: File) -> io::Result<File> {
    if file.as_raw_fd() < 3 {
        // Preserve closed stdio holes rather than turning the audit
        // descriptor into a capability inherited as stdio.
        // SAFETY: file is live and fcntl returns a new owned fd.
        let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the fresh fd belongs exclusively to this File.
        file = unsafe { File::from_raw_fd(fd) };
    }
    let actual = fd_stat(file.as_raw_fd())?;
    if actual.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit log must be a regular file",
        ));
    }
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        if fd_stat(fd)
            .is_ok_and(|stdio| (stdio.st_dev, stdio.st_ino) == (actual.st_dev, actual.st_ino))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit log must be separate from stdout and stderr",
            ));
        }
    }
    Ok(file)
}

#[cfg(unix)]
pub(super) fn has_private_access(meta: &fs::Metadata, owner: u32) -> bool {
    meta.uid() == owner && meta.nlink() == 1 && meta.mode() & 0o077 == 0
}

pub(super) fn create_private_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(AUDIT_OPEN_FLAGS)
            .open(path)?;
        let file = finish_audit_file(file)?;
        let meta = file.metadata()?;
        if !has_private_access(&meta, unsafe { libc::geteuid() }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe audit file",
            ));
        }
        Ok(file)
    }
    #[cfg(windows)]
    explicit_audit_file(path)
}

#[cfg(unix)]
fn parent_identity(path: &Path) -> io::Result<(u64, u64)> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let m = fs::metadata(parent)?;
    Ok((m.dev(), m.ino()))
}

fn default_root() -> Option<PathBuf> {
    let absolute = |key| {
        env::var_os(key)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() } == 0 {
            // Privileged callers must not select a log tree from the environment.
            let root = PathBuf::from("/var/log/hypershell");
            return root.is_dir().then_some(root);
        }
        absolute("XDG_STATE_HOME")
            .or_else(|| absolute("HOME").map(|home| home.join(".local/state")))
            .map(|state| state.join("hypershell/logs"))
    }
    #[cfg(target_os = "macos")]
    {
        absolute("HOME").map(|home| home.join("Library/Logs/HyperShell"))
    }
    #[cfg(windows)]
    {
        absolute("LOCALAPPDATA").map(|dir| dir.join("HyperShell/Logs"))
    }
}

fn private_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    {
        fs::create_dir(path)
    }
}

fn ensure_private_root(root: &Path) -> io::Result<()> {
    let unsafe_dir = || io::Error::other("unsafe audit directory");
    if !root.is_absolute() || root.components().any(|c| c == Component::ParentDir) {
        return Err(unsafe_dir());
    }
    let mut path = PathBuf::new();
    for component in root.components() {
        path.push(component);
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Err(e) = private_directory(&path) {
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
                fs::symlink_metadata(&path)?
            }
            result => result?,
        };
        if !meta.is_dir() {
            return Err(unsafe_dir());
        }
        #[cfg(unix)]
        {
            let uid = unsafe { libc::geteuid() };
            let sticky = meta.mode() & 0o1000 != 0;
            if (meta.uid() != 0 && meta.uid() != uid)
                || (!sticky && meta.mode() & 0o022 != 0)
                || (path == root && (meta.uid() != uid || meta.mode() & 0o022 != 0))
            {
                return Err(unsafe_dir());
            }
        }
    }
    Ok(())
}

/// File I/O is best effort. Never delay policy enforcement waiting for storage.
pub(super) struct Fallback {
    name: &'static str,
    retry_at: Option<Instant>,
    stopped: bool,
    attempted: u64,
    missed: u64,
}

impl Fallback {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            retry_at: None,
            stopped: false,
            attempted: 0,
            missed: 0,
        }
    }

    pub fn ready(&self) -> bool {
        !self.stopped && self.retry_at.is_none_or(|when| Instant::now() >= when)
    }

    pub fn fail(&mut self, error: &io::Error, permanent: bool) {
        if self.retry_at.is_none() {
            stderr_line(
                format!(
                    "hypershell: WARNING: {} unavailable ({:?}), falling back to stderr\n",
                    self.name,
                    error.kind()
                )
                .as_bytes(),
            );
        }
        self.stopped = permanent;
        self.retry_at = Some(Instant::now() + Duration::from_secs(1));
    }

    pub fn recovered(&mut self) {
        if self.retry_at.take().is_some() {
            stderr_line(format!("hypershell: {} file output restored\n", self.name).as_bytes());
        }
    }

    pub fn emit(&mut self, line: &[u8]) -> bool {
        self.attempted += 1;
        let ok = stderr_line(line);
        self.missed += u64::from(!ok);
        ok
    }
}

impl Drop for Fallback {
    fn drop(&mut self) {
        if self.attempted > 0 {
            stderr_line(
                format!(
                    "hypershell: {} fallback records={} undelivered={}\n",
                    self.name, self.attempted, self.missed
                )
                .as_bytes(),
            );
        }
    }
}

#[cfg(unix)]
pub(super) fn stderr_line(mut line: &[u8]) -> bool {
    use crate::run_cmd::InterruptibleWriter;
    // The writer and shutdown reporter can fail concurrently. Never queue behind
    // a slow stderr writer or interleave two audit records.
    static PARTIAL: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
    let Ok(mut partial) = PARTIAL.try_lock() else {
        return false;
    };
    let Ok(err) = fd_stat(libc::STDERR_FILENO) else {
        return false;
    };
    if fd_stat(libc::STDOUT_FILENO)
        .is_ok_and(|out| (out.st_dev, out.st_ino) == (err.st_dev, err.st_ino))
    {
        return false;
    }
    let Ok(mut writer) = InterruptibleWriter::new(libc::STDERR_FILENO) else {
        return false;
    };
    // macOS cannot reopen a pipe with a private O_NONBLOCK flag. Check
    // space before every write, including a partial record's separator.
    #[cfg(target_os = "macos")]
    let writable = || {
        if err.st_mode & libc::S_IFMT != libc::S_IFIFO {
            return true;
        }
        let mut p = libc::pollfd {
            fd: libc::STDERR_FILENO,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: poll receives a single live descriptor, without waiting.
        unsafe { libc::poll(&mut p, 1, 0) == 1 && p.revents & libc::POLLOUT != 0 }
    };
    if *partial {
        #[cfg(target_os = "macos")]
        if !writable() {
            return false;
        }
        if !matches!(writer.try_write(b"\n"), Ok(1)) {
            return false;
        }
        *partial = false;
    }
    while !line.is_empty() {
        #[cfg(target_os = "macos")]
        if !writable() {
            return false;
        }
        let slice = if cfg!(target_os = "macos") {
            &line[..line.len().min(512)]
        } else {
            line
        };
        match writer.try_write(slice) {
            Ok(0) | Err(_) => return false,
            Ok(n) => {
                line = &line[n..];
                *partial = !line.is_empty();
            }
        }
    }
    true
}

#[cfg(windows)]
pub(super) fn stderr_line(line: &[u8]) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
    let err = io::stderr().as_raw_handle();
    if err == io::stdout().as_raw_handle() || unsafe { GetFileType(err) } == FILE_TYPE_PIPE {
        return false;
    }
    io::stderr().write_all(line).is_ok()
}

pub(super) fn warn_oversized() {
    stderr_line(
        b"hypershell: WARNING: audit metadata cannot be encoded within 64 KiB, skipped record\n",
    );
}

/// Verify the original handle and path after preparation or during recovery.
pub(super) fn check_retry(file: &File, dest: &Destination, expected: u64) -> io::Result<()> {
    dest.check_parent()?;
    check_file(&dest.path, &file.metadata()?, expected, dest.managed)
}

// Preserve explicit append permissions. Managed files and retired volumes must be private.
pub(super) fn check_file(
    path: &Path,
    handle: &fs::Metadata,
    expected: u64,
    private: bool,
) -> io::Result<()> {
    let current = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    let unchanged = (current.dev(), current.ino()) == (handle.dev(), handle.ino())
        && (!private || has_private_access(&current, unsafe { libc::geteuid() }));
    #[cfg(windows)]
    let unchanged = {
        let _ = private;
        current.created()? == handle.created()?
    };
    if !unchanged
        || !current.is_file()
        || current.permissions().readonly()
        || current.len() != expected
        || handle.len() != expected
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "audit target changed",
        ));
    }
    Ok(())
}

pub(super) fn invalid_target(error: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(libc::ELOOP | libc::ENOTDIR | libc::EISDIR)
    ) {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::AlreadyExists
    )
}
