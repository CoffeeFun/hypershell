//! Linux audit log writer. All capacity work stays off the notification thread.
use super::writer::Stats;
use super::{storage::AUDIT_OPEN_FLAGS, storage::DEFAULT_LOG, *};
use std::{
    collections::VecDeque,
    ffi::CString,
    fs::{self, Metadata, OpenOptions},
    io::{BufRead, BufReader, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

const VOLUME: u64 = 32 * 1024 * 1024;
const INITIAL_ALLOWANCE: u64 = 16 * 1024;
pub(super) const PREPARE_WAIT: Duration = Duration::from_millis(200);
const HISTORY_VOLUMES: usize = 2;
const VOLUME_COUNT: u64 = HISTORY_VOLUMES as u64 + 1;

pub(super) struct VolumeWriter {
    target: Destination,
    stats: Arc<Stats>,
    existing: bool,
    initial_open: bool,
    current: Option<File>,
    first: u64,
    last: u64,
    bytes: u64,
    allowance: u64,
    drain_lock: Option<File>,
    private_credit: Option<(storage::RootStamp, u64)>,
    volume: u64,
    closed: VecDeque<Segment>,
    pub damaged: bool,
}

impl VolumeWriter {
    pub fn new(target: &Destination, stats: &Arc<Stats>) -> Self {
        Self {
            target: target.clone(),
            stats: stats.clone(),
            existing: false,
            initial_open: true,
            current: None,
            first: 0,
            last: 0,
            bytes: 0,
            allowance: 0,
            drain_lock: None,
            private_credit: None,
            volume: VOLUME,
            closed: VecDeque::new(),
            damaged: false,
        }
    }

    pub fn attach(&mut self, file: File) -> io::Result<()> {
        let bytes = file.metadata()?.len();
        if self.target.managed {
            lock(&file)?;
        }
        self.existing = bytes != 0;
        self.bytes = bytes;
        self.current = Some(file);
        self.initial_open = false;
        Ok(())
    }

    pub(super) fn large_history(&self) -> bool {
        // On filesystems with directory link counts, each subdirectory
        // contributes one link. This is a scheduling hint, never a quota.
        self.target
            .previous_root
            .is_some_and(|(_, _, links)| links >= 1024)
    }

    // Start accounting while the runtime prepares the job. An empty locked
    // tail is included in other writers' estimates. Never prune speculatively.
    pub fn prime(&mut self) {
        if self.target.managed && self.current.is_some() && self.bytes == 0 {
            if let Ok((limit, _)) = self.reserve(0) {
                self.allowance = limit.min(INITIAL_ALLOWANCE);
            }
        }
    }

    pub fn write_line(&mut self, sequence: u64, line: &[u8]) -> io::Result<()> {
        if line.len() > MAX_RECORD_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if self.initial_open && self.current.is_none() && !self.target.managed {
            self.attach(self.target.open()?)?;
        }
        let after = self.bytes + line.len() as u64;
        if after <= self.allowance {
            if self.bytes == 0 {
                storage::check_retry(self.current.as_ref().unwrap(), &self.target, 0)?;
            }
            return self.append(sequence, line);
        }
        let mut line = std::borrow::Cow::Borrowed(line);
        loop {
            let before = self.stats.storage_counts();
            let (limit, guard) = self.reserve(line.len() as u64)?;
            let counts = self.stats.storage_counts();
            if before != counts && self.stats.scan_deadline.get().is_some() {
                if let Some(updated) = refresh_exit(&line, counts)? {
                    line = std::borrow::Cow::Owned(updated);
                    if self.bytes + line.len() as u64 > limit {
                        continue;
                    }
                }
            }
            self.append(sequence, &line)?;
            self.allowance = limit;
            if limit > allowance(self.bytes).max(INITIAL_ALLOWANCE) {
                self.drain_lock = guard;
            }
            return Ok(());
        }
    }

    fn reserve(&mut self, length: u64) -> io::Result<(u64, Option<File>)> {
        // A drain may borrow unreserved space only while holding the lock.
        let previous = if self.drain_lock.is_none() {
            self.allowance
        } else {
            0
        };
        self.reset_allowance();
        self.target.check_parent()?;
        let path = &self.target.path;
        let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let root = if self.target.managed {
            let root = dir.parent().ok_or(io::ErrorKind::InvalidInput)?;
            Some(lock_root(
                root,
                &self.stats,
                length == 0,
                self.large_history(),
            )?)
        } else {
            None
        };
        if let Some(file) = &self.current {
            let meta = file.metadata()?;
            storage::check_file(path, &meta, self.bytes, self.target.managed)?;
            if self.bytes + length > self.volume {
                let stem = path.file_stem().ok_or(io::ErrorKind::InvalidInput)?;
                let archive = |suffix: &str| {
                    let mut name = stem.to_owned();
                    name.push(format!(".{}-{}{suffix}", self.first, self.last));
                    if let Some(ext) = path.extension() {
                        name.push(".");
                        name.push(ext);
                    }
                    let name = path.with_file_name(name);
                    rename_closed(path, &name).map(|()| name)
                };
                // Explicit paths can span runs with identical sequence ranges.
                let name = match archive("") {
                    Err(e) if root.is_none() && e.kind() == io::ErrorKind::AlreadyExists => {
                        archive(&format!(".{}", meta.ino()))?
                    }
                    result => result?,
                };
                if root.is_none() && !self.existing {
                    self.closed.push_back(Segment { path: name, meta });
                }
                self.existing = false;
                self.current = None;
                self.bytes = 0;
                self.stats.rotations.fetch_add(1, Relaxed);
            }
        }
        let next = self.bytes + length;
        let limit = if let Some(quota) = root.as_ref() {
            // A synchronous check reserves on its first write. A queued run
            // can reserve the same space earlier, while preparing the job.
            let budget = self.volume * VOLUME_COUNT;
            let fresh = self.last == 0 && self.current.is_some();
            let initial = INITIAL_ALLOWANCE.min(self.volume);
            let wanted = if fresh && next <= initial {
                initial
            } else {
                allowance(next).min(self.volume)
            };
            // Only a live, unchanged volume can reclaim its own reservation.
            // A rotated volume is history and still consumes space.
            let mut snapshot = None;
            let available = if quota.shared {
                snapshot = storage::root_stamp(&quota.file.metadata()?);
                None
            } else if let Some((key, free)) = self.private_credit {
                (Some(key) == storage::root_stamp(&quota.file.metadata()?)).then_some(free)
            } else {
                let before = self.target.previous_root.filter(|_| fresh);
                take_credit(&quota.file, before)?.and_then(|n| n.checked_add(previous))
            };
            let required = if length == 0 { initial } else { next };
            let used = if let Some(free) = available.filter(|&n| {
                self.current.is_some()
                    && (fresh || previous != 0)
                    && (required..=budget).contains(&n)
            }) {
                budget - free
            } else {
                // Priming must never prune. On a write, only the exact record
                // length matters, even when the preferred allowance is larger.
                let remaining = (length != 0).then_some(budget.saturating_sub(next));
                let (used, idle) =
                    account_history(quota.path, path, &self.stats, self.volume, remaining)?;
                // Without xattrs only reuse a census when all other runs have
                // closed their tails. Creating another run changes the root.
                self.private_credit = snapshot
                    .filter(|_| idle)
                    .map(|key| (key, budget.saturating_sub(used)));
                used
            };
            let available = budget.saturating_sub(used);
            if !fresh && self.stats.scan_deadline.get().is_some() {
                available.min(self.volume)
            } else {
                let limit = wanted.min(available);
                if !quota.shared && used <= budget {
                    save_credit(&quota.file, available - limit);
                }
                limit
            }
        } else {
            while self.closed.len() > HISTORY_VOLUMES {
                match self.closed[0].remove(&self.stats) {
                    Ok(0) => return Err(io::Error::other("cannot verify retired audit log")),
                    Ok(_) => {}
                    // An external collector may have moved the closed volume.
                    Err(e)
                        if e.kind() == io::ErrorKind::NotFound && self.target.check_parent()? => {}
                    Err(e) => return Err(e),
                }
                self.closed.pop_front();
            }
            self.volume
        };
        let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        let directory = path_string(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })?;
        // SAFETY: the NUL-terminated path and output buffer live for this call.
        if unsafe { libc::statvfs(directory.as_ptr(), space.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let space = unsafe { space.assume_init() };
        let free = available_bytes(space.f_blocks, space.f_bavail, space.f_frsize);
        let allowed = writable_limit(limit, self.bytes, free, next)?;
        if self.current.is_none() {
            let file = storage::create_private_file(path)?;
            if self.target.managed {
                lock(&file)?;
            }
            self.current = Some(file);
            self.initial_open = false;
        }
        Ok((allowed, root.map(|quota| quota.file)))
    }

    fn reset_allowance(&mut self) {
        self.allowance = 0;
        self.drain_lock = None;
    }

    // Other writers account for a locked tail's reservation even after a
    // fresh scan. Never wait for a refund or return borrowed drain space.
    fn refund(&self) -> io::Result<()> {
        if !self.target.managed || self.allowance <= self.bytes || self.drain_lock.is_some() {
            return Ok(());
        }
        let Some(file) = &self.current else {
            return Ok(());
        };
        let root = open_root(
            self.target
                .path
                .parent()
                .and_then(Path::parent)
                .ok_or(io::ErrorKind::InvalidInput)?,
        )?;
        lock(&root)?;
        if let Some((stamp, free)) = read_credit(&root)? {
            let unused = self.allowance - self.bytes;
            if free <= self.volume * VOLUME_COUNT - unused
                && Some(stamp) == storage::root_stamp(&root.metadata()?)
            {
                self.target.check_parent()?;
                storage::check_file(&self.target.path, &file.metadata()?, self.bytes, true)?;
                // Keep the original stamp. A concurrent mkdir must not make
                // a stale estimate look valid or lose the next run's credit.
                write_credit(&root, stamp, free + unused, libc::XATTR_REPLACE);
            }
        }
        Ok(())
    }

    fn append(&mut self, sequence: u64, line: &[u8]) -> io::Result<()> {
        let file = self.current.as_mut().expect("an allowance has a live file");
        if let Err(e) = file.write_all(line) {
            self.damaged = file.metadata().map_or(true, |m| m.len() != self.bytes);
            self.reset_allowance();
            return Err(e);
        }
        if self.last == 0 || self.bytes == 0 {
            self.first = sequence;
        }
        self.bytes += line.len() as u64;
        self.last = sequence;
        Ok(())
    }
}

impl Drop for VolumeWriter {
    fn drop(&mut self) {
        let _ = self.refund();
    }
}

impl Stats {
    fn storage_counts(&self) -> (u64, u64) {
        (
            self.rotations.load(Relaxed),
            self.pruned_bytes.load(Relaxed),
        )
    }
}

// The exit snapshot predates its own reservation. Re-encode only when that
// reservation changed the counters, keeping the already redacted payload.
fn refresh_exit(line: &[u8], (rotations, pruned): (u64, u64)) -> io::Result<Option<Vec<u8>>> {
    let Ok(mut row) = serde_json::from_slice::<Value>(line) else {
        return Ok(None);
    };
    if row["module"] != "sandbox" || row["event"] != "SandboxExited" {
        return Ok(None);
    }
    let Some(status) = row.pointer_mut("/audit_detail/seccomp_notify") else {
        return Ok(None);
    };
    status["rotations"] = rotations.into();
    status["pruned_bytes"] = pruned.into();
    let mut bytes = Vec::new();
    if !hypershell_core::audit::encode_line(&mut bytes, &row, false, MAX_RECORD_BYTES)? {
        row.as_object_mut().unwrap().remove("audit_detail");
        if !hypershell_core::audit::encode_line(&mut bytes, &row, false, MAX_RECORD_BYTES)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(Some(bytes))
}

fn available_bytes(blocks: u64, available: u64, block_size: u64) -> u64 {
    // tmpfs with size=0 reports no block limit. Let writes detect ENOSPC.
    if blocks == 0 {
        u64::MAX
    } else {
        available.saturating_mul(block_size)
    }
}

// A volume is a ceiling, not a reservation of disk space. Recheck when
// the next record no longer fits in the cached allowance.
fn writable_limit(limit: u64, written: u64, free: u64, next: u64) -> io::Result<u64> {
    let allowed = limit.min(written.saturating_add(free));
    if allowed < next {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    Ok(allowed)
}

fn path_string(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_encoded_bytes()).map_err(Into::into)
}

fn rename_closed(path: &Path, name: &Path) -> io::Result<()> {
    let from = path_string(path)?;
    let to = path_string(name)?;
    // SAFETY: both paths remain valid. A plain rename would clobber a sibling.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn lock(file: &File) -> io::Result<()> {
    try_lock(file, libc::LOCK_EX)
}

fn try_lock(file: &File, mode: i32) -> io::Result<()> {
    if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn open_root(root: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(AUDIT_OPEN_FLAGS | libc::O_DIRECTORY)
        .open(root)
}

struct QuotaLock<'a> {
    path: &'a Path,
    file: File,
    shared: bool,
}

fn lock_root<'a>(
    root: &'a Path,
    stats: &Stats,
    initial: bool,
    large: bool,
) -> io::Result<QuotaLock<'a>> {
    let file = open_root(root)?;
    // Without user xattrs, priming is read-only. The empty, locked
    // tails are already visible to each other at the full initial charge.
    // Growth, rotation and deletion always take the exclusive lock.
    let shared = initial
        && large
        && matches!(read_credit(&file), Err(e) if e.raw_os_error() == Some(libc::ENOTSUP));
    let mode = if shared { libc::LOCK_SH } else { libc::LOCK_EX };
    // Give a concurrent initial census time to finish in the background.
    // Never extend the existing shutdown deadline for lock contention.
    let wait = if initial && large {
        PREPARE_WAIT
    } else if initial {
        super::writer::SHUTDOWN
    } else {
        Duration::from_millis(15)
    };
    let start = Instant::now();
    loop {
        check_scan_time(stats)?;
        match try_lock(&file, mode) {
            Ok(()) => {
                return Ok(QuotaLock {
                    path: root,
                    file,
                    shared,
                })
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(e) => return Err(e),
        }
    }
}

// Only the managed root carries this optional hint. Account for a whole
// allowance per live tail, never persist a list of files or deletion targets.
const CREDIT: &std::ffi::CStr = c"user.hypershell.audit.free.v1";

fn read_credit(root: &File) -> io::Result<Option<(storage::RootStamp, u64)>> {
    let mut bytes = [0u8; 128];
    let fd = root.as_raw_fd();
    // SAFETY: fd is live, the name is terminated and the buffer is writable.
    let n = unsafe { libc::fgetxattr(fd, CREDIT.as_ptr(), bytes.as_mut_ptr().cast(), bytes.len()) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENODATA | libc::ENOSYS | libc::ERANGE) => Ok(None),
            _ => Err(e),
        };
    }
    Ok(serde_json::from_slice(&bytes[..n as usize]).ok())
}

fn take_credit(root: &File, previous: Option<storage::RootStamp>) -> io::Result<Option<u64>> {
    let (stamp, free) = match read_credit(root) {
        Ok(Some(value)) => value,
        Ok(None) => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ENOTSUP) => return Ok(None),
        Err(e) => return Err(e),
    };
    // SAFETY: both arguments are valid for the duration of the call.
    if unsafe { libc::fremovexattr(root.as_raw_fd(), CREDIT.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Creating our own run directory changes the root mtime. Concurrent
    // creators may already have been counted by a more recent reservation.
    Ok(
        (Some(stamp) == previous || storage::root_stamp(&root.metadata()?) == Some(stamp))
            .then_some(free),
    )
}

fn save_credit(root: &File, free: u64) {
    let Some(stamp) = root.metadata().ok().and_then(|m| storage::root_stamp(&m)) else {
        return;
    };
    // An exclusive census also replaces an unparseable hint.
    write_credit(root, stamp, free, 0);
}

fn write_credit(root: &File, stamp: storage::RootStamp, free: u64, flags: i32) {
    let Ok(bytes) = serde_json::to_vec(&(stamp, free)) else {
        return;
    };
    // SAFETY: the borrowed descriptor and serialized bytes outlive the call.
    // An unsupported filesystem or failed save simply forces a fresh scan.
    unsafe {
        libc::fsetxattr(
            root.as_raw_fd(),
            CREDIT.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            flags,
        );
    }
}

fn allowance(bytes: u64) -> u64 {
    bytes
        .max(4096)
        .checked_next_power_of_two()
        .unwrap_or(u64::MAX)
}

struct Segment {
    path: PathBuf,
    meta: Metadata,
}

impl Segment {
    fn remove(&self, stats: &Stats) -> io::Result<u64> {
        // A changed historical file is not a permanent failure of the live log.
        match self.try_remove(stats) {
            Err(e) if storage::invalid_target(&e) => Ok(0),
            result => result,
        }
    }

    fn try_remove(&self, stats: &Stats) -> io::Result<u64> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(AUDIT_OPEN_FLAGS)
            .open(&self.path)?;
        lock(&file)?;
        let verify = |meta: &Metadata| storage::check_file(&self.path, meta, self.meta.len(), true);
        verify(&self.meta)?;
        verify(&file.metadata()?)?;
        // Check the producer before retiring a previous run's tail. Never
        // treat an arbitrary file with the same name as a disposable log.
        let mut first = Vec::new();
        BufReader::new((&file).take(MAX_RECORD_BYTES as u64)).read_until(b'\n', &mut first)?;
        if !first.ends_with(b"\n")
            || !serde_json::from_slice::<Value>(&first).is_ok_and(|v| {
                v["schema"] == 1
                    && v["sequence"].as_u64().is_some_and(|n| n > 0)
                    && v["hypershell_pid"].as_u64().is_some_and(|p| p > 0)
                    && v["timestamp_ms"].is_u64()
                    && v["event"].as_str().is_some_and(|s| !s.is_empty())
                    && matches!(v["type"].as_str(), Some("audit" | "alert"))
                    && match v["module"].as_str() {
                        Some("sandbox") => {
                            v["type"] == "audit"
                                && matches!(v["category"].as_str(), Some("base" | "diagnostic"))
                        }
                        Some("gateway" | "credential") => v["data"].is_object(),
                        _ => false,
                    }
            })
        {
            return Ok(0);
        }
        verify(&self.meta)?;
        fs::remove_file(&self.path)?;
        stats.pruned_bytes.fetch_add(self.meta.len(), Relaxed);
        Ok(self.meta.len())
    }
}

fn managed_name(name: &str, prefix: &str, delimiter: char) -> bool {
    name.strip_prefix(prefix)
        .and_then(|s| s.split_once(delimiter))
        .is_some_and(|(a, b)| a.parse::<u64>().is_ok() && b.parse::<u128>().is_ok())
}

fn check_scan_time(stats: &Stats) -> io::Result<()> {
    if stats
        .scan_deadline
        .get()
        .is_some_and(|d| Instant::now() >= *d)
    {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn account_history(
    root: &Path,
    current: &Path,
    stats: &Stats,
    volume: u64,
    remaining: Option<u64>,
) -> io::Result<(u64, bool)> {
    let mut used = 0u64;
    let mut closed = remaining.map(|_| Vec::new());
    let mut idle = true;
    let uid = unsafe { libc::geteuid() };
    for dir in fs::read_dir(root)? {
        check_scan_time(stats)?;
        let dir = dir?;
        if !managed_name(&dir.file_name().to_string_lossy(), "run-", '-') {
            continue;
        }
        let info = dir.metadata()?;
        if !info.is_dir() {
            continue;
        }
        if info.uid() != uid || info.mode() & 0o077 != 0 {
            return Err(io::Error::other("untrusted audit run directory"));
        }
        let directory = dir.path();
        let own_run = current.parent() == Some(directory.as_path());
        let mut finished = own_run;
        for item in fs::read_dir(directory)? {
            check_scan_time(stats)?;
            let item = item?;
            let name = item.file_name();
            let tail = name == DEFAULT_LOG;
            if (tail && own_run)
                || (!tail
                    && !name
                        .to_string_lossy()
                        .strip_suffix(".jsonl")
                        .is_some_and(|s| managed_name(s, "hypershell_log.", '-')))
            {
                continue;
            }
            if !item.file_type()?.is_file() {
                continue;
            }
            let meta = if tail {
                // Read the size under the lock. A live tail may still grow
                // within its allowance, even while we hold the root lock.
                let probe = OpenOptions::new()
                    .read(true)
                    .custom_flags(AUDIT_OPEN_FLAGS)
                    .open(item.path())
                    .and_then(|file| {
                        try_lock(&file, libc::LOCK_SH)?;
                        file.metadata()
                    });
                match probe {
                    Ok(meta) => {
                        finished = meta.len() != 0 && storage::has_private_access(&meta, uid);
                        meta
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        // An unreadable log may be closed. Its conservative
                        // charge must not cause deletion of another log.
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            closed = None;
                        }
                        let reserved =
                            allowance(item.metadata()?.len()).max(INITIAL_ALLOWANCE.min(volume));
                        used = used.saturating_add(reserved);
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            } else {
                item.metadata()?
            };
            used = used.saturating_add(meta.len());
            if let Some(closed) = &mut closed {
                if meta.len() > 0 && storage::has_private_access(&meta, uid) {
                    closed.push(Segment {
                        path: item.path(),
                        meta,
                    });
                }
            }
        }
        idle &= finished;
    }
    if let Some(limit) = remaining.filter(|&limit| used > limit) {
        let mut closed = closed.ok_or(io::ErrorKind::PermissionDenied)?;
        closed.sort_by_key(|v| (v.meta.mtime(), v.meta.mtime_nsec()));
        for segment in closed {
            check_scan_time(stats)?;
            used = used.saturating_sub(segment.remove(stats)?);
            if used <= limit {
                break;
            }
        }
        if used > limit {
            return Err(io::Error::other("audit budget in use"));
        }
    }
    Ok((used, idle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "hs-roll-{}-{}",
                std::process::id(),
                std::thread::current().name().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn target(&self, n: u32, managed: bool) -> Destination {
            let previous = storage::root_stamp(&fs::metadata(&self.0).unwrap());
            let dir = self.0.join(format!("run-1-{n}"));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let mut dest = Destination::explicit(&dir.join("hypershell_log.jsonl"));
            dest.managed = managed;
            dest.previous_root = previous;
            dest
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn line(i: u64) -> Vec<u8> {
        let mut bytes=format!(r#"{{"schema":1,"module":"sandbox","type":"audit","category":"base","event":"PolicyApplied","hypershell_pid":1,"timestamp_ms":1,"sequence":{i}}}"#).into_bytes();
        bytes.resize(4096 - 1, b' ');
        bytes.push(b'\n');
        bytes
    }

    #[test]
    fn zero_total_blocks_differ_from_zero_free_blocks() {
        let unknown = available_bytes(0, 0, 4096);
        let full = available_bytes(256, 0, 4096);
        assert_eq!(writable_limit(8192, 4096, unknown, 4596).unwrap(), 8192);
        for (free, next) in [(unknown, 8193), (full, 4097)] {
            assert_eq!(
                writable_limit(8192, 4096, free, next)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOSPC)
            );
        }
    }

    #[test]
    fn small_filesystems_only_need_space_for_the_next_record() {
        let free = available_bytes(8192, 4096, 4096);
        assert_eq!(free, 16 * 1024 * 1024);
        assert_eq!(writable_limit(VOLUME, 0, free, 500).unwrap(), free);
        assert_eq!(writable_limit(8192, 4096, 500, 4596).unwrap(), 4596);
        assert_eq!(writable_limit(8192, 4096, free, 4596).unwrap(), 8192);
        for (limit, free) in [(8192, 499), (4595, 500)] {
            assert_eq!(
                writable_limit(limit, 4096, free, 4596)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOSPC)
            );
        }
    }

    #[test]
    fn large_base_record_can_start_a_retired_volume() {
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Arc::new(Stats::default());
        let mut w = VolumeWriter::new(&dest, &stats);
        w.volume = 8192;
        let mut first = line(1);
        first.pop();
        first.resize(8191, b' ');
        first.push(b'\n');
        for i in 1..=6 {
            w.write_line(i, &first).unwrap();
        }
        assert_eq!(stats.pruned_bytes.load(Relaxed), 3 * 8192);
    }

    #[test]
    fn explicit_append_keeps_the_mixed_volume_out_of_cleanup() {
        let temp = Temp::new();
        let dest = Destination::explicit(&temp.0.join("run.custom"));
        fs::write(&dest.path, line(90)).unwrap();
        let mut w = VolumeWriter::new(&dest, &Arc::default());
        w.volume = 8192;
        for n in 1..=10 {
            w.write_line(n, &line(n)).unwrap();
        }
        assert_eq!(
            fs::read(temp.0.join("run.1-1.custom")).unwrap(),
            [line(90), line(1)].concat()
        );
        assert_eq!(fs::read(&dest.path).unwrap(), line(10));
    }

    #[test]
    fn line_limit_includes_the_newline() {
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.write_line(1, &line(1)).unwrap();
        let mut oversized = line(2);
        oversized.resize(MAX_RECORD_BYTES + 1, b' ');
        let error = writer.write_line(2, &oversized).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&dest.path).unwrap(), line(1));
    }

    #[test]
    fn roll_before_crossing_limit() {
        assert_eq!(VOLUME, 32 * 1024 * 1024);
        assert_eq!(VOLUME * VOLUME_COUNT, 96 * 1024 * 1024);
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = 8192;
        for n in 1..=7 {
            writer.write_line(n, &line(n)).unwrap();
        }
        let dir = dest.path.parent().unwrap();
        assert!(!dir.join("hypershell_log.1-2.jsonl").exists());
        assert_eq!(
            fs::read(dir.join("hypershell_log.3-4.jsonl")).unwrap(),
            [line(3), line(4)].concat()
        );
        assert_eq!(fs::read(&dest.path).unwrap(), line(7));
    }

    #[test]
    fn evict_only_closed_owned_segments() {
        let temp = Temp::new();
        let dest = temp.target(0, true);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = 4096;
        writer.write_line(1, &line(1)).unwrap();
        let sibling = dest.path.with_file_name("hypershell_log.1-1.jsonl");
        fs::write(&sibling, b"existing").unwrap();
        assert!(writer.write_line(2, &line(2)).is_err());
        assert_eq!(fs::read(sibling).unwrap(), b"existing");
        assert_eq!(fs::read(&dest.path).unwrap(), line(1));
    }

    #[test]
    fn explicit_rotation_survives_repeated_sequence_ranges() {
        let temp = Temp::new();
        let dest = Destination::explicit(&temp.0.join("run.jsonl"));
        fs::write(&dest.path, line(90)).unwrap();
        for run in 1..=3 {
            let stats = Arc::new(Stats::default());
            let mut writer = VolumeWriter::new(&dest, &stats);
            writer.volume = 4096;
            writer.write_line(1, &line(run)).unwrap();
            writer.write_line(2, &line(run + 10)).unwrap();
            assert_eq!(stats.rotations.load(Relaxed), 2);
            assert_eq!(fs::read(&dest.path).unwrap(), line(run + 10));
            assert_eq!(fs::read(temp.0.join("run.0-0.jsonl")).unwrap(), line(90));
            assert_eq!(fs::read(temp.0.join("run.1-1.jsonl")).unwrap(), line(1));
            assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1 + 2 * run as usize);
        }
    }

    #[test]
    fn initial_budget_is_shared_without_pruning_or_double_booking() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let mut active = Vec::new();
        for run in 1..=4 {
            let dest = temp.target(run, true);
            let mut writer = VolumeWriter::new(&dest, &stats);
            writer.volume = INITIAL_ALLOWANCE;
            writer.attach(dest.open().unwrap()).unwrap();
            writer.prime();
            assert_eq!(
                writer.allowance,
                if run <= 3 { INITIAL_ALLOWANCE } else { 0 }
            );
            active.push(writer);
        }
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        for writer in &mut active[..3] {
            writer.write_line(1, &line(1)).unwrap();
        }
        assert!(active[3].write_line(1, &line(1)).is_err());
        drop(active.remove(0));
        active[2].write_line(1, &line(1)).unwrap();
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn check_and_run_return_unused_credit_without_counting_live_space_twice() {
        let temp = Temp::new();
        let root = File::open(&temp.0).unwrap();
        let budget = VOLUME * VOLUME_COUNT;
        save_credit(&root, budget);
        if take_credit(&root, None).unwrap().is_none() {
            eprintln!("SKIP: test filesystem does not support audit credit");
            return;
        }
        let stats = Arc::new(Stats::default());
        let dest = temp.target(1, true);
        let mut run = VolumeWriter::new(&dest, &stats);
        run.attach(dest.open().unwrap()).unwrap();
        run.prime();
        run.write_line(1, &line(1)).unwrap();
        let dest = temp.target(2, true);
        // A check writes directly without calling prime.
        let mut check = VolumeWriter::new(&dest, &stats);
        check.attach(dest.open().unwrap()).unwrap();
        check.write_line(1, &line(1)).unwrap();
        drop(check);
        let written = fs::metadata(&dest.path).unwrap().len();
        let expected = budget - INITIAL_ALLOWANCE - written;
        assert_eq!(take_credit(&root, None).unwrap(), Some(expected));
        save_credit(&root, expected);
        // Grow from 16 to 32 KiB. Charge only the difference and return
        // the unused part of the larger reservation when the run ends.
        for i in 2..=5 {
            run.write_line(i, &line(i)).unwrap();
        }
        assert_eq!(
            read_credit(&root).unwrap().unwrap().1,
            expected - INITIAL_ALLOWANCE
        );
        drop(run);
        assert_eq!(
            take_credit(&root, None).unwrap(),
            Some(budget - 5 * 4096 - written)
        );
    }

    #[test]
    fn prune_only_when_the_actual_record_exceeds_the_budget() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let old = temp.target(1, true);
        let mut file = old.open().unwrap();
        file.write_all(&line(1)).unwrap();
        let free = 3 * 4096;
        let history = VOLUME_COUNT * INITIAL_ALLOWANCE - free;
        file.set_len(history).unwrap();
        drop(file);
        let dest = temp.target(2, true);
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = INITIAL_ALLOWANCE;
        writer.attach(dest.open().unwrap()).unwrap();
        writer.prime();
        assert_eq!(writer.allowance, free);
        for i in 1..=3 {
            writer.write_line(i, &line(i)).unwrap();
        }
        // Exactly 12 KiB fits, even though the next power of two is 16 KiB.
        assert_eq!(writer.bytes, free);
        assert!(old.path.exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        writer.write_line(4, &line(4)).unwrap();
        assert!(!old.path.exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), history);
    }

    #[test]
    fn cold_start_counts_closed_short_logs_before_pruning() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        for n in 1..=3 {
            let dest = temp.target(n, true);
            dest.open().unwrap().write_all(&line(1)).unwrap();
        }
        let dest = temp.target(4, true);
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = INITIAL_ALLOWANCE;
        writer.attach(dest.open().unwrap()).unwrap();
        writer.prime();
        assert_eq!(writer.allowance, INITIAL_ALLOWANCE);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn only_closed_runs_allow_reusing_a_local_estimate() {
        let temp = Temp::new();
        let stats = Stats::default();
        let dest = temp.target(1, true);
        let scan = || account_history(&temp.0, Path::new(""), &stats, VOLUME, None).unwrap();
        assert_eq!(scan(), (0, false));
        let mut file = dest.open().unwrap();
        lock(&file).unwrap();
        file.write_all(&line(1)).unwrap();
        assert_eq!(scan(), (INITIAL_ALLOWANCE, false));
        drop(file);
        assert_eq!(scan(), (4096, true));
    }

    #[test]
    fn changed_history_invalidates_initial_credit() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let dest = temp.target(1, true);
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = INITIAL_ALLOWANCE;
        writer.attach(dest.open().unwrap()).unwrap();
        writer.prime();
        assert_eq!(writer.allowance, INITIAL_ALLOWANCE);
        let extra = temp.target(2, true);
        extra
            .open()
            .unwrap()
            .set_len(2 * INITIAL_ALLOWANCE)
            .unwrap();
        // Make the out-of-band directory change visible even on coarse clocks.
        File::open(&temp.0)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        let other = temp.target(3, true);
        let mut second = VolumeWriter::new(&other, &stats);
        second.volume = INITIAL_ALLOWANCE;
        second.attach(other.open().unwrap()).unwrap();
        second.prime();
        assert_eq!(second.allowance, 0);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn concurrent_runs_share_budget() {
        let temp = Temp::new();
        let targets = (0..4).map(|n| temp.target(n, true)).collect::<Vec<_>>();
        let stats = Arc::new(Stats::default());
        let mut writers = targets
            .iter()
            .map(|d| {
                let mut w = VolumeWriter::new(d, &stats);
                w.volume = 4096;
                w
            })
            .collect::<Vec<_>>();
        for w in &mut writers[..3] {
            w.write_line(1, &line(1)).unwrap();
        }
        assert!(writers[3].write_line(1, &line(1)).is_err());
        drop(writers.remove(0));
        writers[2].write_line(2, &line(2)).unwrap();
        assert!(!targets[0].path.exists());
        for t in &targets[1..] {
            assert_eq!(fs::metadata(&t.path).unwrap().len(), 4096);
        }
    }

    #[test]
    fn private_file_checks_apply_to_rotation_and_managed_recovery() {
        use std::os::unix::fs::PermissionsExt;

        let temp = Temp::new();
        let dest = temp.target(1, true);
        let file = storage::create_private_file(&dest.path).unwrap();
        let original = file.metadata().unwrap();
        assert!(!storage::has_private_access(&original, original.uid() ^ 1));
        let check = |valid| {
            assert_eq!(
                storage::check_file(&dest.path, &original, original.len(), true).is_ok(),
                valid
            );
            assert_eq!(storage::check_retry(&file, &dest, 0).is_ok(), valid);
        };
        check(true);
        file.set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        check(false);
        storage::check_retry(&file, &Destination::explicit(&dest.path), 0).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        check(true);
        fs::hard_link(&dest.path, temp.0.join("link")).unwrap();
        check(false);
    }

    #[test]
    fn retry_checks_the_run_directory_and_file_identity() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&target, &stats);
        writer.write_line(1, &line(1)).unwrap();
        let dir = target.path.parent().unwrap();
        fs::rename(dir, temp.0.join("saved")).unwrap();
        let other = temp.target(1, true);
        assert!(writer.write_line(2, &line(2)).is_err());
        assert!(!other.path.exists());
        let original = temp.0.join("saved/hypershell_log.jsonl");
        assert_eq!(fs::read(&original).unwrap(), line(1));
        let file = File::open(&original).unwrap();
        let destination = Destination::explicit(&original);
        storage::check_retry(&file, &destination, 4096).unwrap();
        assert!(storage::check_retry(&file, &destination, 4095).is_err());
        fs::rename(&original, temp.0.join("old")).unwrap();
        fs::write(&original, line(2)).unwrap();
        assert!(storage::check_retry(&file, &destination, 4096).is_err());
    }

    fn full_history(dest: &Destination, stats: &Arc<Stats>) -> VolumeWriter {
        let mut writer = VolumeWriter::new(dest, stats);
        writer.volume = 4096;
        for i in 1..=3 {
            writer.write_line(i, &line(i)).unwrap();
        }
        writer
    }

    #[test]
    fn exit_record_includes_its_own_rotation_and_pruning() {
        let temp = Temp::new();
        let dest = temp.target(1, false);
        let stats = Arc::new(Stats::default());
        let mut writer = full_history(&dest, &stats);
        stats
            .scan_deadline
            .set(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let mut exit: Value = serde_json::from_slice(&line(4)).unwrap();
        exit["event"] = "SandboxExited".into();
        exit["exit_code"] = 17.into();
        exit["audit_detail"] = json!({"seccomp_notify":{"rotations":2,"pruned_bytes":0,"sent":8}});
        writer
            .write_line(4, format!("{exit}\n").as_bytes())
            .unwrap();
        let bytes = fs::read(&dest.path).unwrap();
        assert_eq!(bytes.len() as u64, writer.bytes);
        assert!(bytes.ends_with(b"\n"));
        exit["audit_detail"]["seccomp_notify"]["rotations"] = 3.into();
        exit["audit_detail"]["seccomp_notify"]["pruned_bytes"] = 4096.into();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), exit);
    }

    #[test]
    fn archived_history_does_not_block_later_rotations() {
        let temp = Temp::new();
        let dest = temp.target(1, false);
        let stats = Arc::new(Stats::default());
        let mut writer = full_history(&dest, &stats);
        let dir = dest.path.parent().unwrap();
        let archive = temp.0.join("archived");
        fs::rename(dir.join("hypershell_log.1-1.jsonl"), &archive).unwrap();
        writer.write_line(4, &line(4)).unwrap();
        assert_eq!(fs::read(&dest.path).unwrap(), line(4));
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);

        writer.write_line(5, &line(5)).unwrap();
        assert_eq!(fs::read(archive).unwrap(), line(1));
        assert!(!dir.join("hypershell_log.2-2.jsonl").exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), 4096);
        assert_eq!(fs::read(&dest.path).unwrap(), line(5));
    }

    #[test]
    fn missing_history_requires_a_known_parent() {
        let temp = Temp::new();
        let dir = temp.0.join("late");
        let dest = Destination::explicit(&dir.join("hypershell_log.jsonl"));
        fs::create_dir(&dir).unwrap();
        let stats = Arc::new(Stats::default());
        let mut writer = full_history(&dest, &stats);
        fs::remove_file(dir.join("hypershell_log.1-1.jsonl")).unwrap();
        let err = writer.write_line(4, &line(4)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn refuse_to_reclaim_a_replaced_segment() {
        let temp = Temp::new();
        let target = temp.target(1, false);
        let stats = Arc::new(Stats::default());
        let mut writer = full_history(&target, &stats);
        let oldest = target.path.with_file_name("hypershell_log.1-1.jsonl");
        fs::write(&oldest, vec![b'x'; 4096]).unwrap();
        let err = writer.write_line(4, &line(4)).unwrap_err();
        assert!(!storage::invalid_target(&err));
        assert_eq!(fs::read(oldest).unwrap(), vec![b'x'; 4096]);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        assert!(!target.path.exists());
    }

    #[test]
    fn failed_drain_releases_the_budget_for_other_runs() {
        for fail_first in [true, false] {
            let temp = Temp::new();
            let a = temp.target(1, true);
            let b = temp.target(2, true);
            let stats = Arc::new(Stats::default());
            stats
                .scan_deadline
                .set(Instant::now() + Duration::from_secs(1))
                .unwrap();
            let mut writer = VolumeWriter::new(&a, &stats);
            if fail_first {
                storage::create_private_file(&a.path).unwrap();
            } else {
                writer.write_line(1, &line(1)).unwrap();
                assert!(writer.drain_lock.is_some());
                // Force the cached append to fail without filling the disk.
                writer.current = Some(File::open(&a.path).unwrap());
            }
            let err = writer.write_line(2, &line(2)).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(if fail_first {
                    libc::EEXIST
                } else {
                    libc::EBADF
                })
            );
            VolumeWriter::new(&b, &Arc::new(Stats::default()))
                .write_line(1, &line(1))
                .unwrap();
            assert_eq!(writer.allowance, 0);
        }
    }

    #[test]
    fn replaced_current_file_stops_retries_and_invalidates_cached_space() {
        let temp = Temp::new();
        let dest = temp.target(1, true);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&dest, &stats);
        let short = b"{}\n";
        writer.write_line(1, short).unwrap();
        let original = temp.0.join("original");
        fs::rename(&dest.path, &original).unwrap();
        storage::create_private_file(&dest.path)
            .unwrap()
            .write_all(short)
            .unwrap();
        let err = writer.write_line(2, &line(2)).unwrap_err();
        assert!(storage::invalid_target(&err));
        assert_eq!(writer.allowance, 0);
        assert!(writer.write_line(3, short).is_err());
        assert_eq!(fs::read(original).unwrap(), short);
        assert_eq!(fs::read(&dest.path).unwrap(), short);
    }

    #[test]
    fn shutdown_reuses_free_space_and_stops_slow_scans() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Arc::new(Stats::default());
        stats
            .scan_deadline
            .set(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let mut writer = VolumeWriter::new(&target, &stats);
        writer.write_line(1, &line(1)).unwrap();
        writer.write_line(2, &line(2)).unwrap();
        assert_eq!(writer.bytes, 8192);
        assert!(writer.allowance > writer.bytes);
        drop(writer);
        let other = temp.target(2, true);
        let late = Arc::new(Stats::default());
        late.scan_deadline.set(Instant::now()).unwrap();
        let mut writer = VolumeWriter::new(&other, &late);
        assert_eq!(
            writer.write_line(1, &line(1)).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(!other.path.exists());
        assert_eq!(fs::metadata(target.path).unwrap().len(), 8192);
    }

    #[test]
    fn quota_lock_contention_is_retryable() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&target, &stats);
        let guard = lock_root(&temp.0, &stats, false, false).unwrap();
        assert_eq!(
            writer.write_line(1, &line(1)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(guard);
        writer.write_line(2, &line(2)).unwrap();
        assert_eq!(writer.first, 2);
        assert_eq!(fs::read(&target.path).unwrap(), line(2));
    }

    #[test]
    fn parallel_volume_changes_keep_newest_records() {
        let temp = Temp::new();
        let barrier = std::sync::Barrier::new(2);
        let stats = Arc::new(Stats::default());
        std::thread::scope(|scope| {
            for run in 1..=2 {
                let dest = temp.target(run, true);
                let (gate, counters) = (&barrier, &stats);
                scope.spawn(move || {
                    let mut writer = VolumeWriter::new(&dest, counters);
                    writer.volume = 16384;
                    gate.wait();
                    for n in 1..=17 {
                        writer.write_line(n, &line(n)).unwrap();
                    }
                    assert_eq!(fs::read(&dest.path).unwrap(), line(17));
                });
            }
        });
        let (used, _) = account_history(&temp.0, Path::new(""), &stats, 16384, None).unwrap();
        assert!(used <= VOLUME_COUNT * 16384);
        assert_eq!(used + stats.pruned_bytes.load(Relaxed), 34 * 4096);
    }

    #[test]
    #[ignore = "writes over 256 MiB of synthetic audit data"]
    fn real_capacity() {
        let temp = Temp::new();
        for managed in [true, false] {
            let dest = temp.target(managed as u32, managed);
            let stats = Arc::new(Stats::default());
            let mut writer = VolumeWriter::new(&dest, &stats);
            let per = VOLUME / 4096;
            let dir = dest.path.parent().unwrap();
            let main = dir.join("audit.jsonl");
            fs::write(&main, b"main").unwrap();
            for n in 1..=4 * per + 1 {
                writer.write_line(n, &line(n)).unwrap();
                if n % per <= 1 {
                    let used = fs::read_dir(dir)
                        .unwrap()
                        .map(|e| e.unwrap().metadata().unwrap().len())
                        .sum::<u64>()
                        - 4;
                    assert!(used <= VOLUME_COUNT * VOLUME);
                    if n == VOLUME_COUNT * per {
                        assert_eq!(used, VOLUME_COUNT * VOLUME);
                    }
                    eprintln!("managed={managed} sequence={n} bytes={used}");
                }
            }
            assert_eq!(fs::read(main).unwrap(), b"main");
            assert_eq!(fs::read(&dest.path).unwrap(), line(4 * per + 1));
            assert!(!dir.join(format!("hypershell_log.1-{per}.jsonl")).exists());
            assert_eq!(
                stats.rotations.load(std::sync::atomic::Ordering::Relaxed),
                4
            );
            assert_eq!(
                stats
                    .pruned_bytes
                    .load(std::sync::atomic::Ordering::Relaxed),
                2 * VOLUME
            );
        }
    }
}
