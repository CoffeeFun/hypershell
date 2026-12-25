//! Parent-owned cgroup v2 leaves under the caller's systemd user delegation.
//! No caller migration or controller/subtree reconfiguration is performed.

use super::{internal_fd, LaunchError};
use hypershell_core::{execution::JobResourceLimits, policy::v1::Resources};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(3);
const CPU_PERIOD_USEC: u64 = 100_000;

/// Exact finite v1 limits written to an isolated task cgroup.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CgroupResourceLimits {
    pub cpu_max: u64,
    pub cpu_quota_usec: u64,
    pub cpu_period_usec: u64,
    pub memory_max: u64,
    pub swap_max: u64,
    pub pids_max: u64,
}

impl CgroupResourceLimits {
    pub(crate) fn for_job(
        profile: &Resources,
        job: JobResourceLimits,
        private_pid: bool,
    ) -> Result<Option<Self>, LaunchError> {
        if profile.mode == hypershell_policy::v1::ResourceMode::External {
            return if job == JobResourceLimits::default() {
                Ok(None)
            } else {
                Err(LaunchError::Unsupported(
                    "external resources cannot enforce per-job limits",
                ))
            };
        }
        // musl's sysconf counts only CPUs in the caller's affinity mask.
        let cpus = fs::read_to_string("/sys/devices/system/cpu/online")
            .map_err(|e| LaunchError::InvalidPlan(format!("cannot read online CPUs: {e}")))?;
        let online = count_online_cpus(&cpus)
            .ok_or_else(|| LaunchError::InvalidPlan("invalid online CPU list".into()))?;
        let limits = Self::effective(profile, job, online)?;
        // Private PID mode adds a host-side anchor and PID 1 before exec.
        if private_pid && limits.pids_max < 3 {
            return Err(LaunchError::InvalidPlan(
                "max_processes and resources.pids_max must be at least 3 with a private PID namespace".into(),
            ));
        }
        Ok(Some(limits))
    }
    fn effective(
        profile: &Resources,
        job: JobResourceLimits,
        online: u64,
    ) -> Result<Self, LaunchError> {
        Self::for_policy(profile)?;
        let limits = job
            .resolve()
            .map_err(|e| LaunchError::InvalidPlan(e.to_string()))?;
        let narrow = |requested: Option<u64>, value: u64, cap: u64, name: &str| {
            if requested.is_some() && value > cap {
                Err(LaunchError::InvalidPlan(format!(
                    "{name} would broaden the profile limit"
                )))
            } else {
                Ok(value.min(cap))
            }
        };
        let page = memory_page_size()?;
        let memory = narrow(
            job.max_memory_bytes,
            limits.max_memory_bytes,
            profile.memory_max,
            "max_memory_bytes",
        )?;
        if memory < page {
            return Err(LaunchError::InvalidPlan(format!(
                "max_memory_bytes must be at least one Linux page ({page} bytes)"
            )));
        }
        let mut resources = profile.clone();
        resources.memory_max = memory - memory % page;
        resources.pids_max = narrow(
            job.max_processes,
            limits.max_processes.into(),
            profile.pids_max,
            "max_processes",
        )?;
        resources.cpu_max = narrow(
            job.max_cpu_percent,
            limits.max_cpu_percent.saturating_mul(online),
            profile.cpu_max,
            "max_cpu_percent",
        )?;
        Self::for_policy(&resources)
    }
    fn for_policy(resources: &Resources) -> Result<Self, LaunchError> {
        let cpu_quota_usec = resources
            .cpu_max
            .checked_mul(CPU_PERIOD_USEC / 100)
            .filter(|value| *value > 0)
            .ok_or_else(|| {
                LaunchError::InvalidPlan(
                    "resources.cpu_max cannot be represented as a finite Linux CPU quota".into(),
                )
            })?;
        let page_size = memory_page_size()?;
        if resources.memory_max < page_size || resources.memory_max % page_size != 0 {
            return Err(LaunchError::InvalidPlan(format!(
                "resources.memory_max must be a positive multiple of the Linux memory page size ({page_size} bytes)"
            )));
        }
        if resources.swap_max % page_size != 0 {
            return Err(LaunchError::InvalidPlan(format!(
                "resources.swap_max must be zero or a multiple of the Linux memory page size ({page_size} bytes)"
            )));
        }
        if resources.pids_max == 0 {
            return Err(LaunchError::InvalidPlan(
                "resources.pids_max must be positive".into(),
            ));
        }
        Ok(Self {
            cpu_max: resources.cpu_max,
            cpu_quota_usec,
            cpu_period_usec: CPU_PERIOD_USEC,
            memory_max: resources.memory_max,
            swap_max: resources.swap_max,
            pids_max: resources.pids_max,
        })
    }
}

/// Counters are read from a newly created, exclusively owned leaf, so they
/// start at zero and require no subtraction of a shared ancestor's counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CgroupEvents {
    pub memory_oom: u64,
    pub memory_oom_kill: u64,
    pub pids_max: u64,
}

#[derive(Debug)]
pub struct CgroupLease {
    leaf: Leaf,
    procs: OwnedFd,
    kill: OwnedFd,
}

impl CgroupLease {
    /// `None` means membership proves that there is no current-user service
    /// ancestor. Malformed membership and failed delegation operations are
    /// errors, and must never be converted into an unconfined launch.
    #[cfg(test)]
    pub fn create_for_current_user(
        max_memory: Option<u64>,
        max_processes: Option<u64>,
    ) -> Result<Option<Self>, LaunchError> {
        let memory = memory_limit(max_memory)?;
        if max_processes == Some(0) {
            return Err(LaunchError::InvalidPlan("pids.max must be positive".into()));
        }
        Self::create_leaf(&[
            (c"memory.max", limit_text(memory)),
            (c"memory.swap.max", "0".into()),
            (c"memory.oom.group", "0".into()),
            (c"pids.max", limit_text(max_processes)),
        ])
    }

    pub(super) fn create_limited_for_current_user(
        limits: CgroupResourceLimits,
    ) -> Result<Option<Self>, LaunchError> {
        Self::create_leaf(&[
            (c"memory.max", limits.memory_max.to_string()),
            (c"memory.swap.max", limits.swap_max.to_string()),
            (c"memory.oom.group", "0".into()),
            (c"pids.max", limits.pids_max.to_string()),
            (
                c"cpu.max",
                format!("{} {}", limits.cpu_quota_usec, limits.cpu_period_usec),
            ),
        ])
    }

    fn create_leaf(limits: &[(&CStr, String)]) -> Result<Option<Self>, LaunchError> {
        let membership = fs::read_to_string("/proc/self/cgroup")?;
        // SAFETY: geteuid has no preconditions or process side effects.
        let uid = unsafe { libc::geteuid() };
        let Some(relative) = delegated_path(&membership, uid)? else {
            return Ok(None);
        };
        let mut parent = open_mount(Path::new("/sys/fs/cgroup"))?;
        for component in &relative {
            let name = CString::new(component.as_bytes())
                .map_err(|_| invalid_data("NUL in cgroup membership"))?;
            parent = open_at(&parent, &name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            verify_cgroup(&parent)?;
        }
        let path = Path::new("/sys/fs/cgroup").join(relative);
        let leaf = Leaf::create(parent, &path)?;
        let result = Self::configure(leaf, limits);
        result.map(Some)
    }

    fn configure(mut leaf: Leaf, limits: &[(&CStr, String)]) -> Result<Self, LaunchError> {
        let result = (|| {
            for (name, value) in limits {
                set_and_check(&leaf.directory, name, value).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("configure cgroup {}: {error}", name.to_string_lossy()),
                    )
                })?;
            }
            read_events(&leaf.directory)?;
            let procs = open_at(&leaf.directory, c"cgroup.procs", libc::O_WRONLY)?;
            let kill = open_at(&leaf.directory, c"cgroup.kill", libc::O_WRONLY)?;
            // Opening validates availability and write access. Reserve kill
            // requests for teardown, after workload attachment; actual write
            // failures remain visible during explicit cleanup.
            if populated(&leaf.directory)? {
                return Err(invalid_data("new cgroup leaf is unexpectedly populated"));
            }
            Ok((procs, kill))
        })();
        match result {
            Ok((procs, kill)) => Ok(Self { leaf, procs, kill }),
            Err(error) => match leaf.remove() {
                Ok(()) => Err(error.into()),
                Err(cleanup) => Err(io::Error::new(
                    error.kind(),
                    format!("configure cgroup: {error}; remove failed leaf: {cleanup}"),
                )
                .into()),
            },
        }
    }

    pub fn path(&self) -> &Path {
        &self.leaf.path
    }

    /// Duplicates retain ownership in this lease until explicit cleanup.
    pub fn duplicate_target_fds(&self) -> io::Result<(OwnedFd, OwnedFd)> {
        Ok((duplicate(&self.leaf.directory)?, duplicate(&self.procs)?))
    }

    pub fn duplicate_kill_fd(&self) -> io::Result<OwnedFd> {
        duplicate(&self.kill)
    }

    pub fn events(&self) -> io::Result<CgroupEvents> {
        read_events(&self.leaf.directory)
    }

    /// Kill the entire cgroup, including descendants that outlived the leader.
    pub fn kill_all(&self) -> io::Result<()> {
        if self.leaf.removed {
            return Ok(());
        }
        write_command(&self.kill, b"1\n")
    }

    /// The caller must propagate this result. Drop is only a last-resort
    /// retry, and cannot report failures to the caller.
    pub fn cleanup(&mut self) -> io::Result<()> {
        if self.leaf.removed {
            return Ok(());
        }
        self.kill_and_wait()?;
        self.leaf.remove()
    }

    /// Freeze the final event counts only after every live task has exited,
    /// then remove the empty leaf. This avoids a leader-exit/statistics race.
    /// The launcher calls this once; ordinary cleanup remains idempotent.
    pub fn cleanup_with_events(&mut self) -> io::Result<CgroupEvents> {
        if self.leaf.removed {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "cgroup was already removed before event collection",
            ));
        }
        self.kill_and_wait()?;
        let events = self.events()?;
        self.leaf.remove()?;
        Ok(events)
    }

    pub(super) fn owns_process(&self, pid: libc::pid_t) -> io::Result<bool> {
        let relative = self
            .leaf
            .path
            .strip_prefix("/sys/fs/cgroup")
            .map_err(|_| invalid_data("private cgroup outside mount"))?;
        let expected = format!("0::/{}", relative.display());
        Ok(fs::read_to_string(format!("/proc/{pid}/cgroup"))?
            .lines()
            .any(|line| line == expected))
    }

    pub(super) fn kill_and_wait(&self) -> io::Result<()> {
        self.kill_all()?;
        let mut events = File::from(open_at(
            &self.leaf.directory,
            c"cgroup.events",
            libc::O_RDONLY,
        )?);
        let mut watch = libc::pollfd {
            fd: events.as_raw_fd(),
            events: libc::POLLPRI,
            revents: 0,
        };
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        while {
            events.rewind()?;
            populated_text(&read_file(&events)?)?
        } {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "cgroup remained populated after cgroup.kill",
                ));
            }
            // Reading the same FD rearms kernfs notifications. POLLIN is always ready.
            if unsafe { libc::poll(&mut watch, 1, remaining.as_millis().max(1) as i32) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

impl Drop for CgroupLease {
    fn drop(&mut self) {
        // Explicit cleanup is required on the normal launcher path. This
        // best-effort retry also covers abandoned and never-submitted plans.
        let _ = self.cleanup();
    }
}

#[derive(Debug)]
struct Leaf {
    parent: OwnedFd,
    directory: OwnedFd,
    name: CString,
    path: PathBuf,
    removed: bool,
}

impl Leaf {
    fn create(parent: OwnedFd, delegated: &Path) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        for _ in 0..16 {
            let text = format!(
                "hypershell.{}.{epoch}.{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let name = CString::new(text.as_bytes()).expect("numeric cgroup name");
            // SAFETY: both descriptor and NUL-terminated relative name are live.
            if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(error);
            }
            let directory = match open_at(&parent, &name, libc::O_RDONLY | libc::O_DIRECTORY) {
                Ok(directory) => directory,
                Err(error) => {
                    // Only the name just created by this invocation is removed;
                    // never recursively remove directories or follow symlinks.
                    let cleanup = unlink_directory(&parent, &name);
                    return match cleanup {
                        Ok(()) => Err(error),
                        Err(cleanup) => Err(io::Error::new(
                            error.kind(),
                            format!("open new cgroup: {error}; remove new cgroup: {cleanup}"),
                        )),
                    };
                }
            };
            return Ok(Self {
                parent,
                directory,
                name,
                path: delegated.join(text),
                removed: false,
            });
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique cgroup leaf after 16 attempts",
        ))
    }

    fn remove(&mut self) -> io::Result<()> {
        if self.removed {
            return Ok(());
        }
        // Refuse to remove a replacement placed at our name. No traversal or
        // recursive deletion is ever used, even if cleanup fails.
        let expected = descriptor_stat(&self.directory)?;
        let mut current = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: all inputs and output storage are valid, and NOFOLLOW avoids
        // inspecting a symlink's target.
        if unsafe {
            libc::fstatat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                current.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat initialized current on success.
        let current = unsafe { current.assume_init() };
        if expected.st_dev != current.st_dev || expected.st_ino != current.st_ino {
            return Err(invalid_data("cgroup leaf identity changed before removal"));
        }
        unlink_directory(&self.parent, &self.name)?;
        self.removed = true;
        Ok(())
    }
}

impl Drop for Leaf {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

fn delegated_path(membership: &str, uid: u32) -> io::Result<Option<PathBuf>> {
    let mut unified = membership
        .lines()
        .filter_map(|line| line.strip_prefix("0::"));
    let Some(path) = unified.next() else {
        return Ok(None);
    };
    if unified.next().is_some() {
        return Err(invalid_data("multiple unified cgroup memberships"));
    }
    if path == "/" {
        return Ok(None);
    }
    let relative = path
        .strip_prefix('/')
        .ok_or_else(|| invalid_data("cgroup membership is not absolute"))?;
    let components = relative.split('/').collect::<Vec<_>>();
    if components
        .iter()
        .any(|part| part.is_empty() || matches!(*part, "." | "..") || part.contains('\0'))
    {
        return Err(invalid_data("invalid cgroup membership components"));
    }
    if components.contains(&"non-systemd") {
        return Ok(None);
    }
    let service = format!("user@{uid}.service");
    Ok(components
        .iter()
        .position(|part| *part == service)
        .map(|end| components[..=end].iter().collect()))
}

#[cfg(test)]
fn memory_limit(value: Option<u64>) -> Result<Option<u64>, LaunchError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let page = memory_page_size()?;
    let rounded = value / page * page;
    if rounded == 0 {
        return Err(LaunchError::InvalidPlan(
            "memory.max must be at least one memory accounting page".into(),
        ));
    }
    Ok(Some(rounded))
}

// sysfs lists sorted, disjoint CPU IDs and inclusive ranges, e.g. 0-3,8,10-11.
fn count_online_cpus(list: &str) -> Option<u64> {
    let mut count = 0;
    let mut previous = None;
    for entry in list.trim().split(',') {
        let (first, last) = entry.split_once('-').unwrap_or((entry, entry));
        let first = first.parse::<u32>().ok()?;
        let last = last.parse::<u32>().ok()?;
        if first > last || previous.is_some_and(|end| first <= end) {
            return None;
        }
        count += u64::from(last - first) + 1;
        previous = Some(last);
    }
    Some(count)
}

fn memory_page_size() -> io::Result<u64> {
    // SAFETY: sysconf is a read-only process query.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return Err(io::Error::other(
            "cannot determine memory accounting page size",
        ));
    }
    Ok(page as u64)
}

#[cfg(test)]
fn limit_text(value: Option<u64>) -> String {
    value.map_or_else(|| "max".into(), |value| value.to_string())
}

fn open_mount(path: &Path) -> io::Result<OwnedFd> {
    let fd = internal_fd(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)?
            .into(),
    )?;
    verify_cgroup(&fd)?;
    Ok(fd)
}

fn verify_cgroup(fd: &OwnedFd) -> io::Result<()> {
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fd is live and filesystem is valid writable output storage.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), filesystem.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatfs initialized filesystem.
    if unsafe { filesystem.assume_init() }.f_type != 0x6367_7270 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "delegation is not on a cgroup v2 filesystem",
        ));
    }
    Ok(())
}

fn open_at(directory: &OwnedFd, name: &CStr, flags: i32) -> io::Result<OwnedFd> {
    // SAFETY: directory and name are live; no creation flags require a mode.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returns a uniquely owned descriptor.
    internal_fd(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn duplicate(fd: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: fcntl duplicates the live descriptor into a new owned fd.
    let result = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(result) })
}

fn set_and_check(directory: &OwnedFd, name: &CStr, value: &str) -> io::Result<()> {
    let fd = open_at(directory, name, libc::O_WRONLY)?;
    write_command(&fd, format!("{value}\n").as_bytes())?;
    let actual = read_control(directory, name)?;
    if actual.trim() != value {
        return Err(invalid_data(&format!(
            "{} readback mismatch: expected {value}, got {:?}",
            name.to_string_lossy(),
            actual.trim()
        )));
    }
    Ok(())
}

fn write_command(fd: &OwnedFd, value: &[u8]) -> io::Result<()> {
    loop {
        // SAFETY: the descriptor and complete input buffer are valid. A
        // cgroup command is deliberately submitted in one write syscall.
        let result = unsafe { libc::write(fd.as_raw_fd(), value.as_ptr().cast(), value.len()) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result as usize != value.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short cgroup control write",
            ));
        }
        return Ok(());
    }
}

fn read_control(directory: &OwnedFd, name: &CStr) -> io::Result<String> {
    read_file(&File::from(open_at(directory, name, libc::O_RDONLY)?))
}

fn read_file(file: &File) -> io::Result<String> {
    let mut text = String::new();
    file.take(65_537).read_to_string(&mut text)?;
    if text.len() > 65_536 {
        return Err(invalid_data("oversized cgroup control contents"));
    }
    Ok(text)
}

fn counters(text: &str) -> io::Result<BTreeMap<&str, u64>> {
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let mut columns = line.split_whitespace();
        let key = columns
            .next()
            .ok_or_else(|| invalid_data("empty cgroup counter line"))?;
        let value = columns
            .next()
            .ok_or_else(|| invalid_data("missing cgroup counter value"))?
            .parse::<u64>()
            .map_err(|_| invalid_data("invalid cgroup counter value"))?;
        if columns.next().is_some() || values.insert(key, value).is_some() {
            return Err(invalid_data("duplicate or malformed cgroup counter"));
        }
    }
    Ok(values)
}

fn required(values: &BTreeMap<&str, u64>, key: &str) -> io::Result<u64> {
    values
        .get(key)
        .copied()
        .ok_or_else(|| invalid_data(&format!("missing cgroup counter {key}")))
}

fn read_events(directory: &OwnedFd) -> io::Result<CgroupEvents> {
    let memory_text = read_control(directory, c"memory.events.local")?;
    let pids_text = read_control(directory, c"pids.events")?;
    let memory = counters(&memory_text)?;
    let pids = counters(&pids_text)?;
    Ok(CgroupEvents {
        memory_oom: required(&memory, "oom")?,
        memory_oom_kill: required(&memory, "oom_kill")?,
        pids_max: required(&pids, "max")?,
    })
}

fn populated(directory: &OwnedFd) -> io::Result<bool> {
    populated_text(&read_control(directory, c"cgroup.events")?)
}

fn populated_text(text: &str) -> io::Result<bool> {
    match required(&counters(text)?, "populated")? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid_data("invalid cgroup populated value")),
    }
}

fn descriptor_stat(fd: &OwnedFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fd is valid and stat points to writable storage.
    if unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

fn unlink_directory(parent: &OwnedFd, name: &CStr) -> io::Result<()> {
    // SAFETY: live descriptor and relative name; only an empty directory can
    // be removed, and symlinks are not followed by AT_REMOVEDIR.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegation_uses_only_exact_current_user_ancestor() {
        assert_eq!(
            delegated_path(
                "0::/user.slice/user-42.slice/user@42.service/app.slice/job.scope\n",
                42
            )
            .unwrap(),
            Some("user.slice/user-42.slice/user@42.service".into())
        );
        for value in [
            "0::/",
            "0::/non-systemd",
            "0::/non-systemd/user@42.service",
            "0::/user@43.service",
            "0::/prefix-user@42.service",
            "0::/user@42.service-extra",
            "3:memory:/user@42.service",
        ] {
            assert_eq!(delegated_path(value, 42).unwrap(), None, "{value}");
        }
    }

    #[test]
    fn malformed_memberships_cannot_degrade() {
        for value in [
            "0::relative",
            "0:://user@42.service",
            "0::/./user@42.service",
            "0::/user@42.service/../x",
            "0::/user@42.service/",
            "0::/user@42.service\0",
            "0::/user@42.service\n0::/user@42.service",
        ] {
            assert!(delegated_path(value, 42).is_err(), "{value}");
        }
    }

    #[test]
    fn counter_parser_is_keyed_and_rejects_ambiguity() {
        let parsed = counters("oom_kill 2\nnew_field 9\noom 4\n").unwrap();
        assert_eq!(required(&parsed, "oom").unwrap(), 4);
        assert_eq!(required(&parsed, "oom_kill").unwrap(), 2);
        assert!(required(&parsed, "missing").is_err());
        for value in [
            "max 1\nmax 2",
            "max -1",
            "max NaN",
            "max",
            "max 1 trailing",
            "\n",
        ] {
            assert!(counters(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn memory_limit_never_rounds_up() {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        assert_eq!(memory_limit(None).unwrap(), None);
        assert_eq!(memory_limit(Some(page * 3 + 1)).unwrap(), Some(page * 3));
        assert!(memory_limit(Some(0)).is_err());
        assert!(memory_limit(Some(page - 1)).is_err());
        assert!(CgroupLease::create_for_current_user(None, Some(0)).is_err());
    }

    #[test]
    fn policy_cgroup_limits_reject_unrepresentable_values_without_rounding() {
        let page = memory_page_size().unwrap();
        let policy = hypershell_core::policy::PolicyDeclaration::parse(include_str!(
            "../../../../profiles/default.toml"
        ))
        .unwrap();
        let defaults = &policy.document().resources;
        assert_eq!(
            CgroupResourceLimits::for_policy(defaults)
                .unwrap()
                .cpu_quota_usec,
            CPU_PERIOD_USEC
        );

        for (resources, field) in [
            (
                Resources {
                    memory_max: page + 1,
                    ..defaults.clone()
                },
                "resources.memory_max",
            ),
            (
                Resources {
                    swap_max: page - 1,
                    ..defaults.clone()
                },
                "resources.swap_max",
            ),
            (
                Resources {
                    cpu_max: u64::MAX,
                    ..defaults.clone()
                },
                "resources.cpu_max",
            ),
        ] {
            let error = CgroupResourceLimits::for_policy(&resources).unwrap_err();
            assert!(error.to_string().contains(field), "{error}");
        }
    }

    #[test]
    fn minimum_process_count_depends_on_pid_mode() {
        let policy = hypershell_core::policy::PolicyDeclaration::parse(include_str!(
            "../../../../profiles/default.toml"
        ))
        .unwrap();
        let mut profile = policy.document().resources.clone();
        for n in [1, 2, 3] {
            let job = JobResourceLimits {
                max_processes: Some(n),
                ..Default::default()
            };
            assert!(CgroupResourceLimits::for_job(&profile, job, false).is_ok());
            assert_eq!(
                CgroupResourceLimits::for_job(&profile, job, true).is_ok(),
                n == 3
            );
        }
        profile.pids_max = 2;
        assert!(CgroupResourceLimits::for_job(&profile, Default::default(), true).is_err());
    }

    #[test]
    fn subpage_request_names_the_job_field_and_minimum() {
        let policy = hypershell_core::policy::PolicyDeclaration::parse(include_str!(
            "../../../../profiles/default.toml"
        ))
        .unwrap();
        let page = memory_page_size().unwrap();
        let job = JobResourceLimits {
            max_memory_bytes: Some(page - 1),
            ..Default::default()
        };
        let error = CgroupResourceLimits::effective(&policy.document().resources, job, 1)
            .unwrap_err()
            .to_string();
        assert!(error.contains("max_memory_bytes"), "{error}");
        assert!(error.contains(&format!("{page} bytes")), "{error}");
    }

    #[test]
    fn online_cpu_list_counts_ranges_and_rejects_invalid_input() {
        assert_eq!(count_online_cpus("7\n"), Some(1));
        assert_eq!(count_online_cpus("0-3,8,10-11\n"), Some(7));
        for list in ["", "0,", "0-x", "2-1", "0-3,3", "2,1", "4294967296"] {
            assert_eq!(count_online_cpus(list), None, "{list:?}");
        }
    }

    #[test]
    fn job_limits_are_machine_relative_and_profile_bounded() {
        let policy = hypershell_core::policy::PolicyDeclaration::parse(include_str!(
            "../../../../profiles/default.toml"
        ))
        .unwrap();
        let mut profile = policy.document().resources.clone();
        profile.memory_max = 4 << 30;
        profile.cpu_max = 6400;
        profile.pids_max = 512;
        let page = memory_page_size().unwrap();
        let mut job = JobResourceLimits::default();
        for n in [1, 2, 16, 64] {
            let limits = CgroupResourceLimits::effective(&profile, job, n).unwrap();
            assert_eq!(
                (limits.cpu_quota_usec, limits.memory_max, limits.pids_max),
                (50000 * n, 2 << 30, 128)
            );
        }
        profile.cpu_max = 100;
        profile.pids_max = 32;
        profile.memory_max = page * 2;
        let check = |j| CgroupResourceLimits::effective(&profile, j, 16);
        assert_eq!(
            check(job).unwrap(),
            CgroupResourceLimits::for_policy(&profile).unwrap()
        );
        job.max_memory_bytes = Some(page + 1);
        job.max_cpu_percent = Some(6);
        job.max_processes = Some(32);
        assert_eq!(check(job).unwrap().memory_max, page);
        assert_eq!(check(job).unwrap().cpu_max, 96);
        for bytes in [page - 1, page * 2 + 1] {
            assert!(check(JobResourceLimits {
                max_memory_bytes: Some(bytes),
                ..job
            })
            .is_err());
        }
        assert!(check(JobResourceLimits {
            max_processes: Some(33),
            ..job
        })
        .is_err());
        assert!(check(JobResourceLimits {
            max_cpu_percent: Some(7),
            ..job
        })
        .is_err());
    }
    #[test]
    fn ordinary_filesystem_is_never_delegation() {
        assert_eq!(
            open_mount(Path::new("/tmp")).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn failed_configuration_removes_only_created_leaf() {
        let root =
            std::env::temp_dir().join(format!("hypershell-cgroup-unit-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let unrelated = root.join("unrelated");
        fs::create_dir(&unrelated).unwrap();
        let parent: OwnedFd = File::open(&root).unwrap().into();
        let leaf = Leaf::create(parent, &root).unwrap();
        let path = leaf.path.clone();
        assert!(CgroupLease::configure(leaf, &[(c"memory.max", "4096".into())]).is_err());
        assert!(!path.exists());
        assert!(unrelated.is_dir());
        fs::remove_dir(unrelated).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn cleanup_refuses_replaced_leaf_identity() {
        let root =
            std::env::temp_dir().join(format!("hypershell-cgroup-identity-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let parent: OwnedFd = File::open(&root).unwrap().into();
        let mut leaf = Leaf::create(parent, &root).unwrap();
        let saved = root.join("saved");
        fs::rename(&leaf.path, &saved).unwrap();
        fs::create_dir(&leaf.path).unwrap();
        assert!(leaf.remove().is_err());
        assert!(leaf.path.is_dir());
        fs::remove_dir(&leaf.path).unwrap();
        fs::remove_dir(saved).unwrap();
        drop(leaf);
        fs::remove_dir(root).unwrap();
    }
}
