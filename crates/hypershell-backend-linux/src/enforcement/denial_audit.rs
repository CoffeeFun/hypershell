//! Deny-only notifications. The kernel still matches the complete original
//! policy. No user pointers, emulation, descriptor injection or CONTINUE.
use super::{launcher, seccomp, LaunchPlan};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs, io,
    os::fd::{AsRawFd, OwnedFd},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// One job. Callbacks must never block the responder on log I/O.
pub trait DenialObserver: Send + Sync + std::fmt::Debug {
    fn active(&self);
    fn unavailable(&self, reason: String);
    fn replied(&self, status: ReplyStatus);
    fn record(&self, event: DenialEvent);
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplyStatus {
    Sent,
    Cancelled,
    Failed,
}

#[derive(Debug, Serialize)]
pub struct DenialEvent {
    pub count: u64,
    reply_status: ReplyStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_errno: Option<i32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    summary: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overflow: Option<u64>,
    #[serde(flatten)]
    decision: Option<Decision>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
enum Decision {
    // Even when the grouping window is full, identify a failed reply.
    Untracked {
        tid: u32,
        syscall: &'static str,
    },
    Tracked {
        tid: u32,
        pid: Option<u32>,
        process_name: Option<String>,
        comm: Option<String>,
        entry: String,
        syscall: &'static str,
        mechanism: &'static str,
        rule: &'static str,
        target: Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        target_process_name: Option<String>,
        errno: i32,
        first_ms: u64,
    },
}

pub(super) struct Handoff {
    pub parent: OwnedFd,
    pub child: OwnedFd,
    pub filter: Vec<libc::sock_filter>,
}

impl Handoff {
    pub fn prepare(plan: &LaunchPlan) -> Option<Self> {
        let audit = plan.denials.as_ref()?;
        Self::open(plan)
            .inspect_err(|e| audit.unavailable(e.to_string()))
            .ok()
    }

    fn open(plan: &LaunchPlan) -> io::Result<Self> {
        let policy = &plan.snapshot.declaration().syscalls;
        if policy.action != crate::syscalls::Action::Errno
            || policy
                .additional_deny
                .iter()
                .chain(&plan.snapshot.job_restrictions().additional_deny)
                .any(|n| matches!(n.as_str(), "sendmsg" | "close"))
        {
            return Err(io::Error::other(
                "static policy required for action or handoff",
            ));
        }
        let mut sizes: libc::seccomp_notif_sizes = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_GET_NOTIF_SIZES,
                0,
                &mut sizes,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if sizes.seccomp_notif as usize != size_of::<libc::seccomp_notif>()
            || sizes.seccomp_notif_resp as usize != size_of::<libc::seccomp_notif_resp>()
            || sizes.seccomp_data as usize != size_of::<libc::seccomp_data>()
        {
            return Err(io::Error::other("unsupported notification ABI"));
        }
        let filter = seccomp::with_denial_audit(&plan.seccomp);
        if filter.len() > 4096 {
            return Err(io::Error::other("filter size limit"));
        }
        let (parent, child) =
            launcher::socketpair_type(libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK)?;
        Ok(Self {
            parent,
            child,
            filter,
        })
    }
}

const PENDING: i16 = libc::POLLIN | libc::POLLOUT;
const STALL: Duration = Duration::from_millis(250);

struct Responder {
    fd: OwnedFd,
    audit: Arc<dyn DenialObserver>,
    entry: String,
    progress: AtomicU64,
    stop: AtomicBool,
}

impl Responder {
    fn poll(&self, timeout: i32) -> io::Result<i16> {
        let mut p = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: PENDING,
            revents: 0,
        };
        if unsafe { libc::poll(&mut p, 1, timeout) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        if p.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("seccomp poll error"));
        }
        Ok(p.revents)
    }

    fn serve(&self, rules: HashMap<u32, (&'static str, &'static str)>) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let mut groups = Groups::new(self.audit.as_ref(), &self.entry);
        while !self.stop.load(Ordering::Acquire) {
            let events = self.poll(100)?;
            if events & libc::POLLHUP != 0 {
                break;
            }
            groups.rotate();
            if events & libc::POLLIN == 0 {
                continue;
            }
            let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
            if unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut req) } < 0 {
                let error = io::Error::last_os_error();
                if matches!(error.raw_os_error(), Some(libc::EINTR | libc::ENOENT)) {
                    continue;
                }
                return Err(error);
            }
            let &(name, rule) = rules
                .get(&(req.data.nr as u32))
                .ok_or_else(|| io::Error::other("unexpected notification"))?;
            let key = Key::new(req.pid, name, req.data.args);
            let first = groups.first(&key, rule);
            let reply = libc::seccomp_notif_resp {
                id: req.id,
                val: 0,
                error: -libc::EPERM,
                flags: 0,
            };
            let result = unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND, &reply) };
            let err = (result < 0).then(io::Error::last_os_error);
            self.progress.fetch_add(1, Ordering::Release);
            let errno = err.as_ref().and_then(io::Error::raw_os_error);
            let status = match errno {
                None => ReplyStatus::Sent,
                Some(libc::ENOENT) => ReplyStatus::Cancelled,
                Some(_) => ReplyStatus::Failed,
            };
            // Count the kernel result even if a group never flushes.
            self.audit.replied(status);
            groups.record(key, first, status, errno);
            if let Some(e) = err.filter(|_| errno != Some(libc::ENOENT)) {
                return Err(e);
            }
        }
        Ok(())
    }
}

// Never retain unused registers or user-space addresses in the grouping key.
#[derive(Hash, PartialEq, Eq)]
struct Key {
    tid: u32,
    program: Option<String>,
    target_program: Option<String>,
    name: &'static str,
    args: [i32; 3],
}

fn executable_name(path: String) -> Option<String> {
    let exe = fs::read_link(path).ok()?;
    exe.file_name()?.to_str().map(str::to_owned)
}

// Zero denotes the caller only for specific syscalls. Group, user and
// descriptor selectors must never be interpreted as process IDs.
fn target_id(name: &str, [a, b, _]: [i32; 3]) -> Option<i32> {
    match name {
        "setsid" => Some(0),
        "kill" | "tkill" | "rt_sigqueueinfo" if a > 0 => Some(a),
        "tgkill" | "rt_tgsigqueueinfo" if a > 0 && b > 0 => Some(a),
        "setpriority" if a == 0 => Some(b), // PRIO_PROCESS
        "ioprio_set" if a == 1 => Some(b),  // IOPRIO_WHO_PROCESS
        "setpgid" | "prlimit64" | "sched_setparam" | "sched_setscheduler" | "sched_setaffinity"
        | "sched_setattr" => Some(a),
        _ => None,
    }
    .filter(|id| *id >= 0)
}

impl Key {
    fn new(tid: u32, name: &'static str, raw: [u64; 6]) -> Self {
        let [a, b, c, ..] = raw.map(|v| v as i32);
        let args = match name {
            "setsid" => [0; 3],
            "sched_setparam" | "sched_setattr" | "sched_setaffinity" => [a, 0, 0],
            "tgkill" | "rt_tgsigqueueinfo" | "setpriority" | "ioprio_set" | "socket"
            | "socketpair" => [a, b, c],
            _ => [a, b, 0],
        };
        // exec can preserve the TID. Sample the program before replying, even
        // on a repeated denial. Never use this best-effort name for enforcement.
        let program = executable_name(format!("/proc/{tid}/exe")).or_else(|| {
            fs::read_to_string(format!("/proc/{tid}/comm"))
                .ok()
                .map(|name| name.trim_end().to_owned())
        });
        // The argument belongs to the caller's PID namespace. Never fall
        // back to the same number in the listener's /proc.
        let target_program = match target_id(name, args) {
            Some(0) => program.clone(),
            Some(id) => executable_name(format!("/proc/{tid}/root/proc/{id}/exe")),
            None => None,
        };
        Self {
            tid,
            program,
            target_program,
            name,
            args,
        }
    }

    fn target(&self) -> Value {
        let [a, b, c] = self.args;
        match self.name {
            "setsid" => json!({"self":true}),
            "setpgid" => json!({"pid":a,"pgid":b}),
            "socket" | "socketpair" => json!({"family":a,"type":b,"protocol":c}),
            "pidfd_send_signal" => json!({"pidfd":a,"signal":b}),
            "tkill" => json!({"tid":a,"signal":b}),
            "kill" | "rt_sigqueueinfo" => json!({"pid":a,"signal":b}),
            "tgkill" | "rt_tgsigqueueinfo" => json!({"pid":a,"tid":b,"signal":c}),
            "setpriority" | "ioprio_set" => json!({"which":a,"who":b,"priority":c}),
            "prlimit64" => json!({"pid":a,"resource":b}),
            "sched_setscheduler" => json!({"pid":a,"policy":b}),
            _ => json!({"pid":a}),
        }
    }
}

struct Groups<'a> {
    sink: &'a dyn DenialObserver,
    entry: &'a str,
    start: Instant,
    entries: HashMap<Key, (Decision, u64)>,
    overflow: u64,
}
impl<'a> Groups<'a> {
    fn new(sink: &'a dyn DenialObserver, entry: &'a str) -> Self {
        Self {
            sink,
            entry,
            start: Instant::now(),
            entries: HashMap::new(),
            overflow: 0,
        }
    }
    fn first(&self, key: &Key, rule: &'static str) -> Option<Decision> {
        if self.entries.len() >= 256 || self.entries.contains_key(key) {
            return None;
        }
        let status = fs::read_to_string(format!("/proc/{}/status", key.tid)).unwrap_or_default();
        let field = |prefix: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(prefix))
                .map(str::trim)
        };
        let pid = field("Tgid:").and_then(|v| v.parse::<u32>().ok());
        let comm = field("Name:").map(str::to_owned);
        Some(Decision::Tracked {
            tid: key.tid,
            pid,
            process_name: key.program.clone().or_else(|| comm.clone()),
            comm,
            entry: self.entry.to_owned(),
            syscall: key.name,
            mechanism: "seccomp",
            rule,
            target: key.target(),
            target_process_name: key.target_program.clone(),
            errno: libc::EPERM,
            first_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        })
    }
    fn record(
        &mut self,
        key: Key,
        first: Option<Decision>,
        status: ReplyStatus,
        error: Option<i32>,
    ) {
        if error.is_some() {
            let decision = first
                .or_else(|| self.entries.get(&key).map(|e| e.0.clone()))
                .unwrap_or(Decision::Untracked {
                    tid: key.tid,
                    syscall: key.name,
                });
            self.sink.record(DenialEvent {
                decision: Some(decision),
                reply_status: status,
                reply_errno: error,
                count: 0,
                summary: false,
                overflow: None,
            });
        } else if let Some(decision) = first {
            self.sink
                .record(DenialEvent::sent(decision.clone(), 1, false));
            self.entries.insert(key, (decision, 0));
        } else if let Some((_, repeat)) = self.entries.get_mut(&key) {
            *repeat += 1;
        } else {
            self.overflow += 1;
        }
    }
    fn rotate(&mut self) {
        if self.start.elapsed() >= Duration::from_secs(5) {
            self.flush();
        }
    }
    fn flush(&mut self) {
        for (_, (decision, repeat)) in self.entries.drain() {
            if repeat > 0 {
                self.sink.record(DenialEvent::sent(decision, repeat, true));
            }
        }
        if self.overflow > 0 {
            self.sink.record(DenialEvent {
                count: self.overflow,
                overflow: Some(self.overflow),
                reply_status: ReplyStatus::Sent,
                reply_errno: None,
                summary: false,
                decision: None,
            });
            self.overflow = 0;
        }
        self.start = Instant::now();
    }
}
impl DenialEvent {
    /// Summary status is independent of the count (one repeat is enough).
    pub fn event_name(&self) -> &'static str {
        match self.reply_status {
            ReplyStatus::Cancelled => "SyscallCancelled",
            ReplyStatus::Failed => "SyscallReplyFailed",
            ReplyStatus::Sent if self.summary || self.overflow.is_some() => "SyscallDeniedSummary",
            ReplyStatus::Sent => "SyscallDenied",
        }
    }

    fn sent(decision: Decision, count: u64, summary: bool) -> Self {
        Self {
            decision: Some(decision),
            count,
            summary,
            overflow: None,
            reply_status: ReplyStatus::Sent,
            reply_errno: None,
        }
    }
}

impl Drop for Groups<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

// The launcher retains its own reference to the descriptor through reaping.
// A stopped responder therefore cannot turn EPERM into ENOSYS for live jobs.
pub(super) struct Listener {
    shared: Arc<Responder>,
    worker: Option<JoinHandle<io::Result<()>>>,
    pending: Option<(u64, Instant)>,
    stopped: std::sync::mpsc::Receiver<()>,
}
impl Listener {
    pub fn start(channel: OwnedFd, plan: &LaunchPlan) -> io::Result<Option<Self>> {
        let audit = plan.denials.as_ref().expect("requested listener");
        let mut reason = 0i32;
        let n = unsafe {
            libc::recv(
                channel.as_raw_fd(),
                (&mut reason as *mut i32).cast(),
                4,
                libc::MSG_PEEK,
            )
        };
        if n == 4 {
            audit.unavailable(format!(
                "kernel-only after NEW_LISTENER: {}",
                io::Error::from_raw_os_error(reason)
            ));
            return Ok(None);
        }
        let fd = crate::network_bridge::receive_descriptor(&channel)?;
        let id = 0u64;
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &id) } != -1
            || io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
        {
            return Err(io::Error::other("invalid seccomp listener"));
        }
        let mut rules = HashMap::new();
        for (nr, name, rule) in crate::syscalls::audited_rules() {
            let contains = |v: &[String]| v.iter().any(|s| s == name);
            let rule = if contains(&plan.snapshot.job_restrictions().additional_deny) {
                "job.additional_deny"
            } else if contains(&plan.snapshot.declaration().syscalls.additional_deny) {
                "syscalls.additional_deny"
            } else {
                rule
            };
            rules.insert(nr, (name, rule));
        }
        let shared = Arc::new(Responder {
            fd,
            audit: audit.clone(),
            entry: plan
                .executable
                .to_string_lossy()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .chars()
                .take(96)
                .collect(),
            progress: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        });
        shared.poll(0)?;
        let handler = shared.clone();
        let (done, stopped) = std::sync::mpsc::channel();
        let worker = thread::Builder::new()
            .name("hs-denials".into())
            .spawn(move || {
                let outcome = handler.serve(rules);
                let _ = done.send(());
                outcome
            })?;
        audit.active();
        Ok(Some(Self {
            shared,
            worker: Some(worker),
            pending: None,
            stopped,
        }))
    }
    pub fn healthy(&mut self) -> bool {
        self.check()
            .inspect_err(|err| self.shared.audit.unavailable(err.to_string()))
            .is_ok()
    }
    fn check(&mut self) -> io::Result<()> {
        let mut flags = self.shared.poll(0)?;
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            self.worker
                .take()
                .unwrap()
                .join()
                .map_err(|_| io::Error::other("seccomp responder panicked"))??;
            // The last task may have exited between poll and is_finished.
            // Only a fresh post-join observation can distinguish a normal HUP.
            flags = self.shared.poll(0)?;
            if flags & libc::POLLHUP == 0 {
                return Err(io::Error::other("responder stopped"));
            }
        }
        if flags & PENDING != 0 {
            let now = self.shared.progress.load(Ordering::Acquire);
            let (last, since) = self.pending.get_or_insert((now, Instant::now()));
            if *last != now {
                *last = now;
                *since = Instant::now();
            } else if since.elapsed() >= STALL {
                return Err(io::Error::other("pending seccomp request stalled"));
            }
        } else {
            self.pending = None;
        }
        Ok(())
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            if self.stopped.recv_timeout(STALL).is_ok() || worker.is_finished() {
                match worker.join() {
                    Ok(Ok(())) => (),
                    Ok(Err(e)) => self.shared.audit.unavailable(e.to_string()),
                    Err(_) => self.shared.audit.unavailable("responder panicked".into()),
                }
            } else {
                self.shared
                    .audit
                    .unavailable("responder shutdown timeout".into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct Sink(Mutex<Vec<Value>>);

    impl DenialObserver for Sink {
        fn active(&self) {}
        fn unavailable(&self, reason: String) {
            panic!("{reason}")
        }
        fn replied(&self, _: ReplyStatus) {}
        fn record(&self, event: DenialEvent) {
            self.0
                .lock()
                .unwrap()
                .push(serde_json::to_value(event).unwrap());
        }
    }

    #[test]
    fn event_names_follow_reply_and_summary_not_count() {
        let mut event = DenialEvent::sent(
            Decision::Untracked {
                tid: 3,
                syscall: "kill",
            },
            1,
            false,
        );
        assert_eq!(event.event_name(), "SyscallDenied");
        event.summary = true;
        assert_eq!(event.event_name(), "SyscallDeniedSummary");
        event.summary = false;
        event.overflow = Some(1);
        assert_eq!(event.event_name(), "SyscallDeniedSummary");
        event.overflow = None;
        event.reply_status = ReplyStatus::Failed;
        assert_eq!(event.event_name(), "SyscallReplyFailed");
        event.reply_status = ReplyStatus::Cancelled;
        assert_eq!(event.event_name(), "SyscallCancelled");
    }

    #[test]
    fn target_ids_respect_syscall_selectors() {
        for (name, a, b, expected) in [
            ("setsid", 7, 0, Some(0)),
            ("setpgid", 0, 7, Some(0)),
            ("kill", 7, 0, Some(7)),
            ("kill", 0, 0, None),
            ("kill", -7, 0, None),
            ("tkill", 7, 0, Some(7)),
            ("tgkill", 7, 9, Some(7)),
            ("rt_tgsigqueueinfo", -1, 9, None),
            ("prlimit64", 7, 1, Some(7)),
            ("sched_setparam", -1, 0, None),
            ("setpriority", 0, 7, Some(7)),
            ("setpriority", 1, 7, None),
            ("ioprio_set", 1, 7, Some(7)),
            ("ioprio_set", 2, 7, None),
            ("pidfd_send_signal", 7, 0, None),
            ("socket", 2, 3, None),
        ] {
            assert_eq!(target_id(name, [a, b, 0]), expected, "{name}({a}, {b})");
        }
    }

    #[test]
    fn denial_groups_separate_programs_on_the_same_thread() {
        let sink = Sink::default();
        let mut groups = Groups::new(&sink, "test");
        for name in ["python3", "python3", "perl"] {
            let mut key = Key::new(std::process::id(), "setpgid", [0; 6]);
            key.program = Some(name.to_owned());
            let first = groups.first(&key, "noninteractive");
            groups.record(key, first, ReplyStatus::Sent, None);
        }
        assert_eq!(sink.0.lock().unwrap().len(), 2);
        drop(groups);
        let rows = sink.0.lock().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["process_name"], "python3");
        assert_eq!(rows[1]["process_name"], "perl");
        assert_eq!(rows[2]["process_name"], "python3");
        assert_eq!(rows[2]["summary"], true);
        assert_eq!(rows[2]["count"], 1);
    }

    #[test]
    fn only_repetitions_are_aggregated_at_shutdown() {
        for n in [1, 2, 100] {
            let sink = Sink::default();
            let mut groups = Groups::new(&sink, "test");
            for _ in 0..n {
                let key = Key::new(std::process::id(), "setsid", [0; 6]);
                let first = groups.first(&key, "fixed_deny");
                groups.record(key, first, ReplyStatus::Sent, None);
            }
            assert_eq!(sink.0.lock().unwrap().len(), 1);
            drop(groups);
            let events = sink.0.lock().unwrap();
            assert_eq!(events[0]["count"], 1);
            assert_eq!(events.len(), n.min(2));
            if n > 1 {
                assert_eq!(events[1]["summary"], true);
                assert_eq!(events[1]["count"], n - 1);
            }
        }
    }

    #[test]
    fn repeated_denials_count_once_and_never_include_user_pointers() {
        let sink = Sink::default();
        let mut groups = Groups::new(&sink, "test");
        for (resource, ptr, error) in [
            (7, 11, None),
            (7, 12, None),
            (8, 13, None),
            (7, 14, Some(libc::ENOENT)),
        ] {
            let key = Key::new(
                std::process::id(),
                "prlimit64",
                [42, resource, ptr, 0, 0, 0],
            );
            let first = groups.first(&key, "sched_self_only");
            let status = if error.is_some() {
                ReplyStatus::Cancelled
            } else {
                ReplyStatus::Sent
            };
            groups.record(key, first, status, error);
        }
        drop(groups);
        let records = sink.0.lock().unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(records[0]["target"], json!({"pid":42, "resource":7}));
        assert_eq!(records[1]["target"]["resource"], 8);
        assert_eq!(records[2]["reply_status"], "cancelled");
        assert_eq!(records[2]["count"], 0);
        assert_eq!(records[3]["summary"], true);
        assert_eq!(
            records
                .iter()
                .map(|v| v["count"].as_u64().unwrap())
                .sum::<u64>(),
            3
        );
    }
}
