//! One bounded queue per run. Only its consumer touches the log or advances sequence.
use super::*;
use hypershell_core::audit::number_line;
use std::{
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
        mpsc::{self, Receiver, SyncSender, TrySendError},
        Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

const CAPACITY: usize = 512;
// Probe, expansion, policy, start, limit, exit and a drain barrier.
const RESERVED: usize = 8;
pub(super) const SHUTDOWN: Duration = Duration::from_millis(100);

#[derive(Default, Debug)]
pub(super) struct Stats {
    #[cfg(target_os = "linux")]
    pub denials: denials::Counters,
    #[cfg(target_os = "linux")]
    pub scan_deadline: OnceLock<Instant>,
    #[cfg(target_os = "linux")]
    pub rotations: AtomicU64,
    #[cfg(target_os = "linux")]
    pub pruned_bytes: AtomicU64,
    pub problem: OnceLock<String>,
    accepted: AtomicU64,
    started: AtomicU64,
    completed: AtomicU64,
    pub rejected: AtomicU64,
}

// Keep the fixed-size denial in the bounded channel to avoid a heap
// allocation on the seccomp listener for every new denial.
#[allow(clippy::large_enum_variant)]
enum Message {
    Base(Vec<u8>),
    Module(Vec<u8>),
    #[cfg(target_os = "linux")]
    Denial(u64, hypershell_backend_linux::DenialEvent),
    Drain(mpsc::Sender<()>),
}

#[derive(Debug)]
pub(super) struct Queue {
    pub stats: Arc<Stats>,
    // Closing takes the sender away from every external handle at once.
    // The consumer locks only at shutdown. Producers never wait for space.
    sender: Mutex<Option<SyncSender<Message>>>,
    pending: AtomicUsize,
}

impl Queue {
    fn send(&self, sender: &SyncSender<Message>, message: Message) -> Result<(), SubmitError> {
        sender.try_send(message).map_err(|err| match err {
            TrySendError::Full(_) => SubmitError::Full,
            TrySendError::Disconnected(_) => SubmitError::Closed,
        })?;
        self.stats.accepted.fetch_add(1, Relaxed);
        Ok(())
    }

    fn submit(&self, message: Message) -> Result<(), SubmitError> {
        let guard = self.sender.lock().unwrap();
        let sender = guard.as_ref().ok_or(SubmitError::Closed)?;
        if self.pending.load(Relaxed) >= CAPACITY {
            self.reject();
            return Err(SubmitError::Full);
        }
        self.pending.fetch_add(1, Relaxed);
        self.send(sender, message).inspect_err(|_| {
            self.pending.fetch_sub(1, Relaxed);
            self.reject();
        })
    }

    fn reject(&self) {
        self.stats.rejected.fetch_add(1, Relaxed);
        self.stats
            .problem
            .get_or_init(|| "audit queue full or closed".into());
    }

    pub fn module(&self, line: Vec<u8>) -> Result<(), SubmitError> {
        self.submit(Message::Module(line))
    }

    #[cfg(target_os = "linux")]
    pub fn denial(&self, event: hypershell_backend_linux::DenialEvent) {
        let _ = self.submit(Message::Denial(
            hypershell_core::audit::timestamp_ms(),
            event,
        ));
    }
}

pub(super) struct Session {
    pub queue: Arc<Queue>,
    sender: Option<SyncSender<Message>>,
    done: Receiver<()>,
    deadline: Option<Instant>,
    pub incomplete: bool,
    #[cfg(target_os = "linux")]
    preparing: Option<Receiver<()>>,
    #[cfg(target_os = "linux")]
    pub notify: bool,
    #[cfg(target_os = "linux")]
    pub requested: bool,
}

struct Consumer {
    queue: Arc<Queue>,
    rx: Receiver<Message>,
}

impl Drop for Consumer {
    fn drop(&mut self) {
        // A failed writer must report Closed even when pending is at capacity.
        self.queue.sender.lock().unwrap().take();
    }
}

impl Session {
    fn channel(stats: Arc<Stats>) -> (Self, Consumer, mpsc::Sender<()>) {
        let (sender, rx) = mpsc::sync_channel(CAPACITY + RESERVED);
        let (finished, done) = mpsc::channel();
        let queue = Arc::new(Queue {
            sender: Mutex::new(Some(sender.clone())),
            pending: AtomicUsize::new(0),
            stats,
        });
        (
            Self {
                queue: queue.clone(),
                sender: Some(sender),
                done,
                deadline: None,
                incomplete: false,
                #[cfg(target_os = "linux")]
                preparing: None,
                #[cfg(target_os = "linux")]
                notify: false,
                #[cfg(target_os = "linux")]
                requested: false,
            },
            Consumer { queue, rx },
            finished,
        )
    }

    pub fn start(mut output: Output, redact: bool, disabled: bool, record_denied: bool) -> Self {
        #[cfg(not(target_os = "linux"))]
        let _ = (redact, disabled, record_denied);
        let (session, consumer, finished) = Self::channel(output.stats.clone());
        #[cfg(target_os = "linux")]
        let mut session = session;
        #[cfg(target_os = "linux")]
        {
            session.requested = !disabled;
            session.notify = !disabled && record_denied;
            if !disabled && !record_denied {
                let _ = session
                    .queue
                    .stats
                    .problem
                    .set("disabled by audit policy".into());
            }
        }
        #[cfg(target_os = "linux")]
        let ready = output.file.as_ref().filter(|f| f.large_history()).map(|_| {
            let (tx, rx) = mpsc::channel();
            session.preparing = Some(rx);
            tx
        });
        let result = std::thread::Builder::new()
            .name("hs-audit-log".into())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                if let Some(file) = &mut output.file {
                    file.prime();
                }
                #[cfg(target_os = "linux")]
                if let Some(tx) = ready {
                    let _ = tx.send(());
                }
                let queue = &consumer.queue;
                for msg in &consumer.rx {
                    if let Message::Drain(ack) = msg {
                        let _ = ack.send(());
                        continue;
                    }
                    if !matches!(msg, Message::Base(_)) {
                        queue.pending.fetch_sub(1, Relaxed);
                    }
                    queue.stats.started.fetch_add(1, Relaxed);
                    match msg {
                        Message::Base(line) | Message::Module(line) => output.write(line, None),
                        #[cfg(target_os = "linux")]
                        Message::Denial(time, event) => output.denial(time, event, redact),
                        Message::Drain(_) => unreachable!(),
                    }
                    queue
                        .stats
                        .completed
                        .fetch_add(1, std::sync::atomic::Ordering::Release);
                }
                drop(output);
                let _ = finished.send(());
            });
        if let Err(e) = result {
            #[cfg(target_os = "linux")]
            {
                session.notify = false;
            }
            let _ = session
                .queue
                .stats
                .problem
                .set(format!("audit thread: {:?}", e.kind()));
        }
        session
    }

    pub fn base(&mut self, line: Vec<u8>) {
        // Overlap the census with policy preparation. On a large, cold
        // tree give it a bounded head start before the workload launches.
        #[cfg(target_os = "linux")]
        if let Some(ready) = self.preparing.take().filter(|_| self.deadline.is_none()) {
            let _ = ready.recv_timeout(rotation::PREPARE_WAIT);
        }
        if self
            .queue
            .send(self.sender.as_ref().unwrap(), Message::Base(line))
            .is_err()
        {
            self.queue.reject();
        }
    }

    fn remaining(&mut self) -> Duration {
        let deadline = self.deadline.get_or_insert_with(|| {
            let now = Instant::now();
            #[cfg(target_os = "linux")]
            let _ = self.queue.stats.scan_deadline.set(now + SHUTDOWN * 2 / 3);
            self.queue.sender.lock().unwrap().take();
            now + SHUTDOWN
        });
        deadline.saturating_duration_since(Instant::now())
    }

    // Freeze producers before taking the snapshot for SandboxExited.
    pub fn drain(&mut self) {
        self.remaining();
        // No producers remain. Skip a round trip when the writer has caught up.
        let stats = &self.queue.stats;
        let completed = stats.completed.load(std::sync::atomic::Ordering::Acquire);
        if completed != 0 && completed == stats.accepted.load(Relaxed) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        if self
            .sender
            .as_ref()
            .unwrap()
            .try_send(Message::Drain(tx))
            .is_err()
            || rx.recv_timeout(self.remaining()).is_err()
        {
            self.incomplete = true;
        }
    }

    pub fn failure(&self) -> Value {
        let stats = &self.queue.stats;
        let completed = stats.completed.load(Relaxed);
        let started = stats.started.load(Relaxed);
        json!({"flush_complete":false,"rejected":stats.rejected.load(Relaxed),
            "queued":stats.accepted.load(Relaxed).saturating_sub(started),
            "unknown":started.saturating_sub(completed),
            "error":stats.problem.get().map(String::as_str).unwrap_or("audit flush incomplete")})
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let wait = self.remaining();
        self.sender.take();
        if self.done.recv_timeout(wait).is_err() || self.incomplete {
            let mut line = Vec::new();
            if matches!(
                hypershell_core::audit::encode_line(&mut line, &self.failure(), true, 4096),
                Ok(true)
            ) {
                storage::stderr_line(&line);
            } else {
                storage::stderr_line(b"hypershell: audit flush incomplete\n");
            }
        }
    }
}

pub(super) struct Output {
    pub stats: Arc<Stats>,
    #[cfg(target_os = "linux")]
    file: Option<rotation::VolumeWriter>,
    #[cfg(not(target_os = "linux"))]
    file: Option<PlainFile>,
    fallback: Fallback,
    sequence: u64,
    #[cfg(all(target_os = "linux", test))]
    pub receiver: Option<SyncSender<Vec<u8>>>,
}

impl Output {
    pub(super) fn open(target: io::Result<Destination>) -> io::Result<Self> {
        let stats = Arc::new(Stats::default());
        let mut fallback = Fallback::new("audit");
        let mut file = None;
        let mut fail = |e: &io::Error, permanent| {
            stats
                .problem
                .get_or_init(|| format!("audit: {:?}", e.kind()));
            fallback.fail(e, permanent);
        };
        match target {
            Err(e) => fail(&e, true),
            Ok(dest) => {
                #[cfg(target_os = "linux")]
                let mut writer = rotation::VolumeWriter::new(&dest, &stats);
                #[cfg(not(target_os = "linux"))]
                let mut writer = PlainFile::new(&dest);
                match dest.open().and_then(|f| writer.attach(f)) {
                    Ok(()) => {}
                    Err(e) if !dest.managed && storage::invalid_target(&e) => return Err(e),
                    Err(e) => fail(&e, storage::invalid_target(&e)),
                }
                file = Some(writer);
            }
        }
        Ok(Self {
            file,
            stats,
            fallback,
            sequence: 0,
            #[cfg(all(target_os = "linux", test))]
            receiver: None,
        })
    }

    pub fn write(&mut self, mut line: Vec<u8>, denials: Option<u64>) {
        self.sequence += 1;
        if line.is_empty() {
            return;
        }
        if number_line(&mut line, self.sequence, MAX_RECORD_BYTES).is_err() {
            self.stats
                .problem
                .get_or_init(|| "invalid audit line".into());
            return;
        }
        #[cfg(all(target_os = "linux", test))]
        if let (Some(receiver), Some(_)) = (&self.receiver, denials) {
            let _ = receiver.try_send(line.clone());
        }
        let mut stored = false;
        if self.fallback.ready() {
            if let Some(file) = &mut self.file {
                match file.write_line(self.sequence, &line) {
                    Ok(()) => {
                        self.fallback.recovered();
                        stored = true;
                    }
                    Err(e) => {
                        self.stats
                            .problem
                            .get_or_init(|| format!("audit: {:?}", e.kind()));
                        self.fallback
                            .fail(&e, file.damaged || storage::invalid_target(&e));
                    }
                }
            }
        }
        let delivered = stored || self.fallback.emit(&line);
        #[cfg(target_os = "linux")]
        if let Some(count) = denials {
            self.stats.denials.delivery(count, stored, delivered);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (delivered, denials);
    }
}

#[cfg(not(target_os = "linux"))]
struct PlainFile {
    target: Destination,
    current: Option<File>,
    retry_len: Option<u64>,
    damaged: bool,
}

#[cfg(not(target_os = "linux"))]
impl PlainFile {
    fn new(target: &Destination) -> Self {
        Self {
            target: target.clone(),
            current: None,
            retry_len: None,
            damaged: false,
        }
    }

    fn attach(&mut self, file: File) -> io::Result<()> {
        self.current = Some(file);
        Ok(())
    }

    fn write_line(&mut self, _: u64, line: &[u8]) -> io::Result<()> {
        if self.current.is_none() {
            self.attach(self.target.open()?)?;
        }
        let file = self.current.as_mut().unwrap();
        if let Some(len) = self.retry_len {
            storage::check_retry(file, &self.target, len)?;
        }
        let mut input = line;
        while !input.is_empty() {
            match file.write(input) {
                Ok(0) => {
                    self.damaged = true;
                    return Err(io::ErrorKind::WriteZero.into());
                }
                Ok(n) => input = &input[n..],
                Err(e) => {
                    self.retry_len = file.metadata().ok().map(|m| m.len());
                    self.damaged = input.len() != line.len() || self.retry_len.is_none();
                    return Err(e);
                }
            }
        }
        self.retry_len = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypershell_core::audit::{EventType, ModuleEvent};
    use std::fs;

    fn file_path() -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "hs-mixed-{}-{}.jsonl",
            std::process::id(),
            NEXT.fetch_add(1, Relaxed)
        ))
    }

    #[test]
    fn concurrent_modules_share_order_and_close_with_outstanding_handles() {
        let path = file_path();
        let mut audit = Audit::open(
            Some(Ok(Destination::explicit(&path))),
            true,
            AuditMode::Run { no_notify: false },
            true,
        )
        .unwrap();
        let writer = audit.writer_for(Module::Gateway);
        let payload = json!({"sequence": 99, "module":"sandbox", "name":"中文\n\"引号\""});
        let record = |event| ModuleEvent {
            kind: EventType::Audit,
            event,
            data: &payload,
        };
        assert_eq!(writer.try_record(record("")), Err(SubmitError::Invalid));
        assert_eq!(
            audit.writer_for(Module::Sandbox).try_record(record("bad")),
            Err(SubmitError::Invalid)
        );
        std::thread::scope(|scope| {
            for module in [Module::Gateway, Module::Credential] {
                let writer = audit.writer_for(module);
                scope.spawn(move || {
                    for i in 0..100 {
                        writer
                            .try_record(ModuleEvent {
                                event: &format!("Message{i}"),
                                ..record("Message")
                            })
                            .unwrap();
                    }
                });
            }
            audit
                .record(Context::new("run"), AuditEvent::SandboxStarted)
                .unwrap();
        });
        drop(audit);
        assert_eq!(writer.try_record(record("late")), Err(SubmitError::Closed));
        let contents = fs::read_to_string(&path).unwrap();
        fs::remove_file(path).unwrap();
        let mut ids = std::collections::HashSet::new();
        let mut hostname = None;
        for (i, line) in contents.lines().enumerate() {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["sequence"], i + 1);
            assert_eq!(
                row["hostname"],
                *hostname.get_or_insert_with(|| row["hostname"].clone())
            );
            assert!(row["hostname"].is_string());
            assert!(row.get("system").is_none());
            assert!(ids.insert((row["module"].clone(), row["event"].clone())));
            if row["module"] != "sandbox" {
                assert_eq!(row["data"], payload);
            }
        }
        assert_eq!(ids.len(), 201);
    }

    #[test]
    fn stalled_writer_reserves_base_and_reports_unknown_once() {
        let stats = Arc::new(Stats::default());
        let (mut session, consumer, _done) = Session::channel(stats.clone());
        stats.problem.set("storage error".into()).unwrap();
        for _ in 0..CAPACITY {
            session.queue.module(vec![]).unwrap();
        }
        assert_eq!(session.queue.module(vec![]), Err(SubmitError::Full));
        session.base(vec![]);
        consumer.rx.recv().unwrap();
        stats.started.store(1, Relaxed);
        let start = Instant::now();
        session.drain();
        assert!(session.incomplete);
        let report = session.failure();
        assert_eq!(report["error"], "storage error");
        assert_eq!(report["flush_complete"], false);
        assert_eq!(report["rejected"], 1);
        assert_eq!(report["queued"], CAPACITY);
        assert_eq!(report["unknown"], 1);
        drop(session);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn drain_closes_producers_without_waking_an_idle_writer() {
        let (mut session, consumer, done) = Session::channel(Arc::default());
        session.base(Vec::new());
        consumer.rx.recv().unwrap();
        session.queue.stats.completed.store(1, Relaxed);
        session.drain();
        assert!(!session.incomplete);
        assert!(consumer.rx.try_recv().is_err());
        assert_eq!(session.queue.module(vec![]), Err(SubmitError::Closed));
        done.send(()).unwrap();
    }

    #[test]
    fn disconnected_writer_does_not_accept_more_events() {
        let (mut session, consumer, done) = Session::channel(Arc::default());
        for _ in 0..CAPACITY {
            session.queue.module(Vec::new()).unwrap();
        }
        drop((consumer, done));
        assert_eq!(session.queue.module(vec![]), Err(SubmitError::Closed));
        session.drain();
        assert!(session.incomplete);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reply_counts_do_not_depend_on_writer_progress() {
        use hypershell_backend_linux::{DenialObserver, ReplyStatus};
        let (session, _rx, done) = Session::channel(Arc::default());
        for status in [
            ReplyStatus::Sent,
            ReplyStatus::Sent,
            ReplyStatus::Cancelled,
            ReplyStatus::Failed,
        ] {
            session.queue.replied(status);
        }
        let status = session.status();
        assert_eq!(status["unwritten"], 2);
        assert_eq!(status["cancelled"], 1);
        assert_eq!(status["failed"], 1);
        done.send(()).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_error_is_retained_and_diagnostic_is_forwarded_on_fallback() {
        let mut output = Output::open(Err(io::ErrorKind::PermissionDenied.into())).unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        output.receiver = Some(tx);
        output.write(b"{\"event\":\"SyscallDenied\"}\n".to_vec(), Some(1));
        assert_eq!(
            rx.try_recv().unwrap(),
            b"{\"event\":\"SyscallDenied\",\"sequence\":1}\n"
        );
        assert_eq!(
            output.stats.problem.get().unwrap(),
            "audit: PermissionDenied"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mock_receiver_only_observes_sanitized_diagnostics_and_cannot_block_writes() {
        for redact in [true, false] {
            let path = file_path();
            let mut output = Output::open(Ok(Destination::explicit(&path))).unwrap();
            let (tx, rx) = mpsc::sync_channel(2);
            output.receiver = Some(tx);
            let send = |out: &mut Output, n| {
                let mut line = vec![];
                let event = if n == 1 {
                    "SyscallDenied"
                } else {
                    "SyscallDeniedSummary"
                };
                let data = json!({"event":event,"data":{"process_name":"token=example","count":n}});
                assert!(
                    hypershell_core::audit::encode_line(&mut line, &data, redact, 4096).unwrap()
                );
                out.write(line, Some(n));
            };
            for n in [1, 99, 1] {
                send(&mut output, n);
            }
            let observed = [rx.recv().unwrap(), rx.recv().unwrap()].concat();
            assert_eq!(
                String::from_utf8_lossy(&observed).contains("example"),
                !redact
            );
            drop(rx);
            send(&mut output, 1);
            drop(output);
            let file = fs::read(&path).unwrap();
            fs::remove_file(path).unwrap();
            assert!(file.starts_with(&observed));
            assert_eq!(file.iter().filter(|&&b| b == b'\n').count(), 4);
        }
    }
}
