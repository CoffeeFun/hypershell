//! Keep the notification path free of serialization and disk I/O.
use super::*;
use hypershell_backend_linux::{DenialEvent, DenialObserver, ReplyStatus};
use hypershell_core::audit::{Envelope, EventType, SEQUENCE_SPACE};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    OnceLock,
};
use writer::Queue;

const MAX_LINE_BYTES: usize = 4096;

#[derive(Default, Debug)]
pub(super) struct Counters {
    job: OnceLock<(JobId, String)>,
    active: AtomicBool,
    sent: AtomicU64,
    written: AtomicU64,
    fallback_written: AtomicU64,
    overflow: AtomicU64,
    cancelled: AtomicU64,
    failed: AtomicU64,
}

impl Counters {
    pub fn delivery(&self, count: u64, stored: bool, delivered: bool) {
        if delivered {
            let counter = if stored {
                &self.written
            } else {
                &self.fallback_written
            };
            counter.fetch_add(count, Relaxed);
        }
    }
}

impl DenialObserver for Queue {
    fn active(&self) {
        self.stats.denials.active.store(true, Relaxed);
    }
    fn unavailable(&self, reason: String) {
        let _ = self.stats.problem.set(reason);
    }
    fn replied(&self, status: ReplyStatus) {
        let r = &self.stats.denials;
        let counter = match status {
            ReplyStatus::Sent => &r.sent,
            ReplyStatus::Cancelled => &r.cancelled,
            ReplyStatus::Failed => &r.failed,
        };
        counter.fetch_add(1, Relaxed);
    }
    fn record(&self, event: DenialEvent) {
        if let Some(count) = event.overflow {
            self.stats.denials.overflow.fetch_add(count, Relaxed);
        }
        self.denial(event);
    }
}

impl Audit {
    pub(crate) fn denial_observer(&self) -> Option<Arc<dyn DenialObserver>> {
        match &self.transport {
            Transport::Queued(session) if session.notify => Some(session.queue.clone()),
            _ => None,
        }
    }
}

impl Session {
    pub fn set_job(&self, job: JobId, hash: &str) {
        let _ = self.queue.stats.denials.job.set((job, hash.to_owned()));
    }

    pub fn status(&self) -> Value {
        let stats = &self.queue.stats;
        let r = &stats.denials;
        let written = r.written.load(Relaxed);
        let sent = r.sent.load(Relaxed);
        let mut status = json!({"requested":self.requested,"active":r.active.load(Relaxed),"error":stats.problem.get(),
            "sent":sent,"written":written,"unwritten":sent.saturating_sub(written),
            "fallback_written":r.fallback_written.load(Relaxed),"rotations":stats.rotations.load(Relaxed),
            "pruned_bytes":stats.pruned_bytes.load(Relaxed),"rejected":stats.rejected.load(Relaxed),
            "overflow":r.overflow.load(Relaxed),"cancelled":r.cancelled.load(Relaxed),"failed":r.failed.load(Relaxed)});
        if self.incomplete {
            status
                .as_object_mut()
                .unwrap()
                .extend(self.failure().as_object().unwrap().clone());
        }
        status
    }
}

#[derive(serde::Serialize)]
struct Record<'a> {
    category: &'static str,
    scope: &'static str,
    job_id: JobId,
    policy_hash: &'a str,
    source: &'static str,
    event: &'static str,
    data: &'a DenialEvent,
}

impl Output {
    pub fn denial(&mut self, time: u64, event: DenialEvent, redact: bool) {
        let Some((job, hash)) = self.stats.denials.job.get() else {
            self.stats
                .problem
                .get_or_init(|| "missing audit context".into());
            return;
        };
        let mut record = Envelope::new(
            Module::Sandbox,
            EventType::Audit,
            time,
            Record {
                category: "diagnostic",
                scope: "run",
                job_id: *job,
                policy_hash: hash,
                source: "syscall-denials",
                event: event.event_name(),
                data: &event,
            },
        );
        let mut line = Vec::new();
        if !matches!(
            record.encode(&mut line, redact, MAX_LINE_BYTES - SEQUENCE_SPACE),
            Ok(true)
        ) {
            self.stats
                .problem
                .get_or_init(|| "diagnostics record too large".into());
            return;
        }
        self.write(line, Some(event.count));
    }
}
