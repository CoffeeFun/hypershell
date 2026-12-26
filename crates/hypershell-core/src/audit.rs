//! Typed, payload-free audit records and a fail-stop JSONL writer.
//!
//! These events describe observations made by the control plane. In particular,
//! policy compilation does not prove that the child installed enforcement.
//! The writer adds sequence numbers for ordering, not a tamper-proof hash chain.

mod redact;
mod system;
pub use redact::encode_line;

use crate::{
    backend::{BackendProbe, PreparationReport},
    execution::{JobId, TerminationReason},
    policy::{ExpansionEntry, Limits, PolicySnapshot},
};
use serde::Serialize;
use std::{
    io::{self, Write},
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};

/// A record contains bounded control-plane metadata, never workload output.
pub const MAX_RECORD_BYTES: usize = 64 * 1024;

/// Origin and meaning are independent. A warning need not be an alert.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Module {
    Sandbox,
    Gateway,
    Credential,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EventType {
    Audit,
    Alert,
}

pub fn timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

static HOSTNAME: LazyLock<Option<&str>> = LazyLock::new(system::hostname);

/// Common JSONL fields. Only the consumer assigns sequence numbers.
#[derive(Serialize)]
pub struct Envelope<T> {
    schema: u8,
    module: Module,
    #[serde(rename = "type")]
    kind: EventType,
    timestamp_ms: u64,
    hypershell_pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<&'static str>,
    #[serde(flatten)]
    payload: T,
}

impl<T> Envelope<T> {
    pub fn new(module: Module, kind: EventType, timestamp_ms: u64, payload: T) -> Self {
        Self {
            schema: 1,
            module,
            kind,
            timestamp_ms,
            hypershell_pid: std::process::id(),
            hostname: *HOSTNAME,
            payload,
        }
    }
}

impl<T: Serialize> Envelope<T> {
    /// Preserve the original event if the optional hostname exceeds the budget.
    pub fn encode(&mut self, buf: &mut Vec<u8>, redact: bool, limit: usize) -> io::Result<bool> {
        if encode_line(buf, self, redact, limit)? {
            return Ok(true);
        }
        let Some(hostname) = self.hostname.take() else {
            return Ok(false);
        };
        let result = encode_line(buf, self, redact, limit);
        self.hostname = Some(hostname);
        result
    }
}

/// A module can supply only the event name, kind and a nested data object.
pub struct ModuleEvent<'a> {
    pub kind: EventType,
    pub event: &'a str,
    pub data: &'a serde_json::Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    Invalid,
    Full,
    Closed,
}

/// A runtime binds the module once. Success means queued, not durable.
#[derive(Clone)]
pub struct AuditWriter {
    module: Module,
    redact: bool,
    submit: std::sync::Arc<dyn Fn(Vec<u8>) -> Result<(), SubmitError> + Send + Sync>,
}

impl AuditWriter {
    pub fn new(
        module: Module,
        redact: bool,
        submit: impl Fn(Vec<u8>) -> Result<(), SubmitError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            module,
            redact,
            submit: std::sync::Arc::new(submit),
        }
    }

    pub fn try_record(&self, event: ModuleEvent<'_>) -> Result<(), SubmitError> {
        #[derive(Serialize)]
        struct Body<'a> {
            event: &'a str,
            data: &'a serde_json::Value,
        }
        let ModuleEvent { kind, event, data } = event;
        if self.module == Module::Sandbox
            || event.is_empty()
            || event.len() > 128
            || !event
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !data.is_object()
        {
            return Err(SubmitError::Invalid);
        }
        let mut record = Envelope::new(self.module, kind, timestamp_ms(), Body { event, data });
        let mut line = Vec::new();
        match record.encode(&mut line, self.redact, MAX_RECORD_BYTES - SEQUENCE_SPACE) {
            Ok(true) => (self.submit)(line),
            _ => Err(SubmitError::Invalid),
        }
    }
}

/// Identity shared by records from one command or job. Unknown values remain
/// null, including events emitted before policy selection or job acceptance.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Context<'a> {
    scope: &'a str,
    profile: Option<&'a str>,
    generation: Option<u64>,
    document_hash: Option<&'a str>,
    policy_hash: Option<&'a str>,
    job_id: Option<JobId>,
    pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_setup: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_detail: Option<&'a serde_json::Value>,
}

impl<'a> Context<'a> {
    pub fn new(scope: &'a str) -> Self {
        Self {
            scope,
            profile: None,
            generation: None,
            document_hash: None,
            policy_hash: None,
            job_id: None,
            pid: None,
            resource_setup: None,
            audit_detail: None,
        }
    }

    pub fn policy(scope: &'a str, snapshot: &'a PolicySnapshot) -> Self {
        Self {
            profile: Some(snapshot.profile_name()),
            generation: (snapshot.generation() != 0).then_some(snapshot.generation()),
            document_hash: Some(snapshot.document_hash()),
            ..Self::new(scope)
        }
    }

    pub fn with_policy_hash(mut self, policy_hash: &'a str) -> Self {
        self.policy_hash = Some(policy_hash);
        self
    }

    pub fn with_resource_setup(mut self, details: Option<&'a serde_json::Value>) -> Self {
        self.resource_setup = details;
        self
    }

    /// Optional metadata never displaces the original bounded record.
    pub fn with_audit_detail(mut self, detail: Option<&'a serde_json::Value>) -> Self {
        self.audit_detail = detail;
        self
    }

    pub fn with_job(mut self, job_id: JobId, pid: Option<u32>) -> Self {
        self.job_id = Some(job_id);
        self.pid = pid;
        self
    }
}

/// Resource-limit observations use fixed identifiers rather than message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    Timeout,
    Output,
    Memory,
    Pids,
}

/// No variant accepts argv, environment variables, stdin, or captured output.
/// `SandboxStarted` is emitted only after a confirmed successful exec handshake;
/// its record always carries `enforcement_installed: true`.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(tag = "event")]
pub enum AuditEvent<'a> {
    ProbeResult {
        probe: &'a BackendProbe,
    },
    PolicyApplied {
        preparation: Option<&'a PreparationReport>,
        policy_compiled: bool,
        execution_policy_compiled: bool,
        enforcement_installed: bool,
        workload_executed: bool,
        error: Option<&'a str>,
        limits: &'a Limits,
    },
    /// Grants the job's `add_read_only`/`add_read_write` restrictions added
    /// beyond the profile. The calling Agent approved them; paths only.
    ExpansionApplied {
        entries: &'a [ExpansionEntry],
    },
    SandboxStarted,
    ResourceLimit {
        resource: Resource,
        limit: Option<u64>,
        observed: Option<u64>,
    },
    SandboxExited {
        reason: &'a TerminationReason,
        exit_code: i32,
        reaped: bool,
        elapsed_ms: u64,
    },
}

/// A synchronous control-plane observer. Callers must handle errors before
/// allowing work to continue; this interface does not run inside a child or
/// the launcher's confinement handshake.
pub trait AuditSink {
    fn record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()>;
}

/// Each successful call writes and flushes exactly one complete JSON line.
/// After any failed call, including a partial write or flush failure, the sink
/// rejects later records so they cannot extend an incomplete record.
pub struct JsonlSink<W> {
    writer: W,
    next_sequence: u64,
    poisoned: bool,
    redact: bool,
}

impl<W: Write> JsonlSink<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            next_sequence: 1,
            poisoned: false,
            redact: false,
        }
    }

    /// Apply the profile's redaction policy only to this output.
    pub fn with_redaction(mut self, enabled: bool) -> Self {
        self.redact = enabled;
        self
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Access the transport owned by this sink. A buffered adapter may clear
    /// bytes only after it has delivered them; sequence numbers remain owned
    /// by the sink and are not reset by draining the transport.
    pub fn writer_mut(&mut self) -> &mut W {
        &mut self.writer
    }

    pub fn into_inner(self) -> W {
        self.writer
    }

    fn write_record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()> {
        let next = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("audit sequence exhausted"))?;
        let mut line = encode_base(context, event, self.redact, None)?;
        number_line(&mut line, self.next_sequence, MAX_RECORD_BYTES)?;
        self.writer.write_all(&line)?;
        self.writer.flush()?;
        self.next_sequence = next;
        Ok(())
    }
}

/// Encode borrowed data before the caller releases it. Defer ordering until
/// all producers meet in the same queue. Reserve space for a u64 sequence.
pub fn encode_base(
    context: Context<'_>,
    event: AuditEvent<'_>,
    redact: bool,
    revision: Option<&str>,
) -> io::Result<Vec<u8>> {
    #[derive(Serialize)]
    struct Base<'a, 'b> {
        category: &'static str,
        #[serde(flatten)]
        context: Context<'a>,
        #[serde(flatten)]
        event: AuditEvent<'b>,
        #[serde(skip_serializing_if = "Option::is_none")]
        enforcement_installed: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        system: Option<serde_json::Value>,
    }
    let mut record = Envelope::new(
        Module::Sandbox,
        EventType::Audit,
        timestamp_ms(),
        Base {
            category: "base",
            system: matches!(event, AuditEvent::ProbeResult { .. }).then(|| system::info(revision)),
            context,
            event,
            enforcement_installed: matches!(event, AuditEvent::SandboxStarted).then_some(true),
        },
    );
    let mut line = Vec::new();
    let limit = MAX_RECORD_BYTES - SEQUENCE_SPACE;
    if record.encode(&mut line, redact, limit)? {
        return Ok(line);
    }
    if record.payload.system.take().is_some() && record.encode(&mut line, redact, limit)? {
        return Ok(line);
    }
    if record.payload.context.audit_detail.take().is_none()
        || !record.encode(&mut line, redact, limit)?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "audit record exceeds the 64 KiB metadata budget",
        ));
    }
    Ok(line)
}

pub const SEQUENCE_SPACE: usize = b",\"sequence\":".len() + 20;

/// Only called for JSON objects produced by encode_line. Append the one
/// numeric field without reparsing a potentially large preparation report.
pub fn number_line(line: &mut Vec<u8>, sequence: u64, limit: usize) -> io::Result<()> {
    if !line.ends_with(b"}\n") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    line.truncate(line.len() - 2);
    writeln!(line, ",\"sequence\":{sequence}}}")?;
    if line.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

impl JsonlSink<Vec<u8>> {
    /// Best effort for automatic CLI logging. Encoding is atomic in memory.
    /// A skipped event still consumes a sequence number so readers see the gap.
    pub fn encode_optional(
        &mut self,
        context: Context<'_>,
        event: AuditEvent<'_>,
    ) -> io::Result<bool> {
        if self.is_poisoned() {
            return self.record(context, event).map(|_| true);
        }
        match self.write_record(context, event) {
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                self.next_sequence += 1;
                Ok(false)
            }
            result => result.map(|_| true),
        }
    }
}

impl<W: Write> AuditSink for JsonlSink<W> {
    fn record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "audit sink is poisoned after an earlier record failure",
            ));
        }
        let result = self.write_record(context, event);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Writer {
        bytes: Vec<u8>,
        writes: usize,
        flushes: usize,
        short: Option<usize>,
        fail_after: Option<usize>,
        fail_flush: bool,
    }

    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            if self
                .fail_after
                .is_some_and(|limit| self.bytes.len() >= limit)
            {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "audit disk full",
                ));
            }
            let size = bytes.len().min(self.short.unwrap_or(usize::MAX));
            let size = size.min(
                self.fail_after
                    .map_or(usize::MAX, |limit| limit - self.bytes.len()),
            );
            self.bytes.extend_from_slice(&bytes[..size]);
            Ok(size)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            if self.fail_flush {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "audit flush failed",
                ));
            }
            Ok(())
        }
    }

    fn lines(bytes: &[u8]) -> Vec<serde_json::Value> {
        std::str::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn optional_hostname_never_displaces_the_original_record() {
        for module in [Module::Sandbox, Module::Gateway, Module::Credential] {
            let mut row = Envelope::new(module, EventType::Audit, 0, AuditEvent::SandboxStarted);
            row.hostname = None;
            let mut original = Vec::new();
            assert!(row.encode(&mut original, true, MAX_RECORD_BYTES).unwrap());
            row.hostname = Some("worker-0");
            let mut line = Vec::new();
            assert!(row.encode(&mut line, true, original.len()).unwrap());
            assert_eq!(line, original);
            assert!(row.encode(&mut line, true, MAX_RECORD_BYTES).unwrap());
            assert_eq!(lines(&line)[0]["hostname"], "worker-0");
        }
    }

    #[test]
    fn escaped_strings_are_single_json_lines_with_ordered_envelope() {
        let mut sink = JsonlSink::new(Writer::default());
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let reason = TerminationReason::RuntimeError {
            message: "quote\" newline\nslash\\ unicode中文".into(),
        };
        sink.record(
            Context::new("check"),
            AuditEvent::SandboxExited {
                reason: &reason,
                exit_code: 125,
                reaped: false,
                elapsed_ms: 0,
            },
        )
        .unwrap();
        sink.record(Context::new("run"), AuditEvent::SandboxStarted)
            .unwrap();
        let writer = sink.into_inner();
        assert_eq!(writer.flushes, 2);
        assert_eq!(writer.writes, 2);
        assert!(writer.bytes.ends_with(b"\n"));
        assert_eq!(
            writer.bytes.iter().filter(|byte| **byte == b'\n').count(),
            2
        );
        let records = lines(&writer.bytes);
        assert_eq!(
            records[0]["reason"]["message"],
            "quote\" newline\nslash\\ unicode中文"
        );
        assert_eq!(records[0]["schema"], 1);
        for event in &records {
            assert_eq!(event["hypershell_pid"], std::process::id());
            assert!(event.get("runtime_pid").is_none());
            assert_eq!(event["module"], "sandbox");
            assert_eq!(event["type"], "audit");
            assert_eq!(event["category"], "base");
        }
        assert_eq!(records[0]["sequence"], 1);
        assert_eq!(records[1]["sequence"], 2);
        assert!(records[0]["timestamp_ms"].as_u64().unwrap() as u128 >= before);
        assert_eq!(records[0]["scope"], "check");
        assert!(records[0]["profile"].is_null());
        assert!(records[0]["job_id"].is_null());
        assert_eq!(records[1]["enforcement_installed"], true);
        assert!(records[0].get("hash").is_none());
        assert!(records[0].get("previous_hash").is_none());
    }

    #[test]
    fn short_writes_are_completed_before_flush() {
        let mut sink = JsonlSink::new(Writer {
            short: Some(3),
            ..Writer::default()
        });
        sink.record(Context::new("run"), AuditEvent::SandboxStarted)
            .unwrap();
        assert!(!sink.is_poisoned());
        let writer = sink.into_inner();
        assert!(writer.writes > 1);
        assert_eq!(writer.flushes, 1);
        assert_eq!(lines(&writer.bytes)[0]["event"], "SandboxStarted");
    }

    #[test]
    fn draining_a_buffer_keeps_the_sequence_for_the_next_frame() {
        let mut sink = JsonlSink::new(Vec::new());
        sink.record(Context::new("run"), AuditEvent::SandboxStarted)
            .unwrap();
        assert_eq!(lines(sink.writer_mut())[0]["sequence"], 1);
        sink.writer_mut().clear();
        sink.record(
            Context::new("run"),
            AuditEvent::ResourceLimit {
                resource: Resource::Pids,
                limit: Some(4),
                observed: Some(1),
            },
        )
        .unwrap();
        assert_eq!(lines(&sink.into_inner())[0]["sequence"], 2);
    }

    #[test]
    fn oversized_metadata_fails_without_writing_and_poisons_the_sink() {
        let mut sink = JsonlSink::new(Writer::default());
        let reason = TerminationReason::RuntimeError {
            message: "x".repeat(MAX_RECORD_BYTES),
        };
        let error = sink
            .record(
                Context::new("run"),
                AuditEvent::SandboxExited {
                    reason: &reason,
                    exit_code: 125,
                    reaped: false,
                    elapsed_ms: 0,
                },
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(sink.is_poisoned());
        assert_eq!(sink.writer_mut().writes, 0);
        assert_eq!(sink.writer_mut().flushes, 0);
        assert!(sink
            .record(Context::new("run"), AuditEvent::SandboxStarted)
            .is_err());
    }

    #[test]
    fn partial_write_failure_poisoning_prevents_extending_a_corrupt_line() {
        let mut sink = JsonlSink::new(Writer {
            fail_after: Some(7),
            ..Writer::default()
        });
        assert_eq!(
            sink.record(Context::new("run"), AuditEvent::SandboxStarted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert!(sink.is_poisoned());
        let writes = sink.writer.writes;
        assert_eq!(
            sink.record(Context::new("run"), AuditEvent::SandboxStarted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(sink.writer.writes, writes);
        assert_eq!(sink.into_inner().bytes.len(), 7);
    }

    #[test]
    fn zero_length_write_and_flush_failure_also_poison() {
        let mut sink = JsonlSink::new(Writer {
            short: Some(0),
            ..Writer::default()
        });
        assert_eq!(
            sink.record(Context::new("run"), AuditEvent::SandboxStarted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WriteZero
        );
        assert!(sink.is_poisoned());
        let mut sink = JsonlSink::new(Writer {
            fail_flush: true,
            ..Writer::default()
        });
        assert!(sink
            .record(Context::new("run"), AuditEvent::SandboxStarted)
            .is_err());
        assert!(sink.is_poisoned());
        let bytes = sink.writer.bytes.len();
        assert!(sink
            .record(Context::new("run"), AuditEvent::SandboxStarted)
            .is_err());
        assert_eq!(sink.writer.bytes.len(), bytes);
        assert_eq!(sink.writer.flushes, 1);
    }

    #[test]
    fn oversized_optional_detail_preserves_the_original_event() {
        let mut sink = JsonlSink::new(Vec::new());
        let detail = serde_json::json!({"extra":"x".repeat(MAX_RECORD_BYTES)});
        sink.record(
            Context::new("run").with_audit_detail(Some(&detail)),
            AuditEvent::SandboxStarted,
        )
        .unwrap();
        sink.record(Context::new("run"), AuditEvent::SandboxStarted)
            .unwrap();
        let records = lines(&sink.into_inner());
        assert_eq!(records[0]["event"], "SandboxStarted");
        assert!(records[0].get("audit_detail").is_none());
        assert_eq!(records[1]["sequence"], 2);
    }

    #[test]
    fn typed_resource_and_exit_events_do_not_include_payloads() {
        let mut sink = JsonlSink::new(Vec::new());
        for resource in [
            Resource::Timeout,
            Resource::Output,
            Resource::Memory,
            Resource::Pids,
        ] {
            sink.record(
                Context::new("run"),
                AuditEvent::ResourceLimit {
                    resource,
                    limit: Some(1024),
                    observed: None,
                },
            )
            .unwrap();
        }
        sink.record(
            Context::new("run"),
            AuditEvent::SandboxExited {
                reason: &TerminationReason::Timeout,
                exit_code: 124,
                reaped: true,
                elapsed_ms: 1000,
            },
        )
        .unwrap();
        let records = lines(&sink.into_inner());
        for (record, expected) in records.iter().zip(["timeout", "output", "memory", "pids"]) {
            assert_eq!(record["resource"], expected);
            assert_eq!(record["limit"], 1024);
            assert!(record["observed"].is_null());
        }
        assert_eq!(records[4]["reason"]["kind"], "timeout");
        assert_eq!(records[4]["exit_code"], 124);
        assert_eq!(records[4]["reaped"], true);
        for record in records {
            for excluded in ["argv", "env", "stdin", "stdout", "stderr", "output"] {
                assert!(record.get(excluded).is_none());
            }
        }
    }

    #[test]
    fn audit_redacts_before_writing() {
        let mut sink = JsonlSink::new(Vec::new()).with_redaction(true);
        let detail = serde_json::json!({
            "path":"/tmp/password=fixture-value",
            "msg":"错误 Token=fixture-value",
            "header":"Authorization: Bearer fixture-value",
            "message":"Cookie: a=fixture-value; b=fixture-value",
            "process_name":"python3", "target_process_name":"token=fixture-value",
            "pid":24,"errno":1, "syscall":"kill", "normal":"/opt/tokenizer/bin",
            "quoted":"password=\"fixture-value\"",
        });
        sink.record(
            Context::new("run").with_audit_detail(Some(&detail)),
            AuditEvent::SandboxStarted,
        )
        .unwrap();
        let line = String::from_utf8(sink.into_inner()).unwrap();
        assert!(!line.contains("fixture-value"));
        let actual = serde_json::from_str::<serde_json::Value>(&line).unwrap();
        for key in ["pid", "errno", "syscall", "normal", "process_name"] {
            assert_eq!(actual["audit_detail"][key], detail[key]);
        }
        assert_eq!(actual["audit_detail"]["path"], "/tmp/password=***");
        let mut raw = Vec::new();
        assert!(encode_line(&mut raw, &detail, false, MAX_RECORD_BYTES).unwrap());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&raw).unwrap(),
            detail
        );
    }

    #[test]
    fn jsonl_limit_includes_lf_and_applies_after_redaction() {
        let mut line = Vec::new();
        let value = format!("token={}", "x".repeat(4096));
        assert!(!encode_line(&mut line, &value, false, 4096).unwrap());
        assert!(line.is_empty());
        assert!(encode_line(&mut line, &value, true, 12).unwrap());
        assert_eq!(line, b"\"token=***\"\n");
        assert!(!encode_line(&mut line, &value, true, 11).unwrap());
        assert!(line.is_empty());
        assert!(encode_line(&mut line, &"ok", false, 5).unwrap());
        assert_eq!(line, b"\"ok\"\n");
    }

    #[test]
    fn oversized_optional_record_does_not_poison_the_next_one() {
        let mut sink = JsonlSink::new(Vec::new());
        assert!(!sink
            .encode_optional(
                Context::new(&"a".repeat(MAX_RECORD_BYTES)),
                AuditEvent::SandboxStarted
            )
            .unwrap());
        assert!(sink
            .encode_optional(Context::new("run"), AuditEvent::SandboxStarted)
            .unwrap());
        let record: serde_json::Value = serde_json::from_slice(&sink.into_inner()).unwrap();
        assert_eq!(record["sequence"], 2);
    }
}
