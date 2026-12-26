//! CLI transport for the shared JSONL format.

#[cfg(target_os = "linux")]
mod denials;
#[cfg(target_os = "linux")]
mod rotation;
mod storage;
mod writer;
use hypershell_core::{
    audit::{
        encode_base, AuditEvent, AuditSink, AuditWriter, Context, Module, Resource, SubmitError,
        MAX_RECORD_BYTES,
    },
    backend::{BackendProbe, PreparationReport},
    execution::{ExecutionError, JobId, JobResult, OutputUsage, TerminationReason},
    policy::{ExpansionEntry, PolicySnapshot},
};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
    sync::Arc,
};
use storage::{Destination, Fallback};
use writer::{Output, Session};

pub(crate) type Prepared<'a> = (
    &'a PreparationReport,
    &'a str,
    JobId,
    Option<&'a [ExpansionEntry]>,
);

pub(crate) enum AuditMode {
    Check,
    Run { no_notify: bool },
}

enum Transport {
    Disabled,
    Direct(Box<Output>),
    Queued(Session),
}

pub(crate) struct Audit {
    transport: Transport,
    redact: bool,
    explicit: bool,
}

impl AuditSink for Audit {
    fn record(&mut self, context: Context<'_>, event: AuditEvent<'_>) -> io::Result<()> {
        if matches!(self.transport, Transport::Disabled) {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        let detail = match &self.transport {
            Transport::Queued(session) if matches!(event, AuditEvent::SandboxStarted) => {
                Some(json!({"seccomp_notify":session.status()}))
            }
            _ => None,
        };
        #[cfg(target_os = "linux")]
        let context = if detail.is_some() {
            context.with_audit_detail(detail.as_ref())
        } else {
            context
        };
        let line = match encode_base(
            context,
            event,
            self.redact,
            option_env!("HYPERSHELL_GIT_REV"),
        ) {
            Ok(line) => line,
            Err(e) if !self.explicit && e.kind() == io::ErrorKind::InvalidData => {
                storage::warn_oversized();
                // Preserve the gap left by an oversized automatic record.
                Vec::new()
            }
            Err(e) => return Err(e),
        };
        match &mut self.transport {
            Transport::Disabled => unreachable!(),
            Transport::Direct(output) => output.write(line, None),
            Transport::Queued(session) => session.base(line),
        }
        Ok(())
    }
}

impl Audit {
    pub(crate) fn probe(path: Option<&Path>) -> io::Result<Self> {
        Self::open(
            path.map(Destination::explicit).map(Ok),
            true,
            AuditMode::Check,
            false,
        )
    }

    pub(crate) fn for_policy(
        snapshot: &PolicySnapshot,
        path: Option<&Path>,
        mode: AuditMode,
    ) -> io::Result<Self> {
        let policy = &snapshot.declaration().audit;
        let destination = policy.enabled.then(|| match path {
            Some(path) => Ok(Destination::explicit(path)),
            None => Destination::for_run(snapshot),
        });
        Self::open(
            destination,
            policy.redact_secrets,
            mode,
            policy.should_record_denied(),
        )
    }

    fn open(
        target: Option<io::Result<Destination>>,
        redact: bool,
        mode: AuditMode,
        record_denied: bool,
    ) -> io::Result<Self> {
        let explicit = matches!(&target, Some(Ok(d)) if !d.managed);
        let transport = match target {
            None => Transport::Disabled,
            Some(target) => {
                let output = Output::open(target)?;
                match mode {
                    AuditMode::Check => Transport::Direct(Box::new(output)),
                    AuditMode::Run { no_notify } => {
                        Transport::Queued(Session::start(output, redact, no_notify, record_denied))
                    }
                }
            }
        };
        Ok(Self {
            transport,
            redact,
            explicit,
        })
    }

    // Bound by the CLI when wiring a module into this run.
    #[allow(dead_code)]
    pub(crate) fn writer_for(&self, module: Module) -> AuditWriter {
        let queue = match &self.transport {
            Transport::Queued(session) => Some(session.queue.clone()),
            _ => None,
        };
        AuditWriter::new(module, self.redact, move |line| {
            queue.as_ref().ok_or(SubmitError::Closed)?.module(line)
        })
    }

    pub(crate) fn policy(
        &mut self,
        scope: &str,
        snapshot: &PolicySnapshot,
        probe: &BackendProbe,
        prepared: Option<Prepared<'_>>,
        error: Option<&ExecutionError>,
    ) -> io::Result<()> {
        if matches!(self.transport, Transport::Disabled) {
            return Ok(());
        }
        let mut context = Context::policy(scope, snapshot);
        if let Some((_, hash, id, _)) = prepared {
            context = context.with_policy_hash(hash).with_job(id, None);
            #[cfg(target_os = "linux")]
            if let Transport::Queued(session) = &self.transport {
                session.set_job(id, hash);
            }
        }
        self.record(context, AuditEvent::ProbeResult { probe })?;
        // Only a prepared plan applies additions, and only those it kept.
        if let Some((_, _, _, Some(entries))) = prepared {
            self.record(context, AuditEvent::ExpansionApplied { entries })?;
        }
        let audit = &snapshot.declaration().audit;
        let detail = match error {
            Some(ExecutionError::CommandPermissionDenied { rule_index })
                if audit.should_record_denied() =>
            {
                Some(
                    json!({"decision":"entry_denied","source":if rule_index.is_some() {"exec_rules.denylist"} else {"exec_rules.default"},"rule_index":rule_index}),
                )
            }
            Some(ExecutionError::CommandPermissionDenied { .. }) => None,
            Some(ExecutionError::Io(e)) => {
                Some(json!({"decision":"preparation_failed","errno":e.raw_os_error()}))
            }
            Some(_) => Some(json!({"decision":"preparation_failed"})),
            None => prepared.map(|(report, _, _, _)| preparation_detail(&report.details)),
        };
        let message = error.map(ToString::to_string);
        self.record(
            context.with_audit_detail(detail.as_ref()),
            AuditEvent::PolicyApplied {
                preparation: prepared.map(|(report, _, _, _)| report),
                limits: snapshot.limits(),
                policy_compiled: true,
                execution_policy_compiled: prepared.is_some(),
                enforcement_installed: false,
                workload_executed: false,
                error: message.as_deref(),
            },
        )
    }

    pub(crate) fn exited(
        mut self,
        snapshot: &PolicySnapshot,
        result: &JobResult,
        timeout: Option<std::time::Duration>,
    ) -> io::Result<()> {
        if matches!(self.transport, Transport::Disabled) {
            return Ok(());
        }
        let context = || {
            Context::policy("run", snapshot)
                .with_policy_hash(&result.profile_hash)
                .with_job(result.id, result.pid)
        };
        if matches!(result.reason, TerminationReason::Timeout) {
            self.record(
                context(),
                AuditEvent::ResourceLimit {
                    resource: Resource::Timeout,
                    limit: timeout.map(|t| t.as_millis() as u64),
                    observed: None,
                },
            )?;
        }
        if matches!(result.reason, TerminationReason::OutputLimit) {
            let resources = &snapshot.declaration().resources;
            let (limit, source, observed) = output_limit_hit(
                result.output_usage,
                resources.stdout_max,
                resources.stderr_max,
                result.max_output_bytes,
            );
            self.record(
                context().with_audit_detail(Some(&json!({"source":source}))),
                AuditEvent::ResourceLimit {
                    resource: Resource::Output,
                    limit: Some(limit),
                    observed: Some(observed),
                },
            )?;
        }
        let mut detail = json!({"preparation_ms":result.preparation_duration.as_millis(),"queue_ms":result.queue_duration.as_millis(),
            "workload_executed":result.workload_executed,"cleanup": result.cleanup});
        if let Some(stats) = &result.cgroup_stats {
            detail["cgroup_stats"] = stats.clone();
        }
        if let Transport::Queued(session) = &mut self.transport {
            session.drain();
            #[cfg(target_os = "linux")]
            {
                detail["seccomp_notify"] = session.status();
            }
        }
        self.record(
            context().with_audit_detail(Some(&detail)),
            AuditEvent::SandboxExited {
                reason: &result.reason,
                exit_code: result.exit_code,
                reaped: result.reaped,
                elapsed_ms: result.elapsed.as_millis().try_into().unwrap_or(u64::MAX),
            },
        )
    }
}

fn preparation_detail(d: &Value) -> Value {
    let mut detail = json!({"decision":"prepared"});
    if let Some(isolation) = d.get("filesystem_isolation") {
        let count = |v: &Value| v.as_array().map(Vec::len);
        detail["filesystem"] = json!({
            "isolation": isolation,
            "directory_grants": count(&d["directory_grants"]),
            "aliases": count(&d["filesystem_aliases"]),
            "masked": count(&d["filesystem_deny"]["masked"]),
            "ignored_missing": count(&d["filesystem_deny"]["ignored_missing"]),
            "skipped_missing": count(&d["filesystem_read_only_if_exists"]["skipped_missing"]),
        });
    }
    detail
}

/// The output constraint that actually fired, for the `ResourceLimit` event.
/// A per-stream policy ceiling (`resources.stdout_max`/`stderr_max`) can be
/// tighter than the job-level `max_output_bytes`; reporting the job aggregate
/// while enforcing a stream ceiling misstates the observed behavior. Falls
/// back to the job limit when no measured length provably reached a ceiling
/// (the payload was killed mid-flight before the pipes drained).
fn output_limit_hit(
    usage: OutputUsage,
    stdout_max: u64,
    stderr_max: u64,
    aggregate: u64,
) -> (u64, Option<&'static str>, u64) {
    let observed = usage.stdout.saturating_add(usage.stderr);
    let mut hits = [
        ("stdout", usage.stdout, stdout_max),
        ("stderr", usage.stderr, stderr_max),
        ("aggregate", observed, aggregate),
    ]
    .into_iter()
    .filter(|&(_, bytes, bound)| bound > 0 && bytes >= bound);
    let Some((source, _, limit)) = hits.next() else {
        return (aggregate, None, observed);
    };
    match hits.map(|(_, _, limit)| limit).min() {
        Some(other) => (limit.min(other), None, observed),
        None => (limit, Some(source), observed),
    }
}

#[test]
fn output_limit_uses_raw_counts_even_without_retained_output() {
    let usage = OutputUsage {
        stdout: 7,
        stderr: 3,
    };
    assert_eq!(output_limit_hit(usage, 7, 8, 15), (7, Some("stdout"), 10));
    assert_eq!(output_limit_hit(usage, 0, 3, 0), (3, Some("stderr"), 10));
    assert_eq!(
        output_limit_hit(usage, 0, 0, 10),
        (10, Some("aggregate"), 10)
    );
    assert_eq!(output_limit_hit(usage, 7, 8, 10), (7, None, 10));
}
