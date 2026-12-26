//! Backend observation and policy preparation without launching a workload.

use crate::{
    audit::{Audit, AuditMode},
    platform, profile,
    run_cmd::{interrupted_signal, InterruptibleWriter, SignalHandlers},
};
use hypershell_core::{
    audit::{AuditEvent, AuditSink, Context},
    execution::ExecutionError,
};
use serde_json::{json, Value};
use std::{
    ffi::OsStr,
    io::{self, Write},
    path::Path,
    process::ExitCode,
    sync::Arc,
};

pub fn probe_run(json_output: bool, audit_log: Option<&Path>) -> io::Result<ExitCode> {
    with_signals(|| probe_inner(json_output, audit_log))
}

fn probe_inner(json_output: bool, audit_log: Option<&Path>) -> io::Result<ExitCode> {
    let (descriptor, report) = platform::probe()?;
    let mut audit = Audit::probe(audit_log)?;
    audit.record(
        Context::new("probe_only"),
        AuditEvent::ProbeResult { probe: &report },
    )?;
    emit(
        json_output,
        &json!({
            "scope": "probe_only", "backend": descriptor.id, "cleanup_scope": descriptor.cleanup_scope,
            "boundary": descriptor.boundary, "probe": report,
        }),
    )?;
    Ok(ExitCode::SUCCESS)
}

pub fn run(
    selector: Option<&OsStr>,
    json_output: bool,
    options: &profile::Options,
    audit_log: Option<&Path>,
) -> io::Result<ExitCode> {
    with_signals(|| check_inner(selector, json_output, options, audit_log))
}

fn check_inner(
    selector: Option<&OsStr>,
    json_output: bool,
    options: &profile::Options,
    audit_log: Option<&Path>,
) -> io::Result<ExitCode> {
    let snapshot = match profile::load(selector, options) {
        Ok(snapshot) => Arc::new(snapshot),
        Err(error) => return crate::profile_cmd::reject(error),
    };
    let (runtime, descriptor, probe) = platform::runtime_for(&snapshot)?;
    let mut audit = Audit::for_policy(&snapshot, audit_log, AuditMode::Check)?;
    let (hash, preparation, error, status) = match runtime.inspect_policy(Arc::clone(&snapshot)) {
        Ok(diagnostics) => {
            let hash = diagnostics.policy_hash;
            let preparation = diagnostics.enforcement;
            audit.policy(
                "policy_check",
                &snapshot,
                &probe,
                Some((
                    &preparation,
                    &hash,
                    diagnostics.job_id,
                    diagnostics.expansion.as_deref(),
                )),
                None,
            )?;
            (Some(hash), Some(preparation), None, ExitCode::SUCCESS)
        }
        Err(ExecutionError::InspectionCleanup(error)) => return Err(error),
        Err(error) => {
            let message = error.to_string();
            audit.policy("policy_check", &snapshot, &probe, None, Some(&error))?;
            (
                None,
                None,
                Some(message),
                ExitCode::from(error.exit_code() as u8),
            )
        }
    };
    runtime.shutdown().map_err(io::Error::other)?;
    emit(
        json_output,
        &json!({
            "scope": "policy_check", "backend": descriptor.id, "cleanup_scope": descriptor.cleanup_scope,
            "schema_valid": true, "registration": "unregistered", "generation": null,
            "document_hash": snapshot.document_hash(), "policy_hash": hash,
            "execution_policy_compiled": preparation.is_some(), "execution_enforcement": preparation,
            "enforcement_installed": false, "workload_executed": false, "probe": probe,
            "preparation_error": error,
        }),
    )?;
    Ok(status)
}

fn emit(compact: bool, report: &Value) -> io::Result<()> {
    let mut output = InterruptibleWriter::new(1)?;
    if compact {
        serde_json::to_writer(&mut output, report)?;
    } else {
        serde_json::to_writer_pretty(&mut output, report)?;
    }
    writeln!(output)?;
    output.flush()
}

fn with_signals(operation: impl FnOnce() -> io::Result<ExitCode>) -> io::Result<ExitCode> {
    let mut signals = SignalHandlers::install()?;
    let result = operation();
    signals.restore()?;
    let signal = interrupted_signal();
    if signal != 0 {
        Ok(ExitCode::from((128 + signal) as u8))
    } else {
        result
    }
}
