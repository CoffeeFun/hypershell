//! Opt-in, one-shot credential resolution for command jobs.
//! The service address belongs to the controller, never to the request.
use crate::execution::JobSpec;
use ring::digest::{digest, SHA256};
use serde::Deserialize;
use std::{
    collections::VecDeque,
    ffi::OsStr,
    fmt::Write,
    sync::Mutex,
    time::{Duration, Instant},
};

type Exchange = dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync;

pub(crate) struct Resolver {
    backend: &'static str,
    exchange: Box<Exchange>,
    attempts: Mutex<VecDeque<Instant>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    name: String,
    value: String,
}

const NAMES: [&str; 4] = [
    "API_TOKEN",
    "PIP_INDEX_URL",
    "GH_TOKEN",
    "GH_ENTERPRISE_TOKEN",
];

fn allowed(name: &str) -> bool {
    NAMES.contains(&name)
}

fn valid_ref(reference: &str) -> bool {
    reference.strip_prefix("sk-tool-").is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn decode(data: &[u8], expected: Option<&str>) -> Option<Grant> {
    if data.len() > 8192 {
        return None;
    }
    let grant: Grant = serde_json::from_slice(data).ok()?;
    (allowed(&grant.name)
        && expected.is_none_or(|name| name == grant.name)
        && !grant.value.is_empty()
        && grant.value.len() <= 4096
        && !grant.value.contains(['\0', '\r', '\n']))
    .then_some(grant)
}

impl Resolver {
    pub(crate) fn new(
        backend: &'static str,
        exchange: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        Self {
            backend,
            exchange: Box::new(exchange),
            attempts: Mutex::default(),
        }
    }

    // Bound attempts across every connection, including denied or random
    // references. No secret, reference or per-client state is cached.
    fn admit(&self, now: Instant) -> Option<()> {
        let mut attempts = self.attempts.lock().ok()?;
        attempts.retain(|t| now.saturating_duration_since(*t) < Duration::from_secs(1));
        if attempts.len() >= 8 {
            return None;
        }
        attempts.push_back(now);
        Some(())
    }

    pub(crate) fn resolve(
        &self,
        backend: &str,
        job: &JobSpec,
        reference: &str,
        expected: Option<&str>,
    ) -> Option<(String, String)> {
        if backend != self.backend
            || !valid_ref(reference)
            || expected.is_some_and(|key| !allowed(key))
            || job.python.is_some()
            || job.pool.is_some()
            || job.stdin.is_some()
            || job.stream_output
            || job.ready_stdout_line
            || job
                .argv
                .iter()
                .any(|arg| arg.as_encoded_bytes().contains(&0))
        {
            return None;
        }
        let policy = job.snapshot.declaration();
        match backend {
            "linux.process" => {}
            "windows.mxc" if policy.network.as_ref().is_some_and(|net| net.is_offline()) => {}
            _ => return None,
        }
        let task = job.snapshot.task_policy()?;
        // If the destination is unspecified, any candidate can conflict.
        let conflicts = |key: &OsStr| {
            NAMES.iter().any(|&name| {
                expected.is_none_or(|pin| pin == name) && key.eq_ignore_ascii_case(OsStr::new(name))
            })
        };
        if task
            .environment
            .keys()
            .chain(task.inherited_environment.keys())
            .any(|key| conflicts(key))
        {
            return None;
        }
        let argv = job
            .argv
            .iter()
            .map(|arg| arg.to_str())
            .collect::<Option<Vec<_>>>()?;
        let launch = serde_json::to_vec(&(task.cwd.to_str()?, argv)).ok()?;
        let mut hash = String::with_capacity(64);
        for byte in digest(&SHA256, &launch).as_ref() {
            write!(&mut hash, "{byte:02x}").ok()?;
        }
        let frame = serde_json::to_vec(&serde_json::json!({
            "version": 1, "reference": reference, "launch_sha256": hash
        }))
        .ok()?;
        self.admit(Instant::now())?;
        let data = (self.exchange)(&frame)?;
        let grant = decode(&data, expected)?;
        Some((grant.name, grant.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_includes_failures_and_recovers_after_one_second() {
        let resolver = Resolver::new("linux.process", |_| None);
        let now = Instant::now();
        for _ in 0..8 {
            assert!(resolver.admit(now).is_some());
        }
        assert!(resolver.admit(now + Duration::from_millis(999)).is_none());
        assert!(resolver.admit(now + Duration::from_secs(1)).is_some());
    }

    #[test]
    fn only_a_complete_lowercase_tool_reference_is_valid() {
        let good = format!("sk-tool-{}", "a1".repeat(16));
        assert!(valid_ref(&good));
        for bad in [
            &good[8..],
            &good[..39],
            &format!("{good}0"),
            &good.to_uppercase(),
            &good.replace("tool", "user"),
            &good.replace('1', "A"),
        ] {
            assert!(!valid_ref(bad));
        }
    }

    #[test]
    fn pin_the_destination_and_reject_malformed_grants() {
        let valid = br#"{"name":"API_TOKEN","value":"synthetic"}"#;
        assert!(decode(valid, Some("API_TOKEN")).is_some());
        assert!(decode(valid, Some("GH_TOKEN")).is_none());
        for body in [
            r#"{}"#,
            r#"{"name":"PATH","value":"x"}"#,
            r#"{"name":"API_TOKEN","value":""}"#,
            r#"{"name":"API_TOKEN","value":"a\nb"}"#,
            r#"{"name":"API_TOKEN","value":"x","extra":0}"#,
        ] {
            assert!(decode(body.as_bytes(), None).is_none());
        }
    }
}
