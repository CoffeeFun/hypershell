//! Strict v1 declaration schema. Policy preparation consumes only validated documents.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;

use hypershell_exec_rules::ExecRules;
use serde::{ser::SerializeStruct, Serialize};
use toml::{Table, Value};

mod exec_rules;
mod linux;
mod operations;
pub use linux::*;
pub mod seatbelt;
use operations::CommonOperations;

use super::syscalls::{self, Action, Preset};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyDocumentV1 {
    pub version: u32,
    pub metadata: Metadata,
    pub runtime: Runtime,
    pub identity: Identity,
    pub filesystem: Filesystem,
    pub isolation: Isolation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Capabilities>,
    pub syscalls: Syscalls,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    pub resources: Resources,
    pub execution: Execution,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_rules: Option<ExecRules>,
    #[serde(flatten)]
    pub operations: CommonOperations,
    pub workspace: Workspace,
    pub secrets: Secrets,
    pub audit: Audit,
    pub updates: Updates,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<Backend>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Metadata {
    pub name: String,
    pub description: String,
    pub labels: Vec<String>,
    pub owner: String,
    /// Conventional `${WORKSPACE}` root for this template, used only by
    /// `profile init` (a leading `~/` expands to the invoking user's home).
    /// Never consulted at compile or run time: the binding that gets
    /// enforced is whatever the generated profile says literally.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_root: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Runtime {
    pub backend: String,
    pub minimum_boundary: String,
    pub on_unsupported: String,
    pub required_controls: Vec<String>,
    pub preferred_backends: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Identity {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    pub clear_environment: bool,
    pub inherit_environment: Vec<String>,
    pub umask: u32,
    pub working_directory: String,
    pub environment: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Filesystem {
    pub read_only: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub read_only_if_exists: Vec<String>,
    pub read_write: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub read_write_files_if_exists: Vec<String>,
    pub deny: Vec<String>,
    pub devices_default: DevicesDefault,
    pub devices_allow: Vec<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DevicesDefault {
    #[default]
    Deny,
    Allow,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Isolation {
    pub process_view: String,
    pub ipc_scope: String,
    pub hostname_scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capabilities {
    pub linux: LinuxCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinuxCapabilities {
    pub drop: Vec<String>,
    pub add: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Syscalls {
    pub preset: Preset,
    pub additional_deny: Vec<String>,
    pub action: Action,
    pub notify: Vec<String>,
    #[serde(flatten)]
    pub linux: LinuxSyscallPolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sockets: Option<LinuxSocketPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkProxyBackend {
    #[default]
    Rust,
    Mitmdump,
}

impl NetworkProxyBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Mitmdump => "mitmdump",
        }
    }
}

fn is_default_proxy_backend(value: &NetworkProxyBackend) -> bool {
    *value == NetworkProxyBackend::Rust
}

fn deny_socket_clients() -> String {
    "deny".into()
}
fn is_default_unix_socket_clients(value: &str) -> bool {
    value == "deny"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Network {
    pub ingress_default: String,
    pub dns: String,
    pub allow_private_destinations: bool,
    pub block_cloud_metadata: bool,
    #[serde(default, skip_serializing_if = "is_default_proxy_backend")]
    pub proxy_backend: NetworkProxyBackend,
    /// Coarse opt-in for AF_UNIX socket clients in managed-proxy mode.
    /// Defaults to deny; "allow" is intended for sandboxed agent IPC.
    #[serde(
        default = "deny_socket_clients",
        skip_serializing_if = "is_default_unix_socket_clients"
    )]
    pub unix_socket_clients: String,
    pub egress: Egress,
    pub tls: Tls,
    pub http: Http,
}

impl Network {
    pub fn is_managed_allowlist(&self) -> bool {
        self.egress.default == "allowlist" && !self.egress.allow.is_empty()
    }

    pub fn tls_passthrough_allowlist(&self) -> bool {
        self.tls.mode == "passthrough"
            && !self.egress.allow.is_empty()
            && self.http.rules.is_empty()
            && self.egress.allow.iter().all(|r| r.inspection == "l4")
    }

    /// Whether external egress is denied, independently of inbound listeners.
    pub fn is_offline(&self) -> bool {
        self.dns == "deny" && self.denies_direct_network()
    }

    /// Opt-in Windows Legacy policy: deny direct traffic, but do not claim
    /// isolation from the inherited system DNS resolver.
    pub fn is_legacy_direct_deny(&self) -> bool {
        self.ingress_default == "deny" && self.dns == "inherit" && self.denies_direct_network()
    }

    /// Legacy permits loopback TCP ingress independently of its L4 egress policy.
    pub fn is_legacy_enforceable(&self) -> bool {
        if !matches!(self.ingress_default.as_str(), "deny" | "allow")
            || self.dns != "inherit"
            || self.tls.mode != "passthrough"
            || !self.http.rules.is_empty()
        {
            return false;
        }
        match self.egress.default.as_str() {
            "deny" => self.egress.allow.is_empty(),
            "allowlist" => {
                !self.egress.allow.is_empty()
                    && self.egress.allow.iter().all(EgressRule::is_legacy_l4_tcp)
            }
            _ => false,
        }
    }

    pub fn allows_ingress(&self) -> bool {
        self.ingress_default == "allow"
    }

    fn denies_direct_network(&self) -> bool {
        self.egress.default == "deny"
            && self.egress.allow.is_empty()
            && self.tls.mode == "passthrough"
            && self.http.rules.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Egress {
    pub default: String,
    pub allow: Vec<EgressRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct EgressRule {
    pub id: String,
    pub hosts: Vec<String>,
    pub cidrs: Vec<String>,
    pub ports: Vec<u16>,
    pub protocols: Vec<String>,
    pub inspection: String,
    pub enforcement: String,
}

/// Legacy egress targets a single IPv4 address, optionally written as a /32.
pub fn parse_legacy_ipv4_target(value: &str) -> Option<Ipv4Addr> {
    value.strip_suffix("/32").unwrap_or(value).parse().ok()
}

impl EgressRule {
    pub fn is_legacy_l4_tcp(&self) -> bool {
        self.inspection == "l4"
            && self.enforcement == "host"
            && self.protocols.iter().all(|protocol| protocol == "tcp")
            && !self.protocols.is_empty()
            && self
                .cidrs
                .iter()
                .all(|cidr| parse_legacy_ipv4_target(cidr).is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Tls {
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Http {
    pub rules: Vec<HttpRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct HttpRule {
    pub id: String,
    pub endpoint: String,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub action: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resources {
    pub mode: ResourceMode,
    pub cpu_max: u64,
    pub memory_max: u64,
    pub swap_max: u64,
    pub pids_max: u64,
    pub open_files_max: u64,
    pub disk_max: u64,
    /// Milliseconds. Only the explicit `"unlimited"` keyword normalizes to zero.
    pub wall_time: u64,
    pub stdout_max: u64,
    pub stderr_max: u64,
    /// Whether the platform-specific quotas are part of the declaration.
    pub platform_limits: bool,
}

impl Resources {
    pub fn wall_time_ms(&self) -> Option<u64> {
        (self.wall_time != 0).then_some(self.wall_time)
    }

    /// A combined limit exists only when both streams are bounded.
    pub fn output_budget(&self) -> Option<u64> {
        (self.stdout_max != 0 && self.stderr_max != 0)
            .then(|| self.stdout_max.saturating_add(self.stderr_max))
    }
}

impl Serialize for Resources {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let entries = if self.platform_limits {
            9
        } else if self.open_files_max != 0 {
            4
        } else {
            3
        };
        let external = self.mode == ResourceMode::External;
        let mut state =
            serializer.serialize_struct("Resources", entries + usize::from(external))?;
        if external {
            state.serialize_field("mode", &self.mode)?;
        }
        if self.platform_limits {
            state.serialize_field("cpu_max", &self.cpu_max)?;
            state.serialize_field("memory_max", &self.memory_max)?;
            state.serialize_field("swap_max", &self.swap_max)?;
            state.serialize_field("pids_max", &self.pids_max)?;
            state.serialize_field("disk_max", &self.disk_max)?;
        }
        if self.open_files_max != 0 {
            state.serialize_field("open_files_max", &self.open_files_max)?;
        }
        state.serialize_field("wall_time", &self.wall_time)?;
        state.serialize_field("stdout_max", &self.stdout_max)?;
        state.serialize_field("stderr_max", &self.stderr_max)?;
        state.end()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Execution {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_paths: Option<Vec<String>>,
    pub process_model: String,
    /// "refuse" (default) keeps the fail-closed ScriptPath refusal for #!
    /// scripts under shared directory grants; "interpret" launches the shebang
    /// interpreter with the script as an argument.
    pub script_launch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_child_processes: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_pool: Option<WorkerPool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkerPool {
    pub size: u64,
    pub max_jobs_per_worker: u64,
    pub recycle_after_job: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Workspace {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_success: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_before_run: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Secrets {
    pub default: String,
    pub grants: Vec<SecretGrant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretGrant {
    pub id: String,
    pub provider: String,
    pub endpoint: String,
    pub injection: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Audit {
    pub enabled: bool,
    pub record_allowed: bool,
    pub record_denied: bool,
    pub record_process_events: bool,
    pub record_network_events: bool,
    pub redact_secrets: bool,
}

impl Audit {
    pub fn should_record_denied(&self) -> bool {
        self.enabled && self.record_denied
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Updates {
    pub static_change: String,
    pub dynamic_change: String,
    pub emergency_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Backend {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub microvm: Option<MicrovmBackend>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macos: Option<seatbelt::Macos>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MicrovmBackend {
    pub engine: String,
    pub vcpus: u64,
    pub memory: u64,
    pub rootfs_readonly: bool,
    pub host_shares_default: String,
    pub vsock_services_default: String,
    pub require_host_vmm_sandbox: bool,
    pub snapshot_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaIssue {
    pub path: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaErrors {
    pub issues: Vec<SchemaIssue>,
}

impl fmt::Display for SchemaErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, issue) in self.issues.iter().enumerate() {
            if index > 0 {
                writeln!(f)?;
            }
            write!(f, "{}: {}", issue.path, issue.message)?;
            if let Some(suggestion) = &issue.suggestion {
                write!(f, " (suggested: {suggestion})")?;
            }
        }
        Ok(())
    }
}

impl std::error::Error for SchemaErrors {}

pub const PATH_VARIABLES: &[&str] = &["WORKSPACE", "AGENT_ROOT", "SANDBOX_TMP"];

pub const CONTROL_NAMES: &[&str] = &[
    "identity",
    "filesystem",
    "isolation",
    "capabilities.linux",
    "syscalls",
    seatbelt::CONTROL,
    "network",
    WINDOWS_LEGACY_WORKSPACE_CONTROL,
    WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL,
    "resources",
    "execution",
    "workspace",
    "secrets",
    "audit",
    "updates",
];

pub const WINDOWS_LEGACY_BACKEND: &str = "windows.legacy";
/// Authenticated NTFS project-scope writes and protected-anchor enforcement,
/// not a global filesystem allowlist.
pub const WINDOWS_LEGACY_WORKSPACE_CONTROL: &str = "windows.legacy.workspace_acl";
/// Account-scoped direct Windows traffic denial, excluding system DNS.
pub const WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL: &str = "windows.legacy.direct_network";

fn windows_process_backend(backend: &str) -> bool {
    matches!(backend, "windows.mxc" | WINDOWS_LEGACY_BACKEND)
}

fn local_process_backend(backend: &str) -> bool {
    backend == "macos.seatbelt" || windows_process_backend(backend)
}

pub const CONCRETE_BACKENDS: &[&str] = &[
    "linux.process",
    "macos.seatbelt",
    "windows.mxc",
    WINDOWS_LEGACY_BACKEND,
    "microvm.libkrun",
    "microvm.libkrucible",
];

/// Canonical names for Linux capability declarations, sorted by name.
pub const LINUX_CAPABILITY_NAMES: &[&str] = &[
    "CAP_AUDIT_CONTROL",
    "CAP_AUDIT_READ",
    "CAP_AUDIT_WRITE",
    "CAP_BLOCK_SUSPEND",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_KILL",
    "CAP_LEASE",
    "CAP_LINUX_IMMUTABLE",
    "CAP_MAC_ADMIN",
    "CAP_MAC_OVERRIDE",
    "CAP_MKNOD",
    "CAP_NET_ADMIN",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_RAW",
    "CAP_PERFMON",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYSLOG",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_CHROOT",
    "CAP_SYS_MODULE",
    "CAP_SYS_NICE",
    "CAP_SYS_PACCT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_WAKE_ALARM",
];

/// Tests a capability declaration against the exact canonical spelling.
pub fn is_known_linux_capability(name: &str) -> bool {
    LINUX_CAPABILITY_NAMES.binary_search(&name).is_ok()
}

#[derive(Clone)]
struct Scope<'a> {
    table: Option<&'a Table>,
    path: String,
}

#[derive(Default)]
struct Validator {
    issues: Vec<SchemaIssue>,
}

impl Validator {
    fn report(&mut self, path: String, message: impl Into<String>, suggestion: Option<&str>) {
        self.issues.push(SchemaIssue {
            path,
            message: message.into(),
            suggestion: suggestion.map(str::to_owned),
        });
    }

    fn error(&mut self, path: String, message: impl Into<String>) {
        self.report(path, message, None);
    }
}

impl<'a> Scope<'a> {
    fn new(table: Option<&'a Table>, path: String, keys: &[&str], v: &mut Validator) -> Self {
        let scope = Self { table, path };
        if let Some(table) = table {
            for key in table.keys().filter(|key| !keys.contains(&key.as_str())) {
                v.error(scope.field(key), "unknown field or section");
            }
        }
        scope
    }

    fn field(&self, name: &str) -> String {
        if self.path.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.path)
        }
    }

    fn has(&self, name: &str) -> bool {
        self.table.is_some_and(|table| table.contains_key(name))
    }

    fn required(
        &self,
        v: &mut Validator,
        name: &str,
        suggestion: Option<&str>,
    ) -> Option<&'a Value> {
        let value = self.table?.get(name);
        if value.is_none() {
            v.report(self.field(name), "required field is missing", suggestion);
        }
        value
    }

    fn child(&self, v: &mut Validator, name: &str, keys: &[&str]) -> Scope<'a> {
        let value = self.required(v, name, None);
        Self::table(value, self.field(name), keys, v)
    }

    fn table(value: Option<&'a Value>, path: String, keys: &[&str], v: &mut Validator) -> Self {
        let table = value.and_then(|value| match value.as_table() {
            Some(table) => Some(table),
            None => {
                v.error(path.clone(), "expected a TOML table");
                None
            }
        });
        Self::new(table, path, keys, v)
    }

    fn string(&self, v: &mut Validator, name: &str, suggestion: Option<&str>) -> Option<&'a str> {
        let value = self.required(v, name, suggestion)?;
        match value.as_str() {
            Some(value) => Some(value),
            None => {
                v.report(self.field(name), "expected a TOML string", suggestion);
                None
            }
        }
    }

    fn choice(&self, v: &mut Validator, name: &str, choices: &[&str], suggestion: &str) -> String {
        let Some(value) = self.string(v, name, Some(suggestion)) else {
            return String::new();
        };
        if !choices.contains(&value) {
            v.report(
                self.field(name),
                format!("must be one of: {}", choices.join(", ")),
                Some(suggestion),
            );
            return String::new();
        }
        value.to_owned()
    }

    fn checked_string(
        &self,
        v: &mut Validator,
        name: &str,
        validate: impl Fn(&str) -> bool,
        message: &str,
    ) -> String {
        let Some(value) = self.string(v, name, None) else {
            return String::new();
        };
        if !validate(value) {
            v.error(self.field(name), message);
            return String::new();
        }
        value.to_owned()
    }

    fn boolean(&self, v: &mut Validator, name: &str, suggestion: &str) -> bool {
        let Some(value) = self.required(v, name, Some(suggestion)) else {
            return false;
        };
        match value.as_bool() {
            Some(value) => value,
            None => {
                v.report(
                    self.field(name),
                    "expected a TOML boolean",
                    Some(suggestion),
                );
                false
            }
        }
    }

    fn integer(
        &self,
        v: &mut Validator,
        name: &str,
        bounds: std::ops::RangeInclusive<i64>,
        suggestion: Option<&str>,
    ) -> Option<u64> {
        let value = self.required(v, name, suggestion)?;
        match value.as_integer() {
            Some(value) if bounds.contains(&value) => Some(value as u64),
            Some(_) => {
                v.report(
                    self.field(name),
                    format!(
                        "expected an integer in {}..={}",
                        bounds.start(),
                        bounds.end()
                    ),
                    suggestion,
                );
                None
            }
            None => {
                v.report(self.field(name), "expected a TOML integer", suggestion);
                None
            }
        }
    }

    fn array(&self, v: &mut Validator, name: &str) -> Option<&'a [Value]> {
        let value = self.required(v, name, Some("[]"))?;
        match value.as_array() {
            Some(values) => Some(values),
            None => {
                v.report(self.field(name), "expected a TOML array", Some("[]"));
                None
            }
        }
    }

    fn strings(
        &self,
        v: &mut Validator,
        name: &str,
        validate: impl Fn(&str) -> bool,
        message: &str,
    ) -> Vec<String> {
        let Some(values) = self.array(v, name) else {
            return Vec::new();
        };
        let mut result = Vec::with_capacity(values.len());
        for (index, value) in values.iter().enumerate() {
            match value.as_str() {
                Some(value) if validate(value) => result.push(value.to_owned()),
                Some(_) => v.error(format!("{}[{index}]", self.field(name)), message),
                None => v.error(
                    format!("{}[{index}]", self.field(name)),
                    "expected a TOML string",
                ),
            }
        }
        result
    }

    fn unique_strings(
        &self,
        v: &mut Validator,
        name: &str,
        validate: impl Fn(&str) -> bool,
        message: &str,
    ) -> Vec<String> {
        let mut seen = BTreeSet::new();
        self.strings(v, name, validate, message)
            .into_iter()
            .filter(|value| {
                if seen.insert(value.clone()) {
                    true
                } else {
                    v.error(self.field(name), format!("duplicate entry {value:?}"));
                    false
                }
            })
            .collect()
    }

    fn tables<T>(
        &self,
        v: &mut Validator,
        name: &str,
        keys: &[&str],
        read: impl Fn(Scope<'a>, &mut Validator) -> T,
    ) -> Vec<T> {
        let Some(values) = self.array(v, name) else {
            return Vec::new();
        };
        values
            .iter()
            .enumerate()
            .map(|(index, value)| {
                let scope = Self::table(
                    Some(value),
                    format!("{}[{index}]", self.field(name)),
                    keys,
                    v,
                );
                read(scope, v)
            })
            .collect()
    }

    fn prohibit(&self, v: &mut Validator, name: &str, message: &str) {
        if self.has(name) {
            v.error(self.field(name), message);
        }
    }

    fn quantity(
        &self,
        v: &mut Validator,
        name: &str,
        units: &[(&str, u64)],
        allow_zero: bool,
        suggestion: &str,
    ) -> u64 {
        let Some(value) = self.string(v, name, Some(suggestion)) else {
            return 0;
        };
        let digit_count = value.bytes().take_while(u8::is_ascii_digit).count();
        let (number, suffix) = value.split_at(digit_count);
        let Some((_, multiplier)) = units.iter().find(|(unit, _)| *unit == suffix) else {
            v.report(
                self.field(name),
                "expected an unsigned decimal value with a supported unit",
                Some(suggestion),
            );
            return 0;
        };
        let parsed = number
            .parse::<u64>()
            .ok()
            .and_then(|number| number.checked_mul(*multiplier));
        match parsed {
            Some(0) if !allow_zero => {
                v.report(self.field(name), "value must be positive", Some(suggestion));
                0
            }
            Some(value) => value,
            None => {
                v.report(
                    self.field(name),
                    "expected a value in the unsigned 64-bit range",
                    Some(suggestion),
                );
                0
            }
        }
    }
}

const ROOT_KEYS: &[&str] = &[
    "version",
    "metadata",
    "runtime",
    "identity",
    "filesystem",
    "isolation",
    "capabilities",
    "syscalls",
    "network",
    "resources",
    "execution",
    "exec_rules",
    "workspace",
    "secrets",
    "audit",
    "updates",
    "ipc",
    "system",
    "backend",
];

impl PolicyDocumentV1 {
    /// A compatible rule set alone does not opt another backend into Legacy enforcement.
    pub fn legacy_network(&self) -> Option<&Network> {
        self.network.as_ref().filter(|network| {
            self.runtime.backend == WINDOWS_LEGACY_BACKEND && network.is_legacy_enforceable()
        })
    }

    /// An omitted network table opts Legacy into host networking without a fence.
    pub fn legacy_host_network(&self) -> bool {
        self.runtime.backend == WINDOWS_LEGACY_BACKEND
            && self.network.is_none()
            && !self.runtime.required_controls.iter().any(|control| {
                matches!(control.as_str(), "network" | WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL)
            })
    }

    /// Use an allowed entry when preparing a Seatbelt profile without a job command.
    pub fn preparation_entry(&self) -> &str {
        self.execution
            .exec_paths
            .as_ref()
            .and_then(|paths| paths.first())
            .map_or("/usr/bin/true", String::as_str)
    }

    /// Parses and validates one complete declaration without consulting the host.
    pub fn parse(input: &str) -> Result<Self, SchemaErrors> {
        let table = input.parse::<Table>().map_err(|error| SchemaErrors {
            issues: vec![SchemaIssue {
                path: "$".into(),
                message: error.message().to_owned(),
                suggestion: None,
            }],
        })?;
        let mut v = Validator::default();
        let scope = Scope::new(Some(&table), String::new(), ROOT_KEYS, &mut v);
        let version = scope
            .integer(&mut v, "version", 1..=1, Some("1"))
            .unwrap_or(0) as u32;
        let metadata = read_metadata(&scope, &mut v);
        let runtime = read_runtime(&scope, &mut v);
        let identity = read_identity(&scope, &mut v, &runtime.backend);
        let windows = windows_process_backend(&runtime.backend);
        let legacy = runtime.backend == WINDOWS_LEGACY_BACKEND;
        let process_backend = local_process_backend(&runtime.backend);
        let filesystem = read_filesystem(&scope, &mut v, &runtime.backend);
        let isolation = read_isolation(&scope, &mut v, &runtime.backend);
        let capabilities = read_capabilities(&scope, &mut v, &runtime.backend);
        let syscalls = read_syscalls(&scope, &mut v, &runtime.backend);
        let network = read_network(&scope, &mut v, &runtime.backend);
        let backend = read_backend(&scope, &mut v, &runtime.backend);
        let resources = read_resources(&scope, &mut v, &runtime.backend);
        if resources.mode == ResourceMode::External
            && runtime.required_controls.iter().any(|c| c == "resources")
        {
            v.error(
                "runtime.required_controls".into(),
                "mandatory resources conflict with external mode",
            );
        }
        let execution = read_execution(&scope, &mut v);
        let exec_rules = exec_rules::read(&scope, &mut v);
        let workspace = read_workspace(&scope, &mut v, process_backend);
        let secrets = read_secrets(&scope, &mut v, network.as_ref(), process_backend);
        let audit = read_audit(&scope, &mut v, process_backend);
        let updates = read_updates(&scope, &mut v, process_backend);
        let operations = CommonOperations::read(&scope, &mut v);
        if !legacy
            && runtime.required_controls.iter().any(|name| {
                matches!(
                    name.as_str(),
                    WINDOWS_LEGACY_WORKSPACE_CONTROL | WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL
                )
            })
        {
            v.error(
                "runtime.required_controls".into(),
                "Windows Legacy controls require the explicit windows.legacy backend",
            );
        }
        if windows {
            for key in ["capabilities", "syscalls", "ipc", "system"] {
                scope.prohibit(
                    &mut v,
                    key,
                    &format!("cannot be enforced by {}", runtime.backend),
                );
            }
            let requires_network = runtime.required_controls.iter().any(|control| {
                matches!(control.as_str(), "network" | WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL)
            });
            if legacy && network.as_ref().map_or(requires_network, |n| !n.is_legacy_enforceable()) {
                v.error(
                    "network".into(),
                    "windows.legacy requires a supported network policy when a network table or control is declared",
                );
            } else if !legacy
                && network
                    .as_ref()
                    .is_some_and(|n| !n.is_offline() && !n.is_managed_allowlist())
            {
                v.error(
                    "network".into(),
                    "windows.mxc requires offline or a nonempty allowlist when network is declared",
                );
            }
        }

        if runtime
            .required_controls
            .iter()
            .any(|name| name == seatbelt::CONTROL)
            && !backend
                .as_ref()
                .is_some_and(|backend| backend.macos.is_some())
        {
            v.error(
                "runtime.required_controls".into(),
                "seatbelt.operations requires [backend.macos.seatbelt]",
            );
        }
        if !v.issues.is_empty() {
            return Err(SchemaErrors { issues: v.issues });
        }
        Ok(Self {
            version,
            metadata,
            runtime,
            identity,
            filesystem,
            isolation,
            capabilities,
            syscalls,
            network,
            resources,
            execution,
            exec_rules,
            operations,
            workspace,
            secrets,
            audit,
            updates,
            backend,
        })
    }
}

fn read_metadata(root: &Scope<'_>, v: &mut Validator) -> Metadata {
    let t = root.child(
        v,
        "metadata",
        &["name", "description", "labels", "owner", "agent_root"],
    );
    Metadata {
        name: t.checked_string(v, "name", nonempty, "expected a nonempty Profile name"),
        description: t
            .string(v, "description", None)
            .unwrap_or_default()
            .to_owned(),
        labels: t.strings(v, "labels", |_| true, ""),
        owner: t.checked_string(v, "owner", nonempty, "expected a nonempty policy owner"),
        agent_root: t
            .has("agent_root")
            .then(|| t.string(v, "agent_root", None))
            .flatten()
            .map(str::to_owned),
    }
}

fn read_runtime(root: &Scope<'_>, v: &mut Validator) -> Runtime {
    let t = root.child(
        v,
        "runtime",
        &[
            "backend",
            "minimum_boundary",
            "on_unsupported",
            "required_controls",
            "preferred_backends",
        ],
    );
    let backend = t.choice(
        v,
        "backend",
        &[
            "auto",
            "linux.process",
            "macos.seatbelt",
            "windows.mxc",
            WINDOWS_LEGACY_BACKEND,
            "microvm.libkrun",
            "microvm.libkrucible",
        ],
        "auto",
    );
    let minimum_boundary = t.choice(
        v,
        "minimum_boundary",
        &["process", "guest_kernel"],
        "process",
    );
    let on_unsupported = t.choice(v, "on_unsupported", &["fail"], "fail");
    let required_controls = sorted_strings(t.unique_strings(
        v,
        "required_controls",
        |name| CONTROL_NAMES.contains(&name),
        "unknown required control",
    ));
    if !root.has("network") && required_controls.iter().any(|name| name == "network") {
        v.error(
            root.field("network"),
            "must be declared when required by runtime.required_controls",
        );
    }
    let preferred_backends = t.unique_strings(
        v,
        "preferred_backends",
        |name| CONCRETE_BACKENDS.contains(&name),
        "expected a registered concrete backend",
    );
    Runtime {
        backend,
        minimum_boundary,
        on_unsupported,
        required_controls,
        preferred_backends,
    }
}

/// Checks an environment name against the declaration grammar.
pub fn valid_env_name(value: &str) -> bool {
    !value.is_empty() && !value.contains(['=', '\0'])
}

fn nonempty(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains('\0')
}

// These declarations are sets; compare the encoded string so ordering is
// also stable for elements containing escapes.
fn sorted_strings(mut values: Vec<String>) -> Vec<String> {
    values
        .sort_by_cached_key(|value| serde_json::to_vec(value).expect("a string is JSON encodable"));
    values
}

/// Checks an absolute path declaration without resolving a trusted binding.
pub fn valid_path_expression(value: &str) -> bool {
    if value.is_empty() || value.contains('\0') {
        return false;
    }
    let path = if value.starts_with('/') {
        value
    } else {
        let Some((name, suffix)) = value
            .strip_prefix("${")
            .and_then(|rest| rest.split_once('}'))
        else {
            return false;
        };
        if !PATH_VARIABLES.contains(&name) || !(suffix.is_empty() || suffix.starts_with('/')) {
            return false;
        }
        suffix
    };
    if path.is_empty() || path == "/" {
        return true;
    }
    !path.contains("${")
        && path
            .strip_prefix('/')
            .is_some_and(|path| path.split('/').all(|part| !matches!(part, "" | "." | "..")))
}

pub fn valid_backend_path(value: &str, backend: &str) -> bool {
    if !windows_process_backend(backend) {
        return valid_path_expression(value);
    }
    if valid_windows_variable_path(value) {
        return !value.contains(['*', '?']);
    }
    windows_path_tail(value).is_some_and(|path| valid_windows_path_tail(path, false))
}

/// Windows deny paths can contain component wildcards. Other path fields keep
/// the literal path grammar.
pub fn valid_backend_deny(value: &str, backend: &str) -> bool {
    if backend != "windows.mxc" || !value.contains(['*', '?']) {
        return valid_backend_path(value, backend);
    }
    let tail = if valid_windows_variable_path(value) {
        value.split_once("}/").map(|(_, tail)| tail)
    } else {
        windows_path_tail(value)
    };
    tail.is_some_and(|path| valid_windows_path_tail(path, true))
}

fn valid_windows_variable_path(value: &str) -> bool {
    value.starts_with("${") && valid_path_expression(value) && !value.contains(['\\', ':'])
}

fn windows_path_tail(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    (bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\'))
    .then(|| &value[3..])
}

fn valid_windows_path_tail(path: &str, glob: bool) -> bool {
    path.split(['/', '\\']).all(|part| {
        !part.is_empty()
            && !part.ends_with(['.', ' '])
            && !part.contains([':', '\0', '<', '>', '|', '"', '$'])
            && if glob {
                part == "**" || !part.contains("**")
            } else {
                !part.contains(['*', '?'])
            }
    })
}

fn read_identity(root: &Scope<'_>, v: &mut Validator, backend: &str) -> Identity {
    let t = root.child(
        v,
        "identity",
        &[
            "mode",
            "uid",
            "gid",
            "clear_environment",
            "inherit_environment",
            "umask",
            "working_directory",
            "environment",
        ],
    );
    let mode = t.choice(
        v,
        "mode",
        &["unprivileged", "dedicated_user", "inherit"],
        "unprivileged",
    );
    let windows = windows_process_backend(backend);
    if windows && mode != "unprivileged" {
        v.error(
            t.field("mode"),
            format!("{backend} requires unprivileged identity"),
        );
    }
    let max_id = i64::from(u32::MAX - 1);
    let (uid, gid) = if mode == "dedicated_user" && !local_process_backend(backend) {
        let uid = t
            .integer(v, "uid", 1..=max_id, None)
            .map(|value| value as u32);
        let gid = t
            .integer(v, "gid", 0..=max_id, None)
            .map(|value| value as u32);
        (uid, gid)
    } else {
        if !mode.is_empty() {
            t.prohibit(
                v,
                "uid",
                "only applicable to dedicated_user on a Linux or Linux guest backend",
            );
            t.prohibit(
                v,
                "gid",
                "only applicable to dedicated_user on a Linux or Linux guest backend",
            );
        }
        (None, None)
    };
    let clear_environment = t.boolean(v, "clear_environment", "true");
    let inherit_environment = sorted_strings(t.strings(
        v,
        "inherit_environment",
        valid_env_name,
        "expected a nonempty environment name without '=' or NUL",
    ));
    if t.table
        .and_then(|table| table.get("clear_environment"))
        .and_then(Value::as_bool)
        == Some(false)
        && !inherit_environment.is_empty()
    {
        v.report(
            t.field("inherit_environment"),
            "must be empty when clear_environment is false",
            Some("[]"),
        );
    }
    let umask = if windows {
        t.prohibit(v, "umask", &format!("cannot be enforced by {backend}"));
        0
    } else {
        t.integer(v, "umask", 0..=0o777, Some("0o077")).unwrap_or(0) as u32
    };
    let working_directory = t.checked_string(
        v,
        "working_directory",
        |value| valid_backend_path(value, backend),
        "expected a normalized absolute path or approved path variable",
    );
    let mut environment = BTreeMap::new();
    if let Some(declaration) = t.required(v, "environment", Some("{}")) {
        if let Some(values) = declaration.as_table() {
            for (name, value) in values {
                let path = format!("{}[{name:?}]", t.field("environment"));
                if !valid_env_name(name) {
                    v.error(
                        path,
                        "expected a nonempty environment name without '=' or NUL",
                    );
                } else if let Some(value) = value.as_str().filter(|value| !value.contains('\0')) {
                    environment.insert(name.to_owned(), value.to_owned());
                } else {
                    v.error(path, "expected a TOML string without NUL");
                }
            }
        } else {
            v.report(
                t.field("environment"),
                "expected a TOML table of strings",
                Some("{}"),
            );
        }
    }
    Identity {
        mode,
        uid,
        gid,
        clear_environment,
        inherit_environment,
        umask,
        working_directory,
        environment,
    }
}

/// Checks a device path declaration without opening the host object.
pub fn valid_linux_device_path(value: &str, mode: DevicesDefault) -> bool {
    let in_path = |prefix| {
        value == prefix
            || value
                .strip_prefix(prefix)
                .is_some_and(|s| s.starts_with('/'))
    };
    value.starts_with("/dev/")
        && valid_path_expression(value)
        && !["/dev/pts", "/dev/ptmx"].into_iter().any(in_path)
        && (mode != DevicesDefault::Allow
            || ![
                "/dev/console",
                "/dev/core",
                "/dev/fd",
                "/dev/shm",
                "/dev/stderr",
                "/dev/stdin",
                "/dev/stdout",
            ]
            .into_iter()
            .any(in_path))
}

fn read_filesystem(root: &Scope<'_>, v: &mut Validator, backend: &str) -> Filesystem {
    let linux = backend == "linux.process";
    let macos = local_process_backend(backend);
    let t = root.child(
        v,
        "filesystem",
        &[
            "read_only",
            "read_only_if_exists",
            "read_write",
            "read_write_files_if_exists",
            "deny",
            "devices_default",
            "devices_allow",
        ],
    );
    let normal_path = |value: &str| {
        valid_backend_path(value, backend)
            && (!linux || (value != "/dev" && !value.starts_with("/dev/")))
    };
    let path_error = if linux {
        "expected a normalized absolute path or approved path variable outside /dev"
    } else {
        "expected a normalized absolute path or approved path variable"
    };
    let devices_default = if !macos || t.has("devices_default") {
        match t
            .choice(v, "devices_default", &["deny", "allow", "all"], "deny")
            .as_str()
        {
            "allow" => DevicesDefault::Allow,
            "all" => DevicesDefault::All,
            _ => DevicesDefault::Deny,
        }
    } else {
        DevicesDefault::Deny
    };
    let devices_allow = if !macos || t.has("devices_allow") {
        sorted_strings(t.unique_strings(
            v,
            "devices_allow",
            |value| !linux || valid_linux_device_path(value, devices_default),
            "expected a normalized absolute child of /dev outside reserved paths",
        ))
    } else {
        Vec::new()
    };
    if macos && devices_default != DevicesDefault::Deny {
        v.error(
            t.field("devices_default"),
            "device view modes require Linux",
        );
    }
    if macos && !devices_allow.is_empty() {
        v.error(
            t.field("devices_allow"),
            "additional device nodes require Linux",
        );
    }
    if linux && devices_default == DevicesDefault::All && !devices_allow.is_empty() {
        v.error(
            t.field("devices_allow"),
            "must be empty when devices_default is all",
        );
    }
    let read_write_files_if_exists = if t.has("read_write_files_if_exists") {
        if !matches!(backend, "windows.mxc" | "macos.seatbelt") {
            v.error(
                t.field("read_write_files_if_exists"),
                "requires windows.mxc or macos.seatbelt",
            );
        }
        sorted_strings(t.strings(
            v,
            "read_write_files_if_exists",
            normal_path,
            "expected an exact file path",
        ))
    } else {
        Vec::new()
    };
    Filesystem {
        read_only: sorted_strings(t.strings(v, "read_only", |path| valid_backend_path(path, backend), "expected a normalized absolute path or approved path variable")),
        read_only_if_exists: if t.has("read_only_if_exists") {
            sorted_strings(t.strings(v, "read_only_if_exists", |path| valid_backend_path(path, backend), "expected a normalized absolute path or approved path variable"))
        } else {
            Vec::new()
        },
        read_write: sorted_strings(t.strings(
            v,
            "read_write",
            |value| (linux || value != "/") && normal_path(value),
            if linux {
                "expected a normalized absolute path or approved path variable outside /dev. Root access requires a literal /"
            } else {
                "expected a normalized absolute path or approved path variable other than the filesystem root"
            },
        )),
        read_write_files_if_exists,
        deny: sorted_strings(t.strings(
            v,
            "deny",
            |value| {
                if backend == "windows.mxc" {
                    valid_backend_deny(value, backend)
                } else {
                    normal_path(value)
                }
            },
            if backend == "windows.mxc" {
                "expected a normalized Windows absolute path or approved path variable; ** must be a whole component"
            } else {
                path_error
            },
        )),
        devices_default,
        devices_allow,
    }
}

fn read_isolation(root: &Scope<'_>, v: &mut Validator, backend: &str) -> Isolation {
    if windows_process_backend(backend) {
        root.prohibit(
            v,
            "isolation",
            &format!("Unix views cannot be enforced by {backend}"),
        );
        return Isolation {
            process_view: "inherit".into(),
            ipc_scope: "inherit".into(),
            hostname_scope: "inherit".into(),
            hostname: None,
        };
    }
    let t = root.child(
        v,
        "isolation",
        &["process_view", "ipc_scope", "hostname_scope", "hostname"],
    );
    let scopes = ["private", "inherit"];
    let process_view = t.choice(v, "process_view", &scopes, "private");
    let ipc_scope = t.choice(v, "ipc_scope", &scopes, "private");
    let hostname_scope = t.choice(v, "hostname_scope", &scopes, "private");
    let hostname = if hostname_scope == "inherit" {
        t.prohibit(v, "hostname", "requires hostname_scope = \"private\"");
        None
    } else {
        t.has("hostname").then(|| {
            t.checked_string(
                v,
                "hostname",
                |value| value.len() <= 64 && value.split('.').all(valid_hostname_label),
                "expected an ASCII hostname of at most 64 bytes with nonempty labels of at most 63 bytes, using letters, digits, or interior hyphens",
            )
        })
    };
    Isolation {
        process_view,
        ipc_scope,
        hostname_scope,
        hostname,
    }
}

fn read_capabilities(root: &Scope<'_>, v: &mut Validator, backend: &str) -> Option<Capabilities> {
    if !root.has("capabilities") && (backend.is_empty() || local_process_backend(backend)) {
        return None;
    }
    let capabilities = root.child(v, "capabilities", &["linux"]);
    let t = capabilities.child(v, "linux", &["drop", "add"]);
    let known = is_known_linux_capability;
    let drop = sorted_strings(t.unique_strings(
        v,
        "drop",
        |name| name == "ALL" || known(name),
        "expected ALL or a registered Linux capability name",
    ));
    let add = sorted_strings(t.unique_strings(
        v,
        "add",
        known,
        "expected a registered Linux capability name",
    ));
    if drop.len() > 1 && drop.iter().any(|name| name == "ALL") {
        v.report(
            t.field("drop"),
            "ALL must appear alone in drop",
            Some("[\"ALL\"]"),
        );
    }
    for name in &add {
        if drop.contains(name) {
            v.error(t.field("add"), format!("{name} also appears in drop"));
        }
    }
    Some(Capabilities {
        linux: LinuxCapabilities { drop, add },
    })
}

fn read_syscalls(root: &Scope<'_>, v: &mut Validator, backend: &str) -> Syscalls {
    if local_process_backend(backend) && !root.has("syscalls") {
        return Syscalls {
            preset: Preset::AgentDefault,
            additional_deny: Vec::new(),
            action: Action::Errno,
            notify: Vec::new(),
            linux: LinuxSyscallPolicy::default(),
            sockets: None,
        };
    }

    let t = root.child(
        v,
        "syscalls",
        &[
            "preset",
            "action",
            "additional_deny",
            "notify",
            "allow_from_default",
            "sockets",
        ],
    );
    let preset = match t
        .choice(
            v,
            "preset",
            &["agent-default", "code-execution", "strict", "custom"],
            "agent-default",
        )
        .as_str()
    {
        "code-execution" => Preset::CodeExecution,
        "strict" => Preset::Strict,
        "custom" => Preset::Custom,
        _ => Preset::AgentDefault,
    };
    let action = match t
        .choice(v, "action", &["errno", "kill_process"], "errno")
        .as_str()
    {
        "kill_process" => Action::KillProcess,
        _ => Action::Errno,
    };
    let names = |v: &mut Validator, key| {
        sorted_strings(t.unique_strings(
            v,
            key,
            syscalls::is_known_syscall,
            "expected an exact registered syscall name",
        ))
    };
    if backend != "linux.process" {
        for field in ["allow_from_default", "sockets"] {
            t.prohibit(v, field, "requires runtime.backend = linux.process");
        }
    }
    let additional_deny = names(v, "additional_deny");
    let mut linux = LinuxSyscallPolicy::default();
    if t.has("allow_from_default") {
        linux.allow_from_default =
            t.strings(v, "allow_from_default", |_| true, "expected a syscall name");
        if let Err(message) = linux.validate() {
            v.error(t.field("allow_from_default"), message);
        }
        if let Err(message) = linux.validate_additional_deny(&additional_deny) {
            v.error(t.field("allow_from_default"), message);
        }
    }
    let sockets = t
        .table
        .and_then(|table| table.get("sockets"))
        .and_then(
            |value| match value.clone().try_into::<LinuxSocketPolicy>() {
                Ok(mut sockets) => {
                    if let Some(families) = &mut sockets.allowed_families {
                        families.sort_unstable();
                        families.dedup();
                    }
                    Some(sockets)
                }
                Err(error) => {
                    v.error(t.field("sockets"), error.to_string());
                    None
                }
            },
        );
    Syscalls {
        preset,
        action,
        additional_deny,
        notify: names(v, "notify"),
        linux,
        sockets,
    }
}

fn read_network(root: &Scope<'_>, v: &mut Validator, backend: &str) -> Option<Network> {
    let legacy = backend == WINDOWS_LEGACY_BACKEND;
    let process_backend = local_process_backend(backend);
    if !root.has("network") {
        return None;
    }
    let t = root.child(
        v,
        "network",
        &[
            "ingress_default",
            "dns",
            "allow_private_destinations",
            "block_cloud_metadata",
            "proxy_backend",
            "unix_socket_clients",
            "egress",
            "tls",
            "http",
        ],
    );
    let ingress_default = if t.has("ingress_default") {
        let choices: &[&str] = if !legacy && !matches!(backend, "linux.process" | "windows.mxc") {
            &["deny"]
        } else {
            &["deny", "allow"]
        };
        t.choice(v, "ingress_default", choices, "deny")
    } else {
        "deny".into()
    };
    let allow_private_destinations = if process_backend && !t.has("allow_private_destinations") {
        false
    } else {
        t.boolean(v, "allow_private_destinations", "false")
    };
    let block_cloud_metadata = if process_backend && !t.has("block_cloud_metadata") {
        true
    } else {
        t.boolean(v, "block_cloud_metadata", "true")
    };
    let proxy_backend = if t.has("proxy_backend") {
        match t
            .choice(v, "proxy_backend", &["rust", "mitmdump"], "rust")
            .as_str()
        {
            "mitmdump" => NetworkProxyBackend::Mitmdump,
            _ => NetworkProxyBackend::Rust,
        }
    } else {
        NetworkProxyBackend::Rust
    };
    let unix_socket_clients = if t.has("unix_socket_clients") {
        t.choice(v, "unix_socket_clients", &["deny", "allow"], "deny")
    } else {
        "deny".into()
    };

    let e = t.child(v, "egress", &["default", "allow"]);
    let default = e.choice(v, "default", &["deny", "allowlist"], "deny");
    let mxc_proxy = backend == "windows.mxc" && default == "allowlist";
    if mxc_proxy && ingress_default != "allow" {
        v.error(
            "network.ingress_default".into(),
            "MXC proxy requires explicit private-network ingress (allow)",
        );
    }
    let modes: &[&str] = if mxc_proxy {
        &["inherit"]
    } else if legacy {
        &["controlled", "deny", "inherit"]
    } else {
        &["controlled", "deny"]
    };
    let dns = t.choice(v, "dns", modes, if mxc_proxy { "inherit" } else { "deny" });
    let allow = e.tables(
        v,
        "allow",
        &[
            "id",
            "hosts",
            "cidrs",
            "ports",
            "protocols",
            "inspection",
            "enforcement",
        ],
        read_egress_rule,
    );
    check_unique_ids(
        v,
        &e.field("allow"),
        allow.iter().map(|rule| rule.id.as_str()),
    );

    let tls = t.child(v, "tls", &["mode"]);
    let mode = tls.choice(
        v,
        "mode",
        &["passthrough", "authorized_termination"],
        "passthrough",
    );
    for (index, rule) in allow.iter().enumerate() {
        if rule.inspection == "l7" && mode == "passthrough" {
            v.error(
                format!("{}[{index}].inspection", e.field("allow")),
                "l7 inspection requires network.tls.mode = authorized_termination",
            );
        }
    }

    let http = t.child(v, "http", &["rules"]);
    let rules = http.tables(
        v,
        "rules",
        &["id", "endpoint", "methods", "paths", "action"],
        read_http_rule,
    );
    check_unique_ids(
        v,
        &http.field("rules"),
        rules.iter().map(|rule| rule.id.as_str()),
    );
    for (index, rule) in rules.iter().enumerate() {
        if !rule.endpoint.is_empty() && !allow.iter().any(|endpoint| endpoint.id == rule.endpoint) {
            v.error(
                format!("{}[{index}].endpoint", http.field("rules")),
                "must reference a declared egress rule ID",
            );
        }
    }
    let network = Network {
        ingress_default,
        dns,
        allow_private_destinations,
        block_cloud_metadata,
        proxy_backend,
        unix_socket_clients,
        egress: Egress { default, allow },
        tls: Tls { mode },
        http: Http { rules },
    };
    if network.tls.mode == "authorized_termination" {
        for (index, rule) in network.egress.allow.iter().enumerate() {
            if rule.inspection != "l7" {
                v.error(
                    format!("{}[{index}].inspection", e.field("allow")),
                    "authorized termination requires l7 inspection",
                );
            }
        }
    }
    if network.proxy_backend == NetworkProxyBackend::Mitmdump && network.tls_passthrough_allowlist()
    {
        v.error(
            "network.proxy_backend".into(),
            "L4 TLS passthrough requires proxy_backend = \"rust\"",
        );
    }
    if network.tls.mode == "passthrough"
        && !network.egress.allow.is_empty()
        && !network.http.rules.is_empty()
    {
        v.error(
            "network.http.rules".into(),
            "HTTP rules require authorized_termination",
        );
    }
    if network.is_offline() && network.unix_socket_clients == "allow" {
        v.error(
            "network.unix_socket_clients".into(),
            "must be deny for an offline network policy",
        );
    }
    if network.is_offline() && network.proxy_backend != NetworkProxyBackend::Rust {
        v.error(
            "network.proxy_backend".into(),
            "must be rust for an offline network policy",
        );
    }
    if process_backend && network.proxy_backend != NetworkProxyBackend::Rust {
        v.error(
            "network.proxy_backend".into(),
            "proxy_backend = \"mitmdump\" is supported only by linux.process",
        );
    }
    if process_backend && network.unix_socket_clients != "deny" {
        v.error(
            "network.unix_socket_clients".into(),
            "must be deny outside linux.process",
        );
    }
    Some(network)
}

fn read_egress_rule(t: Scope<'_>, v: &mut Validator) -> EgressRule {
    let id = t.checked_string(v, "id", nonempty, "expected a nonempty egress rule ID");
    let hosts = t.unique_strings(v, "hosts", valid_hostname, "expected an exact FQDN");
    let cidrs = t.unique_strings(v, "cidrs", valid_cidr, "expected an IP address or CIDR");
    if t.table.is_some() && hosts.is_empty() && cidrs.is_empty() {
        v.error(t.path.clone(), "at least one host or CIDR is required");
    }
    let mut ports = Vec::new();
    if let Some(values) = t.array(v, "ports") {
        if values.is_empty() {
            v.error(t.field("ports"), "at least one port is required");
        }
        for (index, value) in values.iter().enumerate() {
            let port = value
                .as_integer()
                .and_then(|value| u16::try_from(value).ok());
            match port {
                Some(port @ 1..) if !ports.contains(&port) => ports.push(port),
                Some(1..) => v.error(format!("{}[{index}]", t.field("ports")), "duplicate port"),
                _ => v.error(
                    format!("{}[{index}]", t.field("ports")),
                    "expected a TOML integer port in 1..=65535",
                ),
            }
        }
    }
    ports.sort_unstable_by_key(|port| port.to_string());
    let protocols = t.unique_strings(
        v,
        "protocols",
        |name| matches!(name, "tcp" | "udp"),
        "expected tcp or udp",
    );
    if t.table.is_some() && protocols.is_empty() {
        v.error(t.field("protocols"), "at least one protocol is required");
    }
    let inspection = t.choice(v, "inspection", &["l4", "l7"], "l4");
    let enforcement = t.choice(v, "enforcement", &["host", "dpu", "both"], "host");
    EgressRule {
        id,
        hosts: sorted_strings(hosts),
        cidrs: sorted_strings(cidrs),
        ports,
        protocols: sorted_strings(protocols),
        inspection,
        enforcement,
    }
}

fn valid_hostname(value: &str) -> bool {
    let hostname = value.strip_suffix('.').unwrap_or(value);
    hostname.len() <= 253
        && hostname.contains('.')
        && hostname.parse::<std::net::IpAddr>().is_err()
        && hostname.split('.').all(valid_hostname_label)
}

fn valid_hostname_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn valid_cidr(value: &str) -> bool {
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    let Ok(address) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    let max = if address.is_ipv4() { 32 } else { 128 };
    prefix.is_none_or(|prefix| {
        !prefix.is_empty()
            && prefix.bytes().all(|c| c.is_ascii_digit())
            && prefix.parse::<u8>().is_ok_and(|prefix| prefix <= max)
    })
}

fn check_unique_ids<'a>(v: &mut Validator, path: &str, ids: impl Iterator<Item = &'a str>) {
    let mut seen = BTreeSet::new();
    for (index, id) in ids.enumerate() {
        if !id.is_empty() && !seen.insert(id) {
            v.error(format!("{path}[{index}].id"), "duplicate rule ID");
        }
    }
}

fn read_http_rule(t: Scope<'_>, v: &mut Validator) -> HttpRule {
    let id = t.checked_string(v, "id", nonempty, "expected a nonempty HTTP rule ID");
    let endpoint = t.checked_string(
        v,
        "endpoint",
        nonempty,
        "expected a nonempty egress rule ID",
    );
    let methods = t.unique_strings(
        v,
        "methods",
        |value| {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'+-.^`_|~".contains(&c))
        },
        "expected an exact HTTP method token",
    );
    let paths = t.unique_strings(
        v,
        "paths",
        |value| {
            value.starts_with('/')
                && !value.contains(['*', '?', '#', '\\'])
                && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        },
        "expected an exact absolute HTTP path without a pattern, query, or fragment",
    );
    if t.table.is_some() && methods.is_empty() {
        v.error(t.field("methods"), "at least one HTTP method is required");
    }
    if t.table.is_some() && paths.is_empty() {
        v.error(t.field("paths"), "at least one HTTP path is required");
    }
    let action = t.choice(v, "action", &["allow", "deny"], "deny");
    HttpRule {
        id,
        endpoint,
        methods: sorted_strings(methods),
        paths: sorted_strings(paths),
        action,
    }
}

const BYTES: &[(&str, u64)] = &[
    ("B", 1),
    ("KiB", 1 << 10),
    ("MiB", 1 << 20),
    ("GiB", 1 << 30),
    ("TiB", 1 << 40),
];
const MILLISECONDS: &[(&str, u64)] = &[("ms", 1), ("s", 1_000), ("m", 60_000), ("h", 3_600_000)];
const PERCENT: &[(&str, u64)] = &[("%", 1)];

fn read_resources(root: &Scope<'_>, v: &mut Validator, backend: &str) -> Resources {
    let t = root.child(
        v,
        "resources",
        &[
            "mode",
            "cpu_max",
            "memory_max",
            "swap_max",
            "pids_max",
            "open_files_max",
            "disk_max",
            "wall_time",
            "stdout_max",
            "stderr_max",
        ],
    );
    if backend != "linux.process" {
        t.prohibit(v, "mode", "requires runtime.backend = linux.process");
    }
    let wall_time = match t
        .table
        .and_then(|table| table.get("wall_time"))
        .and_then(Value::as_str)
    {
        Some("unlimited") => {
            if !matches!(backend, "auto" | "linux.process") && !local_process_backend(backend) {
                v.error(
                    t.field("wall_time"),
                    format!("unlimited wall_time is not supported by runtime.backend = {backend}"),
                );
            }
            0
        }
        _ => t.quantity(v, "wall_time", MILLISECONDS, false, "2m"),
    };
    if t.has("mode") && t.choice(v, "mode", &["required", "external"], "required") == "external" {
        for name in ["cpu_max", "memory_max", "swap_max", "pids_max", "disk_max"] {
            t.prohibit(v, name, "external mode cannot enforce this limit");
        }
        return Resources {
            mode: ResourceMode::External,
            open_files_max: if t.has("open_files_max") {
                t.integer(v, "open_files_max", 1..=i64::MAX, None)
                    .unwrap_or(0)
            } else {
                0
            },
            wall_time,
            stdout_max: t.quantity(v, "stdout_max", BYTES, true, "0B"),
            stderr_max: t.quantity(v, "stderr_max", BYTES, true, "0B"),
            ..Resources::default()
        };
    }
    let mut resources = if local_process_backend(backend) {
        for field in [
            "cpu_max",
            "memory_max",
            "swap_max",
            "pids_max",
            "open_files_max",
            "disk_max",
        ] {
            t.prohibit(v, field, &format!("cannot be enforced by {backend}"));
        }
        Resources::default()
    } else {
        Resources {
            cpu_max: t.quantity(v, "cpu_max", PERCENT, false, "100%"),
            memory_max: t.quantity(v, "memory_max", BYTES, false, "512MiB"),
            swap_max: t.quantity(v, "swap_max", BYTES, true, "0B"),
            pids_max: t
                .integer(v, "pids_max", 1..=i64::MAX, Some("64"))
                .unwrap_or(0),
            open_files_max: t
                .integer(v, "open_files_max", 1..=i64::MAX, Some("256"))
                .unwrap_or(0),
            disk_max: t.quantity(v, "disk_max", BYTES, false, "2GiB"),
            platform_limits: true,
            ..Resources::default()
        }
    };
    resources.wall_time = wall_time;
    resources.stdout_max = read_output_limit(&t, v, "stdout_max", backend);
    resources.stderr_max = read_output_limit(&t, v, "stderr_max", backend);
    resources
}

fn read_output_limit(t: &Scope<'_>, v: &mut Validator, name: &str, backend: &str) -> u64 {
    match t
        .table
        .and_then(|table| table.get(name))
        .and_then(Value::as_str)
    {
        Some("unlimited") => {
            if !matches!(backend, "windows.mxc" | WINDOWS_LEGACY_BACKEND) {
                v.error(
                    t.field(name),
                    format!("unlimited {name} requires windows.mxc or windows.legacy"),
                );
            }
            0
        }
        _ => t.quantity(v, name, BYTES, false, "2MiB"),
    }
}

fn read_execution(root: &Scope<'_>, v: &mut Validator) -> Execution {
    let t = root.child(
        v,
        "execution",
        &[
            "process_model",
            "script_launch",
            "worker_pool",
            "allow_child_processes",
            "exec_paths",
        ],
    );
    let allow_child_processes = t
        .has("allow_child_processes")
        .then(|| t.boolean(v, "allow_child_processes", "false"));
    let process_model = t.choice(v, "process_model", &["fresh", "fork_cow"], "fresh");
    let script_launch = if t.has("script_launch") {
        t.choice(v, "script_launch", &["refuse", "interpret"], "refuse")
    } else {
        "refuse".to_string()
    };
    let worker_pool = if process_model == "fork_cow" || t.has("worker_pool") {
        if process_model == "fresh" {
            v.error(
                t.field("worker_pool"),
                "only applicable when process_model is fork_cow",
            );
        }
        let p = t.child(
            v,
            "worker_pool",
            &["size", "max_jobs_per_worker", "recycle_after_job"],
        );
        Some(WorkerPool {
            size: p.integer(v, "size", 1..=i64::MAX, Some("1")).unwrap_or(0),
            max_jobs_per_worker: p
                .integer(v, "max_jobs_per_worker", 1..=i64::MAX, Some("1"))
                .unwrap_or(0),
            recycle_after_job: p.boolean(v, "recycle_after_job", "true"),
        })
    } else {
        None
    };
    Execution {
        exec_paths: operations::list(&t, v, "exec_paths"),
        process_model,
        script_launch,
        allow_child_processes,
        worker_pool,
    }
}

fn read_workspace(root: &Scope<'_>, v: &mut Validator, macos: bool) -> Workspace {
    if macos && !root.has("workspace") {
        return Workspace {
            mode: "none".into(),
            source: None,
            sandbox_path: None,
            on_success: None,
            on_failure: None,
            conflict: None,
            snapshot_before_run: None,
        };
    }
    const TRANSACTION_FIELDS: &[&str] = &[
        "source",
        "sandbox_path",
        "on_success",
        "on_failure",
        "conflict",
        "snapshot_before_run",
    ];
    let t = root.child(
        v,
        "workspace",
        &[
            "mode",
            "source",
            "sandbox_path",
            "on_success",
            "on_failure",
            "conflict",
            "snapshot_before_run",
        ],
    );
    let mode = t.choice(v, "mode", &["none", "ephemeral", "copy_on_write"], "none");
    if mode == "none" {
        for name in TRANSACTION_FIELDS {
            t.prohibit(v, name, "only applicable to a workspace transaction");
        }
    }
    let transaction = matches!(mode.as_str(), "ephemeral" | "copy_on_write");
    let path_error = "expected a normalized absolute path or approved path variable";
    Workspace {
        mode,
        source: transaction
            .then(|| t.checked_string(v, "source", valid_path_expression, path_error)),
        sandbox_path: transaction
            .then(|| t.checked_string(v, "sandbox_path", valid_path_expression, path_error)),
        on_success: transaction
            .then(|| t.choice(v, "on_success", &["manual", "commit", "discard"], "discard")),
        on_failure: transaction.then(|| t.choice(v, "on_failure", &["discard", "keep"], "discard")),
        conflict: transaction.then(|| t.choice(v, "conflict", &["reject"], "reject")),
        snapshot_before_run: transaction.then(|| t.boolean(v, "snapshot_before_run", "true")),
    }
}

fn read_secrets(
    root: &Scope<'_>,
    v: &mut Validator,
    network: Option<&Network>,
    macos: bool,
) -> Secrets {
    if macos && !root.has("secrets") {
        return Secrets {
            default: "deny".into(),
            grants: Vec::new(),
        };
    }
    let t = root.child(v, "secrets", &["default", "grants"]);
    let default = t.choice(v, "default", &["deny"], "deny");
    let grants = t.tables(
        v,
        "grants",
        &["id", "provider", "endpoint", "injection"],
        |t, v| SecretGrant {
            id: t.checked_string(v, "id", nonempty, "expected a nonempty secret grant ID"),
            provider: t.checked_string(
                v,
                "provider",
                valid_provider_reference,
                "expected a provider reference of the form scheme://reference",
            ),
            endpoint: t.checked_string(
                v,
                "endpoint",
                nonempty,
                "expected a nonempty egress rule ID",
            ),
            injection: t.choice(v, "injection", &["gateway"], "gateway"),
        },
    );
    check_unique_ids(
        v,
        &t.field("grants"),
        grants.iter().map(|grant| grant.id.as_str()),
    );
    for (index, grant) in grants.iter().enumerate() {
        if !grant.endpoint.is_empty()
            && !network.is_some_and(|network| {
                network
                    .egress
                    .allow
                    .iter()
                    .any(|rule| rule.id == grant.endpoint)
            })
        {
            v.error(
                format!("{}[{index}].endpoint", t.field("grants")),
                "must reference a declared egress rule ID",
            );
        }
    }
    Secrets { default, grants }
}

fn valid_provider_reference(value: &str) -> bool {
    value.split_once("://").is_some_and(|(scheme, reference)| {
        !reference.is_empty()
            && scheme
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
            && scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c))
            && !reference
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
    })
}

fn read_audit(root: &Scope<'_>, v: &mut Validator, macos: bool) -> Audit {
    if macos && !root.has("audit") {
        return Audit {
            enabled: true,
            record_allowed: false,
            record_denied: false,
            record_process_events: true,
            record_network_events: false,
            redact_secrets: true,
        };
    }
    let t = root.child(
        v,
        "audit",
        &[
            "enabled",
            "record_allowed",
            "record_denied",
            "record_process_events",
            "record_network_events",
            "redact_secrets",
        ],
    );
    Audit {
        enabled: t.boolean(v, "enabled", "true"),
        record_allowed: t.boolean(v, "record_allowed", "false"),
        record_denied: t.boolean(v, "record_denied", "true"),
        record_process_events: t.boolean(v, "record_process_events", "true"),
        record_network_events: t.boolean(v, "record_network_events", "true"),
        redact_secrets: t.boolean(v, "redact_secrets", "true"),
    }
}

fn read_updates(root: &Scope<'_>, v: &mut Validator, macos: bool) -> Updates {
    if macos && !root.has("updates") {
        return Updates {
            static_change: "recreate".into(),
            dynamic_change: "new_generation".into(),
            emergency_action: "terminate".into(),
        };
    }
    let t = root.child(
        v,
        "updates",
        &["static_change", "dynamic_change", "emergency_action"],
    );
    Updates {
        static_change: t.choice(v, "static_change", &["recreate"], "recreate"),
        dynamic_change: t.choice(v, "dynamic_change", &["new_generation"], "new_generation"),
        emergency_action: t.choice(v, "emergency_action", &["terminate"], "terminate"),
    }
}

fn read_backend(root: &Scope<'_>, v: &mut Validator, runtime_backend: &str) -> Option<Backend> {
    if !root.has("backend") {
        return None;
    }
    let b = root.child(v, "backend", &["microvm", "macos"]);
    let macos = b
        .table
        .and_then(|table| table.get("macos"))
        .and_then(|value| {
            if runtime_backend != "macos.seatbelt" {
                v.error(
                    b.field("macos"),
                    "requires runtime.backend = macos.seatbelt",
                );
            }
            match value.clone().try_into::<seatbelt::Macos>() {
                Ok(settings) => Some(settings),
                Err(error) => {
                    v.error(b.field("macos"), error.to_string());
                    None
                }
            }
        });
    let microvm = b.has("microvm").then(|| {
        let t = b.child(
            v,
            "microvm",
            &[
                "engine",
                "vcpus",
                "memory",
                "rootfs_readonly",
                "host_shares_default",
                "vsock_services_default",
                "require_host_vmm_sandbox",
                "snapshot_mode",
            ],
        );
        let engine = t.choice(v, "engine", &["libkrun", "libkrucible"], "libkrun");
        if !engine.is_empty()
            && runtime_backend
                .strip_prefix("microvm.")
                .is_some_and(|selected| selected != engine)
        {
            v.error(
                t.field("engine"),
                "must match the explicit runtime.backend MicroVM engine",
            );
        }
        MicrovmBackend {
            engine,
            vcpus: t.integer(v, "vcpus", 1..=i64::MAX, Some("1")).unwrap_or(0),
            memory: t.quantity(v, "memory", BYTES, false, "512MiB"),
            rootfs_readonly: t.boolean(v, "rootfs_readonly", "true"),
            host_shares_default: t.choice(v, "host_shares_default", &["deny"], "deny"),
            vsock_services_default: t.choice(v, "vsock_services_default", &["deny"], "deny"),
            require_host_vmm_sandbox: t.boolean(v, "require_host_vmm_sandbox", "true"),
            snapshot_mode: t.choice(v, "snapshot_mode", &["disabled"], "disabled"),
        }
    });
    if microvm.is_none() && macos.is_none() {
        None
    } else {
        Some(Backend { microvm, macos })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PYTHON: &str = include_str!("../../../profiles/python-code.toml");
    const MACOS: &str = include_str!("../../../profiles/macos/tool-execution.toml");
    const PRIVATE_SCOPES: &str = r#"
process_view = "private"
ipc_scope = "private"
hostname_scope = "private"
"#;
    const OFFLINE_NETWORK: &str = r#"
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true

[egress]
default = "deny"
allow = []

[tls]
mode = "passthrough"

[http]
rules = []
"#;

    #[test]
    fn ingress_is_independent_of_egress() {
        let allow = OFFLINE_NETWORK.replacen("deny", "allow", 1);
        let parse =
            |network| PolicyDocumentV1::parse(&policy_with_network(PYTHON, network)).unwrap();
        let implicit = OFFLINE_NETWORK.replace(r#"ingress_default = "deny""#, "");
        assert_eq!(parse(&implicit).network, parse(OFFLINE_NETWORK).network);
        let enabled = parse(&allow);
        let network = enabled.network.as_ref().unwrap();
        assert!(network.is_offline() && network.allows_ingress());
        assert_ne!(
            crate::document_hash(&enabled).unwrap(),
            crate::document_hash(&parse(OFFLINE_NETWORK)).unwrap()
        );
        for backend in ["auto", "microvm.libkrun", "microvm.libkrucible"] {
            let document = policy_with_network(PYTHON, &allow).replace("linux.process", backend);
            assert!(
                issue_paths(&document).contains(&"network.ingress_default".into()),
                "{backend}"
            );
        }
        assert!(issue_paths(&policy_with_network(MACOS, &allow))
            .contains(&"network.ingress_default".into()));
    }

    #[test]
    fn windows_network_modes() {
        let host = include_str!("../../../profiles/windows/network-host.toml");
        assert!(PolicyDocumentV1::parse(host).unwrap().network.is_none());
        let proxy = include_str!("../../../profiles/windows/network-proxy.toml");
        let mixed = proxy.replace(
            "[network.tls]",
            r#"[[network.egress.allow]]
id = "second"
hosts = ["second.example"]
cidrs = []
ports = [443]
protocols = ["tcp"]
inspection = "l7"
enforcement = "host"
[network.tls]"#,
        );
        assert!(issue_paths(&mixed).contains(&"network.egress.allow[1].inspection".into()));
        for profile in [
            proxy,
            include_str!("../../../profiles/windows/tool-execution.toml"),
        ] {
            let enabled = profile.replace(
                r#"ingress_default = "deny""#,
                r#"ingress_default = "allow""#,
            );
            let network = PolicyDocumentV1::parse(&enabled).unwrap().network.unwrap();
            assert!(network.allows_ingress());
            assert_eq!(network.is_offline(), profile != proxy);
        }
        let mxc = PolicyDocumentV1::parse(proxy).unwrap();
        let network = mxc.network.as_ref().unwrap();
        assert!(network.tls_passthrough_allowlist());
        assert!(network.is_legacy_enforceable());
        assert!(mxc.legacy_network().is_none());
        for (a, b) in [
            (r#"ingress_default = "allow""#, ""),
            (r#"ingress_default = "allow""#, r#"ingress_default = "deny""#),
            (r#"default = "allowlist""#, r#"default = "deny""#),
            ("[network]", "[network]\nproxy_backend = 'mitmdump'"),
            ("[network]", "[network]\nunix_socket_clients = 'allow'"),
            ("l4", "l7"),
            ("rules = []", "rules = [{id='get',endpoint='example-https',methods=['GET'],paths=['/'],action='allow'}]"),
        ] {
            assert!(PolicyDocumentV1::parse(&proxy.replace(a, b)).is_err());
        }
        for mode in ["deny", "controlled"] {
            let strict = proxy.replace("dns = \"inherit\"", &format!("dns = \"{mode}\""));
            assert!(PolicyDocumentV1::parse(&strict).is_err());
        }
        let terminated = proxy
            .replace("passthrough", "authorized_termination")
            .replace("l4", "l7");
        assert!(PolicyDocumentV1::parse(&terminated).is_ok());
    }
    #[test]
    fn windows_profile_offline_and_rejects_unix_identity() {
        let profile = include_str!("../../../profiles/windows/tool-execution.toml");
        let parsed = PolicyDocumentV1::parse(profile).unwrap();
        assert_eq!(parsed.runtime.backend, "windows.mxc");
        assert!(parsed.network.unwrap().is_offline());
        assert!(!parsed.resources.platform_limits);

        let online = profile.replace("dns = \"deny\"", "dns = \"controlled\"");
        assert!(issue_paths(&online).contains(&"network".into()));
        let unix = profile.replace("[identity]", "[identity]\numask = 63");
        assert!(issue_paths(&unix).contains(&"identity.umask".into()));
    }

    #[test]
    fn legacy_requires_inherited_dns_and_defaults_to_denied_direct_traffic() {
        let profile = include_str!("../../../profiles/windows/legacy-tool-execution.toml");
        let mut parsed = PolicyDocumentV1::parse(profile).unwrap();
        assert_eq!(parsed.runtime.backend, WINDOWS_LEGACY_BACKEND);
        let network = parsed.legacy_network().unwrap();
        assert!(network.is_legacy_direct_deny());
        assert!(!network.is_offline());
        for modified in [
            profile.replace("dns = \"inherit\"", "dns = \"deny\""),
            profile.replace("dns = \"inherit\"", ""),
            profile.replace("dns = \"inherit\"", "dns = \"controlled\""),
            profile.replace("default = \"deny\"", "default = \"allowlist\""),
            profile.replace(
                "mode = \"passthrough\"",
                "mode = \"authorized_termination\"",
            ),
        ] {
            assert!(issue_paths(&modified).contains(&"network".into()));
        }
        let implicit = profile.replace("ingress_default = \"deny\"", "");
        assert_eq!(
            PolicyDocumentV1::parse(&implicit).unwrap().legacy_network(),
            Some(network)
        );
        let invalid = profile.replace("ingress_default = \"deny\"", "ingress_default = \"all\"");
        assert!(issue_paths(&invalid).contains(&"network.ingress_default".into()));

        parsed.network.as_mut().unwrap().dns = "deny".into();
        assert!(parsed.legacy_network().is_none());
    }

    #[test]
    fn legacy_host_network_requires_an_explicitly_unfenced_profile() {
        let profile = include_str!("../../../profiles/windows/legacy-tool-execution.toml");
        let (before, after) = profile.split_once("[network]").unwrap();
        let after = after.split_once("[resources]").unwrap().1;
        let omitted = format!("{before}[resources]{after}");
        assert!(issue_paths(&omitted).contains(&"network".into()));
        let host = omitted.replace(", \"windows.legacy.direct_network\"", "");
        let parsed = PolicyDocumentV1::parse(&host).unwrap();
        assert!(parsed.legacy_host_network());
        assert!(parsed.legacy_network().is_none());
    }

    #[test]
    fn legacy_ipv4_targets_are_single_addresses() {
        let address = Ipv4Addr::new(203, 0, 113, 10);
        for target in ["203.0.113.10", "203.0.113.10/32"] {
            assert_eq!(parse_legacy_ipv4_target(target), Some(address));
        }
        for target in [
            "203.0.113.0/24",
            "203.0.113.10/32/32",
            "203.0.113.256",
            "::1",
            "::ffff:203.0.113.10/32",
            "example.com",
        ] {
            assert_eq!(parse_legacy_ipv4_target(target), None, "{target}");
        }
    }

    #[test]
    fn legacy_loopback_ingress_is_independent_of_egress() {
        let profile = include_str!("../../../profiles/windows/legacy-tool-execution.toml")
            .replace("\r\n", "\n");
        let allowlist = profile.replace(
            "default = \"deny\"\nallow = []",
            "default = \"allowlist\"\nallow = [{ id = \"web\", hosts = [\"example.com\"], cidrs = [], ports = [443], protocols = [\"tcp\"], inspection = \"l4\", enforcement = \"host\" }]",
        );
        assert_ne!(profile, allowlist);
        for source in [&profile, &allowlist] {
            let base = PolicyDocumentV1::parse(source).unwrap();
            let enabled =
                source.replace("ingress_default = \"deny\"", "ingress_default = \"allow\"");
            let enabled = PolicyDocumentV1::parse(&enabled).unwrap();
            assert_ne!(
                crate::document_hash(&base).unwrap(),
                crate::document_hash(&enabled).unwrap()
            );
            let network = enabled.legacy_network().unwrap();
            assert!(network.allows_ingress());
            assert!(!network.is_legacy_direct_deny());
            assert_eq!(network.egress, base.legacy_network().unwrap().egress);
        }
        let host = allowlist.replace("cidrs = []", "cidrs = [\"203.0.113.10/32\"]");
        assert!(PolicyDocumentV1::parse(&host)
            .unwrap()
            .legacy_network()
            .is_some());
        let wide = allowlist.replace("cidrs = []", "cidrs = [\"203.0.113.0/24\"]");
        assert!(issue_paths(&wide).contains(&"network".into()));
    }

    #[test]
    fn windows_supports_unlimited_output() {
        for profile in [
            include_str!("../../../profiles/windows/legacy-tool-execution.toml"),
            include_str!("../../../profiles/windows/tool-execution.toml"),
        ] {
            let unlimited = profile
                .replace("stdout_max = \"1MiB\"", "stdout_max = \"unlimited\"")
                .replace("stderr_max = \"1MiB\"", "stderr_max = \"unlimited\"");
            let parsed = PolicyDocumentV1::parse(&unlimited).unwrap();
            assert_eq!(parsed.resources.stdout_max, 0);
            assert_eq!(parsed.resources.stderr_max, 0);
        }
    }

    #[test]
    fn inherited_dns_cannot_be_selected_by_other_backends_or_auto() {
        let profile = include_str!("../../../profiles/windows/legacy-tool-execution.toml");
        for backend in CONCRETE_BACKENDS.iter().copied().chain(["auto"]) {
            if backend != WINDOWS_LEGACY_BACKEND {
                let modified = profile.replace(WINDOWS_LEGACY_BACKEND, backend);
                assert!(
                    issue_paths(&modified).contains(&"network.dns".into()),
                    "{backend}"
                );
            }
        }
    }

    #[test]
    fn windows_profile_validates_globs_in_deny() {
        let profile = include_str!("../../../profiles/windows/tool-execution.toml");
        let with_deny = |path: &str| profile.replace("deny = []", &format!("deny = ['{path}']"));
        for path in [r"C:\work\*\secret?.json", "${WORKSPACE}/**/*.pem"] {
            assert!(PolicyDocumentV1::parse(&with_deny(path)).is_ok());
        }
        for path in [
            "C:/work/prefix**/*.pem",
            "C:/work/../*.pem",
            "${WORKSPACE}/bad|name/*.pem",
            "relative/*.pem",
        ] {
            assert!(issue_paths(&with_deny(path)).contains(&"filesystem.deny[0]".into()));
        }
        assert!(!valid_backend_deny(
            "${WORKSPACE}/*.pem",
            WINDOWS_LEGACY_BACKEND
        ));
    }

    #[test]
    fn windows_grants_reject_wildcards_with_drive_or_variable_prefixes() {
        let profile = include_str!("../../../profiles/windows/tool-execution.toml");
        for field in ["read_only", "read_only_if_exists", "read_write"] {
            for path in ["C:/work/*.pem", "${WORKSPACE}/?.pem", "${WORKSPACE}/**"] {
                let prefix = format!("{field} = [");
                let grant = profile.replace(&prefix, &format!("{prefix}'{path}', "));
                assert!(issue_paths(&grant).contains(&format!("filesystem.{field}[0]")));
            }
        }
    }

    fn issue_paths(input: &str) -> Vec<String> {
        PolicyDocumentV1::parse(input)
            .unwrap_err()
            .issues
            .into_iter()
            .map(|issue| issue.path)
            .collect()
    }

    #[test]
    fn exact_existing_file_grants_require_a_supported_backend() {
        for (source, supported) in [
            (include_str!("../../../profiles/default.toml"), false),
            (MACOS, true),
            (
                include_str!("../../../profiles/windows/tool-execution.toml"),
                true,
            ),
            (
                include_str!("../../../profiles/windows/legacy-tool-execution.toml"),
                false,
            ),
        ] {
            let source = source.replace(
                "[filesystem]",
                "[filesystem]\nread_write_files_if_exists = ['${WORKSPACE}/.git/HEAD']",
            );
            if supported {
                assert!(PolicyDocumentV1::parse(&source).is_ok());
            } else {
                assert!(issue_paths(&source)
                    .iter()
                    .any(|path| path == "filesystem.read_write_files_if_exists"));
            }
        }
    }

    #[test]
    fn builtin_execution_profiles_match_fixed_commands_and_allow_controls() {
        use hypershell_exec_rules::{Action, RuleSource};
        use std::ffi::OsString;

        // Keep shipped TOML files standalone. Compare ordered rules before
        // exercising the command matrix once per distinct platform family.
        let unix = [
            include_str!("../../../profiles/default.toml"),
            PYTHON,
            MACOS,
        ];
        let windows = [
            include_str!("../../../profiles/windows/tool-execution.toml"),
            include_str!("../../../profiles/windows/legacy-tool-execution.toml"),
        ];
        for (sources, windows) in [(&unix[..], false), (&windows[..], true)] {
            let mut profiles = sources.iter().map(|source| {
                let policy = PolicyDocumentV1::parse(source).unwrap();
                let fs = &policy.filesystem;
                for grants in [
                    &fs.read_only,
                    &fs.read_only_if_exists,
                    &fs.read_write_files_if_exists,
                ] {
                    assert!(!grants.iter().any(|path| {
                        path == "${WORKSPACE}/.git" || path.starts_with("${WORKSPACE}/.git/")
                    }));
                }
                if windows {
                    for path in ["${WORKSPACE}/.agents", "${WORKSPACE}/.codex"] {
                        assert!(fs.read_only_if_exists.iter().any(|grant| grant == path));
                    }
                }
                policy.exec_rules.unwrap()
            });
            let rules = profiles.next().unwrap();
            for other in profiles {
                assert_eq!(
                    rules, other,
                    "built-in exec_rules diverged within a platform family"
                );
            }
            let deny = |argv: &[&str]| {
                let args: Vec<_> = argv.iter().map(OsString::from).collect();
                let decision = rules.evaluate(&args);
                assert_eq!(decision.action, Action::Deny, "{argv:?}");
                assert!(matches!(decision.source, RuleSource::Deny(_)), "{argv:?}");
            };
            let allow = |argv: &[&str]| {
                let args: Vec<_> = argv.iter().map(OsString::from).collect();
                assert_eq!(rules.evaluate(&args).action, Action::Allow, "{argv:?}");
            };

            // These fixtures contain only space-separated literal arguments.
            for script in [
                "git credential fill",
                "git credential approve",
                "git credential reject",
                "git credential-cache store",
                "git reset --hard",
                "git clean -fdx",
                "git stash drop",
                "git stash clear",
                "terraform destroy",
                "terragrunt destroy",
                "pulumi destroy",
                "cdk destroy",
            ] {
                deny(&script.split_ascii_whitespace().collect::<Vec<_>>());
                deny(&["bash", "-c", script]);
                deny(&["/bin/bash", "-lc", script]);
                if windows {
                    deny(&["bash.exe", "-lc", script]);
                    deny(&[
                        "powershell.exe",
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        script,
                    ]);
                }
            }
            // Also cover executable paths, extensions and trailing arguments.
            deny(&["/usr/bin/git", "reset", "--hard"]);
            deny(&["git.exe", "clean", "-fdx", "target"]);
            deny(&["git.exe", "stash", "clear"]);
            for argv in [
                &["git", "status", "--short"][..],
                &["git.exe", "stash", "list"],
                &["git", "add", "--", "file"],
                &["git", "commit", "-m", "test"],
                &["git", "clean", "-ndx"],
                &["terraform", "plan"],
                &["bash", "-c", "git status"],
                &["bash", "-lc", "echo 'git reset --hard'"],
            ] {
                allow(argv);
            }
            if windows {
                for argv in [
                    &["cmd", "/c", "echo", "hi"][..],
                    &["cmd.exe", "/c", "echo hi"],
                    &["cmd.exe", "/c", "rmdir"],
                    &["powershell", "-Command", "cmd /c rmdir"],
                    &["powershell.exe", "-NoProfile", "-Command", "cmd /c echo hi"],
                    &["/portable/bin/git.exe", "clean", "-fdx", "target"],
                    #[cfg(windows)]
                    &[r"C:\Windows\System32\cmd.exe", "/c", "echo hi"],
                ] {
                    deny(argv);
                }
                allow(&["cmd", "/c", "echo", "hello"]);
                allow(&["powershell", "-Command", "git status"]);
            }
        }
    }

    fn legacy_python_source() -> String {
        let mut table: Table = PYTHON.parse().unwrap();
        table.remove("exec_rules");
        toml::to_string(&table).unwrap()
    }

    #[test]
    fn exec_rules_reports_schema_issue_paths() {
        let source = legacy_python_source();
        for (table, field) in [
            ("[exec_rules]", "exec_rules.default"),
            ("[exec_rules]\ndefault = \"ask\"", "exec_rules.default"),
            (
                "[exec_rules]\ndefault = \"allow\"\nextra = true",
                "exec_rules.extra",
            ),
            (
                "[exec_rules]\ndefault = \"deny\"\nallowlist = 1",
                "exec_rules.allowlist",
            ),
            (
                "[exec_rules]\ndefault = \"deny\"\nallowlist = [true]",
                "exec_rules.allowlist[0]",
            ),
            (
                "[exec_rules]\ndefault = \"deny\"\nallowlist = [[false]]",
                "exec_rules.allowlist[0][0]",
            ),
            (
                "[exec_rules]\ndefault = \"deny\"\nallowlist = [[]]",
                "exec_rules.allowlist[0]",
            ),
            (
                r#"[exec_rules]
default = "deny"
denylist = [["bad\u0000token"]]"#,
                "exec_rules.denylist[0][0]",
            ),
            (
                "[unexpected_rules]\ndefault = \"allow\"\n[exec_rules]\ndefault = \"deny\"",
                "unexpected_rules",
            ),
            (
                "[exec_rules]\ndefault = \"allow\"\nallow = []\ndenylist = []",
                "exec_rules.allow",
            ),
            (
                "[exec_rules]\ndefault = \"allow\"\nallowlist = []\ndeny = []",
                "exec_rules.deny",
            ),
        ] {
            assert!(
                issue_paths(&format!("{source}\n{table}\n")).contains(&field.into()),
                "{field}"
            );
        }
    }

    #[test]
    fn exec_rules_is_optional_and_serializes_alongside_execution() {
        let source = legacy_python_source();
        let old = PolicyDocumentV1::parse(&source).unwrap();
        let old_json = serde_json::to_value(&old).unwrap();
        assert!(old_json.get("exec_rules").is_none());

        let configured =
            PolicyDocumentV1::parse(&format!("{source}\n[exec_rules]\ndefault = \"deny\"\n"))
                .unwrap();
        let configured_json = serde_json::to_value(&configured).unwrap();
        assert_eq!(
            configured_json.as_object().unwrap().len(),
            old_json.as_object().unwrap().len() + 1
        );
        assert!(configured_json.get("exec").is_none());
        assert_eq!(configured_json["execution"], old_json["execution"]);
        assert_eq!(
            configured_json["exec_rules"],
            serde_json::json!({"default": "deny", "allowlist": [], "denylist": []})
        );
        assert_ne!(
            crate::document_hash(&old).unwrap(),
            crate::document_hash(&configured).unwrap()
        );
    }

    #[test]
    fn unknown_root_sections_are_rejected_instead_of_ignoring_rules() {
        let source = legacy_python_source();
        for suffix in ["", "\n[exec_rules]\ndefault = \"allow\""] {
            let source = format!("{source}\n[exec]\ndefault = \"deny\"{suffix}\n");
            assert!(issue_paths(&source).contains(&"exec".into()));
        }
    }

    #[test]
    fn execution_script_launch_is_optional_and_validated() {
        let base: Table = PYTHON.parse().unwrap();
        let with = |value: Option<&str>| {
            let mut policy = base.clone();
            let mut execution = policy.get("execution").unwrap().clone();
            let table = execution.as_table_mut().unwrap();
            match value {
                Some(value) => {
                    table.insert("script_launch".into(), Value::String(value.into()));
                }
                None => {
                    table.remove("script_launch");
                }
            }
            policy.insert("execution".into(), execution);
            toml::to_string(&policy).unwrap()
        };
        let document = PolicyDocumentV1::parse(&with(None)).unwrap();
        assert_eq!(document.execution.script_launch, "refuse");
        let document = PolicyDocumentV1::parse(&with(Some("interpret"))).unwrap();
        assert_eq!(document.execution.script_launch, "interpret");
        assert_eq!(
            issue_paths(&with(Some("always"))),
            ["execution.script_launch"]
        );
    }

    fn policy_with_isolation(config: &str) -> String {
        let mut policy: Table = PYTHON.parse().unwrap();
        policy.insert("isolation".into(), Value::Table(config.parse().unwrap()));
        toml::to_string(&policy).unwrap()
    }

    fn policy_with_network(input: &str, network: &str) -> String {
        let mut policy: Table = input.parse().unwrap();
        policy.insert("network".into(), Value::Table(network.parse().unwrap()));
        toml::to_string(&policy).unwrap()
    }

    fn policy_with_filesystem(input: &str, edit: impl FnOnce(&mut Table)) -> String {
        let mut policy: Table = input.parse().unwrap();
        edit(
            policy
                .get_mut("filesystem")
                .unwrap()
                .as_table_mut()
                .unwrap(),
        );
        toml::to_string(&policy).unwrap()
    }

    #[test]
    fn linux_device_policy_is_explicit_and_normalizes_exact_paths() {
        for (value, mode) in [
            ("deny", DevicesDefault::Deny),
            ("allow", DevicesDefault::Allow),
            ("all", DevicesDefault::All),
        ] {
            let input = policy_with_filesystem(PYTHON, |filesystem| {
                filesystem.insert("devices_default".into(), Value::String(value.into()));
            });
            let filesystem = PolicyDocumentV1::parse(&input).unwrap().filesystem;
            assert_eq!(filesystem.devices_default, mode);
            assert!(filesystem.devices_allow.is_empty());
            assert_eq!(
                serde_json::to_value(filesystem).unwrap()["devices_allow"],
                serde_json::json!([])
            );
        }

        let input = policy_with_filesystem(PYTHON, |filesystem| {
            filesystem.remove("devices_default");
        });
        assert_eq!(issue_paths(&input), ["filesystem.devices_default"]);

        let input = policy_with_filesystem(PYTHON, |filesystem| {
            filesystem.remove("devices_allow");
        });
        assert_eq!(
            PolicyDocumentV1::parse(&input).unwrap_err().issues,
            [SchemaIssue {
                path: "filesystem.devices_allow".into(),
                message: "required field is missing".into(),
                suggestion: Some("[]".into()),
            }]
        );

        let input = policy_with_filesystem(PYTHON, |filesystem| {
            filesystem.insert("devices_default".into(), Value::String("allow".into()));
            filesystem.insert(
                "devices_allow".into(),
                Value::Array(
                    ["/dev/zero", "/dev/null"]
                        .map(|path| Value::String(path.into()))
                        .into(),
                ),
            );
        });
        let filesystem = PolicyDocumentV1::parse(&input).unwrap().filesystem;
        assert_eq!(filesystem.devices_allow, ["/dev/null", "/dev/zero"]);
    }

    #[test]
    fn linux_devices_are_excluded_from_ordinary_paths_and_reserved_targets() {
        let input = policy_with_filesystem(PYTHON, |filesystem| {
            for field in ["read_only", "read_only_if_exists", "read_write", "deny"] {
                filesystem.insert(
                    field.into(),
                    Value::Array(vec![Value::String("/dev/null".into())]),
                );
            }
        });
        assert_eq!(
            issue_paths(&input),
            ["filesystem.read_write[0]", "filesystem.deny[0]",],
        );

        for (mode, path, issue) in [
            ("deny", "/dev", "filesystem.devices_allow[0]"),
            ("deny", "${WORKSPACE}/null", "filesystem.devices_allow[0]"),
            ("deny", "/dev/a/../null", "filesystem.devices_allow[0]"),
            ("deny", "/dev/pts/2", "filesystem.devices_allow[0]"),
            ("deny", "/dev/ptmx", "filesystem.devices_allow[0]"),
            ("allow", "/dev/fd/0", "filesystem.devices_allow[0]"),
            ("allow", "/dev/shm/device", "filesystem.devices_allow[0]"),
            ("all", "/dev/null", "filesystem.devices_allow"),
        ] {
            let input = policy_with_filesystem(PYTHON, |filesystem| {
                filesystem.insert("devices_default".into(), Value::String(mode.into()));
                filesystem.insert(
                    "devices_allow".into(),
                    Value::Array(vec![Value::String(path.into())]),
                );
            });
            assert_eq!(issue_paths(&input), [issue], "{mode}: {path}");
        }
    }

    #[test]
    fn macos_device_fields_can_be_omitted_or_use_legacy_defaults() {
        let input = policy_with_filesystem(MACOS, |filesystem| {
            filesystem.insert("devices_default".into(), Value::String("deny".into()));
            filesystem.insert("devices_allow".into(), Value::Array(Vec::new()));
            filesystem.insert(
                "read_only".into(),
                Value::Array(vec![Value::String("/dev".into())]),
            );
        });
        let filesystem = PolicyDocumentV1::parse(&input).unwrap().filesystem;
        assert_eq!(filesystem.devices_default, DevicesDefault::Deny);
        assert!(filesystem.devices_allow.is_empty());
        assert_eq!(filesystem.read_only, ["/dev"]);
        assert_eq!(
            PolicyDocumentV1::parse(MACOS)
                .unwrap()
                .filesystem
                .devices_default,
            DevicesDefault::Deny
        );

        for mode in ["allow", "all"] {
            let input = policy_with_filesystem(MACOS, |filesystem| {
                filesystem.insert("devices_default".into(), Value::String(mode.into()));
            });
            assert_eq!(issue_paths(&input), ["filesystem.devices_default"]);
        }
        let input = policy_with_filesystem(MACOS, |filesystem| {
            filesystem.insert(
                "devices_allow".into(),
                Value::Array(vec![Value::String("/dev/null".into())]),
            );
        });
        assert_eq!(issue_paths(&input), ["filesystem.devices_allow"]);
    }

    #[test]
    fn isolation_accepts_private_and_inherited_scopes_only() {
        let inherited = policy_with_isolation(&PRIVATE_SCOPES.replace("private", "inherit"));
        let isolation = PolicyDocumentV1::parse(&inherited).unwrap().isolation;
        assert_eq!(isolation.process_view, "inherit");
        assert_eq!(isolation.ipc_scope, "inherit");
        assert_eq!(isolation.hostname_scope, "inherit");
        assert_eq!(isolation.hostname, None);

        let invalid = policy_with_isolation(&format!(
            "{}\nfilesystem_view = \"private\"\nnetwork_view = \"isolated\"\nuser_scope = \"unprivileged\"",
            PRIVATE_SCOPES.replace("private", "shared"),
        ));
        let paths = issue_paths(&invalid);
        for field in [
            "process_view",
            "ipc_scope",
            "hostname_scope",
            "filesystem_view",
            "network_view",
            "user_scope",
        ] {
            assert!(paths.contains(&format!("isolation.{field}")), "{paths:?}");
        }
    }

    #[test]
    fn hostname_requires_private_scope_and_valid_kernel_length() {
        for hostname in [
            "agent-1".to_owned(),
            "Agent.Lab".to_owned(),
            format!("{}.b", "a".repeat(62)),
        ] {
            let policy = policy_with_isolation(&format!("{PRIVATE_SCOPES}hostname = {hostname:?}"));
            let isolation = PolicyDocumentV1::parse(&policy).unwrap().isolation;
            assert_eq!(isolation.hostname.as_deref(), Some(hostname.as_str()));
        }

        let inherited = format!("{PRIVATE_SCOPES}hostname = \"agent\"").replace(
            "hostname_scope = \"private\"",
            "hostname_scope = \"inherit\"",
        );
        assert_eq!(
            issue_paths(&policy_with_isolation(&inherited)),
            ["isolation.hostname"]
        );

        for hostname in [
            "",
            "-agent",
            "agent-",
            "agent..lab",
            "agent.lab.",
            "agent lab",
            "代理",
        ] {
            let policy = policy_with_isolation(&format!("{PRIVATE_SCOPES}hostname = {hostname:?}"));
            assert_eq!(issue_paths(&policy), ["isolation.hostname"], "{hostname:?}");
        }
        for hostname in ["a".repeat(64), format!("{}.b", "a".repeat(63))] {
            let policy = policy_with_isolation(&format!("{PRIVATE_SCOPES}hostname = {hostname:?}"));
            assert_eq!(issue_paths(&policy), ["isolation.hostname"]);
        }
        let invalid_type = policy_with_isolation(&format!("{PRIVATE_SCOPES}hostname = false"));
        assert_eq!(issue_paths(&invalid_type), ["isolation.hostname"]);
    }

    #[test]
    fn network_can_be_omitted_unless_required() {
        let mut policy: Table = PYTHON.parse().unwrap();
        policy.remove("network");
        let input = toml::to_string(&policy).unwrap();
        let document = PolicyDocumentV1::parse(&input).unwrap();
        assert!(document.network.is_none());
        assert!(serde_json::to_value(document)
            .unwrap()
            .get("network")
            .is_none());

        let required = input.replace(
            "required_controls = [",
            "required_controls = [\"network\", ",
        );
        assert_eq!(issue_paths(&required), ["network"]);
    }

    #[test]
    fn proxy_backend_defaults_to_rust_and_accepts_mitmdump_for_online_linux() {
        let managed = include_str!("../../../profiles/linux-network-proxy.toml");
        let default = PolicyDocumentV1::parse(managed).unwrap();
        assert_eq!(
            default.network.as_ref().unwrap().proxy_backend,
            NetworkProxyBackend::Rust
        );
        let serialized = serde_json::to_value(&default).unwrap();
        assert!(serialized["network"].get("proxy_backend").is_none());

        let mitmdump = managed.replace(
            "block_cloud_metadata = true",
            "block_cloud_metadata = true\nproxy_backend = \"mitmdump\"",
        );
        let document = PolicyDocumentV1::parse(&mitmdump).unwrap();
        assert_eq!(
            document.network.as_ref().unwrap().proxy_backend,
            NetworkProxyBackend::Mitmdump
        );
        let serialized = serde_json::to_value(&document).unwrap();
        assert_eq!(serialized["network"]["proxy_backend"], "mitmdump");

        let offline_mitmdump = policy_with_network(
            PYTHON,
            &OFFLINE_NETWORK.replace(
                "block_cloud_metadata = true",
                "block_cloud_metadata = true\nproxy_backend = \"mitmdump\"",
            ),
        );
        assert!(
            issue_paths(&offline_mitmdump).contains(&"network.proxy_backend".into()),
            "{offline_mitmdump}"
        );

        let invalid = mitmdump.replace("proxy_backend = \"mitmdump\"", "proxy_backend = \"bogus\"");
        assert!(issue_paths(&invalid).contains(&"network.proxy_backend".into()));
    }

    #[test]
    fn managed_network_rejects_l4_inspection_instead_of_upgrading_privacy_scope() {
        let managed = include_str!("../../../profiles/linux-network-proxy.toml");
        let l4 = managed.replace("inspection = \"l7\"", "inspection = \"l4\"");
        assert!(
            issue_paths(&l4).contains(&"network.egress.allow[0].inspection".into()),
            "{l4}"
        );

        let l4_passthrough = l4.replace(
            "mode = \"authorized_termination\"",
            "mode = \"passthrough\"",
        );
        PolicyDocumentV1::parse(&l4_passthrough).unwrap();

        let mitmdump = l4_passthrough.replace("[network]", "[network]\nproxy_backend = 'mitmdump'");
        assert_eq!(issue_paths(&mitmdump), ["network.proxy_backend"]);
    }

    #[test]
    fn unix_socket_clients_default_to_deny_and_require_explicit_opt_in() {
        let managed = include_str!("../../../profiles/linux-network-proxy.toml");
        let document = PolicyDocumentV1::parse(managed).unwrap();
        assert_eq!(
            document.network.as_ref().unwrap().unix_socket_clients,
            "deny"
        );
        let serialized = serde_json::to_value(&document).unwrap();
        assert!(serialized["network"].get("unix_socket_clients").is_none());

        let input = managed.replace(
            "block_cloud_metadata = true",
            "block_cloud_metadata = true\nunix_socket_clients = \"allow\"",
        );
        let document = PolicyDocumentV1::parse(&input).unwrap();
        assert_eq!(document.network.unwrap().unix_socket_clients, "allow");

        let offline_allow = policy_with_network(
            PYTHON,
            &OFFLINE_NETWORK.replace(
                "block_cloud_metadata = true",
                "block_cloud_metadata = true\nunix_socket_clients = \"allow\"",
            ),
        );
        assert!(issue_paths(&offline_allow).contains(&"network.unix_socket_clients".into()));

        let invalid = input.replace("dns = \"deny\"", "dns = \"controlled\"");
        let invalid = invalid.replace(
            "unix_socket_clients = \"allow\"",
            "unix_socket_clients = \"bogus\"",
        );
        assert!(issue_paths(&invalid).contains(&"network.unix_socket_clients".into()));

        let windows_legacy = include_str!("../../../profiles/windows/legacy-tool-execution.toml")
            .replace(
                "dns = \"inherit\"",
                "dns = \"inherit\"\nunix_socket_clients = \"allow\"",
            );
        assert!(issue_paths(&windows_legacy).contains(&"network.unix_socket_clients".into()));
    }

    #[test]
    fn offline_network_declarations_allow_no_network_exceptions() {
        let mut network = PolicyDocumentV1::parse(&policy_with_network(PYTHON, OFFLINE_NETWORK))
            .unwrap()
            .network
            .unwrap();
        assert!(network.is_offline());
        network.allow_private_destinations = true;
        network.block_cloud_metadata = false;
        assert!(network.is_offline());

        for (source, changed) in [
            ("dns = \"deny\"", "dns = \"controlled\""),
            (
                "[egress]\ndefault = \"deny\"",
                "[egress]\ndefault = \"allowlist\"",
            ),
            (
                "mode = \"passthrough\"",
                "mode = \"authorized_termination\"",
            ),
        ] {
            let input = policy_with_network(PYTHON, &OFFLINE_NETWORK.replace(source, changed));
            let network = PolicyDocumentV1::parse(&input).unwrap().network.unwrap();
            assert!(!network.is_offline(), "{changed}");
        }
    }

    #[test]
    fn all_builtins_are_complete_declarations() {
        let builtins = [
            (
                "default",
                include_str!("../../../profiles/default.toml"),
                Preset::CodeExecution,
            ),
            ("python-code", PYTHON, Preset::CodeExecution),
            (
                "agent-base",
                include_str!("../../../profiles/agent-base.toml"),
                Preset::AgentDefault,
            ),
            (
                "jiuwenswarm",
                include_str!("../../../profiles/jiuwenswarm.toml"),
                Preset::AgentDefault,
            ),
            (
                "hermes",
                include_str!("../../../profiles/hermes.toml"),
                Preset::AgentDefault,
            ),
            (
                "openclaw",
                include_str!("../../../profiles/openclaw.toml"),
                Preset::AgentDefault,
            ),
            (
                "linux-network-proxy",
                include_str!("../../../profiles/linux-network-proxy.toml"),
                Preset::CodeExecution,
            ),
        ];
        for (name, source, preset) in builtins {
            let doc =
                PolicyDocumentV1::parse(source).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(doc.metadata.name, name);
            assert_eq!(doc.syscalls.preset, preset);
            let expected_ms = match name {
                "agent-base" | "hermes" | "jiuwenswarm" | "openclaw" => 0,
                _ => 300_000,
            };
            assert_eq!(doc.resources.wall_time, expected_ms, "{name}");
            assert!(doc
                .filesystem
                .read_write
                .iter()
                .any(|path| path == "${WORKSPACE}"));
        }
        assert!(PolicyDocumentV1::parse(MACOS)
            .unwrap()
            .capabilities
            .is_none());
    }

    #[test]
    fn accumulates_unknown_missing_type_and_range_errors() {
        let input = PYTHON
            .replace("version = 1", "version = 2\nextends = \"old\"")
            .replace(
                "mode = \"unprivileged\"",
                "mode = \"dedicated_user\"\nuid = 0\nno_new_privileges = true",
            )
            .replace("umask = 0o077", "umask = 0o4777")
            .replace("memory_max = \"512MiB\"", "memory_max = 512")
            .replace(
                "read_only = [",
                "mounts = []\ndefault = \"deny\"\nfollow_symlinks = \"safe_only\"\nread_only = [",
            );
        let input = policy_with_network(
            &input,
            &OFFLINE_NETWORK.replace("rules = []", "invalid = []"),
        );
        let errors = PolicyDocumentV1::parse(&input).unwrap_err();
        for expected in [
            "version",
            "extends",
            "identity.uid",
            "identity.gid",
            "identity.no_new_privileges",
            "identity.umask",
            "filesystem.default",
            "filesystem.follow_symlinks",
            "filesystem.mounts",
            "resources.memory_max",
            "network.http.invalid",
            "network.http.rules",
        ] {
            assert!(
                errors.issues.iter().any(|issue| issue.path == expected),
                "missing {expected}: {errors}"
            );
        }
        let missing = errors
            .issues
            .iter()
            .find(|issue| issue.path == "network.http.rules")
            .unwrap();
        assert_eq!(missing.suggestion.as_deref(), Some("[]"));
    }

    #[test]
    fn normalizes_checked_units_with_full_declared_ranges() {
        let input = PYTHON
            .replace("\"512MiB\"", "\"000524288KiB\"")
            .replace("\"100%\"", "\"18446744073709551615%\"")
            .replace("pids_max = 32", "pids_max = 9_223_372_036_854_775_807")
            .replace("\"2GiB\"", "\"18446744073709551615B\"")
            .replace("\"5m\"", "\"300000ms\"");
        let doc = PolicyDocumentV1::parse(&input).unwrap();
        assert_eq!(doc.resources.cpu_max, u64::MAX);
        assert_eq!(doc.resources.memory_max, 512 << 20);
        assert_eq!(doc.resources.swap_max, 0);
        assert_eq!(doc.resources.pids_max, i64::MAX as u64);
        assert_eq!(doc.resources.disk_max, u64::MAX);
        assert_eq!(doc.resources.wall_time, 300_000);
        for (name, value) in [
            ("memory_max", "\"0B\""),
            ("memory_max", "\"18446744073709551615KiB\""),
            ("wall_time", "\"1.5s\""),
            ("wall_time", "\"1h30m\""),
            ("wall_time", "\"0ms\""),
            ("cpu_max", "\"0%\""),
            ("open_files_max", "false"),
            ("stdout_max", "\"1MB\""),
        ] {
            let original = input.lines().find(|line| line.starts_with(name)).unwrap();
            assert!(
                issue_paths(&input.replace(original, &format!("{name} = {value}")))
                    .contains(&format!("resources.{name}"))
            );
        }
    }

    #[test]
    fn validates_sets_and_preserves_backend_preference_order() {
        let parsed = PolicyDocumentV1::parse(&PYTHON.replace(
            "preferred_backends = []",
            "preferred_backends = [\"microvm.libkrun\", \"linux.process\"]",
        ))
        .unwrap();
        assert_eq!(
            parsed.runtime.preferred_backends,
            ["microvm.libkrun", "linux.process"]
        );
        let invalid = PYTHON
            .replace("drop = [\"ALL\"]", "drop = [\"ALL\", \"CAP_BPF\"]")
            .replace("add = []", "add = [\"ALL\", \"CAP_BPF\"]");
        let paths = issue_paths(&invalid);
        for expected in [
            "capabilities.linux.drop",
            "capabilities.linux.add",
            "capabilities.linux.add[0]",
        ] {
            assert!(
                paths.iter().any(|path| path == expected),
                "missing {expected}: {paths:?}"
            );
        }
    }

    #[test]
    fn rejects_linux_backend_options_and_normalizes_empty_backend_table() {
        for contents in [
            "",
            "minimum_landlock_abi = 3\nrequired_namespaces = [\"user\", \"mount\"]\noptional_namespaces = [\"uts\"]\n",
        ] {
            let input = format!("{PYTHON}\n[backend.linux]\n{contents}");
            assert_eq!(issue_paths(&input), ["backend.linux"]);
        }
        assert_eq!(
            PolicyDocumentV1::parse(&format!("{PYTHON}\n[backend]\n")).unwrap(),
            PolicyDocumentV1::parse(PYTHON).unwrap()
        );
    }

    #[test]
    fn validates_exact_syscall_names_and_retains_deferred_presets() {
        for (value, preset) in [("strict", Preset::Strict), ("custom", Preset::Custom)] {
            let input = PYTHON
                .replace(
                    "preset = \"code-execution\"",
                    &format!("preset = \"{value}\""),
                )
                .replace("notify = []", "notify = [\"read\"]");
            let doc = PolicyDocumentV1::parse(&input).unwrap();
            assert_eq!(doc.syscalls.preset, preset);
            assert_eq!(doc.syscalls.notify, ["read"]);
        }
        let input = PYTHON.replace(
            "additional_deny = []",
            "additional_deny = [\"ALL\", \"open*\", \"READ\", \"read\", \"read\"]",
        );
        let paths = issue_paths(&input);
        assert_eq!(paths.len(), 4);
        assert!(paths
            .iter()
            .all(|path| path.starts_with("syscalls.additional_deny")));
    }

    #[test]
    fn validates_active_and_deferred_path_expressions_without_bindings() {
        assert!(valid_path_expression("${WORKSPACE}/foo/bar"));
        assert!(valid_path_expression("/usr/bin"));
        for invalid in [
            "${HOME}/foo",
            "/foo/${WORKSPACE}",
            "${WORKSPACE}foo",
            "relative",
            "/foo/../bar",
            "/foo//bar",
            "/foo/.",
            "/foo/\0bar",
        ] {
            assert!(!valid_path_expression(invalid), "{invalid:?}");
        }
        let illegal_workspace = PYTHON.replace(
            "mode = \"none\"",
            "mode = \"copy_on_write\"\nsource = \"${UNKNOWN}\"\nsandbox_path = \"${WORKSPACE}\"\non_success = \"manual\"\non_failure = \"discard\"\nconflict = \"reject\"\nsnapshot_before_run = true",
        );
        assert_eq!(issue_paths(&illegal_workspace), ["workspace.source"]);
    }

    #[test]
    fn validates_complete_advanced_blocks_and_microvm_engine_consistency() {
        const MICROVM: &str = r#"
[backend.microvm]
engine = "libkrun"
vcpus = 1
memory = "1GiB"
rootfs_readonly = false
host_shares_default = "deny"
vsock_services_default = "deny"
require_host_vmm_sandbox = false
snapshot_mode = "disabled"
"#;
        let doc = PolicyDocumentV1::parse(&format!("{PYTHON}{MICROVM}")).unwrap();
        let microvm = doc.backend.unwrap().microvm.unwrap();
        assert_eq!(microvm.memory, 1 << 30);
        assert!(!microvm.require_host_vmm_sandbox);

        let input = format!("{PYTHON}{MICROVM}")
            .replace(
                "backend = \"linux.process\"",
                "backend = \"microvm.libkrucible\"",
            )
            .replace("rootfs_readonly = false", "unknown = false")
            .replace("vcpus = 1", "vcpus = 0");
        let paths = issue_paths(&input);
        for expected in ["engine", "rootfs_readonly", "unknown", "vcpus"] {
            assert!(paths.contains(&format!("backend.microvm.{expected}")));
        }
    }
}
