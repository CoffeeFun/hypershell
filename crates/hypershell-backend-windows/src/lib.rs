//! Windows process-container launch primitives for the trusted runtime.
#[cfg(any(windows, test))]
mod gateway_protocol;
mod network_plan;

#[cfg(windows)]
use hypershell_core::execution::ExecutionError;
#[cfg(windows)]
use mxc_sdk::{mxc_common::cmdline, v1};
#[cfg(windows)]
use std::io;

#[cfg(windows)]
mod backend;
#[cfg(windows)]
mod compatibility;
#[cfg(windows)]
mod deny_glob;
#[cfg(windows)]
mod job;
#[cfg(windows)]
mod launcher;
#[cfg(windows)]
mod legacy_account_secret;
#[cfg(windows)]
mod legacy_acl;
#[cfg(feature = "legacy-dev-trial")]
#[cfg(windows)]
mod legacy_boot;
#[cfg(windows)]
// Preview helpers are retained for native qualification tests in status-only builds.
#[cfg_attr(not(feature = "legacy-dev-trial"), allow(dead_code))]
mod legacy_file_plan;
#[cfg(windows)]
mod legacy_identity;
#[cfg(windows)]
mod legacy_installation;
#[cfg(windows)]
mod legacy_journal;
#[cfg(windows)]
mod legacy_journal_dir;
#[cfg(windows)]
mod legacy_journal_io;
#[cfg(windows)]
mod legacy_launch;
#[cfg(windows)]
mod legacy_local_pipe;
#[cfg(windows)]
mod legacy_network;
#[cfg(windows)]
// Preview helpers are retained for native qualification tests in status-only builds.
#[cfg_attr(not(feature = "legacy-dev-trial"), allow(dead_code))]
mod legacy_run_guard;
#[cfg(windows)]
// Preview helpers are retained for native qualification tests in status-only builds.
#[cfg_attr(not(feature = "legacy-dev-trial"), allow(dead_code))]
mod legacy_run_record;
#[cfg(windows)]
mod peer;
// Kept disconnected from the status service until authorization and teardown are qualified.
#[cfg(feature = "legacy-dev-trial")]
#[cfg(windows)]
mod legacy_namespace;
#[cfg(feature = "legacy-dev-trial")]
#[cfg(windows)]
mod legacy_provision;
#[cfg(windows)]
// Preview helpers are retained for native qualification tests in status-only builds.
#[cfg_attr(not(feature = "legacy-dev-trial"), allow(dead_code))]
mod legacy_registration;
#[cfg(windows)]
mod legacy_run_request;
#[cfg(windows)]
mod legacy_service;
#[cfg(windows)]
mod legacy_token;
#[cfg(feature = "legacy-dev-trial")]
#[cfg(windows)]
mod legacy_service_config;
#[cfg(feature = "legacy-dev-trial")]
#[cfg(windows)]
mod legacy_trial;
#[cfg(windows)]
mod python;
#[cfg(windows)]
pub use backend::{WindowsBackend, WindowsLegacyBackend};
#[cfg(windows)]
pub use launcher::run_helper;
#[cfg(feature = "legacy-dev-trial")]
#[cfg(windows)]
pub use legacy_provision::provision_legacy;
#[cfg(feature = "cli")]
#[cfg(windows)]
pub use legacy_service::run_service_dispatcher;

#[cfg(windows)]
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct LaunchRequest {
    #[serde(default)]
    network: network_plan::LaunchNetwork,
    #[serde(default)]
    ingress: bool,
    pub argv: Vec<String>,
    pub cwd: String,
    pub environment: Vec<(String, String)>,
    pub read_only: Vec<String>,
    pub read_write: Vec<String>,
    pub deny: Vec<String>,
}

#[cfg(windows)]
struct Capabilities {
    psec: bool,
    deny_paths: bool,
    blocker: Option<String>,
}

#[cfg(windows)]
fn capabilities() -> io::Result<Capabilities> {
    let result = v1::probe(None).map_err(|error| io::Error::other(error.to_string()))?;
    let psec = result.probes.base_container_api_present;
    Ok(Capabilities {
        psec,
        deny_paths: result.probes.base_container_supports_deny_paths,
        blocker: compatibility::launch_blocker(psec, result.error.as_deref()),
    })
}

#[cfg(windows)]
fn native_request(request: &LaunchRequest) -> io::Result<v1::ContainerRequest> {
    if request.argv.is_empty() || request.environment.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MXC requires explicit argv and an explicit environment",
        ));
    }
    let command = cmdline::cmdline_from_argv_for_context(
        &request.argv,
        cmdline::CommandLineContext::WindowsCreateProcess,
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid MXC command line"))?;
    let mut native = v1::ContainerRequest::new(command);
    native.containment = v1::Containment::ProcessContainer(Default::default());
    // Windows PowerShell needs Win32k system calls during initialization.
    native.ui = Some(v1::UiPolicy {
        disable: false,
        ..Default::default()
    });
    native.working_directory = Some(request.cwd.clone());
    native.environment = Some(request.environment.clone());
    native.filesystem = Some(v1::FilesystemPolicy {
        readonly_paths: request.read_only.clone(),
        readwrite_paths: request.read_write.clone(),
        denied_paths: request.deny.clone(),
        ..Default::default()
    });
    let plan = network_plan::plan(&request.network, request.ingress);
    if let Some(url) = plan.proxy {
        if !plan.ingress {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MXC proxy requires ingress allow",
            ));
        }
        network_plan::validate_proxy_url(url)
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    }
    if let Some(peer) = plan.peer {
        let mut pc = v1::configs::ProcessContainerConfig::default();
        let mut net = v1::configs::ProcessContainerNetwork::default();
        net.allowed_proxy_peer = Some(peer.into());
        pc.network = Some(net);
        native.containment = v1::Containment::ProcessContainer(pc);
    }
    native.network = Some(to_v1(&plan));
    Ok(native)
}

#[cfg(windows)]
fn probe_request(request: &LaunchRequest) -> Result<(), ExecutionError> {
    let native =
        native_request(request).map_err(|error| ExecutionError::Unsupported(error.to_string()))?;
    let report = v1::probe(Some(&native)).map_err(|error| match error.code {
        v1::ErrorCode::MalformedRequest | v1::ErrorCode::PolicyValidation => {
            ExecutionError::Rejected(error.to_string())
        }
        _ => io::Error::other(format!("MXC request capability probe failed: {error}")).into(),
    })?;
    if let Some(reason) = report.error {
        return Err(ExecutionError::Unsupported(reason));
    }
    if !report.probes.base_container_api_present {
        return Err(ExecutionError::Unsupported("MXC PSEC unavailable".into()));
    }
    Ok(())
}

#[cfg(windows)]
fn spawn(request: &LaunchRequest) -> io::Result<v1::MxcProcess> {
    v1::spawn_with_extended_options(
        native_request(request)?,
        v1::SpawnExtendedOptions::default(),
    )
    .map_err(|error| io::Error::other(format!("MXC process creation failed: {error}")))
}

#[cfg(windows)]
fn to_v1(plan: &network_plan::NetworkPlan<'_>) -> v1::NetworkPolicy {
    let action = |allow: bool| {
        Some(if allow {
            v1::NetworkAction::Allow
        } else {
            v1::NetworkAction::Deny
        })
    };
    v1::NetworkPolicy {
        ingress: Some(v1::NetworkIngressPolicy {
            default: action(plan.ingress),
            host_loopback: action(plan.host_loopback),
        }),
        egress: Some(v1::NetworkEgressPolicy {
            default: action(plan.egress),
            ..Default::default()
        }),
        runtime_config: plan.proxy.map(|url| v1::NetworkRuntimeConfig {
            network_proxy: Some(url.into()),
        }),
    }
}

#[cfg(all(test, windows))]
#[test]
fn native_network_actions_and_endpoint() {
    use network_plan::LaunchNetwork;
    use v1::NetworkAction::{Allow, Deny};
    let url = "http://127.0.0.1:1234";
    for (mode, outbound, inbound, loopback, endpoint) in [
        (LaunchNetwork::Offline, Deny, Deny, Deny, None),
        (LaunchNetwork::Host, Allow, Allow, Allow, None),
        (
            LaunchNetwork::Proxy {
                url: url.into(),
                peer: "test".into(),
            },
            Deny,
            Deny,
            Deny,
            Some(url),
        ),
    ] {
        let allowed = to_v1(&network_plan::plan(&mode, true));
        assert_eq!(allowed.ingress.unwrap().default, Some(Allow));
        let policy = to_v1(&network_plan::plan(&mode, false));
        let ingress = policy.ingress.unwrap();
        assert_eq!(policy.egress.unwrap().default, Some(outbound));
        assert_eq!(ingress.default, Some(inbound));
        assert_eq!(ingress.host_loopback, Some(loopback));
        assert_eq!(
            policy
                .runtime_config
                .and_then(|r| r.network_proxy)
                .as_deref(),
            endpoint
        );
    }
}
