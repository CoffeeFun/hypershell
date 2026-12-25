// Hypershell CLI / runtime binary.
//
// Policy diagnostics and foreground execution through the shared Runtime.

mod audit;
mod check;
mod profile;
mod profile_cmd;
#[cfg_attr(windows, path = "windows/run_cmd.rs")]
mod run_cmd;
mod run_diagnostics;
#[cfg_attr(windows, path = "windows/serve.rs")]
mod serve;
#[cfg(target_os = "linux")]
mod reexec;

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use hypershell_core::policy::DEFAULT_PROFILE;

const USAGE: &str = "usage: hypershell run [--profile NAME_OR_PATH] [--stdin] [--cwd PATH] [--timeout-ms N] [--max-output-bytes N] [--max-memory-bytes N] [--max-cpu-percent N] [--max-processes N] [--drop-capability NAME] [--deny-syscall NAME] [--restrictions JSON] [context options] [--] CMD...\n\
                    \x20      hypershell learn --output DRAFT.toml [--timeout SECONDS] [--] CMD...\n\
                    \x20      hypershell check [--profile NAME_OR_PATH] [--audit-log PATH] [--json]\n\
                    \x20      hypershell check --probe-only [--json] [--audit-log PATH]\n\
                    \x20      hypershell profile list [--json]\n\
                    \x20      hypershell profile show NAME_OR_PATH [--json]\n\
                    \x20      hypershell profile validate NAME_OR_PATH [--json]\n\
                    \x20      hypershell profile init NAME [--from NAME_OR_PATH] [--workspace ABSOLUTE_PATH]\n\
                    \x20                            [--agent-root ABSOLUTE_PATH] [--json]\n\
                    \x20      hypershell policy check|explain|inspect NAME_OR_PATH [--json] [context options]\n\
                    \x20      hypershell backend capabilities --profile NAME_OR_PATH [--json] [context options]\n\
                    \x20      hypershell serve --stdio [--credential-endpoint ENDPOINT] [context options]\n\
                    \x20      context options: [--workspace ABSOLUTE_PATH (run/check default: current directory)]\n\
                    \x20      hypershell --version\n\
                    \x20      hypershell --help";

enum HelpTopic {
    Run,
    Learn,
    Check,
    Profile,
    Policy,
    Backend,
    Serve,
}

enum Command {
    Version,
    Help,
    TopicHelp(HelpTopic),
    Learn {
        output: std::path::PathBuf,
        timeout: u32,
        argv: Vec<OsString>,
    },

    Serve {
        options: profile::Options,
        credential_endpoint: Option<std::path::PathBuf>,
    },
    Run {
        profile: Option<OsString>,
        options: profile::Options,
        cwd: Option<std::path::PathBuf>,
        stdin: bool,
        argv: Vec<OsString>,
        audit_log: Option<std::path::PathBuf>,
    },
    Probe {
        json: bool,
        audit_log: Option<std::path::PathBuf>,
    },
    Check {
        profile: Option<OsString>,
        json: bool,
        options: profile::Options,
        audit_log: Option<std::path::PathBuf>,
    },
    ProfileList {
        json: bool,
    },
    ProfileShow {
        selector: OsString,
        json: bool,
    },
    ProfileValidate {
        selector: OsString,
        json: bool,
        options: profile::Options,
    },
    PolicyReport {
        selector: OsString,
        json: bool,
        explain: bool,
        options: profile::Options,
    },
    ProfileInit {
        name: OsString,
        from: Option<OsString>,
        workspace: Option<OsString>,
        agent_root: Option<OsString>,
        json: bool,
    },
}

fn value(flags: &mut std::slice::Iter<'_, OsString>) -> Result<OsString, String> {
    let value = flags.next().ok_or("option requires a value")?;
    if value.is_empty() || value.to_string_lossy().starts_with('-') {
        Err("option requires a nonempty value".into())
    } else {
        Ok(value.clone())
    }
}

fn credential_endpoint(value: OsString) -> Result<std::path::PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        let path = value.as_encoded_bytes();
        if path.starts_with(b"/")
            && path[1..]
                .split(|&b| b == b'/')
                .all(|part| !matches!(part, b"" | b"." | b".."))
        {
            return Ok(value.into());
        }
        Err("--credential-endpoint requires an absolute Unix socket path without empty, . or .. components".into())
    }
    #[cfg(windows)]
    {
        if value
            .to_str()
            .and_then(|path| path.strip_prefix(r"\\.\pipe\adv-"))
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Ok(value.into());
        }
        Err(
            r"--credential-endpoint requires \\.\pipe\adv- followed by 32 hexadecimal digits"
                .into(),
        )
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = value;
        Err("--credential-endpoint is unsupported on this platform".into())
    }
}

/// Every run/learn option consumes exactly one value (boolean --stdin
/// aside), so the payload argv
/// starts at the first token that is neither an option nor its value. An
/// explicit `--` remains the boundary for payload argv that starts with a
/// dash; unknown dash-leading tokens stay usage errors instead of silently
/// becoming the payload. Returns `(options_end, payload_start)`.
fn payload_boundary(
    flags: &[OsString],
    valued: &[&str],
    boolean: &[&str],
) -> Result<(usize, usize), String> {
    let mut index = 0;
    while index < flags.len() {
        if flags[index] == "--" {
            return Ok((index, index + 1));
        }
        let token = flags[index].to_str();
        if token.is_some_and(|token| valued.contains(&token)) {
            // A value option at the end of the arguments is a missing value,
            // not an empty payload: report it as such.
            if index + 1 >= flags.len() {
                return Err(format!(
                    "option requires a value for {}",
                    flags[index].to_string_lossy()
                ));
            }
            index += 2;
            continue;
        }
        if token.is_some_and(|token| boolean.contains(&token)) {
            index += 1;
            continue;
        }
        if token.is_some_and(|token| token.starts_with('-')) {
            return Err(format!("unknown argument {}", flags[index].to_string_lossy()));
        }
        // A non-dash token (or non-UTF-8 argv) is the payload's program.
        return Ok((index, index));
    }
    Ok((flags.len(), flags.len()))
}

fn context_flag(
    flag: &OsString,
    flags: &mut std::slice::Iter<'_, OsString>,
    options: &mut profile::Options,
) -> Result<(), String> {
    if flag == "--workspace" && options.workspace.is_none() {
        options.workspace = Some(value(flags)?.into());
    } else {
        return Err(format!(
            "unknown or duplicate argument {}",
            flag.to_string_lossy()
        ));
    }
    Ok(())
}

fn positive_value(flags: &mut std::slice::Iter<'_, OsString>) -> Result<u64, String> {
    value(flags)?
        .to_str()
        .and_then(|text| text.parse().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| "option requires a positive integer".into())
}

fn parse(args: &[OsString]) -> Result<Command, String> {
    // A trailing --help/-h in the option region (before any `--` separator,
    // so payload arguments like `run -- /bin/echo --help` stay untouched)
    // wins over subcommand parsing: a typo'd flag must never shadow the
    // reflex. A non-final --help keeps the strict usage-error convention.
    let option_region = args.split(|arg| arg == "--").next().unwrap_or_default();
    if option_region
        .last()
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        return Ok(help_request(args.first()));
    }
    match args {
        [arg] if arg == "--version" || arg == "-V" => Ok(Command::Version),
        [arg] if arg == "--help" || arg == "-h" || arg == "help" => Ok(Command::Help),
        [command, flags @ ..] if command == "learn" => {
            let (options_end, payload_start) =
                payload_boundary(flags, &["--output", "--timeout"], &[])?;
            let argv = flags[payload_start..].to_vec();
            if argv.first().is_none_or(|value| value.is_empty()) {
                return Err("learn requires a nonempty executable".into());
            }
            let mut output = None;
            let mut timeout = None;
            let mut flags = flags[..options_end].iter();
            while let Some(flag) = flags.next() {
                if flag == "--output" && output.is_none() {
                    output = Some(value(&mut flags)?.into());
                } else if flag == "--timeout" && timeout.is_none() {
                    let number = value(&mut flags)?
                        .to_str()
                        .and_then(|value| value.parse::<u32>().ok())
                        .filter(|value| (1..=300).contains(value))
                        .ok_or("learn timeout must be 1..300 seconds")?;
                    timeout = Some(number);
                } else {
                    return Err("unknown or duplicate learn option".into());
                }
            }
            Ok(Command::Learn {
                output: output.ok_or("learn requires --output DRAFT.toml")?,
                timeout: timeout.unwrap_or(10),
                argv,
            })
        }
        [command, flags @ ..] if command == "serve" => {
            let mut stdio = false;
            let mut endpoint = None;
            let mut options = profile::Options::default();
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--stdio" && !stdio {
                    stdio = true;
                } else if flag == "--credential-endpoint" {
                    if endpoint.is_some() {
                        return Err("duplicate --credential-endpoint".into());
                    }
                    let address =
                        value(&mut flags).map_err(|e| format!("--credential-endpoint: {e}"))?;
                    endpoint = Some(credential_endpoint(address)?);
                } else if flag == "--workspace" {
                    context_flag(flag, &mut flags, &mut options)?;
                } else {
                    return Err("unknown or duplicate serve option".into());
                }
            }
            if !stdio {
                return Err("serve requires --stdio".into());
            }
            Ok(Command::Serve {
                options,
                credential_endpoint: endpoint,
            })
        }
        [command, flags @ ..] if command == "run" => {
            const RUN_VALUED: &[&str] = &[
                "--profile",
                "--cwd",
                "--audit-log",
                "--timeout-ms",
                "--max-output-bytes",
                "--max-memory-bytes",
                "--max-cpu-percent",
                "--max-processes",
                "--restrictions",
                "--drop-capability",
                "--deny-syscall",
                "--workspace",
            ];
            let (options_end, payload_start) =
                payload_boundary(flags, RUN_VALUED, &["--stdin", "--no-seccomp-notify"])?;
            let argv = flags[payload_start..].to_vec();
            if argv.first().is_none_or(|program| program.is_empty()) {
                return Err("run requires a nonempty executable".into());
            }
            let mut profile = None;
            let mut options = profile::Options::default();
            let mut stdin = false;
            let mut cwd = None;
            let mut audit_log = None;
            let mut restrictions = None;
            let mut flags = flags[..options_end].iter();
            while let Some(flag) = flags.next() {
                if flag == "--profile" && profile.is_none() {
                    profile = Some(value(&mut flags)?);
                } else if flag == "--stdin" && !stdin {
                    stdin = true;
                } else if flag == "--cwd" && cwd.is_none() {
                    cwd = Some(value(&mut flags)?.into());
                } else if flag == "--audit-log" && audit_log.is_none() {
                    audit_log = Some(value(&mut flags)?.into());
                } else if cfg!(target_os = "linux")
                    && flag == "--no-seccomp-notify"
                    && !options.no_seccomp_notify
                {
                    options.no_seccomp_notify = true;
                } else if flag == "--timeout-ms" && options.timeout_ms.is_none() {
                    options.timeout_ms = Some(positive_value(&mut flags)?);
                } else if flag == "--max-output-bytes" && options.max_output_bytes.is_none() {
                    options.max_output_bytes = Some(positive_value(&mut flags)?);
                } else if flag == "--max-memory-bytes"
                    && options.resources.max_memory_bytes.is_none()
                {
                    options.resources.max_memory_bytes = Some(positive_value(&mut flags)?);
                } else if flag == "--max-cpu-percent" && options.resources.max_cpu_percent.is_none()
                {
                    options.resources.max_cpu_percent = Some(positive_value(&mut flags)?);
                } else if flag == "--max-processes" && options.resources.max_processes.is_none() {
                    options.resources.max_processes = Some(positive_value(&mut flags)?);
                } else if flag == "--restrictions" && restrictions.is_none() {
                    let raw = value(&mut flags)?;
                    restrictions = Some(
                        serde_json::from_str::<hypershell_core::policy::JobRestrictions>(
                            raw.to_str().ok_or("restrictions must be UTF-8 JSON")?,
                        )
                        .map_err(|_| "invalid restrictions JSON")?,
                    );
                } else if flag == "--drop-capability" || flag == "--deny-syscall" {
                    let name = value(&mut flags)?
                        .into_string()
                        .map_err(|_| "restriction name must be UTF-8")?;
                    if flag == "--drop-capability" {
                        options.restrictions.capability_drop.push(name);
                    } else {
                        options.restrictions.additional_deny.push(name);
                    }
                } else {
                    context_flag(flag, &mut flags, &mut options)?;
                }
            }
            options.resources.validate().map_err(|e| e.to_string())?;
            if let Some(mut restrictions) = restrictions {
                restrictions
                    .capability_drop
                    .append(&mut options.restrictions.capability_drop);
                restrictions
                    .additional_deny
                    .append(&mut options.restrictions.additional_deny);
                options.restrictions = restrictions;
            }
            Ok(Command::Run {
                profile,
                options,
                cwd,
                stdin,
                argv,
                audit_log,
            })
        }
        [command, flags @ ..] if command == "check" => {
            let mut probe_only = false;
            let mut json = false;
            let mut profile = None;
            let mut options = profile::Options::default();
            let mut audit_log = None;
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--probe-only" && !probe_only {
                    probe_only = true;
                } else if flag == "--json" && !json {
                    json = true;
                } else if flag == "--profile" && profile.is_none() {
                    profile = Some(value(&mut flags)?);
                } else if flag == "--audit-log" && audit_log.is_none() {
                    audit_log = Some(value(&mut flags)?.into());
                } else {
                    context_flag(flag, &mut flags, &mut options)?;
                }
            }
            if probe_only && (profile.is_some() || options.workspace.is_some()) {
                Err("--probe-only cannot select a profile or compilation context".into())
            } else if probe_only {
                Ok(Command::Probe { json, audit_log })
            } else {
                Ok(Command::Check {
                    profile,
                    json,
                    options,
                    audit_log,
                })
            }
        }
        [command, action, flags @ ..] if command == "profile" && action == "list" => match flags {
            [] => Ok(Command::ProfileList { json: false }),
            [flag] if flag == "--json" => Ok(Command::ProfileList { json: true }),
            _ => Err(format!(
                "unknown or duplicate argument {}",
                flags[0].to_string_lossy()
            )),
        },
        [command, action, name, flags @ ..] if command == "profile" && action == "init" => {
            if name.is_empty() || name.to_string_lossy().starts_with('-') {
                return Err("profile init requires a name".into());
            }
            let mut json = false;
            let mut from = None;
            let mut workspace = None;
            let mut agent_root = None;
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--json" && !json {
                    json = true;
                } else if flag == "--from" && from.is_none() {
                    from = Some(value(&mut flags)?);
                } else if flag == "--workspace" && workspace.is_none() {
                    workspace = Some(value(&mut flags)?);
                } else if flag == "--agent-root" && agent_root.is_none() {
                    agent_root = Some(value(&mut flags)?);
                } else {
                    return Err(format!(
                        "unknown or duplicate argument {}",
                        flag.to_string_lossy()
                    ));
                }
            }
            Ok(Command::ProfileInit {
                name: name.clone(),
                from,
                workspace,
                agent_root,
                json,
            })
        }
        [command, action, selector, flags @ ..]
            if command == "profile" && (action == "show" || action == "validate") =>
        {
            if selector.is_empty() || selector.to_string_lossy().starts_with('-') {
                return Err("profile command requires a name or path".into());
            }
            let mut json = false;
            let mut options = profile::Options::default();
            let mut flags = flags.iter();
            while let Some(flag) = flags.next() {
                if flag == "--json" && !json {
                    json = true;
                } else if action == "validate" {
                    context_flag(flag, &mut flags, &mut options)?;
                } else {
                    return Err(format!(
                        "unknown or duplicate argument {}",
                        flag.to_string_lossy()
                    ));
                }
            }
            if action == "show" {
                Ok(Command::ProfileShow {
                    selector: selector.clone(),
                    json,
                })
            } else {
                Ok(Command::ProfileValidate {
                    selector: selector.clone(),
                    json,
                    options,
                })
            }
        }
        [command, action, selector, flags @ ..]
            if command == "policy"
                && matches!(action.to_str(), Some("check" | "explain" | "inspect")) =>
        {
            parse_policy_report(selector, flags, action != "check")
        }
        [command, action, key, selector, flags @ ..]
            if command == "backend" && action == "capabilities" && key == "--profile" =>
        {
            parse_policy_report(selector, flags, true)
        }
        [command, ..] => Err(format!("unknown command {}", command.to_string_lossy())),
        _ => Err("a subcommand is required".into()),
    }
}

fn parse_policy_report(
    selector: &OsString,
    flags: &[OsString],
    explain: bool,
) -> Result<Command, String> {
    if selector.is_empty() || selector.to_string_lossy().starts_with('-') {
        return Err("policy requires a name or path".into());
    }
    let mut json = false;
    let mut options = profile::Options::default();
    let mut flags = flags.iter();
    let mut backend_auto = false;
    while let Some(flag) = flags.next() {
        if flag == "--json" && !json {
            json = true;
        } else if flag == "--backend" && explain && !backend_auto {
            if value(&mut flags)? != "auto" {
                return Err("--backend accepts auto; choose a concrete backend in the policy".into());
            }
            backend_auto = true;
        } else {
            context_flag(flag, &mut flags, &mut options)?;
        }
    }
    Ok(Command::PolicyReport {
        selector: selector.clone(),
        json,
        explain,
        options,
    })
}

fn run(command: Command, workspace_defaulted: bool) -> io::Result<ExitCode> {
    let mut output = io::stdout().lock();
    match command {
        Command::Learn { output: draft, timeout, argv } => {
            drop(output);
            return platform::learn(&draft, timeout, argv);
        }
        Command::Serve {
            options,
            credential_endpoint,
        } => {
            drop(output);
            return serve::run(&options, credential_endpoint.as_deref());
        }
        Command::Run { profile, options, cwd, stdin, argv, audit_log } => {
            drop(output);
            return run_cmd::run(
                profile.as_deref(),
                &options,
                cwd.as_deref(),
                stdin,
                workspace_defaulted,
                argv,
                audit_log.as_deref(),
            );
        }
        Command::Version => match option_env!("HYPERSHELL_GIT_REV") {
            // The build script only emits this when git metadata was available
            // (repository checkout); tarball builds keep the plain line.
            Some(rev) => {
                writeln!(output, "hypershell {} (git {})", env!("CARGO_PKG_VERSION"), rev)?
            }
            None => writeln!(output, "hypershell {}", env!("CARGO_PKG_VERSION"))?,
        },
        Command::Help => writeln!(output, "{GLOBAL_HELP}")?,
        Command::TopicHelp(topic) => writeln!(output, "{}", topic.help())?,
        Command::Probe { json, audit_log } => {
            drop(output);
            return check::probe_run(json, audit_log.as_deref());
        }
        Command::Check { profile, json, options, audit_log } => {
            drop(output);
            return check::run(profile.as_deref(), json, &options, audit_log.as_deref());
        }
        Command::ProfileList { json } => return profile_cmd::list(&mut output, json),
        Command::ProfileShow { selector, json } => return profile_cmd::show(&mut output, &selector, json),
        Command::ProfileValidate { selector, json, options } => return profile_cmd::validate(&mut output, &selector, json, &options),
        Command::PolicyReport { selector, json, explain, options } => return profile_cmd::policy_report(&mut output, &selector, json, explain, &options),
        Command::ProfileInit { name, from, workspace, agent_root, json } => {
            return profile_cmd::init(
                &mut output,
                &name,
                from.as_deref(),
                workspace.as_deref(),
                agent_root.as_deref(),
                json,
            )
        }
    }
    output.flush()?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    if let Some(result) = platform::handle_native_helper() {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("hypershell: native helper: {error}");
                ExitCode::from(125)
            }
        };
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mut command = match parse(&args) {
        Ok(command) => command,
        Err(error) => {
            if writeln!(io::stderr().lock(), "hypershell: {error}\n{USAGE}").is_err() {
                return ExitCode::from(125);
            }
            return ExitCode::from(2);
        }
    };
    // run/check bind the trusted workspace to the current directory when no
    // explicit --workspace is given; the same binding validation (ownership,
    // permissions, symlink resolution) applies to either source.
    let mut workspace_defaulted = false;
    if let Some(options) = match &mut command {
        Command::Run { options, .. } | Command::Check { options, .. } => Some(options),
        _ => None,
    } {
        if options.workspace.is_none() {
            match std::env::current_dir() {
                Ok(directory) => {
                    options.workspace = Some(directory);
                    workspace_defaulted = true;
                }
                Err(error) => {
                    eprintln!(
                        "hypershell: default --workspace from the current directory failed: {error}"
                    );
                    return ExitCode::from(2);
                }
            }
        }
    }
    // Workload commands need the delegated cgroup subtree; when started
    // outside it, enter the user manager first (Linux + systemd hosts).
    #[cfg(target_os = "linux")]
    if matches!(
        command,
        Command::Run { .. } | Command::Check { .. } | Command::Serve { .. } | Command::Learn { .. }
    ) {
        reexec::maybe_reexec(&args);
    }
    let failure = if matches!(&command, Command::Run { .. }) {
        "sandbox failure"
    } else {
        "diagnostic probe or output failed"
    };
    match run(command, workspace_defaulted) {
        Ok(status) => status,
        Err(error) => {
            // stderr itself may be the failed audit/output sink. Preserve the
            // infrastructure exit code even when the diagnostic cannot be sent.
            let _ = writeln!(io::stderr().lock(), "hypershell: {failure}: {error}");
            ExitCode::from(125)
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn run_help_explains_output_limits() {
        let help = HelpTopic::Run.help();
        assert!(help.contains("combined stdout and stderr"));
        assert!(help.contains("ends the job (output_limit)"));
        assert!(help.lines().any(|line| {
            line.trim_start().starts_with("125 ") && line.contains("output limit")
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn notify_opt_out_is_run_only_and_stops_at_the_payload() {
        let flag = "--no-seccomp-notify";
        let Command::Run { options, argv, .. } =
            parse(&tokens(&["run", flag, "--", "/bin/true", flag])).unwrap()
        else {
            panic!("expected run")
        };
        assert!(options.no_seccomp_notify);
        assert_eq!(argv, tokens(&["/bin/true", flag]));
        assert!(parse(&tokens(&["run", flag, flag, "/bin/true"])).is_err());
        assert!(parse(&tokens(&["check", flag])).is_err());
    }

    fn tokens(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn credential_endpoint_is_opt_in_and_serve_only() {
        let Command::Serve {
            credential_endpoint,
            ..
        } = parse(&tokens(&["serve", "--stdio"])).unwrap()
        else {
            panic!("expected serve");
        };
        assert!(credential_endpoint.is_none());
        for subcommand in ["run", "check", "profile"] {
            assert!(parse(&tokens(&[
                subcommand,
                "--credential-endpoint",
                "/run/vault.sock",
                "true"
            ]))
            .is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn accept_only_local_pipes_with_a_fixed_length_identifier() {
        let id = "a1".repeat(16);
        let accepted = |path: &str| {
            parse(&tokens(&[
                "serve",
                "--credential-endpoint",
                path,
                "--stdio",
            ]))
            .is_ok()
        };
        assert!(accepted(&format!(r"\\.\pipe\adv-{id}")));
        assert!(!accepted(&format!(r"\\remote\pipe\adv-{id}")));
        assert!(!accepted(&format!(r"\\.\pipe\adv-{id}\suffix")));
        assert!(!accepted(r"\\.\pipe\adv-0000"));
    }

    #[test]
    fn run_payload_starts_at_the_first_non_option_token() {
        let Command::Run { argv, .. } = parse(&tokens(&["run", "/bin/echo", "hello"])).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(argv, tokens(&["/bin/echo", "hello"]));

        let Command::Run {
            profile,
            options,
            argv,
            ..
        } = parse(&tokens(&[
            "run",
            "--profile",
            "python-code",
            "--timeout-ms",
            "2000",
            "/bin/sh",
            "-c",
            "true",
        ]))
        .unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(profile.as_deref(), Some(std::ffi::OsStr::new("python-code")));
        assert_eq!(options.timeout_ms, Some(2000));
        assert_eq!(argv, tokens(&["/bin/sh", "-c", "true"]));
    }

    #[test]
    fn run_explicit_separator_and_payload_owned_flags() {
        let Command::Run { argv, .. } =
            parse(&tokens(&["run", "--", "/bin/echo", "--help"])).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(argv, tokens(&["/bin/echo", "--help"]));

        // After the implicit boundary every token belongs to the payload.
        let Command::Run { argv, .. } =
            parse(&tokens(&["run", "/bin/echo", "--profile", "x"])).unwrap()
        else {
            panic!("expected run");
        };
        assert_eq!(argv, tokens(&["/bin/echo", "--profile", "x"]));
    }

    #[test]
    fn run_stdin_is_a_boolean_flag_and_survives_the_boundary_scan() {
        let Command::Run { stdin, argv, .. } =
            parse(&tokens(&["run", "--stdin", "/bin/echo", "--stdin"])).unwrap()
        else {
            panic!("expected run");
        };
        // The option-region --stdin sets the flag; the trailing one is
        // payload argv.
        assert!(stdin);
        assert_eq!(argv, tokens(&["/bin/echo", "--stdin"]));
    }

    #[test]
    fn run_dash_leading_unknown_tokens_stay_usage_errors() {
        assert!(parse(&tokens(&["run", "--nope", "/bin/echo"])).is_err());
        assert!(parse(&tokens(&["run"])).is_err());
    }

    #[test]
    fn run_valueless_trailing_options_report_missing_values() {
        // A trailing option without its value must not be misreported as a
        // missing executable.
        assert_eq!(
            parse(&tokens(&["run", "--profile"])).err().as_deref(),
            Some("option requires a value for --profile")
        );
        assert_eq!(
            parse(&tokens(&["run", "--cwd", "--", "/bin/true"]))
                .err()
                .as_deref(),
            Some("option requires a nonempty value")
        );
        assert_eq!(
            parse(&tokens(&["learn", "--output"])).err().as_deref(),
            Some("option requires a value for --output")
        );
    }

    #[test]
    fn learn_payload_boundary_matches_run() {
        let Command::Learn {
            output,
            timeout,
            argv,
        } = parse(&tokens(&[
            "learn",
            "--output",
            "draft.toml",
            "--timeout",
            "30",
            "/usr/bin/strace",
            "echo",
        ]))
        .unwrap()
        else {
            panic!("expected learn");
        };
        assert_eq!(output, std::path::PathBuf::from("draft.toml"));
        assert_eq!(timeout, 30);
        assert_eq!(argv, tokens(&["/usr/bin/strace", "echo"]));
    }
}

/// The --help reflex shows the help of the subcommand that owns the option
/// region; anything else (including no subcommand) shows the global help.
fn help_request(command: Option<&OsString>) -> Command {
    match command.and_then(|command| command.to_str()) {
        Some("run") => Command::TopicHelp(HelpTopic::Run),
        Some("learn") => Command::TopicHelp(HelpTopic::Learn),
        Some("check") => Command::TopicHelp(HelpTopic::Check),
        Some("profile") => Command::TopicHelp(HelpTopic::Profile),
        Some("policy") => Command::TopicHelp(HelpTopic::Policy),
        Some("backend") => Command::TopicHelp(HelpTopic::Backend),
        Some("serve") => Command::TopicHelp(HelpTopic::Serve),
        _ => Command::Help,
    }
}

const GLOBAL_HELP: &str = concat!(
    "Hypershell sandbox runtime and diagnostics\n",
    "\n",
    "Usage: hypershell COMMAND [options] [--help]\n",
    "\n",
    "Commands:\n",
    "  run       Run a payload under a sandbox profile\n",
    "  learn     Trace a trusted command and draft a policy for manual review\n",
    "  check     Verify a profile by preparing resources without a workload\n",
    "  profile   Manage user profiles (list, show, validate, init)\n",
    "  policy    Inspect policy declarations (check, explain, inspect)\n",
    "  backend   Report host enforcement capabilities for a profile\n",
    "  serve     Serve the proto=3 stdio protocol for the Python SDK\n",
    "\n",
    "version and help:\n",
    "  --version, -V    Print the version\n",
    "  --help, -h       Show this help; `hypershell COMMAND --help` for one command\n",
    "\n",
    "Documentation: docs/ in the source repository (cli.md, audit.md,\n",
    "cgroup-delegate.md).\n",
);

impl HelpTopic {
    fn help(&self) -> String {
        match self {
            HelpTopic::Run => RUN_HELP,
            HelpTopic::Learn => LEARN_HELP,
            HelpTopic::Check => CHECK_HELP,
            HelpTopic::Profile => PROFILE_HELP,
            HelpTopic::Policy => POLICY_HELP,
            HelpTopic::Backend => BACKEND_HELP,
            HelpTopic::Serve => SERVE_HELP,
        }
        .replace("{default_profile}", DEFAULT_PROFILE)
    }
}

const RUN_HELP: &str = concat!(
    "Usage: hypershell run [OPTIONS] [--] CMD [ARG...]\n",
    "\n",
    "Run CMD under a sandbox profile. Output limits apply to the entire job.\n",
    "SIGINT/SIGTERM/SIGWINCH are forwarded; stdin stays closed unless --stdin.\n",
    "The payload starts at the first argument that is not an option; arguments\n",
    "after it, including flags, belong to the payload.\n",
    "\n",
    "Options:\n",
    "      --profile NAME_OR_PATH   Builtin profile name, user registry name, or a\n",
    "                               complete policy document path\n",
    "                               (default: {default_profile})\n",
    "      --workspace PATH         Trusted payload workspace directory\n",
    "                               (default: current directory)\n",
    "      --stdin                  Read the CLI's stdin to EOF (max 1 MiB) and\n",
    "                               deliver it as the payload's fd 0\n",
    "      --cwd PATH               Working directory inside the sandbox; absolute\n",
    "                               path or trusted variable expression\n",
    "      --timeout-ms N           Set a per-job deadline in milliseconds.\n",
    "                               It cannot exceed the profile wall_time.\n",
    "                               Omit to inherit the profile deadline.\n",
    "      --max-output-bytes N     Limit combined stdout and stderr to N bytes.\n",
    "                               Per-stream profile limits still apply.\n",
    "                               Excess output ends the job (output_limit).\n",
    "      --max-memory-bytes N     Memory budget (default 2 GiB)\n",
    "      --max-cpu-percent N      Whole-machine CPU share (1-100, default 50)\n",
    "      --max-processes N        Process budget (default 128)\n",
    "      --drop-capability NAME   Drop a capability beyond the policy (repeatable)\n",
    "      --deny-syscall NAME      Deny a syscall beyond the policy (repeatable)\n",
    "      --restrictions JSON      Job-local changes: filesystem (narrowing,\n",
    "                               plus add_read_only/add_read_write grants\n",
    "                               the caller approved), capability_drop,\n",
    "                               additional_deny\n",
    "      --audit-log PATH         Override the default audit path (when enabled)\n",
    "      --no-seccomp-notify      Use kernel-only denials (Linux run)\n",
    "\n",
    "Exit codes:\n",
    "  0      the payload exited successfully\n",
    "  124    the payload exceeded the profile wall_time or job timeout\n",
    "  125    output limit exceeded, sandbox failure, or cleanup failure\n",
    "  126    the profile was rejected or denied the workload\n",
    "  127    the payload executable is missing\n",
    "  other  codes pass through from the payload unchanged\n",
    "\n",
    "For a custom sandbox, write a complete policy document, pass its path with\n",
    "--profile, and validate it with `policy check`.\n",
    "\n",
    "See also `hypershell --help` and docs/cli.md.\n",
);

const CHECK_HELP: &str = concat!(
    "Usage: hypershell check [OPTIONS] [--profile NAME_OR_PATH]\n",
    "       hypershell check --probe-only [OPTIONS]\n",
    "\n",
    "Compile a profile and prepare its execution resources, then discard them\n",
    "without running a workload. --probe-only reports host enforcement\n",
    "capabilities only.\n",
    "\n",
    "Options:\n",
    "      --profile NAME_OR_PATH   Profile to verify (default: {default_profile})\n",
    "      --workspace PATH         Trusted workspace binding\n",
    "                               (default: current directory)\n",
    "      --json                   Machine-readable report\n",
    "      --audit-log PATH         Set the audit path (required for probe logging)\n",
    "      --probe-only             Report host enforcement capabilities only\n",
    "\n",
    "Exit codes:\n",
    "  0      the host is Ready or Degraded for the profile\n",
    "  125    infrastructure failure\n",
    "  126    invalid or rejected profile\n",
    "\n",
    "See also `hypershell --help` and docs/cli.md.\n",
);

const LEARN_HELP: &str = concat!(
    "Usage: hypershell learn --output DRAFT.toml [OPTIONS] [--] CMD [ARG...]\n",
    "\n",
    "Trace a trusted command on the host without sandboxing and draft a policy\n",
    "for manual review. The draft never enables observed permissions. Requires\n",
    "/usr/bin/strace >= 6.6 (--kill-on-exit); refuses an existing output file.\n",
    "\n",
    "Options:\n",
    "      --output PATH            Draft destination; must not exist (required)\n",
    "      --timeout SECONDS        Trace budget, 1..300 (default: 10)\n",
    "\n",
    "See docs/learn.md for the draft format and review workflow.\n",
);

const PROFILE_HELP: &str = concat!(
    "Usage: hypershell profile list [--json]\n",
    "       hypershell profile show NAME_OR_PATH [--json]\n",
    "       hypershell profile validate NAME_OR_PATH [--json]\n",
    "       hypershell profile init NAME [--from NAME_OR_PATH]\n",
    "                     [--workspace ABSOLUTE_PATH] [--agent-root ABSOLUTE_PATH]\n",
    "                     [--json]\n",
    "\n",
    "Manage user profiles in the registry. validate compiles a profile without\n",
    "kernel capabilities or cgroup delegation. init scaffolds an editable user\n",
    "profile copied from an existing one; --workspace pins the source's\n",
    "${WORKSPACE} (the task directory, otherwise runtime-bound to the launch\n",
    "directory) and --agent-root pins ${AGENT_ROOT} (the agent's service\n",
    "tree; a template's metadata agent_root is bound instead when no path is\n",
    "given). See docs/cli.md.\n",
);

const POLICY_HELP: &str = concat!(
    "Usage: hypershell policy check|explain|inspect NAME_OR_PATH [--json]\n",
    "       [context options]\n",
    "\n",
    "Inspect policy declarations: check validates one, explain reports the\n",
    "compiled semantics including alias and optional-path handling, inspect dumps\n",
    "the compiled view. Context options supply the ${WORKSPACE} binding the\n",
    "declaration references. See docs/policy.md.\n",
);

const BACKEND_HELP: &str = concat!(
    "Usage: hypershell backend capabilities --profile NAME_OR_PATH [--json]\n",
    "       [context options]\n",
    "\n",
    "Report what this host can enforce for a profile: isolation backend,\n",
    "filesystem enforcement, capabilities, and resource controls.\n",
);

const SERVE_HELP: &str = concat!(
    "Usage: hypershell serve --stdio [--credential-endpoint ENDPOINT] [context options]\n",
    "\n",
    "Serve the proto=3 framed stdio protocol used by the Python SDK. The service\n",
    "is owned by its caller: requests are serialized on its pipes and shutdown\n",
    "follows the protocol. Context options select the bindings registered\n",
    "policies compile against. Credential resolution is off by default. Only a\n",
    "trusted host should specify --credential-endpoint (Linux absolute Unix\n",
    "socket path or Windows local adv- pipe). See docs/protocol.md.\n",
);

#[cfg(test)]
mod resource_tests {
    use super::*;
    #[test]
    fn invalid_run_limits() {
        for flag in ["--max-memory-bytes", "--max-cpu-percent", "--max-processes"] {
            for bad in ["-1", "0", "abc"] {
                assert!(parse(&["run".into(), flag.into(), bad.into(), "cmd".into()]).is_err());
            }
            assert!(parse(&["run".into(), flag.into()]).is_err());
            assert!(parse(&[
                "run".into(),
                flag.into(),
                "1".into(),
                flag.into(),
                "2".into(),
                "cmd".into()
            ])
            .is_err());
        }
        assert!(parse(&[
            "run".into(),
            "--max-cpu-percent".into(),
            "101".into(),
            "cmd".into()
        ])
        .is_err());
    }
}
