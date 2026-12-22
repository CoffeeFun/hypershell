//! LocalSystem-only metadata preparation for the explicit Legacy installer.
//! Neither this entry point nor its credential stream is available over IPC.
use crate::{
    legacy_account_secret::{persist_worker, require_system},
    legacy_installation::{program_data, InstallRecord, InstalledController},
    legacy_journal_dir::TrustedJournalDir,
    legacy_registration::{installation_profile, installation_service_profile, Registration},
};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read},
    path::PathBuf,
};

struct Secret {
    ascii: [u8; 53],
    wide: [u16; 52],
}
impl Drop for Secret {
    fn drop(&mut self) {
        for item in &mut self.ascii {
            unsafe { std::ptr::write_volatile(item, 0) };
        }
        for item in &mut self.wide {
            unsafe { std::ptr::write_volatile(item, 0) };
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn ascii(value: &OsStr) -> io::Result<&str> {
    value
        .to_str()
        .filter(|text| text.is_ascii())
        .ok_or_else(|| invalid("expected an ASCII account name or SID"))
}

pub fn provision_legacy(args: &[OsString]) -> io::Result<()> {
    require_system()?;
    let [verb, rest @ ..] = args else {
        return Err(invalid("missing Legacy provisioning operation"));
    };
    if verb == "recover" && rest.is_empty() {
        let controller = InstalledController::open()?;
        controller.recover_offline()?;
        println!("{}", serde_json::json!({ "cleanup_completed": true }));
        return Ok(());
    }
    if verb == "uninstall-check" && rest.is_empty() {
        // Holding the install record proves the still-installed service is
        // not running. Share violations and ambiguous marker state fail closed.
        let controller = InstalledController::open()?;
        if !controller.cleanup_clear()? {
            return Err(io::Error::other(
                "Legacy recovery is pending; leave its account and records intact",
            ));
        }
        let (account, sid) = controller.installed_worker();
        println!("{}", serde_json::json!({ "account": account, "sid": sid }));
        return Ok(());
    }
    if verb != "prepare" || !(5..=12).contains(&rest.len()) {
        return Err(invalid("invalid Legacy provisioning arguments"));
    }
    let [worker, worker_sid, caller_sid, approved_parent, shell, optional @ ..] = rest else {
        unreachable!("checked preparation arity");
    };
    let worker = ascii(worker)?;
    let worker_sid = ascii(worker_sid)?;
    let caller_sid = ascii(caller_sid)?;
    crate::legacy_identity::verify_local_account(worker, worker_sid)?;
    let path = program_data()?.join("HyperShell").join("Legacy");
    let root = TrustedJournalDir::open_installation_root(&path)?;
    let runs = TrustedJournalDir::open_installation_root(&path.join("runs"))?;
    let binding = InstallRecord {
        account: worker.into(),
        account_sid: worker_sid.into(),
        caller_sid: caller_sid.into(),
        runs: runs.identity(),
    };
    let mut optional = optional.to_vec();
    let unlimited = optional
        .last()
        .is_some_and(|flag| flag == "--unlimited-wall-time");
    if unlimited {
        optional.pop();
    }
    let agent_service = optional
        .last()
        .is_some_and(|flag| flag == "--agent-service");
    if agent_service {
        optional.pop();
    }
    let codeagent = if optional.len() >= 2 && optional[optional.len() - 2] == "--codeagent" {
        let path = optional.pop().unwrap();
        optional.pop();
        Some(path)
    } else {
        None
    };
    if agent_service != codeagent.is_some() {
        return Err(invalid(
            "Legacy Core registration requires both --codeagent and --agent-service",
        ));
    }
    let policy = if agent_service {
        installation_service_profile()?
    } else {
        installation_profile(unlimited)?
    };
    let mut registration = Registration::scoped(
        crate::legacy_trial::ID.into(),
        crate::legacy_trial::GENERATION,
        policy.document_hash().into(),
        PathBuf::from(shell),
        PathBuf::from(approved_parent),
    )?;
    let (python, git) = match optional.as_slice() {
        [] => (None, false),
        [flag] if flag == "--git" => (None, true),
        [python] => (Some(python), false),
        [python, flag] if flag == "--git" && python != "--git" => (Some(python), true),
        _ => return Err(invalid("invalid optional Legacy provisioning arguments")),
    };
    if let Some(python) = python {
        registration = registration.with_python(PathBuf::from(python))?;
    }
    if git {
        registration = registration.with_git()?;
    }
    if let Some(codeagent) = codeagent {
        registration = registration.with_codeagent(PathBuf::from(codeagent))?;
    }

    // The trusted caller closes stdin after this one fixed-size credential;
    // never log it or put it in arguments, an environment value, or a file.
    let mut secret = Secret {
        ascii: [0; 53],
        wide: [0; 52],
    };
    let mut input = io::stdin().lock();
    input.read_exact(&mut secret.ascii[..52])?;
    if input.read(&mut secret.ascii[52..])? != 0
        || !secret.ascii[..52]
            .iter()
            .all(|byte| (33..=126).contains(byte))
    {
        return Err(invalid("invalid framed Legacy setup credential"));
    }
    for (word, byte) in secret.wide.iter_mut().zip(secret.ascii.iter().copied()) {
        *word = u16::from(byte);
    }

    // Publish the authoritative binding last. CreateNew on all three records
    // refuses an existing installation instead of overwriting it.
    persist_worker(&root, worker, worker_sid, &secret.wide)?;
    registration.persist(&root)?;
    binding.persist(&root)
}
