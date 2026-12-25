//! LocalSystem-only metadata preparation for the explicit Legacy installer.
//! Neither this entry point nor its credential stream is available over IPC.
use crate::{
    legacy_account_secret::{logon_worker, persist_worker, require_system},
    legacy_installation::{program_data, InstallRecord, InstalledController},
    legacy_journal_dir::TrustedJournalDir,
};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read},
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
    match (ascii(verb)?, rest) {
        ("check-caller", [sid]) => return crate::legacy_identity::verify_caller(ascii(sid)?),
        ("revoke-logon", [account, sid]) => {
            let sid = ascii(sid)?;
            crate::legacy_identity::verify_local_account(ascii(account)?, sid)?;
            return set_logon_right(sid, false);
        }
        _ => {}
    }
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
        let caller = controller.installed_caller();
        println!("{}", serde_json::json!({ "account": account, "sid": sid, "caller": caller }));
        return Ok(());
    }
    if verb != "prepare" || !(3..=5).contains(&rest.len()) {
        return Err(invalid("invalid Legacy provisioning arguments"));
    }
    let [worker, worker_sid, caller_sid, optional @ ..] = rest else {
        unreachable!("checked preparation arity");
    };
    let worker = ascii(worker)?;
    let worker_sid = ascii(worker_sid)?;
    let caller_sid = ascii(caller_sid)?;
    crate::legacy_identity::verify_local_account(worker, worker_sid)?;
    let path = program_data()?.join("HyperShell").join("Legacy");
    let root = TrustedJournalDir::open_installation_root(&path)?;
    let runs = TrustedJournalDir::open_installation_root(&path.join("runs"))?;
    let mut allow_domain = false;
    let mut grant = false;
    for flag in optional {
        match ascii(flag)? {
            "--domain-caller" => allow_domain = true,
            "--grant-logon" => grant = true,
            _ => return Err(invalid("invalid Legacy provisioning option")),
        }
    }
    let binding = InstallRecord::fresh(
        worker.into(),
        worker_sid.into(),
        caller_sid.into(),
        runs.identity(),
    )?;
    binding.verify_caller(allow_domain)?;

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

    // Publish the authoritative binding last. CreateNew on both records
    // refuses an existing installation instead of overwriting it.
    persist_worker(&root, worker, worker_sid, &secret.wide)?;
    // Exercise the same DPAPI and interactive logon path as a real job
    // before publishing installation metadata.
    if let Err(error) = logon_worker(&root, worker, worker_sid) {
        if !crate::legacy_account_secret::logon_denied(&error) {
            return Err(error);
        }
        if !grant {
            eprintln!("[HS_WORKER_LOGON_DENIED] Worker logon denied (1385). Check deny policy or approve -GrantWorkerInteractiveLogon.");
            return Err(error);
        }
        set_logon_right(worker_sid, true)?;
        logon_worker(&root, worker, worker_sid).inspect_err(|e| {
            if crate::legacy_account_secret::logon_denied(e) {
                eprintln!("[HS_WORKER_LOGON_DENIED] Worker logon still denied (1385). Check SeDenyInteractiveLogonRight and group policy.");
            }
        })?;
    }
    binding.persist(&root)
}

// Only invoked by the SYSTEM installer for its verified local worker. Record
// intent before the LSA call so a killed helper can still be rolled back.
fn set_logon_right(sid: &str, grant: bool) -> io::Result<()> {
    use std::{fs, io::Write, ptr::{null, null_mut}};
    use windows_sys::Win32::{
        Foundation::STATUS_OBJECT_NAME_NOT_FOUND,
        Security::Authentication::Identity::{
            LsaAddAccountRights, LsaClose, LsaEnumerateAccountRights, LsaFreeMemory,
            LsaNtStatusToWinError, LsaOpenPolicy, LsaRemoveAccountRights, LSA_OBJECT_ATTRIBUTES,
            LSA_UNICODE_STRING, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
        },
    };
    fn check(status: i32) -> io::Result<()> {
        if status == 0 { Ok(()) } else {
            Err(io::Error::from_raw_os_error(unsafe { LsaNtStatusToWinError(status) } as i32))
        }
    }

    let marker = program_data()?.join("HyperShell/Legacy/worker-logon-grant");
    if !grant && fs::read(&marker)? != sid.as_bytes() {
        return Err(invalid("grant receipt does not match worker SID"));
    }
    #[repr(align(4))]
    struct Sid([u8; 28]);
    let mut binary = Sid(crate::legacy_identity::pinned_sid(sid)?);
    let account = binary.0.as_mut_ptr().cast();
    let mut name: Vec<_> = "SeInteractiveLogonRight".encode_utf16().collect();
    let length = (name.len() * 2) as u16;
    let right = LSA_UNICODE_STRING {
        Length: length, MaximumLength: length, Buffer: name.as_mut_ptr(),
    };
    let mut policy = 0;
    let access = POLICY_LOOKUP_NAMES | if grant { POLICY_CREATE_ACCOUNT } else { 0 };
    let attr = LSA_OBJECT_ATTRIBUTES { Length: size_of::<LSA_OBJECT_ATTRIBUTES>() as u32, ..Default::default() };
    // SAFETY: local policy only, aligned SAM SID and counted UTF-16 name live
    // through each synchronous call. Free the LSA array before closing policy.
    unsafe {
        check(LsaOpenPolicy(null(), &attr, access as u32, &mut policy))?;
        let result = (|| {
            let mut entries = null_mut();
            let mut count = 0;
            let status = LsaEnumerateAccountRights(policy, account, &mut entries, &mut count);
            let mut present = false;
            if status != STATUS_OBJECT_NAME_NOT_FOUND {
                check(status)?;
                for index in 0..count {
                    let entry = &*entries.add(index as usize);
                    if entry.Length == length && std::slice::from_raw_parts(entry.Buffer, name.len()) == name {
                        present = true;
                    }
                }
                if !entries.is_null() { LsaFreeMemory(entries.cast()); }
            }
            if grant && !present {
                let mut receipt = fs::File::create_new(&marker)?;
                receipt.write_all(sid.as_bytes())?;
                receipt.sync_all()?;
                check(LsaAddAccountRights(policy, account, &right, 1))?;
            } else if !grant && present {
                check(LsaRemoveAccountRights(policy, account, false, &right, 1))?;
            }
            Ok(())
        })();
        LsaClose(policy);
        result
    }
}
