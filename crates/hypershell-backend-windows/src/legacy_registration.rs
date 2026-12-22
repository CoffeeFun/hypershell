//! A single installer-owned registration for first Legacy qualification.
//! This resolves authenticated intent, not arbitrary caller paths. The held
//! registration record and registered namespace remain pinned while the
//! receipt is live. It does not protect mutable descendants or run a task.

use crate::{
    legacy_file_plan::{
        inspect_registration_object, pin_caller_workspace, pin_registration_object,
        pin_trusted_image, registration_program_outside_workspace, same_local_path, FileIdentity,
        PinnedRegistrationObject,
    },
    legacy_journal_dir::{verify_record_security, TrustedJournalDir},
    legacy_journal_io::{open_registration_record, JournalOpen},
    legacy_run_request::{valid_registration_id, RunIntent},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, Read, Write},
    os::windows::io::AsHandle,
    path::{Path, PathBuf},
};

use hypershell_core::{
    execution::JobSpec,
    policy::{CompileContext, JobRestrictions, PolicyCompiler, PolicyDeclaration},
};
use std::sync::Arc;

const LEGACY_SOURCE: &str = include_str!("../../../profiles/windows/legacy-tool-execution.toml");
const SERVICE_SOURCE: &str = include_str!("../../../profiles/windows/legacy-agent-service.toml");

pub(crate) fn legacy_profile() -> io::Result<PolicyDeclaration> {
    PolicyDeclaration::parse(LEGACY_SOURCE).map_err(io::Error::other)
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn installation_profile(unlimited: bool) -> io::Result<PolicyDeclaration> {
    if !unlimited {
        return legacy_profile();
    }
    let mut table: toml::Table = LEGACY_SOURCE.parse().map_err(io::Error::other)?;
    table["resources"]["wall_time"] = "unlimited".into();
    PolicyDeclaration::parse(&toml::to_string(&table).map_err(io::Error::other)?)
        .map_err(io::Error::other)
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn installation_service_profile() -> io::Result<PolicyDeclaration> {
    PolicyDeclaration::parse(SERVICE_SOURCE).map_err(io::Error::other)
}

// Only installer-selectable variants are recognized. RegisteredIntent separately
// pins the exact digest from the protected registration before granting access.
#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn profile_for_hash(hash: &str) -> io::Result<PolicyDeclaration> {
    for unlimited in [false, true] {
        let profile = installation_profile(unlimited)?;
        if profile.document_hash() == hash {
            return Ok(profile);
        }
    }
    let service = installation_service_profile()?;
    if service.document_hash() == hash {
        return Ok(service);
    }
    Err(deny("unrecognized Legacy profile"))
}

const MAX_RECORD: u64 = 4096;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registration {
    version: u8,
    id: String,
    generation: u64,
    policy_hash: String,
    program: PathBuf,
    program_id: FileIdentity,
    workspace: PathBuf,
    workspace_id: FileIdentity,
    workspace_parent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    python: Option<RegisteredProgram>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git: Option<RegisteredGit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    codeagent: Option<RegisteredProgram>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RegisteredGit {
    cmd_git: FileIdentity,
    native_git: FileIdentity,
    bash: FileIdentity,
}

struct PinnedGit {
    root: PathBuf,
    programs: [PinnedRegistrationObject; 3],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RegisteredProgram {
    path: PathBuf,
    identity: FileIdentity,
}

pub(crate) struct RegisteredIntent {
    // Share-none handle prevents replacement or edits to the registration
    // while the result is held, not edits to the registered namespace.
    _record: File,
    policy_hash: String,
    generation: u64,
    program: PathBuf,
    _program: Option<PinnedRegistrationObject>,
    git: Option<PinnedGit>,
    _workspace: PinnedRegistrationObject,
    args: Vec<OsString>,
}

fn validate_core_args(args: &[String]) -> io::Result<()> {
    if args == ["serve", "--host", "127.0.0.1", "--port", "0"] {
        Ok(())
    } else {
        Err(deny(
            "Legacy Core launch accepts only: serve --host 127.0.0.1 --port 0",
        ))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn deny(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn observe(path: &Path, is_directory: bool) -> io::Result<FileIdentity> {
    let object = inspect_registration_object(path).map_err(io::Error::other)?;
    if object.directory != is_directory {
        return Err(deny(
            "registered executable/workspace has the wrong object type",
        ));
    }
    Ok(object.identity)
}

impl FileIdentity {
    fn pin(&self, path: &Path, directory: bool) -> io::Result<PinnedRegistrationObject> {
        let pin = pin_registration_object(path, directory).map_err(io::Error::other)?;
        if pin.object.identity != *self {
            return Err(deny("Legacy registered path identity changed"));
        }
        Ok(pin)
    }
}

impl RegisteredGit {
    fn root() -> io::Result<PathBuf> {
        Ok(crate::legacy_installation::program_files()?.join("Git"))
    }

    fn paths(root: &Path) -> [PathBuf; 3] {
        [
            root.join(r"cmd\git.exe"),
            root.join(r"mingw64\bin\git.exe"),
            root.join(r"usr\bin\bash.exe"),
        ]
    }

    fn pin(&self) -> io::Result<PinnedGit> {
        let git = PinnedGit::open()?;
        if git.identities() != *self {
            return Err(deny("Legacy registered Git executable identity changed"));
        }
        Ok(git)
    }
}

impl PinnedGit {
    fn open() -> io::Result<Self> {
        let root = RegisteredGit::root()?;
        let [cmd, native, bash] = RegisteredGit::paths(&root).map(|path| pin_trusted_image(&path));
        Ok(Self {
            root,
            programs: [cmd?, native?, bash?],
        })
    }

    fn identities(&self) -> RegisteredGit {
        let [cmd_git, native_git, bash] = self.programs.each_ref().map(|p| p.object.identity);
        RegisteredGit {
            cmd_git,
            native_git,
            bash,
        }
    }
}

impl Registration {
    pub(crate) fn scoped(
        id: String,
        generation: u64,
        policy_hash: String,
        program: PathBuf,
        approved_parent: PathBuf,
    ) -> io::Result<Self> {
        let registration = Self {
            version: 2,
            id,
            generation,
            policy_hash,
            program_id: observe(&program, false)?,
            workspace_id: observe(&approved_parent, true)?,
            workspace_parent: true,
            python: None,
            git: None,
            codeagent: None,
            program,
            workspace: approved_parent,
        };
        registration.encode()?;
        Ok(registration)
    }

    pub(crate) fn with_python(mut self, path: PathBuf) -> io::Result<Self> {
        self.python = Some(RegisteredProgram {
            identity: observe(&path, false)?,
            path,
        });
        self.encode()?;
        Ok(self)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn with_git(mut self) -> io::Result<Self> {
        self.git = Some(PinnedGit::open()?.identities());
        self.encode()?;
        Ok(self)
    }

    pub(crate) fn with_codeagent(mut self, path: PathBuf) -> io::Result<Self> {
        if !path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("codeagent.exe"))
        {
            return Err(deny("Legacy Core registration requires codeagent.exe"));
        }
        self.codeagent = Some(RegisteredProgram {
            identity: pin_trusted_image(&path)?.object.identity,
            path,
        });
        self.encode()?;
        Ok(self)
    }

    fn checked_executable(&self, path: &Path) -> io::Result<bool> {
        Ok(
            registration_program_outside_workspace(path, &self.workspace)
                .map_err(io::Error::other)?
                && path
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("exe")),
        )
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        if self.version != 2
            || !self.workspace_parent
            || self.generation == 0
            || !valid_registration_id(&self.id)
            || self.policy_hash.len() != 64
            || !self
                .policy_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || !self.checked_executable(&self.program)?
            || self.program_id.file_index == 0
            || self.workspace_id.file_index == 0
            || if let Some(python) = &self.python {
                !self.checked_executable(&python.path)?
                    || python.identity.file_index == 0
                    || python.identity == self.program_id
            } else {
                false
            }
            || if let Some(core) = &self.codeagent {
                !self.checked_executable(&core.path)?
                    || core.identity.file_index == 0
                    || core.identity == self.program_id
                    || self
                        .python
                        .as_ref()
                        .is_some_and(|python| python.identity == core.identity)
                    || !core
                        .path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.eq_ignore_ascii_case("codeagent.exe"))
            } else {
                false
            }
        {
            return Err(invalid("invalid Legacy registration"));
        }
        if let Some(git) = &self.git {
            let paths = RegisteredGit::paths(&RegisteredGit::root()?);
            for (path, identity) in paths.iter().zip([&git.cmd_git, &git.native_git, &git.bash]) {
                if !self.checked_executable(path)?
                    || identity.file_index == 0
                    || identity == &self.program_id
                    || self
                        .python
                        .as_ref()
                        .is_some_and(|python| &python.identity == identity)
                    || self
                        .codeagent
                        .as_ref()
                        .is_some_and(|core| &core.identity == identity)
                {
                    return Err(invalid("invalid Legacy Git registration"));
                }
            }
        }
        let bytes = serde_json::to_vec(self)
            .map_err(|_| invalid("invalid Legacy registration serialization"))?;
        if bytes.len() as u64 > MAX_RECORD {
            return Err(invalid("oversized Legacy registration"));
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() as u64 > MAX_RECORD {
            return Err(invalid("oversized Legacy registration"));
        }
        let value: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid("invalid Legacy registration fields"))?;
        if value.encode()? != bytes {
            return Err(invalid("noncanonical Legacy registration"));
        }
        Ok(value)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn validate_scoped_installation(root: &TrustedJournalDir) -> io::Result<()> {
        let (_file, record) = Self::read(root)?;
        if record.id != crate::legacy_trial::ID
            || record.generation != crate::legacy_trial::GENERATION
        {
            return Err(deny("no compatible scoped Legacy registration"));
        }
        profile_for_hash(&record.policy_hash)?;
        if record.codeagent.is_some()
            != (record.policy_hash == installation_service_profile()?.document_hash())
        {
            return Err(deny("Legacy service registration and profile do not match"));
        }
        let parent = record.workspace_id.pin(&record.workspace, true)?;
        let _shell = record.program_id.pin(&record.program, false)?;
        if parent.object.identity.volume_serial != root.volume_serial() {
            return Err(deny("scoped Legacy installed path identity changed"));
        }
        let _git = record.git.as_ref().map(RegisteredGit::pin).transpose()?;
        if let Some(python) = record.python {
            python.identity.pin(&python.path, false)?;
        }
        if let Some(core) = record.codeagent {
            core.pin_core(&core.path)?;
        }
        Ok(())
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn pin_recovery_workspace(
        root: &TrustedJournalDir,
        workspace: &Path,
        caller: &[u8; 28],
    ) -> io::Result<PinnedRegistrationObject> {
        let (_file, record) = Self::read(root)?;
        pin_caller_workspace(workspace, &record.workspace, record.workspace_id, caller)
    }

    fn read(root: &TrustedJournalDir) -> io::Result<(File, Self)> {
        let mut record = open_registration_record(root.as_handle(), JournalOpen::Read)?;
        verify_record_security(&record)?;
        let mut bytes = Vec::new();
        (&mut record).take(MAX_RECORD + 1).read_to_end(&mut bytes)?;
        Ok((record, Self::decode(&bytes)?))
    }

    fn select_program(
        &self,
        claim: &Path,
        git: Option<&PinnedGit>,
    ) -> io::Result<(PathBuf, Option<PinnedRegistrationObject>)> {
        if let Some(core) = &self.codeagent {
            return Ok((core.path.clone(), Some(core.pin_core(claim)?)));
        }
        let shell = (&self.program, &self.program_id);
        let python = self.python.as_ref().map(|p| (&p.path, &p.identity));
        for (path, identity) in std::iter::once(shell).chain(python) {
            if same_local_path(claim, path)? {
                return Ok((path.clone(), Some(identity.pin(path, false)?)));
            }
        }
        // Git images are already held for the entire job, including nested launches.
        if let Some(git) = git {
            for image in &git.programs {
                if same_local_path(claim, &image.object.path)? {
                    return Ok((image.object.path.clone(), None));
                }
            }
        }
        Err(deny(
            "Legacy process launch refused an unregistered executable",
        ))
    }

    pub(crate) fn persist(&self, root: &TrustedJournalDir) -> io::Result<()> {
        let bytes = self.encode()?;
        let mut file = open_registration_record(root.as_handle(), JournalOpen::CreateNew)?;
        verify_record_security(&file)?;
        file.write_all(&bytes)?;
        file.sync_all()
    }
}

impl RegisteredProgram {
    fn pin_core(&self, claim: &Path) -> io::Result<PinnedRegistrationObject> {
        if !same_local_path(claim, &self.path)? {
            return Err(deny(
                "Legacy service jobs require the registered Core executable",
            ));
        }
        let pinned = pin_trusted_image(&self.path)?;
        if pinned.object.identity != self.identity {
            return Err(deny("Legacy registered Core identity changed"));
        }
        Ok(pinned)
    }
}

impl RegisteredIntent {
    pub(crate) fn open_for_caller(
        root: &TrustedJournalDir,
        intent: &RunIntent,
        policy_hash: &str,
        caller: &[u8; 28],
    ) -> io::Result<Self> {
        let (record, registration) = Registration::read(root)?;
        if registration.id != intent.registration || registration.generation != intent.generation {
            return Err(deny("Legacy registration ID or generation is unavailable"));
        }
        if registration.policy_hash != policy_hash {
            return Err(deny(
                "Legacy registration does not match the trusted policy",
            ));
        }
        let binding = &intent.trial;
        let claim = Path::new(&binding.program);
        let git = registration
            .git
            .as_ref()
            .map(RegisteredGit::pin)
            .transpose()?;
        let (path, program) = registration.select_program(claim, git.as_ref())?;
        if registration.codeagent.is_some() {
            validate_core_args(&intent.args)?;
        }
        let workspace = pin_caller_workspace(
            Path::new(&binding.workspace),
            &registration.workspace,
            registration.workspace_id,
            caller,
        )?;
        Ok(Self {
            _record: record,
            policy_hash: registration.policy_hash,
            generation: registration.generation,
            program: path,
            _program: program,
            git,
            _workspace: workspace,
            args: intent.args.iter().map(OsString::from).collect(),
        })
    }

    pub(crate) fn plan_profile(
        &self,
        profile: &PolicyDeclaration,
        scratch: &Path,
    ) -> io::Result<crate::legacy_file_plan::LegacyFilePlan> {
        if profile.document_hash() != self.policy_hash {
            return Err(deny("Legacy registration policy changed before preflight"));
        }
        let context = CompileContext {
            workspace: self.workspace().to_owned(),
            job_scratch: scratch.to_owned(),
            agent_root: PathBuf::new(),
            uid: 0,
        };
        let snapshot = PolicyCompiler::new(None)
            .prepare(
                "windows-legacy",
                profile,
                &context,
                self.generation,
                &JobRestrictions::default(),
            )
            .map_err(io::Error::other)?;
        let mut argv = vec![self.program().as_os_str().to_owned()];
        argv.extend(self.args.iter().cloned());
        crate::legacy_file_plan::plan(&JobSpec::new(Arc::new(snapshot), argv))
            .map_err(io::Error::other)
    }

    pub(crate) fn launch<'a>(
        &'a self,
        environment: &'a [(OsString, OsString)],
        private_desktop: &'a OsStr,
    ) -> crate::legacy_launch::Launch<'a> {
        crate::legacy_launch::Launch {
            program: self.program(),
            args: &self.args,
            cwd: self.workspace(),
            environment,
            private_desktop,
        }
    }

    pub(crate) fn program(&self) -> &Path {
        &self.program
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn git_root(&self) -> Option<&Path> {
        self.git.as_ref().map(|git| git.root.as_path())
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn workspace_pin(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self._workspace.handle()
    }

    pub(crate) fn workspace_identity(&self) -> FileIdentity {
        self._workspace.object.identity
    }

    pub(crate) fn workspace(&self) -> &Path {
        &self._workspace.object.path
    }
}

#[cfg(test)]
mod tests {
    use super::validate_core_args;

    #[test]
    fn core_launch_accepts_only_loopback_serve_on_port_zero() {
        assert!(validate_core_args(&[
            "serve".into(),
            "--host".into(),
            "127.0.0.1".into(),
            "--port".into(),
            "0".into()
        ])
        .is_ok());
        for args in [
            vec!["serve"],
            vec!["serve", "--host", "0.0.0.0", "--port", "0"],
            vec![
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--token",
                "secret",
            ],
            vec!["--standalone"],
        ] {
            assert!(
                validate_core_args(&args.into_iter().map(str::to_owned).collect::<Vec<_>>())
                    .is_err()
            );
        }
    }
}
