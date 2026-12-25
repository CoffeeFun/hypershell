//! Native launch primitive for an already isolated legacy runner.
//! A trusted caller owns the token, the named private desktop, the job and
//! the pipe ends; policy compilation and provisioning are deliberately absent.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{
        DuplicateHandle, GetHandleInformation, DUPLICATE_SAME_ACCESS, ERROR_INSUFFICIENT_BUFFER,
        HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE},
    System::{
        Console::HPCON,
        JobObjects::{
            IsProcessInJob, JobObjectExtendedLimitInformation, QueryInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        },
        Pipes::CreatePipe,
        Threading::{
            CreateProcessAsUserW, DeleteProcThreadAttributeList, GetCurrentProcess,
            GetExitCodeProcess, InitializeProcThreadAttributeList, QueryFullProcessImageNameW,
            ResumeThread, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
            CREATE_NO_WINDOW, CREATE_SUSPENDED,
            CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
            PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTF_USESTDHANDLES, STARTUPINFOEXW,
        },
    },
};

pub(crate) struct Launch<'a> {
    /// An exact local executable selected by trusted policy, not a search name.
    pub program: &'a Path,
    /// Excludes argv[0]. Encoded for the Windows CRT command line convention.
    pub args: &'a [OsString],
    pub cwd: &'a Path,
    /// Complete environment. Values are UTF-16; names must be ASCII.
    pub environment: &'a [(OsString, OsString)],
    /// Trusted explicit station\desktop created for this runner.
    pub private_desktop: &'a OsStr,
}

/// Build the initial environment without inheriting the controller's home or secrets.
/// The trusted caller must already have provisioned and verified the private directory.
pub(crate) fn private_environment(
    system_root: &Path,
    private_root: &Path,
) -> io::Result<Vec<(OsString, OsString)>> {
    let system = environment_path(system_root)?;
    let private = environment_path(private_root)?;
    let mut values = vec![("SystemRoot".into(), system)];
    for key in [
        "APPDATA",
        "HOME",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "USERPROFILE",
    ] {
        values.push((key.into(), private.to_owned()));
    }
    Ok(values)
}

/// Extend a private launch environment using the pinned Git installation and
/// the caller workspace pinned for this job.
#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn add_git_environment(
    values: &mut Vec<(OsString, OsString)>,
    system_root: &Path,
    git_root: &Path,
    program: &Path,
    workspace: &Path,
) -> io::Result<()> {
    let mut paths = vec![environment_path(&git_root.join("cmd"))?];
    if crate::legacy_file_plan::same_local_path(program, &git_root.join(r"usr\bin\bash.exe"))? {
        paths.push(environment_path(&git_root.join(r"usr\bin"))?);
    }
    paths.push(environment_path(&system_root.join("System32"))?);
    paths.push(environment_path(system_root)?);
    let path = std::env::join_paths(paths).map_err(io::Error::other)?;

    let workspace = git_path(workspace)?;
    // Hook paths are resolved beneath this pinned executable, which has no
    // children. This also works when invoking native Git directly from Windows.
    let hooks = git_path(&git_root.join(r"cmd\git.exe"))?;
    values.extend([
        ("PATH".into(), path),
        ("PATHEXT".into(), ".EXE".into()),
        ("GIT_CONFIG_COUNT".into(), "4".into()),
        ("GIT_CONFIG_KEY_0".into(), "safe.directory".into()),
        // The empty entry resets any safe.directory values from lower scopes.
        ("GIT_CONFIG_VALUE_0".into(), "".into()),
        ("GIT_CONFIG_KEY_1".into(), "safe.directory".into()),
        ("GIT_CONFIG_VALUE_1".into(), workspace),
        ("GIT_CONFIG_KEY_2".into(), "core.hooksPath".into()),
        ("GIT_CONFIG_VALUE_2".into(), hooks),
        // The fsmonitor hook uses its own command rather than core.hooksPath.
        ("GIT_CONFIG_KEY_3".into(), "core.fsmonitor".into()),
        ("GIT_CONFIG_VALUE_3".into(), "false".into()),
        // Preserve command config when MSYS launches the native Git image.
        ("MSYS2_ENV_CONV_EXCL".into(), "GIT_CONFIG_VALUE_".into()),
    ]);
    Ok(())
}

#[cfg(feature = "legacy-dev-trial")]
fn git_path(path: &Path) -> io::Result<OsString> {
    // Git for Windows uses drive paths with forward slashes. Keep the path
    // as a single config value, including whitespace and Unicode.
    let mut units = text(&environment_path(path)?)?;
    for unit in &mut units {
        if *unit == u16::from(b'\\') {
            *unit = u16::from(b'/');
        }
    }
    Ok(OsString::from_wide(&units))
}

pub(crate) fn environment_path(path: &Path) -> io::Result<OsString> {
    let validated = local_path(path)?;
    // Environment consumers such as the Windows PowerShell 5.1 filesystem
    // provider require an ordinary drive path. These are trusted provisioned
    // paths; local_path already rejects ambiguous components and UNC prefixes.
    let start = match path.components().next() {
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_)) => 4,
        _ => 0,
    };
    Ok(OsString::from_wide(&validated[start..validated.len() - 1]))
}

pub(crate) struct StdioPipes<'a> {
    pub stdin: BorrowedHandle<'a>,
    pub stdout: BorrowedHandle<'a>,
    pub stderr: BorrowedHandle<'a>,
}

/// Owns the controller's non-inheritable pipe ends and three explicit child
/// duplicates. After launch, consuming the set closes the controller copies
/// of the child ends so a completed Job produces EOF on both readers.
pub(crate) struct WorkloadPipes {
    host: HostStdio,
    input: OwnedHandle,
    output: OwnedHandle,
    errors: OwnedHandle,
}

pub(crate) struct HostStdio {
    pub stdin: File,
    pub stdout: File,
    pub stderr: File,
}

impl WorkloadPipes {
    pub(crate) fn new() -> io::Result<Self> {
        let (input, stdin) = anonymous_pipe()?;
        let (stdout, output) = anonymous_pipe()?;
        let (stderr, errors) = anonymous_pipe()?;
        Ok(Self {
            host: HostStdio {
                stdin,
                stdout,
                stderr,
            },
            input: duplicate_for_child(input.as_handle())?,
            output: duplicate_for_child(output.as_handle())?,
            errors: duplicate_for_child(errors.as_handle())?,
        })
    }

    pub(crate) fn workload(&self) -> StdioPipes<'_> {
        StdioPipes {
            stdin: self.input.as_handle(),
            stdout: self.output.as_handle(),
            stderr: self.errors.as_handle(),
        }
    }

    pub(crate) fn into_host(self) -> HostStdio {
        self.host
    }
}

fn anonymous_pipe() -> io::Result<(File, File)> {
    let mut reader = null_mut();
    let mut writer = null_mut();
    // SAFETY: both output slots are live. Null security attributes make both
    // ends non-inheritable; only explicit duplicates go into the launch list.
    unsafe {
        if CreatePipe(&mut reader, &mut writer, null(), 0) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((File::from_raw_handle(reader), File::from_raw_handle(writer)))
    }
}

fn duplicate_for_child(source: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut child_end = null_mut();
    // SAFETY: living handles in the same trusted process, and one valid
    // writable output. Launch uses only these explicit inheritable copies.
    unsafe {
        let this = GetCurrentProcess();
        if DuplicateHandle(
            this,
            source.as_raw_handle(),
            this,
            &mut child_end,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedHandle::from_raw_handle(child_end))
    }
}

#[derive(Debug)]
pub(crate) struct StartedProcess {
    process: OwnedHandle,
    pid: u32,
}

impl StartedProcess {
    #[cfg(test)]
    pub(crate) fn from_test_child(child: &std::process::Child) -> io::Result<Self> {
        Ok(Self {
            process: child.as_handle().try_clone_to_owned()?,
            pid: child.id(),
        })
    }

    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) fn process(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }

    pub(crate) fn wait(&self, timeout: Duration) -> io::Result<Option<u32>> {
        if !wait(self.process(), timeout)? {
            return Ok(None);
        }
        let mut code = 0;
        // SAFETY: live process handle and writable DWORD.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(code))
    }
}

/// Start under an already isolated primary token. Use only from a
/// single-purpose trusted runner: other callers in this process must not
/// concurrently start children with broad handle inheritance. Stdio handles
/// must be the inheritable child ends of this request's private pipes;
/// all other handles are excluded from inheritance by an explicit allowlist.
/// Keep the per-task Job alive until descendants have been reaped.
pub(crate) fn start(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    launch: Launch<'_>,
    pipes: StdioPipes<'_>,
) -> io::Result<StartedProcess> {
    start_with_stdio(token, job, launch, Some(pipes), None)
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn start_terminal(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    launch: Launch<'_>,
    console: HPCON,
) -> io::Result<StartedProcess> {
    start_with_stdio(token, job, launch, None, Some(console))
}

fn start_with_stdio(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    launch: Launch<'_>,
    pipes: Option<StdioPipes<'_>>,
    console: Option<HPCON>,
) -> io::Result<StartedProcess> {
    let program = local_path(launch.program)?;
    if !launch
        .program
        .extension()
        .is_some_and(|part| part.eq_ignore_ascii_case("exe"))
    {
        return Err(invalid("legacy launcher requires an explicit executable"));
    }
    let cwd = local_path(launch.cwd)?;
    let desktop = desktop_path(launch.private_desktop)?;
    let mut argv = command_line(launch.program.as_os_str(), launch.args)?;
    let environment = environment_block(launch.environment)?;
    validate_job(job)?;

    let mut allowed = Vec::with_capacity(3);
    if let Some(ref pipes) = pipes {
        for handle in [pipes.stdin, pipes.stdout, pipes.stderr] {
            let raw = handle.as_raw_handle();
            let mut flags = 0;
            // SAFETY: caller owns each live pipe handle for the duration of the call.
            if unsafe { GetHandleInformation(raw, &mut flags) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: raw was just validated by GetHandleInformation.
            if flags & HANDLE_FLAG_INHERIT == 0 || unsafe { GetFileType(raw) } != FILE_TYPE_PIPE {
                return Err(invalid("legacy stdio requires inheritable pipe handles"));
            }
            if !allowed.contains(&raw) {
                allowed.push(raw);
            }
        }
    }
    // Both arrays must outlive CreateProcessAsUserW. The Job is not in the
    // inherited handle list: the kernel enrolls the process, not its handle table.
    let jobs = [job.as_raw_handle()];
    let mut attributes = AttributeList::with_handles_and_job(&allowed, &jobs, console)?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.lpDesktop = desktop.as_ptr().cast_mut();
    if let Some(pipes) = pipes {
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = pipes.stdin.as_raw_handle();
        startup.StartupInfo.hStdOutput = pipes.stdout.as_raw_handle();
        startup.StartupInfo.hStdError = pipes.stderr.as_raw_handle();
    }
    startup.lpAttributeList = attributes.as_mut_ptr();

    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: caller owns token/job/stdio handles, the UTF-16 buffers remain
    // live, argv is writable, and StartupInfo is embedded first in the extended
    // structure as required by CreateProcessAsUserW.
    if unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            argv.as_mut_ptr(),
            null(),
            null(),
            i32::from(console.is_none()),
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | if console.is_none() {
                    CREATE_NO_WINDOW
                } else {
                    0
                },
            environment.as_ptr().cast(),
            cwd.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let process = owned_handle(info.hProcess);
    let thread = owned_handle(info.hThread);
    let process =
        process.ok_or_else(|| io::Error::other("Windows returned no child process handle"))?;
    let initialize = || -> io::Result<()> {
        let thread = thread
            .as_ref()
            .ok_or_else(|| io::Error::other("Windows returned no initial thread handle"))?;
        if info.dwProcessId == 0 {
            return Err(io::Error::other("Windows returned no child PID"));
        }
        let mut enrolled = 0;
        // SAFETY: both handles are live, and enrolled is a writable BOOL.
        if unsafe { IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut enrolled) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        if enrolled == 0 {
            return Err(io::Error::other(
                "Windows did not enroll the suspended process in its Legacy Job",
            ));
        }
        verify_suspended_image(process.as_handle(), launch.program)?;
        // SAFETY: newly created initial thread; membership was just verified.
        match unsafe { ResumeThread(thread.as_raw_handle()) } {
            1 => Ok(()),
            u32::MAX => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("unexpected initial suspend count")),
        }
    };
    if let Err(error) = initialize() {
        if let Err(cleanup) = terminate_and_reap(process.as_handle()) {
            return Err(io::Error::other(format!(
                "{error}; cannot confirm child cleanup: {cleanup}"
            )));
        }
        return Err(error);
    }

    Ok(StartedProcess {
        process,
        pid: info.dwProcessId,
    })
}

fn verify_suspended_image(process: BorrowedHandle<'_>, expected: &Path) -> io::Result<()> {
    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;
    // SAFETY: process is the suspended child handle; buffer is writable.
    if unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), 0, buffer.as_mut_ptr(), &mut size) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    let actual = PathBuf::from(OsString::from_wide(&buffer[..size as usize]));
    if !crate::legacy_file_plan::same_local_path(&actual, expected)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy suspended process image does not match the pinned executable",
        ));
    }
    Ok(())
}

fn owned_handle(handle: HANDLE) -> Option<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        None
    } else {
        // SAFETY: only used for newly owned PROCESS_INFORMATION handles.
        Some(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

fn validate_job(job: BorrowedHandle<'_>) -> io::Result<()> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: caller owns the Job and the output buffer matches its class.
    if unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let flags = limits.BasicLimitInformation.LimitFlags;
    if flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0
        || flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0
    {
        return Err(invalid(
            "legacy job must kill on close and disallow breakaway",
        ));
    }
    Ok(())
}

fn wait(process: BorrowedHandle<'_>, timeout: Duration) -> io::Result<bool> {
    // Reserve INFINITE. Round a fractional millisecond up.
    let ms = (timeout.as_nanos().div_ceil(1_000_000)).min(u128::from(u32::MAX - 1)) as u32;
    // SAFETY: live process handle.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), ms) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

fn terminate_and_reap(process: BorrowedHandle<'_>) -> io::Result<()> {
    // SAFETY: live handle; this is only the freshly created child.
    if unsafe { TerminateProcess(process.as_raw_handle(), 125) } == 0 {
        let error = io::Error::last_os_error();
        return if wait(process, Duration::ZERO)? {
            Ok(())
        } else {
            Err(error)
        };
    }
    if wait(process, Duration::from_secs(5))? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "legacy child did not terminate",
        ))
    }
}

struct AttributeList(Vec<usize>);
impl AttributeList {
    fn with_handles_and_job(
        handles: &[HANDLE],
        job: &[HANDLE; 1],
        console: Option<HPCON>,
    ) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: null list with a size pointer requests the required allocation.
        if unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size) } != 0 {
            return Err(io::Error::other("unexpected attribute sizing result"));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
        if size == 0 || size > 64 * 1024 {
            return Err(io::Error::other("invalid process attribute list size"));
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: storage is aligned, initialized and large enough for the list.
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 2, 0, &mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut list = Self(storage);
        // SAFETY: list is initialized; handles is the exact live allowlist.
        // handles must live through CreateProcessAsUserW (and do in start).
        let (attribute, value, size) = if let Some(console) = console {
            (
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                console as *const _,
                size_of::<HPCON>(),
            )
        } else {
            (
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr().cast(),
                size_of_val(handles),
            )
        };
        if unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                attribute as usize,
                value,
                size,
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the list is live; the one-element Job array stays valid
        // until process creation completes. Unsupported systems fail closed.
        if unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                job.as_ptr().cast(),
                size_of_val(job),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(list)
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: only a successfully initialized list is wrapped.
        unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn text(value: &OsStr) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = value.encode_wide().collect();
    if wide.contains(&0) {
        return Err(invalid("Windows value contains an embedded NUL"));
    }
    Ok(wide)
}

fn local_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut parts = path.components();
    match (parts.next(), parts.next()) {
        (Some(Component::Prefix(prefix)), Some(Component::RootDir))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) => {}
        _ => return Err(invalid("legacy launch requires absolute local paths")),
    }
    for part in parts {
        let Component::Normal(value) = part else {
            return Err(invalid("unsupported component in legacy launch path"));
        };
        let value = text(value)?;
        if value.last().is_some_and(|v| matches!(*v, 0x20 | 0x2e))
            || value.iter().any(|v| {
                matches!(
                    *v,
                    0x01..=0x1f | 0x22 | 0x2a | 0x3a | 0x3c | 0x3e | 0x3f | 0x7c
                )
            })
        {
            return Err(invalid("unsupported character in legacy launch path"));
        }
    }
    let mut value = text(path.as_os_str())?;
    value.push(0);
    Ok(value)
}

fn desktop_path(desktop: &OsStr) -> io::Result<Vec<u16>> {
    const SEP: u16 = b'\\' as u16;
    let mut value = text(desktop)?;
    let mut components = value.split(|unit| *unit == SEP);
    let (Some(station), Some(name), None) =
        (components.next(), components.next(), components.next())
    else {
        return Err(invalid(
            "legacy runner requires explicit private station and desktop",
        ));
    };
    if station.is_empty()
        || name.is_empty()
        || String::from_utf16_lossy(station).eq_ignore_ascii_case("WinSta0")
    {
        return Err(invalid(
            "legacy runner must not use the interactive window station",
        ));
    }
    value.push(0);
    Ok(value)
}

fn command_line(program: &OsStr, args: &[OsString]) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const SPACE: u16 = b' ' as u16;
    // argv[0] follows the Windows executable-token rules, not CRT argument
    // escaping. local_path already rejects literal quotes.
    let mut command = vec![QUOTE];
    command.extend(text(program)?);
    command.push(QUOTE);
    for arg in args {
        command.push(SPACE);
        append_argument(&mut command, &text(arg)?);
    }
    if command.len() >= 32_767 {
        return Err(invalid("legacy command line exceeds the Windows limit"));
    }
    command.push(0);
    Ok(command)
}

/// CRT quoting, including the backslash run preceding a quote or closing
/// delimiter. Always quoting avoids special cases for whitespace and "".
fn append_argument(out: &mut Vec<u16>, arg: &[u16]) {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    out.push(QUOTE);
    let mut slashes = 0;
    for &unit in arg {
        match unit {
            SLASH => slashes += 1,
            QUOTE => {
                out.extend(std::iter::repeat_n(SLASH, 2 * slashes + 1));
                out.push(QUOTE);
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n(SLASH, slashes));
                out.push(unit);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n(SLASH, 2 * slashes));
    out.push(QUOTE);
}

fn environment_block(pairs: &[(OsString, OsString)]) -> io::Result<Vec<u16>> {
    let mut entries = Vec::with_capacity(pairs.len());
    for (name, value) in pairs {
        let key = text(name)?;
        if key.is_empty()
            || !key
                .iter()
                .all(|&unit| (0x20..=0x7e).contains(&unit) && unit != b'=' as u16)
        {
            return Err(invalid("invalid environment name for legacy launch"));
        }
        let folded = key
            .iter()
            .map(|&unit| (unit as u8).to_ascii_uppercase())
            .collect::<Vec<_>>();
        entries.push((folded, key, text(value)?));
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(invalid("duplicate environment name for legacy launch"));
    }
    let mut block = Vec::new();
    for (_, key, value) in entries {
        block.extend(key);
        block.push(b'=' as u16);
        block.extend(value);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(input: &str) -> String {
        let mut out = Vec::new();
        append_argument(&mut out, &input.encode_utf16().collect::<Vec<_>>());
        String::from_utf16(&out).unwrap()
    }

    #[test]
    fn quotes_empty_unicode_embedded_quotes_and_trailing_slashes() {
        assert_eq!(quoted(""), "\"\"");
        assert_eq!(quoted("安全 mode"), "\"安全 mode\"");
        assert_eq!(quoted("prefix\\"), "\"prefix\\\\\"");
        assert_eq!(quoted("a\\\"b"), "\"a\\\\\\\"b\"");
    }

    #[test]
    fn private_environment_uses_only_provisioned_paths() {
        let root = Path::new(r"C:\Windows");
        let home = Path::new(r"C:\private workspace\profile");
        let pairs = private_environment(root, home).unwrap();
        let names = pairs
            .iter()
            .map(|(key, _)| key.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "SystemRoot",
                "APPDATA",
                "HOME",
                "LOCALAPPDATA",
                "TEMP",
                "TMP",
                "USERPROFILE"
            ]
        );
        for (key, value) in pairs {
            assert_eq!(
                Path::new(&value),
                if key == "SystemRoot" { root } else { home }
            );
        }
        let canonical = Path::new(r"\\?\C:\private workspace\profile");
        assert_eq!(
            private_environment(root, canonical).unwrap(),
            private_environment(root, home).unwrap()
        );
        assert!(private_environment(root, Path::new(r"relative\profile")).is_err());
        assert!(private_environment(root, Path::new(r"\\host\share\profile")).is_err());
    }

    #[cfg(feature = "legacy-dev-trial")]
    #[test]
    fn git_environment_scopes_the_exception_and_search_path() {
        let system = Path::new(r"C:\Windows");
        let git = Path::new(r"C:\Program Files\Git");
        let bash = git.join(r"usr\bin\bash.exe");
        let git_program = git.join(r"cmd\git.exe");
        let workspace = Path::new(r"\\?\C:\Projects\工作区;second=value");
        for program in [&bash, &git_program] {
            let mut pairs = private_environment(system, Path::new(r"C:\scratch")).unwrap();
            add_git_environment(&mut pairs, system, git, program, workspace).unwrap();
            let get = |key: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value.as_os_str())
                    .unwrap()
            };
            let mut expected = vec![git.join("cmd")];
            if program == &bash {
                expected.push(git.join(r"usr\bin"));
            }
            expected.extend([system.join("System32"), system.to_owned()]);
            assert_eq!(
                std::env::split_paths(get("PATH")).collect::<Vec<_>>(),
                expected
            );
            assert_eq!(get("GIT_CONFIG_COUNT"), "4");
            assert_eq!(get("GIT_CONFIG_KEY_0"), "safe.directory");
            assert_eq!(get("GIT_CONFIG_VALUE_0"), "");
            assert_eq!(get("GIT_CONFIG_KEY_1"), "safe.directory");
            assert_eq!(get("GIT_CONFIG_VALUE_1"), "C:/Projects/工作区;second=value");
            assert_eq!(get("GIT_CONFIG_KEY_2"), "core.hooksPath");
            assert_eq!(
                get("GIT_CONFIG_VALUE_2"),
                "C:/Program Files/Git/cmd/git.exe"
            );
            assert_eq!(get("GIT_CONFIG_KEY_3"), "core.fsmonitor");
            assert_eq!(get("GIT_CONFIG_VALUE_3"), "false");
        }
    }

    #[test]
    fn environment_is_explicit_sorted_and_double_terminated() {
        let env = [("ZED".into(), "最后".into()), ("apple".into(), "".into())];
        let output = environment_block(&env).unwrap();
        assert_eq!(String::from_utf16(&output).unwrap(), "apple=\0ZED=最后\0\0");
        assert_eq!(environment_block(&[]).unwrap(), vec![0, 0]);
        assert!(environment_block(&[("a".into(), "".into()), ("A".into(), "".into())]).is_err());
        assert!(environment_block(&[("k=v".into(), "".into())]).is_err());
    }

    #[test]
    fn rejects_implicit_or_interactive_desktop() {
        assert!(desktop_path(OsStr::new("Default")).is_err());
        assert!(desktop_path(OsStr::new("winsta0\\Default")).is_err());
        assert!(desktop_path(OsStr::new("TaskStation\\Task")).is_ok());
    }
}
