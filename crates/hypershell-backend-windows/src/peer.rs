//! One identity-scoped gateway per controller. Only control pipes cross the process boundary.
use hypershell_core::policy::v1::Network;
use hypershell_gateway::managed_proxy::{
    materialize_ca_file, proxy_environment, ManagedProxyJob, NetworkError, UpstreamCaBundle,
};
use serde_json::Value;
use std::{
    ffi::OsString,
    fs,
    io::{self, PipeReader, PipeWriter},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::ConvertSidToStringSidW, Isolation::*, *},
    System::Threading::*,
};

use crate::gateway_protocol::{recv, route, send, Op, Pending, Request, Response};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
};

const QUARANTINE_LIMIT: usize = 256;

pub fn serve() -> io::Result<()> {
    // Bootstrap contains process-local pipe values and public CA certificates.
    let path = std::env::current_exe()?.with_file_name("control.json");
    let ([read, write], upstream): ([usize; 2], UpstreamCaBundle) =
        serde_json::from_slice(&fs::read(path)?)?;
    upstream.install()?;
    // Validate the numeric values with the kernel before taking ownership.
    let take_pipe = |value: usize| -> io::Result<fs::File> {
        use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
        unsafe {
            let source = value as HANDLE;
            if GetFileType(source) != FILE_TYPE_PIPE {
                return Err(io::Error::other("invalid gateway pipe"));
            }
            let mut handle = null_mut();
            let process = GetCurrentProcess();
            check(DuplicateHandle(
                process,
                source,
                process,
                &mut handle,
                0,
                0,
                DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
            ))?;
            Ok(fs::File::from_raw_handle(handle))
        }
    };
    serve_requests(take_pipe(read)?, take_pipe(write)?, QUARANTINE_LIMIT)
}

fn serve_requests(
    mut input: impl io::Read,
    mut output: impl io::Write,
    limit: usize,
) -> io::Result<()> {
    let mut jobs = HashMap::new();
    let mut retired = Vec::new();
    loop {
        let Request { seq, op } = match recv(&mut input) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            other => other?,
        };
        let result = (|| match op {
            Op::Prepare { id, policy, audit } => {
                if retired.len() >= limit {
                    return Err("gateway draining".to_string());
                }
                if jobs.contains_key(&id) {
                    return Err("duplicate proxy id".to_string());
                }
                ManagedProxyJob::prepare_dedicated(&policy, id.clone(), audit)
                    .map(|job| {
                        let ready = (job.report(), job.ca_bundle().map(Vec::from));
                        jobs.insert(id, job);
                        ready
                    })
                    .map_err(|e| e.to_string())
            }
            Op::Finish { id, drained } => {
                let mut job = jobs.remove(&id).ok_or("unknown proxy id")?;
                if !drained {
                    // Active jobs may still retire their ports while draining.
                    retired.push(job.detach_listener().ok_or("missing listener")?);
                }
                job.finish();
                let audit = job.audit_handle();
                let entries = audit.lock().unwrap_or_else(|e| e.into_inner());
                Ok((
                    serde_json::json!({"draining":retired.len() >= limit,"entries":entries.entries,"errors":entries.errors}),
                    None,
                ))
            }
        })();
        send(&mut output, &Response { seq, result })?;
    }
}

#[derive(Debug)]
struct SharedGateway {
    upstream: UpstreamCaBundle,
    name: String,
    input: mpsc::Sender<Request>,
    pending: Pending,
    seq: AtomicU64,
    child: Child,
}
static GATEWAY: Mutex<(usize, Option<Arc<SharedGateway>>)> = Mutex::new((0, None));

pub struct GatewayLease;
impl Default for GatewayLease {
    fn default() -> Self {
        GATEWAY.lock().unwrap().0 += 1;
        Self
    }
}
impl Drop for GatewayLease {
    fn drop(&mut self) {
        let mut state = GATEWAY.lock().unwrap();
        state.0 -= 1;
        if state.0 == 0 {
            state.1.take();
        }
    }
}

fn cleanup_stale() {
    use std::os::windows::fs::MetadataExt;
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some((pid, stamp)) = name
            .strip_prefix("Hypershell.Gateway.")
            .and_then(|s| s.split_once('.'))
        else {
            continue;
        };
        let Ok(pid) = pid.parse::<u32>() else {
            continue;
        };
        if pid == 0
            || stamp.parse::<u128>().is_err()
            || !entry.metadata().is_ok_and(|m| {
                m.is_dir()
                    && m.file_attributes()
                        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                        == 0
            })
        {
            continue;
        }
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if !h.is_null() {
                let dead = WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
                CloseHandle(h);
                if !dead {
                    continue;
                }
            } else if GetLastError() != ERROR_INVALID_PARAMETER {
                continue;
            }
        }
        drop(Profile {
            dir: entry.path(),
            wide: name.encode_utf16().chain([0]).collect(),
        });
    }
}

impl SharedGateway {
    fn get() -> io::Result<Arc<Self>> {
        let upstream = UpstreamCaBundle::from_controller()?;
        let mut state = GATEWAY.lock().unwrap();
        if let Some(g) = &state.1 {
            if g.upstream == upstream
                && g.pending.lock().unwrap().is_some()
                && unsafe { WaitForSingleObject(g.child.process.as_raw_handle(), 0) }
                    == WAIT_TIMEOUT
            {
                return Ok(g.clone());
            }
        }
        cleanup_stale();
        let name = format!(
            "Hypershell.Gateway.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let (child, mut input, output) = launch(&name, &upstream)?;
        let pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let reader = pending.clone();
        std::thread::Builder::new()
            .name("gateway-control".into())
            .spawn(move || route(output, reader))?;
        let (requests, queue) = mpsc::channel::<Request>();
        let writer = pending.clone();
        std::thread::Builder::new()
            .name("gateway-writer".into())
            .spawn(move || {
                for request in queue {
                    if send(&mut input, &request).is_err() {
                        writer.lock().unwrap().take();
                        break;
                    }
                }
            })?;
        let gateway = Arc::new(Self {
            name,
            upstream,
            input: requests,
            pending,
            seq: AtomicU64::new(1),
            child,
        });
        state.1 = Some(gateway.clone());
        Ok(gateway)
    }
    fn call(&self, op: Op) -> io::Result<(Value, Option<Vec<u8>>)> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        let dead = || io::Error::new(io::ErrorKind::BrokenPipe, "gateway disconnected");
        self.pending
            .lock()
            .unwrap()
            .as_mut()
            .ok_or_else(dead)?
            .insert(seq, tx);
        // Include blocked pipe writes and queue time in the RPC deadline.
        let result = if self.input.send(Request { seq, op }).is_err() {
            Err(mpsc::RecvTimeoutError::Disconnected)
        } else {
            rx.recv_timeout(std::time::Duration::from_secs(30))
        };
        match result {
            Ok(response) => response.map_err(io::Error::other),
            Err(error) => {
                self.pending.lock().unwrap().take();
                unsafe {
                    TerminateProcess(self.child.process.as_raw_handle(), 1);
                }
                Err(match error {
                    mpsc::RecvTimeoutError::Timeout => {
                        io::Error::new(io::ErrorKind::TimedOut, "gateway RPC timed out")
                    }
                    mpsc::RecvTimeoutError::Disconnected => dead(),
                })
            }
        }
    }
}
#[derive(Debug)]
struct Profile {
    wide: Vec<u16>,
    dir: PathBuf,
}
impl Drop for Profile {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.dir.join("control.json"));
        let _ = fs::remove_file(self.dir.join("gateway.exe"));
        let _ = fs::remove_dir(&self.dir);
        unsafe {
            DeleteAppContainerProfile(self.wide.as_ptr());
        }
    }
}
#[derive(Debug)]
struct Child {
    process: OwnedHandle,
    _job: crate::job::Job,
    _profile: Profile,
}
impl Drop for Child {
    fn drop(&mut self) {
        unsafe {
            let h = self.process.as_raw_handle();
            if WaitForSingleObject(h, 100) == WAIT_TIMEOUT {
                TerminateProcess(h, 1);
                WaitForSingleObject(h, 5000);
            }
        }
    }
}
#[derive(Debug)]
pub struct GatewayJob {
    gateway: Arc<SharedGateway>,
    id: Option<String>,
    launch_attempted: bool,
    pub name: String,
    pub url: String,
    pub report: Value,
    env: Vec<(OsString, OsString)>,
    ca: Option<(PathBuf, Vec<u8>)>,
}
pub(crate) fn scratch_ca_path(scratch: &Path) -> PathBuf {
    scratch.join("hypershell-gateway/proxy-ca.pem")
}

impl GatewayJob {
    pub fn start(
        policy: &Network,
        scratch: &Path,
        id: String,
        audit: bool,
    ) -> Result<Self, NetworkError> {
        let gateway = SharedGateway::get()?;
        let name = gateway.name.clone();
        let (mut report, pem) = gateway.call(Op::Prepare {
            id: id.clone(),
            policy: Box::new(policy.clone()),
            audit,
        })?;
        report["gateway_instance"] = Value::String(name.clone());
        let endpoint =
            serde_json::from_value::<std::net::SocketAddr>(report["sandbox_endpoint"].clone())
                .map_err(io::Error::other)
                .and_then(|addr| {
                    let url = format!("http://{addr}");
                    crate::network_plan::validate_proxy_url(&url).map_err(io::Error::other)?;
                    Ok((addr, url))
                });
        let (addr, url) = match endpoint {
            Ok(pair) => pair,
            Err(e) => {
                let _ = gateway.call(Op::Finish { id, drained: true });
                return Err(e.into());
            }
        };
        let ca = pem.map(|bytes| (scratch_ca_path(scratch), bytes));
        let env = proxy_environment(ca.as_ref().map(|c| c.0.as_path()), addr);
        Ok(Self {
            gateway,
            id: Some(id),
            launch_attempted: false,
            name,
            url,
            report,
            env,
            ca,
        })
    }
    pub fn env(&self) -> impl Iterator<Item = (&OsString, &OsString)> {
        self.env.iter().map(|(k, v)| (k, v))
    }
    pub fn ca_path(&self) -> Option<&Path> {
        self.ca.as_ref().map(|c| c.0.as_path())
    }
    pub fn materialize_ca(&self) -> Result<(), NetworkError> {
        if let Some((path, pem)) = &self.ca {
            materialize_ca_file(path, pem)?
        }
        Ok(())
    }
    pub fn mark_launch_attempt(&mut self) {
        self.launch_attempted = true;
    }
    pub fn finish(&mut self, drained: bool) -> io::Result<Value> {
        let id = self
            .id
            .take()
            .ok_or_else(|| io::Error::other("job already finished"))?;
        let (audit, _) = self.gateway.call(Op::Finish { id, drained })?;
        if audit["draining"] == true {
            // Existing jobs retain their Arc until their own Finish completes.
            let mut state = GATEWAY.lock().unwrap();
            if state
                .1
                .as_ref()
                .is_some_and(|g| Arc::ptr_eq(g, &self.gateway))
            {
                state.1.take();
            }
        }
        Ok(audit)
    }
}
impl Drop for GatewayJob {
    fn drop(&mut self) {
        if self.id.is_some() {
            let _ = self.finish(!self.launch_attempted);
        }
    }
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
struct Sid(PSID);
impl Drop for Sid {
    fn drop(&mut self) {
        unsafe {
            FreeSid(self.0);
        }
    }
}
struct Attributes(LPPROC_THREAD_ATTRIBUTE_LIST);
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.0);
        }
    }
}
fn launch(name: &str, upstream: &UpstreamCaBundle) -> io::Result<(Child, PipeWriter, PipeReader)> {
    let job = crate::job::Job::new()?;
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let dir = std::env::temp_dir().join(name);
    fs::create_dir(&dir)?;
    let mut sid = null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            wide.as_ptr(),
            wide.as_ptr(),
            wide.as_ptr(),
            null(),
            0,
            &mut sid,
        )
    };
    if hr < 0 {
        let _ = fs::remove_dir(dir);
        return Err(io::Error::other(format!(
            "CreateAppContainerProfile HRESULT {hr:#010x}"
        )));
    }
    let profile = Profile { wide, dir };
    let sid = Sid(sid);
    let exe = profile.dir.join("gateway.exe");
    fs::copy(std::env::current_exe()?, &exe)?;
    let mut text = null_mut();
    let identity = unsafe {
        check(ConvertSidToStringSidW(sid.0, &mut text))?;
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        value
    };
    let system = PathBuf::from(
        std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("missing SystemRoot"))?,
    )
    .join("System32");
    let bootstrap = profile.dir.join("control.json");
    let bootstrap_file = fs::File::create_new(&bootstrap)?;
    for (file, access) in [(&exe, "RX"), (&bootstrap, "R")] {
        let child = {
            let _start = crate::launcher::START_LOCK.lock().unwrap();
            Command::new(system.join("icacls.exe"))
                .arg(file)
                .arg("/grant")
                .arg(format!("*{identity}:{access}"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?
        };
        let result = child.wait_with_output()?;
        if !result.status.success() {
            return Err(io::Error::other("gateway file ACL failed"));
        }
    }
    let (reader, input) = io::pipe()?;
    let (output, writer) = io::pipe()?;
    let handles = [reader.as_raw_handle(), writer.as_raw_handle()];
    let mut storage = [[0u32; 17]; 2];
    let mut caps = [SID_AND_ATTRIBUTES::default(); 2];
    let mut bytes = 0;
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes);
    }
    let mut buffer = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    let ptr = buffer.as_mut_ptr().cast();
    let mut cmd: Vec<u16> = "\"gateway.exe\" --__hypershell-mxc proxy\0"
        .encode_utf16()
        .collect();
    let path: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    // Avoid passing credentials and controller proxy settings to the gateway.
    let mut environment = Vec::<u16>::new();
    for key in [
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramData",
        "SystemDrive",
        "SystemRoot",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "windir",
    ] {
        if let Some(value) = std::env::var_os(key) {
            environment.extend(
                key.encode_utf16()
                    .chain([61])
                    .chain(value.encode_wide())
                    .chain([0]),
            );
        }
    }
    environment.push(0);
    let cwd: Vec<u16> = system.as_os_str().encode_wide().chain([0]).collect();
    // Attribute values and SID buffers must remain live until CreateProcessW returns.
    unsafe {
        for (i, kind) in [
            WinCapabilityPrivateNetworkClientServerSid,
            WinCapabilityInternetClientSid,
        ]
        .into_iter()
        .enumerate()
        {
            let mut size = 68;
            check(CreateWellKnownSid(
                kind,
                null_mut(),
                storage[i].as_mut_ptr().cast(),
                &mut size,
            ))?;
            caps[i] = SID_AND_ATTRIBUTES {
                Sid: storage[i].as_mut_ptr().cast(),
                Attributes: 4,
            };
        }
        let security = SECURITY_CAPABILITIES {
            AppContainerSid: sid.0,
            Capabilities: caps.as_mut_ptr(),
            CapabilityCount: 2,
            Reserved: 0,
        };
        check(InitializeProcThreadAttributeList(ptr, 1, 0, &mut bytes))?;
        let _attrs = Attributes(ptr);
        check(UpdateProcThreadAttribute(
            ptr,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            (&raw const security).cast(),
            size_of_val(&security),
            null_mut(),
            null(),
        ))?;
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of_val(&si) as u32;
        si.lpAttributeList = ptr;
        let mut pi = PROCESS_INFORMATION::default();
        check(CreateProcessW(
            path.as_ptr(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED
                | EXTENDED_STARTUPINFO_PRESENT
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            cwd.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        ))?;
        let thread = OwnedHandle::from_raw_handle(pi.hThread);
        let child = Child {
            process: OwnedHandle::from_raw_handle(pi.hProcess),
            _job: job,
            _profile: profile,
        };
        child._job.assign(&child.process)?;
        let mut remote = [0usize; 2];
        for (slot, handle) in remote.iter_mut().zip(handles) {
            let mut duplicate = null_mut();
            check(DuplicateHandle(
                GetCurrentProcess(),
                handle,
                pi.hProcess,
                &mut duplicate,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            ))?;
            *slot = duplicate as usize;
        }
        serde_json::to_writer(bootstrap_file, &(remote, upstream))?;
        if ResumeThread(thread.as_raw_handle()) == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        Ok((child, input, output))
    }
}

#[test]
fn request_errors_and_quarantine_preserve_active_jobs() {
    let policy = hypershell_core::policy::v1::PolicyDocumentV1::parse(include_str!(
        "../../../profiles/windows/network-proxy.toml"
    ))
    .unwrap()
    .network
    .unwrap();
    let prepare = |id: &str| Op::Prepare {
        id: id.into(),
        policy: Box::new(policy.clone()),
        audit: false,
    };
    let finish = |id: &str, drained| Op::Finish {
        id: id.into(),
        drained,
    };
    let mut input = Vec::new();
    for (seq, op) in [
        prepare("a"),
        prepare("b"),
        prepare("a"),
        finish("unknown", true),
        finish("a", false),
        prepare("c"),
        finish("b", true),
    ]
    .into_iter()
    .enumerate()
    {
        send(
            &mut input,
            &Request {
                seq: seq as u64,
                op,
            },
        )
        .unwrap();
    }
    let mut output = Vec::new();
    serve_requests(input.as_slice(), &mut output, 1).unwrap();
    let mut frames = output.as_slice();
    for seq in 0..7 {
        let response: Response = recv(&mut frames).unwrap();
        assert_eq!(response.seq, seq);
        assert_eq!(response.result.is_ok(), matches!(seq, 0 | 1 | 4 | 6));
        if seq == 4 {
            assert_eq!(response.result.unwrap().0["draining"], true);
        }
    }
}
