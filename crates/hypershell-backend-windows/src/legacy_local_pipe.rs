//! Bounded request transport for the local Legacy controller. The transport
//! authenticates the message writer; only the controller can authorize a run.
use crate::{legacy_identity, legacy_run_request};
use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        LocalFree, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
        ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_FILE_OBJECT,
        },
        IsWellKnownSid, RevertToSelf, WinLocalSystemSid, OWNER_SECURITY_INFORMATION,
        SECURITY_ATTRIBUTES, TOKEN_QUERY,
    },
    Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
            ImpersonateNamedPipeClient, PeekNamedPipe, PIPE_NOWAIT, PIPE_READMODE_MESSAGE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
        },
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

const PIPE: &str = r"\\.\pipe\HyperShell.Legacy.Auth.v1";
const STATUS: &[u8; 8] = b"HSLSTA1\0";
#[cfg(feature = "legacy-dev-trial")]
const SCOPED_PROBE: &[u8; 8] = b"HSLPRB2\0";
#[cfg(feature = "legacy-dev-trial")]
const SCOPED_READY: &[u8; 8] = b"HSLRDY2\0";
#[cfg(feature = "legacy-dev-trial")]
const READY_PROBE: &[u8; 8] = b"HSLPRB3\0";
#[cfg(feature = "legacy-dev-trial")]
const READY_CAPABLE: &[u8; 8] = b"HSLRDY3\0";
#[cfg(feature = "legacy-dev-trial")]
const READY_NOTICE: &[u8; 8] = b"HSLRDY1\0";
const RUN_UNAVAILABLE: &[u8; 8] = b"HSLNRU1\0";
#[cfg(not(feature = "legacy-dev-trial"))]
const CALLER_ACCESS: u32 = 0x120083;
#[cfg(feature = "legacy-dev-trial")]
const CALLER_ACCESS: u32 = 0x120183; // add only FILE_WRITE_ATTRIBUTES for pipe mode
#[cfg(feature = "legacy-dev-trial")]
const CHUNK: usize = 3072;
#[cfg(feature = "legacy-dev-trial")]
const PIPE_QUOTA: u32 = 64 * 1024;
#[cfg(not(feature = "legacy-dev-trial"))]
const PIPE_QUOTA: u32 = 4096;
#[cfg(feature = "legacy-dev-trial")]
pub(crate) const SERVICE_INSTANCES: u32 = 8;
#[cfg(not(feature = "legacy-dev-trial"))]
const SERVICE_INSTANCES: u32 = 1;
pub(crate) const HELLO: &[u8; 8] = b"HSLHEL1\0";

pub(crate) struct LocalPipe(OwnedHandle);
pub(crate) struct AuthenticatedPeer(OwnedHandle);

pub(crate) enum Request {
    Status,
    #[cfg(feature = "legacy-dev-trial")]
    ScopedProbe,
    Run {
        intent: legacy_run_request::RunIntent,
        ready_stdout_line: bool,
    },
    #[cfg(feature = "legacy-dev-trial")]
    ReadyProbe,
}

fn decode_request(message: &[u8]) -> io::Result<Request> {
    #[cfg(feature = "legacy-dev-trial")]
    if message == SCOPED_PROBE {
        return Ok(Request::ScopedProbe);
    }
    #[cfg(feature = "legacy-dev-trial")]
    if message == READY_PROBE {
        return Ok(Request::ReadyProbe);
    }
    if message == HELLO {
        Ok(Request::Status)
    } else {
        legacy_run_request::decode_run(message).map(|(intent, ready_stdout_line)| Request::Run {
            intent,
            ready_stdout_line,
        })
    }
}

impl AuthenticatedPeer {
    pub(crate) fn token(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl LocalPipe {
    pub(crate) fn listen(caller: &str) -> io::Result<Self> {
        Self::open(PIPE, caller, "O:SY", true, SERVICE_INSTANCES)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn listen_worker(caller: &str) -> io::Result<Self> {
        Self::open(PIPE, caller, "O:SY", false, SERVICE_INSTANCES)
    }

    fn open(
        name: &str,
        caller: &str,
        owner: &str,
        first: bool,
        instances: u32,
    ) -> io::Result<Self> {
        legacy_identity::pinned_sid(caller)?;
        // Specific READ/WRITE_DATA, READ_ATTRIBUTES, READ_CONTROL, and SYNCHRONIZE.
        // Generic write would grant FILE_CREATE_PIPE_INSTANCE; no owner or ACL
        // modification right is granted to the caller.
        let acl: Vec<u16> =
            format!("{owner}D:P(A;;GA;;;SY)(A;;0x{CALLER_ACCESS:x};;;{caller})S:(ML;;NW;;;ME)")
                .encode_utf16()
                .chain([0])
                .collect();
        let mut sd = null_mut();
        // SAFETY: canonical SID from the trusted install record, NUL-terminated SDDL.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                acl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        // SAFETY: descriptor and fixed name are live until the API copies them.
        let (pipe, error) = unsafe {
            let pipe = CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX
                    | if first {
                        FILE_FLAG_FIRST_PIPE_INSTANCE
                    } else {
                        0
                    },
                PIPE_TYPE_MESSAGE
                    | PIPE_READMODE_MESSAGE
                    | PIPE_REJECT_REMOTE_CLIENTS
                    | PIPE_NOWAIT,
                instances,
                PIPE_QUOTA,
                PIPE_QUOTA,
                0,
                &attributes,
            );
            let error = (pipe == INVALID_HANDLE_VALUE).then(io::Error::last_os_error);
            LocalFree(sd);
            (pipe, error)
        };
        if let Some(error) = error {
            return Err(error);
        }
        // SAFETY: successful call returned an owned non-inheritable handle.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(pipe) }))
    }

    /// One bounded message per connection. Authenticate that exact message's
    /// writer and return a query-only handle after dropping impersonation.
    pub(crate) fn receive_request(
        &mut self,
        budget: Duration,
    ) -> io::Result<(AuthenticatedPeer, Request)> {
        let mut packet = vec![0; legacy_run_request::MAX_MESSAGE + 1];
        let n = self.read_message(budget, &mut packet)?;
        let request = decode_request(&packet[..n])?;
        Ok((self.last_writer()?, request))
    }

    #[cfg(test)]
    pub(crate) fn receive(&mut self, budget: Duration) -> io::Result<AuthenticatedPeer> {
        let (peer, request) = self.receive_request(budget)?;
        match request {
            Request::Status => Ok(peer),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected Legacy status request",
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn receive_run(
        &mut self,
        budget: Duration,
    ) -> io::Result<(AuthenticatedPeer, legacy_run_request::RunIntent)> {
        let (peer, request) = self.receive_request(budget)?;
        match request {
            Request::Run { intent, .. } => Ok((peer, intent)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected Legacy run request",
            )),
        }
    }

    fn read_message(&mut self, budget: Duration, message: &mut [u8]) -> io::Result<usize> {
        let start = Instant::now();
        let raw = self.0.as_raw_handle();
        loop {
            // SAFETY: pipe is in nonblocking message mode; no overlapped storage.
            if unsafe { ConnectNamedPipe(raw, null_mut()) } == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(ERROR_PIPE_LISTENING as i32) {
                    pause(start, budget)?;
                    continue;
                }
                if error.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
                    return Err(error);
                }
            }
            let mut read = 0;
            let ok = unsafe {
                ReadFile(
                    raw,
                    message.as_mut_ptr(),
                    message.len() as u32,
                    &mut read,
                    null_mut(),
                )
            };
            if ok == 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_NO_DATA) | Some(ERROR_PIPE_LISTENING)
                ) {
                    pause(start, budget)?;
                    continue;
                }
                return Err(error);
            }
            return Ok(read as usize);
        }
    }

    pub(crate) fn reset(&mut self) -> io::Result<()> {
        let raw = self.0.as_raw_handle();
        // SAFETY: only the owning server instance, never the client handle.
        unsafe {
            DisconnectNamedPipe(raw);
        }
        // A disconnected nonblocking instance must be armed again before
        // another CreateFile can reach it.
        if unsafe { ConnectNamedPipe(raw, null_mut()) } == 0 {
            let e = io::Error::last_os_error();
            if !matches!(
                e.raw_os_error().map(|code| code as u32),
                Some(ERROR_PIPE_LISTENING) | Some(ERROR_PIPE_CONNECTED)
            ) {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Hold the reply on the instance until the client reads and closes it.
    /// Do not block in FlushFileBuffers on a stalled or malicious local client.
    pub(crate) fn reply_status(&self, budget: Duration) -> io::Result<()> {
        self.reply(STATUS, budget)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn reply_scoped_ready(&self, budget: Duration) -> io::Result<()> {
        self.reply(SCOPED_READY, budget)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn reply_ready_capable(&self, budget: Duration) -> io::Result<()> {
        self.reply(READY_CAPABLE, budget)
    }

    pub(crate) fn reply_run_unavailable(&self, budget: Duration) -> io::Result<()> {
        self.reply(RUN_UNAVAILABLE, budget)
    }

    fn reply(&self, message: &[u8], budget: Duration) -> io::Result<()> {
        let raw = self.0.as_raw_handle();
        write_message(raw, message)?;
        let start = Instant::now();
        loop {
            if unsafe { PeekNamedPipe(raw, null_mut(), 0, null_mut(), null_mut(), null_mut()) } == 0
            {
                let error = io::Error::last_os_error();
                return if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                    Ok(())
                } else {
                    Err(error)
                };
            }
            pause(start, budget)?;
        }
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn trial_started(&self, pid: u32) -> io::Result<()> {
        let mut notice = *b"HSLPID1\0\0\0\0\0";
        notice[8..12].copy_from_slice(&pid.to_le_bytes());
        self.write_trial_frame(&notice, Instant::now(), Duration::from_secs(1))
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn trial_ready(&self, line: &[u8]) -> io::Result<()> {
        if line.is_empty() || line.len() > legacy_run_request::MAX_READY_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Legacy ready line exceeds its limit",
            ));
        }
        let mut notice = Vec::with_capacity(READY_NOTICE.len() + line.len());
        notice.extend_from_slice(READY_NOTICE);
        notice.extend_from_slice(line);
        self.write_trial_frame(&notice, Instant::now(), Duration::from_secs(2))
    }

    #[cfg(feature = "legacy-dev-trial")]
    fn write_trial_frame(
        &self,
        message: &[u8],
        started: Instant,
        budget: Duration,
    ) -> io::Result<()> {
        let raw = self.0.as_raw_handle();
        write_wait(raw, &(message.len() as u32).to_le_bytes(), started, budget)?;
        for chunk in message.chunks(CHUNK) {
            write_wait(raw, chunk, started, budget)?;
        }
        Ok(())
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn reply_trial(&self, message: &[u8], budget: Duration) -> io::Result<()> {
        let started = Instant::now();
        self.write_trial_frame(message, started, budget)?;
        loop {
            if !self.connected() {
                return Ok(());
            }
            pause(started, budget)?;
        }
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn connected(&self) -> bool {
        unsafe {
            PeekNamedPipe(
                self.0.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
            ) != 0
        }
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn receive_trial_input(
        &mut self,
        length: usize,
        verify: impl Fn(&AuthenticatedPeer) -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        if length > legacy_run_request::MAX_INPUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Legacy trial input is too long",
            ));
        }
        let start = Instant::now();
        let budget = Duration::from_secs(6);
        let mut input = Vec::with_capacity(length);
        let mut chunk = [0; CHUNK + 1];
        while input.len() < length {
            let remaining = budget.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "incomplete Legacy stdin",
                ));
            }
            let count = self.read_message(remaining, &mut chunk)?;
            if count != (length - input.len()).min(CHUNK) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed Legacy stdin chunk",
                ));
            }
            verify(&self.last_writer()?)?;
            input.extend_from_slice(&chunk[..count]);
        }
        Ok(input)
    }

    #[cfg(feature = "legacy-dev-trial")]
    pub(crate) fn idle_client_alive(&self) -> bool {
        let mut available = 0;
        let raw = self.0.as_raw_handle();
        // Any further write after the request is cancellation, never commands.
        if unsafe { PeekNamedPipe(raw, null_mut(), 0, null_mut(), &mut available, null_mut()) } == 0
        {
            return false;
        }
        if available == 0 {
            return true;
        }

        // Consume the bounded cancellation message. If it remains queued,
        // PeekNamedPipe can keep reporting success after the writer closes,
        // preventing the single-instance service from accepting the next job.
        // Malformed or surplus data still only cancels this request; no
        // cancellation bytes are interpreted as a new request.
        if available == 8 {
            let mut discarded = [0u8; 8];
            let mut read = 0;
            unsafe {
                ReadFile(
                    raw,
                    discarded.as_mut_ptr(),
                    discarded.len() as u32,
                    &mut read,
                    null_mut(),
                );
            }
        }
        false
    }

    fn last_writer(&self) -> io::Result<AuthenticatedPeer> {
        // SAFETY: server handle, after receiving exactly one whole message.
        if unsafe { ImpersonateNamedPipeClient(self.0.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw: HANDLE = null_mut();
        let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) };
        let error = (ok == 0).then(io::Error::last_os_error);
        // Never proceed to any action if Windows cannot drop impersonation.
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
        if let Some(error) = error {
            return Err(error);
        }
        if raw.is_null() {
            return Err(io::Error::other("local pipe returned no peer token"));
        }
        Ok(AuthenticatedPeer(unsafe {
            OwnedHandle::from_raw_handle(raw)
        }))
    }

    #[cfg(test)]
    pub(crate) fn listen_for_test(caller: &str) -> io::Result<Self> {
        Self::open(&test_name(), caller, "O:SY", true, 1)
    }
}

/// Verify the security descriptor attached to this exact local kernel file
/// object. A standard account cannot assign LocalSystem as owner. This also
/// disambiguates pipe name squatting from re-use of a stale SCM process ID.
fn verify_system_owner(raw: HANDLE) -> io::Result<()> {
    let mut descriptor = null_mut();
    let mut owner = null_mut();
    // SAFETY: output pointers are live; owner is borrowed from the returned
    // security descriptor and used only until the descriptor is freed.
    let result = unsafe {
        let status = GetSecurityInfo(
            raw,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        let trusted = status == ERROR_SUCCESS
            && !owner.is_null()
            && IsWellKnownSid(owner, WinLocalSystemSid) != 0;
        if !descriptor.is_null() {
            LocalFree(descriptor);
        }
        (status, trusted)
    };
    if result.0 != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result.0 as i32));
    }
    if result.1 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy pipe is not owned by LocalSystem",
        ))
    }
}

#[cfg(test)]
pub(crate) fn listen_as_fixture_owner(caller: &str) -> io::Result<LocalPipe> {
    LocalPipe::open(&test_name(), caller, "", true, 1)
}

/// Verify the kernel's server PID against SCM before sending even the fixed
/// non-sensitive greeting, then confirm again after the bounded response.
pub(crate) fn query_status(expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<()> {
    query_status_at(PIPE, expected_pid)
}

#[cfg(test)]
pub(crate) fn query_fixture_status(expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<()> {
    query_status_at(&test_name(), expected_pid)
}

fn query_status_at(name: &str, expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<()> {
    let result = exchange_at(
        name,
        expected_pid,
        HELLO,
        STATUS.len(),
        Duration::from_secs(1),
    )?;
    if result != STATUS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected Legacy status reply",
        ));
    }
    Ok(())
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn query_scoped_ready(expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<()> {
    let result = exchange_at(
        PIPE,
        expected_pid,
        SCOPED_PROBE,
        SCOPED_READY.len(),
        Duration::from_secs(2),
    )?;
    if result == SCOPED_READY {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "scoped Legacy registration is not ready",
        ))
    }
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn query_ready_capable(expected_pid: impl Fn() -> io::Result<u32>) -> io::Result<()> {
    let result = exchange_at(
        PIPE,
        expected_pid,
        READY_PROBE,
        READY_CAPABLE.len(),
        Duration::from_secs(2),
    )?;
    if result == READY_CAPABLE {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Legacy service does not support one-shot ready notification",
        ))
    }
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) const REPLY_GRACE: Duration = Duration::from_secs(23);

#[cfg(feature = "legacy-dev-trial")]
fn after_start(elapsed: Duration, wall: Option<Duration>) -> Duration {
    wall.map_or(Duration::MAX, |limit| elapsed + limit + REPLY_GRACE)
}

#[cfg(feature = "legacy-dev-trial")]
fn bounded_reply(budget: Duration, elapsed: Duration) -> Duration {
    budget.min(elapsed + REPLY_GRACE)
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn call_trial(
    expected_pid: impl Fn() -> io::Result<u32>,
    request: &[u8],
    input: &[u8],
    max_reply: usize,
    admission_budget: Duration,
    wall: Option<Duration>,
    cancelled: impl Fn() -> bool,
    mut started: impl FnMut(u32),
    ready: bool,
    mut on_ready: impl FnMut(&[u8]),
) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::System::Pipes::SetNamedPipeHandleState;
    if request.len() > 4096 || input.len() > legacy_run_request::MAX_INPUT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Legacy trial request or stdin exceeds its limit",
        ));
    }
    let pid = expected_pid()?;
    let pipe = connect_wait(PIPE, Duration::from_secs(2))?;
    let raw = pipe.as_raw_handle();
    verify_peer(raw, pid, &expected_pid)?;
    // FILE_WRITE_ATTRIBUTES affects only this handle's wait mode; does not
    // grant creation of another pipe instance or access to the server handle.
    if unsafe { SetNamedPipeHandleState(raw, &PIPE_NOWAIT, null_mut(), null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let begin = Instant::now();
    let send_budget = Duration::from_secs(6);
    write_wait(raw, request, begin, send_budget)?;
    for chunk in input.chunks(CHUNK) {
        if cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Legacy request cancelled before admission",
            ));
        }
        write_wait(raw, chunk, begin, send_budget)?;
    }
    let receive_start = Instant::now();
    let mut cancel_budget = None;
    let mut read = |data: &mut [u8], budget: Duration| -> io::Result<()> {
        let mut offset = 0;
        while offset < data.len() {
            if cancel_budget.is_none() && cancelled() {
                let until = bounded_reply(budget, receive_start.elapsed());
                write_wait(raw, b"HSLCAN1\0", receive_start, until)?;
                cancel_budget = Some(until);
            }
            let receive_budget = cancel_budget.unwrap_or(budget).min(budget);
            if receive_start.elapsed() >= receive_budget {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Legacy result timed out",
                ));
            }
            let mut count = 0;
            if unsafe {
                ReadFile(
                    raw,
                    data[offset..].as_mut_ptr(),
                    (data.len() - offset) as u32,
                    &mut count,
                    null_mut(),
                )
            } == 0
            {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(ERROR_NO_DATA as i32) {
                    return Err(e);
                }
                pause(receive_start, receive_budget)?;
            } else if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "empty Legacy result read",
                ));
            } else {
                offset += count as usize;
            }
        }
        Ok(())
    };
    let mut reported = false;
    let mut ready_seen = false;
    let mut budget = admission_budget;
    loop {
        let mut size = [0; 4];
        read(&mut size, budget)?;
        let bytes = u32::from_le_bytes(size) as usize;
        let frame_limit = if ready {
            max_reply.max(READY_NOTICE.len() + legacy_run_request::MAX_READY_LINE)
        } else {
            max_reply
        };
        if bytes == 0 || bytes > frame_limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Legacy result frame length",
            ));
        }
        let mut content = vec![0; bytes];
        read(&mut content, bounded_reply(budget, receive_start.elapsed()))?;
        verify_peer(raw, pid, &expected_pid)?;
        if content.len() == 12 && content.starts_with(b"HSLPID1\0") {
            let child = u32::from_le_bytes(content[8..12].try_into().unwrap());
            if reported || child == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Legacy Job start notice",
                ));
            }
            reported = true;
            // Only a verified start notice can lift the admission deadline.
            budget = after_start(receive_start.elapsed(), wall);
            started(child);
        } else if ready && content.starts_with(READY_NOTICE) {
            let line = &content[READY_NOTICE.len()..];
            if !reported
                || ready_seen
                || line.is_empty()
                || line.len() > legacy_run_request::MAX_READY_LINE
                || line.contains(&b'\n')
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Legacy ready notice",
                ));
            }
            ready_seen = true;
            on_ready(line);
        } else if bytes > max_reply {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Legacy final result exceeds its limit",
            ));
        } else {
            // Admission, launch and cleanup errors can precede the notice.
            // Let the result decoder preserve their status and diagnostics.
            return Ok(content);
        }
    }
}

fn exchange_at(
    name: &str,
    expected_pid: impl Fn() -> io::Result<u32>,
    request: &[u8],
    max_reply: usize,
    budget: Duration,
) -> io::Result<Vec<u8>> {
    let pid = expected_pid()?;
    let pipe = connect_wait(name, budget)?;
    let raw = pipe.as_raw_handle();
    verify_peer(raw, pid, &expected_pid)?;
    // Status is a single fixed request/reply, with no mode change.
    write_message(raw, request)?;
    let start = Instant::now();
    loop {
        let mut available = 0;
        if unsafe { PeekNamedPipe(raw, null_mut(), 0, null_mut(), &mut available, null_mut()) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if available != 0 {
            if available as usize > max_reply {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected Legacy reply size",
                ));
            }
            let mut bytes = vec![0; available as usize];
            let mut read = 0;
            if unsafe {
                ReadFile(
                    raw,
                    bytes.as_mut_ptr(),
                    bytes.len() as u32,
                    &mut read,
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if read != available {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected Legacy reply",
                ));
            }
            verify_peer(raw, pid, &expected_pid)?;
            return Ok(bytes);
        }
        pause(start, budget)?;
    }
}

fn connect_wait(name: &str, budget: Duration) -> io::Result<OwnedHandle> {
    let start = Instant::now();
    loop {
        match connect(name) {
            Err(err)
                if err.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_PIPE_BUSY as i32) =>
            {
                pause(start, budget)?
            }
            result => return result,
        }
    }
}

fn connect(name: &str) -> io::Result<OwnedHandle> {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            CALLER_ACCESS,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn verify_peer(
    raw: HANDLE,
    pid: u32,
    expected_pid: impl Fn() -> io::Result<u32>,
) -> io::Result<()> {
    verify_system_owner(raw)?;
    let mut actual = 0;
    if unsafe { GetNamedPipeServerProcessId(raw, &mut actual) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 || actual != pid || expected_pid()? != pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy pipe does not belong to the running SCM service",
        ));
    }
    Ok(())
}

#[cfg(feature = "legacy-dev-trial")]
fn write_wait(raw: HANDLE, message: &[u8], start: Instant, budget: Duration) -> io::Result<()> {
    loop {
        if start.elapsed() >= budget {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Legacy pipe write timed out",
            ));
        }
        match write_message(raw, message) {
            Err(e) if e.kind() == io::ErrorKind::WriteZero => pause(start, budget)?,
            result => return result,
        }
    }
}

fn write_message(raw: HANDLE, message: &[u8]) -> io::Result<()> {
    let mut written = 0;
    if unsafe {
        WriteFile(
            raw,
            message.as_ptr(),
            message.len() as u32,
            &mut written,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if written as usize == message.len() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "incomplete Legacy message",
        ))
    }
}

fn pause(start: Instant, budget: Duration) -> io::Result<()> {
    let remaining = budget.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Legacy peer greeting timed out",
        ));
    }
    thread::sleep(remaining.min(Duration::from_millis(15)));
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_name() -> String {
    format!("{PIPE}-fixture-{}", std::process::id())
}

#[cfg(test)]
mod request_tests {
    use super::*;

    #[cfg(feature = "legacy-dev-trial")]
    #[test]
    fn verified_start_replaces_admission_budget_but_cancellation_stays_bounded() {
        let secs = Duration::from_secs;
        assert_eq!(after_start(secs(570), Some(secs(120))), secs(713));
        let unlimited = after_start(secs(570), None);
        assert_eq!(unlimited, Duration::MAX);
        assert_eq!(bounded_reply(unlimited, secs(900)), secs(923));
        assert_eq!(bounded_reply(secs(595), secs(590)), secs(595));
    }

    #[test]
    fn only_exact_greeting_is_status() {
        assert!(matches!(decode_request(HELLO).unwrap(), Request::Status));
        assert!(decode_request(&HELLO[..7]).is_err());
        assert!(decode_request(b"HSLHEL1\0\0").is_err());
        assert!(decode_request(STATUS).is_err());
        assert!(decode_request(RUN_UNAVAILABLE).is_err());
    }

    #[test]
    fn run_framing_is_distinct_from_status() {
        let intent = legacy_run_request::RunIntent {
            registration: "registered-command".into(),
            generation: 1,
            trial: legacy_run_request::test_binding(),
            args: vec!["有空格 的参数".into(), "".into()],
        };
        let wire = legacy_run_request::encode(&intent).unwrap();
        assert!(matches!(
            decode_request(&wire).unwrap(),
            Request::Run { intent: value, ready_stdout_line: false } if value == intent
        ));
        let ready = legacy_run_request::encode_ready(&intent).unwrap();
        assert!(matches!(
            decode_request(&ready).unwrap(),
            Request::Run { intent: value, ready_stdout_line: true } if value == intent
        ));
        assert!(decode_request(&wire[..wire.len() - 1]).is_err());
    }
}
