//! Windows SCM-owned endpoint for authenticated Legacy requests.
use crate::{legacy_installation::InstalledController, legacy_local_pipe};
use std::{
    ffi::c_void,
    io,
    mem::size_of,
    ptr::null,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE, NO_ERROR},
    System::Services::*,
};

const NAME: &str = "HyperShellLegacy";
static STOP: AtomicBool = AtomicBool::new(false);

fn wide_name() -> Vec<u16> {
    NAME.encode_utf16().chain([0]).collect()
}

#[cfg(feature = "cli")]
pub fn run_service_dispatcher() -> io::Result<()> {
    let mut name = wide_name();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // Contract: only the fixed SCM dispatcher starts the service entry point.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(wide_name().as_ptr(), Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let result = std::panic::catch_unwind(|| serve(handle));
    let code = match result {
        Ok(Ok(())) => NO_ERROR,
        Ok(Err(err)) => err.raw_os_error().unwrap_or(ERROR_GEN_FAILURE as i32) as u32,
        Err(_) => ERROR_GEN_FAILURE,
    };
    // Last SCM operation; report STOPPED once, after resources are closed.
    let _ = publish(handle, SERVICE_STOPPED, code);
}

fn publish(handle: SERVICE_STATUS_HANDLE, state: u32, error: u32) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let value = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        },
        dwWin32ExitCode: error,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 3000 } else { 0 },
    };
    if unsafe { SetServiceStatus(handle, &value) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP => {
            STOP.store(true, Ordering::Release);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn serve(status: SERVICE_STATUS_HANDLE) -> io::Result<()> {
    publish(status, SERVICE_START_PENDING, NO_ERROR)?;
    let installed = InstalledController::open()?;
    let mut first = installed.local_endpoint()?;
    #[cfg(feature = "legacy-dev-trial")]
    let mut peers = (1..legacy_local_pipe::SERVICE_INSTANCES)
        .map(|_| installed.local_worker_endpoint())
        .collect::<io::Result<Vec<_>>>()?;
    publish(status, SERVICE_RUNNING, NO_ERROR)?;

    #[cfg(not(feature = "legacy-dev-trial"))]
    let result = serve_worker(&installed, &mut first);
    #[cfg(feature = "legacy-dev-trial")]
    let result = {
        let coordinator = crate::legacy_trial::TrialCoordinator::new(&installed);
        // Borrow the pipes so even a failed worker holds its endpoint until all workers exit.
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for pipe in std::iter::once(&mut first).chain(&mut peers) {
                let worker = std::thread::Builder::new().spawn_scoped(scope, || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        serve_worker(&installed, &coordinator, pipe)
                    }))
                    .unwrap_or_else(|_| Err(io::Error::other("Legacy service worker panicked")))
                    .inspect_err(|_| STOP.store(true, Ordering::Release))
                });
                workers.push(worker.inspect_err(|_| STOP.store(true, Ordering::Release))?);
            }
            // The scope joins remaining workers even on an early error.
            for worker in workers {
                worker
                    .join()
                    .expect("Legacy worker panic handled in worker")?;
            }
            Ok(())
        })
    };
    publish(status, SERVICE_STOP_PENDING, NO_ERROR)?;
    result
}

fn serve_worker(
    installed: &InstalledController,
    #[cfg(feature = "legacy-dev-trial")] coordinator: &crate::legacy_trial::TrialCoordinator<'_>,
    pipe: &mut legacy_local_pipe::LocalPipe,
) -> io::Result<()> {
    use legacy_local_pipe::Request;
    while !STOP.load(Ordering::Acquire) {
        if let Ok((peer, request)) = pipe.receive_request(Duration::from_millis(250)) {
            if installed.verify_status_peer(&peer).is_ok() {
                let budget = Duration::from_secs(1);
                let _ = match request {
                    #[cfg(not(feature = "legacy-dev-trial"))]
                    Request::Run { .. } => pipe.reply_run_unavailable(budget),
                    Request::Status => pipe.reply_status(budget),
                    #[cfg(feature = "legacy-dev-trial")]
                    Request::ScopedProbe if coordinator.ready() => pipe.reply_scoped_ready(budget),
                    #[cfg(feature = "legacy-dev-trial")]
                    Request::ScopedProbe => pipe.reply_run_unavailable(budget),
                    #[cfg(feature = "legacy-dev-trial")]
                    Request::ReadyProbe if coordinator.ready() => pipe.reply_ready_capable(budget),
                    #[cfg(feature = "legacy-dev-trial")]
                    Request::ReadyProbe => pipe.reply_run_unavailable(budget),
                    #[cfg(feature = "legacy-dev-trial")]
                    Request::Run {
                        intent,
                        ready_stdout_line,
                    } => {
                        let frame =
                            match coordinator.run(&peer, &intent, pipe, ready_stdout_line, || {
                                STOP.load(Ordering::Acquire)
                            }) {
                                Ok((result, pending, queued)) => {
                                    crate::legacy_trial::reply(result, pending, queued)
                                }
                                Err(failure) => {
                                    crate::legacy_trial::rejected_reply(failure, || {
                                        installed.cleanup_clear().unwrap_or(false)
                                    })
                                }
                            };
                        pipe.reply_trial(&frame, Duration::from_secs(6))
                    }
                };
            }
        }
        pipe.reset()?;
    }
    Ok(())
}

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn new(raw: SC_HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn open_service() -> io::Result<ScHandle> {
    let manager = ScHandle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    ScHandle::new(unsafe { OpenServiceW(manager.0, wide_name().as_ptr(), SERVICE_QUERY_STATUS) })
}

fn running_pid(service: &ScHandle) -> io::Result<u32> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if status.dwProcessId == 0
        || status.dwCurrentState != SERVICE_RUNNING
        || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS
    {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "dedicated Legacy SCM service is not running",
        ));
    }
    Ok(status.dwProcessId)
}

pub(crate) fn probe_status() -> io::Result<()> {
    let service = open_service()?;
    legacy_local_pipe::query_status(|| running_pid(&service))
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn probe_scoped() -> io::Result<()> {
    let service = open_service()?;
    legacy_local_pipe::query_scoped_ready(|| running_pid(&service))
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn run_legacy_trial(
    document_hash: &str,
    workspace: &std::path::Path,
    argv: &[std::ffi::OsString],
    input: &[u8],
    limits: crate::legacy_trial::TrialLimits,
    cancelled: impl Fn() -> bool,
    started: impl FnMut(u32),
    ready: bool,
    on_ready: impl FnMut(&[u8]),
) -> io::Result<crate::legacy_trial::TrialResult> {
    let service = open_service()?;
    if ready {
        crate::legacy_local_pipe::query_ready_capable(|| running_pid(&service)).map_err(|_| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "Legacy service does not support one-shot ready notification",
            )
        })?;
    }
    crate::legacy_trial::request(
        || running_pid(&service),
        document_hash,
        workspace,
        argv,
        input,
        limits,
        cancelled,
        started,
        ready,
        on_ready,
    )
}
