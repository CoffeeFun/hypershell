//! Shared Windows terminal transport and MXC console launcher.
use crate::{job::Job, launcher, native_request, LaunchRequest};
use hypershell_core::backend::JobTerminal;
use mxc_sdk::v1::{self, WaitResult};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Write},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub(crate) const MAX_FRAME: usize = 4099;
const CHUNK: usize = MAX_FRAME - 3;
const INPUT: u8 = 1;
const RESIZE: u8 = 2;

/// Bounds the queued bytes while allowing the terminal to stream indefinitely.
#[derive(Debug, Default)]
pub(crate) struct PendingOutput {
    bytes: Mutex<VecDeque<u8>>,
    space: Condvar,
}

impl PendingOutput {
    pub(crate) fn publish(&self, chunk: &[u8]) -> io::Result<()> {
        const CAPACITY: usize = 1024 * 1024;
        let (mut bytes, wait) = self.space.wait_timeout_while(
            self.bytes.lock().unwrap(),
            Duration::from_secs(2),
            |bytes| bytes.len() + chunk.len() > CAPACITY,
        ).unwrap();
        if wait.timed_out() && bytes.len() + chunk.len() > CAPACITY {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "terminal output consumer stalled"));
        }
        bytes.extend(chunk);
        Ok(())
    }

    pub(crate) fn take(&self, limit: usize) -> Vec<u8> {
        let mut bytes = self.bytes.lock().unwrap();
        let count = bytes.len().min(limit);
        let chunk = bytes.drain(..count).collect();
        self.space.notify_one();
        chunk
    }
}

#[derive(Debug)]
pub(crate) struct Terminal {
    sender: mpsc::SyncSender<Vec<u8>>,
    output: PendingOutput,
}

impl Terminal {
    pub(crate) fn new() -> (Arc<Self>, mpsc::Receiver<Vec<u8>>) {
        let (sender, receiver) = mpsc::sync_channel(32);
        (
            Arc::new(Self {
                sender,
                output: PendingOutput::default(),
            }),
            receiver,
        )
    }

    fn send(&self, frame: Vec<u8>) -> io::Result<()> {
        self.sender.try_send(frame).map_err(|error| match error {
            mpsc::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
            mpsc::TrySendError::Disconnected(_) => io::ErrorKind::BrokenPipe.into(),
        })
    }

    pub(crate) fn publish(&self, bytes: &[u8]) -> io::Result<()> {
        self.output.publish(bytes)
    }
}

impl JobTerminal for Terminal {
    fn write_input(&self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(CHUNK);
        let mut frame = vec![INPUT];
        frame.extend_from_slice(&(count as u16).to_le_bytes());
        frame.extend_from_slice(&bytes[..count]);
        self.send(frame)?;
        Ok(count)
    }

    fn take_output(&self) -> Vec<u8> {
        self.output.take(usize::MAX)
    }

    fn resize(&self, rows: u16, cols: u16) -> io::Result<()> {
        let mut frame = vec![RESIZE];
        frame.extend_from_slice(&rows.to_le_bytes());
        frame.extend_from_slice(&cols.to_le_bytes());
        self.send(frame)
    }
}

enum TerminalInput<'a> {
    Bytes(&'a [u8]),
    Resize { rows: i16, cols: i16 },
}

fn decode_input(frame: &[u8]) -> io::Result<TerminalInput<'_>> {
    match frame {
        [INPUT, a, b, content @ ..]
            if !content.is_empty()
                && content.len() <= CHUNK
                && u16::from_le_bytes([*a, *b]) as usize == content.len() =>
        {
            Ok(TerminalInput::Bytes(content))
        }
        [RESIZE, a, b, c, d] => {
            let rows = i16::from_le_bytes([*a, *b]);
            let cols = i16::from_le_bytes([*c, *d]);
            if valid_size([cols, rows]) {
                Ok(TerminalInput::Resize { rows, cols })
            } else {
                Err(io::ErrorKind::InvalidData.into())
            }
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

#[cfg(feature = "legacy-dev-trial")]
pub(crate) fn validate_input(frame: &[u8]) -> io::Result<()> {
    decode_input(frame).map(|_| ())
}

pub(crate) fn write_frame(writer: &mut impl Write, console: HPCON, frame: &[u8]) -> io::Result<()> {
    match decode_input(frame)? {
        TerminalInput::Bytes(bytes) => writer.write_all(bytes),
        TerminalInput::Resize { rows, cols } => {
            let result = unsafe { ResizePseudoConsole(console, COORD { X: cols, Y: rows }) };
            if result < 0 {
                return Err(io::Error::other(format!(
                    "ResizePseudoConsole: {result:#x}"
                )));
            }
            Ok(())
        }
    }
}

pub(crate) fn valid_size([columns, rows]: [i16; 2]) -> bool {
    // Bound the screen allocation requested by an interactive client.
    columns > 0 && rows > 0 && i32::from(columns) * i32::from(rows) <= 1024 * 1024
}

/// Return the visible Windows console viewport as [columns, rows].
pub fn console_viewport() -> Option<[i16; 2]> {
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    let output = io::stdout();
    // SAFETY: the output handle stays live and info is writable.
    if unsafe { GetConsoleScreenBufferInfo(output.as_raw_handle(), &mut info) } == 0 {
        return None;
    }
    let window = info.srWindow;
    let size = [
        window.Right.checked_sub(window.Left)?.checked_add(1)?,
        window.Bottom.checked_sub(window.Top)?.checked_add(1)?,
    ];
    valid_size(size).then_some(size)
}

pub(crate) fn create_console(
    size: Option<[i16; 2]>,
) -> io::Result<(HPCON, io::PipeReader, io::PipeWriter)> {
    let [columns, rows] = size.unwrap_or([80, 24]);
    let (input, writer) = io::pipe()?;
    let (reader, output) = io::pipe()?;
    let mut console: HPCON = 0;
    let result = unsafe {
        CreatePseudoConsole(
            COORD { X: columns, Y: rows },
            input.as_raw_handle(),
            output.as_raw_handle(),
            0,
            &mut console,
        )
    };
    if result < 0 {
        return Err(io::Error::other(format!(
            "CreatePseudoConsole: {result:#x}"
        )));
    }
    Ok((console, reader, writer))
}

pub(crate) type Relay = thread::JoinHandle<io::Result<()>>;

// The relay may be blocked in a synchronous pipe operation. Never wait
// indefinitely or close the console while a resize can still reference it.
pub(crate) fn stop_relay(relay: Relay, stop: &AtomicBool) -> io::Result<()> {
    stop.store(true, Ordering::Release);
    let deadline = Instant::now() + Duration::from_secs(1);
    while !relay.is_finished() {
        if Instant::now() >= deadline {
            return Err(io::Error::other("terminal input relay did not stop"));
        }
        unsafe {
            windows_sys::Win32::System::IO::CancelSynchronousIo(relay.as_raw_handle());
        }
        thread::sleep(Duration::from_millis(5));
    }
    // Pipe cancellation and EOF during teardown are normal. The running loop
    // separately detects unexpected relay completion before the child exits.
    let _ = relay.join();
    Ok(())
}

// Keep an active reader while ClosePseudoConsole runs on older Windows.
// If startup failed before the reader was launched, its owner must drop it
// before calling this function.
pub(crate) fn close_console(console: HPCON, drain: Option<Relay>) -> io::Result<()> {
    wait_for_console_close(console, drain.as_ref())?;
    if let Some(worker) = drain {
        worker
            .join()
            .map_err(|_| io::Error::other("terminal output relay panicked"))??;
    }
    Ok(())
}

fn wait_for_console_close<T>(
    console: HPCON,
    drain: Option<&thread::JoinHandle<T>>,
) -> io::Result<()> {
    let close = thread::spawn(move || unsafe { ClosePseudoConsole(console) });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !close.is_finished() || drain.as_ref().is_some_and(|worker| !worker.is_finished()) {
        if Instant::now() >= deadline {
            if let Some(worker) = drain.as_ref() {
                unsafe {
                    windows_sys::Win32::System::IO::CancelSynchronousIo(worker.as_raw_handle());
                }
            }
            return Err(io::Error::other(
                "terminal did not close within its cleanup budget",
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
    close
        .join()
        .map_err(|_| io::Error::other("terminal close panicked"))
}

use windows_sys::Win32::{
    Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT},
    System::{
        Console::{
            ClosePseudoConsole, CreatePseudoConsole, GetConsoleScreenBufferInfo,
            ResizePseudoConsole, CONSOLE_SCREEN_BUFFER_INFO, COORD, HPCON,
        },
        Threading::*,
    },
};

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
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

pub(crate) struct MxcConsole {
    console: HPCON,
    input: Relay,
    stopping: Arc<AtomicBool>,
}

impl MxcConsole {
    pub(crate) fn input_stopped(&self) -> bool {
        self.input.is_finished()
    }

    pub(crate) fn close<T>(self, output: &thread::JoinHandle<T>) -> io::Result<()> {
        stop_relay(self.input, &self.stopping)?;
        wait_for_console_close(self.console, Some(output))
    }
}

// The parent owns the console and places the helper in the Job at creation.
// Control pipes stay separate from the console inherited by the workload.
pub(crate) fn start_mxc(job: &Job, payload: Vec<u8>) -> io::Result<launcher::Started> {
    let (request_input, mut request_output) = io::pipe()?;
    let (status_input, status_output) = io::pipe()?;
    let (console, reader, mut writer) = create_console(console_viewport())?;
    let child = spawn_console_child(job, console, &request_input, &status_output);
    drop(request_input);
    drop(status_output);
    let process = match child {
        Ok(child) => child,
        Err(error) => {
            drop(writer);
            drop(reader);
            let _ = close_console(console, None);
            return Err(error);
        }
    };
    thread::spawn(move || {
        let _ = request_output.write_all(&payload);
    });
    let (terminal, receiver) = Terminal::new();
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = stopping.clone();
    let input = thread::spawn(move || -> io::Result<()> {
        while !stop.load(Ordering::Acquire) {
            match receiver.recv_timeout(Duration::from_millis(25)) {
                Ok(frame) => write_frame(&mut writer, console, &frame)?,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        Ok(())
    });
    Ok(launcher::Started {
        process,
        stdout: Box::new(reader),
        stderr: None,
        status: Some(status_input),
        terminal: Some((
            terminal,
            MxcConsole { console, input, stopping },
        )),
    })
}

fn spawn_console_child(
    job: &Job,
    console: HPCON,
    request: &impl AsRawHandle,
    status: &impl AsRawHandle,
) -> io::Result<OwnedHandle> {
    let handles = [request.as_raw_handle(), status.as_raw_handle()];
    let jobs = [job.as_handle().as_raw_handle()];
    let mut bytes = 0;
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 3, 0, &mut bytes);
    }
    if bytes == 0 || bytes > 64 * 1024 {
        return Err(io::Error::other("invalid MXC process attribute list size"));
    }
    let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
    let attributes = storage.as_mut_ptr().cast();
    let exe = std::env::current_exe()?;
    let path: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let mut command: Vec<u16> = format!(
        "hypershell --__hypershell-mxc terminal {} {}",
        handles[0] as usize, handles[1] as usize
    )
    .encode_utf16()
    .chain([0])
    .collect();
    unsafe {
        check(InitializeProcThreadAttributeList(
            attributes, 3, 0, &mut bytes,
        ))?;
        let _guard = Attributes(attributes);
        for handle in handles {
            check(SetHandleInformation(
                handle,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            ))?;
        }
        check(UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            handles.as_ptr().cast(),
            size_of_val(&handles),
            null_mut(),
            null(),
        ))?;
        check(UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            console as *const _,
            size_of::<HPCON>(),
            null_mut(),
            null(),
        ))?;
        check(UpdateProcThreadAttribute(
            attributes,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            jobs.as_ptr().cast(),
            size_of_val(&jobs),
            null_mut(),
            null(),
        ))?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes;
        let mut process = PROCESS_INFORMATION::default();
        check(CreateProcessW(
            path.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT,
            null(),
            null(),
            &startup.StartupInfo,
            &mut process,
        ))?;
        drop(OwnedHandle::from_raw_handle(process.hThread));
        Ok(OwnedHandle::from_raw_handle(process.hProcess))
    }
}

pub(crate) fn run_mxc_helper() -> io::Result<()> {
    let mut args = std::env::args().skip(3);
    let mut handle = || -> io::Result<File> {
        let value = args
            .next()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| *v != 0)
            .ok_or_else(|| io::Error::other("missing terminal control handle"))?;
        unsafe {
            let file = File::from_raw_handle(value as _);
            check(SetHandleInformation(
                file.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                0,
            ))?;
            Ok(file)
        }
    };
    let input = handle()?;
    let mut status = handle()?;
    let launch = (|| -> io::Result<_> {
        let request: LaunchRequest = serde_json::from_reader(input)?;
        use windows_sys::Win32::System::Console::{
            SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        // CreateProcessW restricts inheritance to the two control handles.
        // Reopen the pseudoconsole devices explicitly before SDK launch.
        let console_input = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONIN$")?;
        let console_output = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONOUT$")?;
        unsafe {
            check(SetStdHandle(
                STD_INPUT_HANDLE,
                console_input.as_raw_handle(),
            ))?;
            check(SetStdHandle(
                STD_OUTPUT_HANDLE,
                console_output.as_raw_handle(),
            ))?;
            check(SetStdHandle(
                STD_ERROR_HANDLE,
                console_output.as_raw_handle(),
            ))?;
        }

        let mut options = v1::SpawnExtendedOptions::default();
        options.stdio = v1::SpawnStdio::Inherit;
        let child = v1::spawn_with_extended_options(native_request(&request)?, options)
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok((child, console_input, console_output))
    })();
    let (mut child, _console_input, _console_output) = match launch {
        Ok(launch) => launch,
        Err(error) => {
            let message = error.to_string();
            status.write_all(&launcher::LAUNCH_ERROR_PID.to_le_bytes())?;
            status
                .write_all(&message.as_bytes()[..message.len().min(launcher::LAUNCH_ERROR_MAX)])?;
            return Ok(());
        }
    };
    status.write_all(&child.id().to_le_bytes())?;
    drop(status);
    match child.wait()? {
        WaitResult::Exited(code) => std::process::exit(code),
        WaitResult::TimedOut => std::process::exit(124),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_terminal_messages_are_validated_before_use() {
        let (terminal, receiver) = Terminal::new();
        assert_eq!(terminal.write_input(b"hello").unwrap(), 5);
        terminal.resize(25, 95).unwrap();
        let input = receiver.recv().unwrap();
        let resize = receiver.recv().unwrap();
        assert!(matches!(
            decode_input(&input).unwrap(),
            TerminalInput::Bytes(b"hello")
        ));
        assert!(matches!(
            decode_input(&resize).unwrap(),
            TerminalInput::Resize { rows: 25, cols: 95 }
        ));

        assert!(decode_input(&[INPUT, 0, 0]).is_err());
        assert!(decode_input(&[RESIZE, 0, 0, 1, 0]).is_err());
        assert!(decode_input(&[RESIZE, 255, 127, 255, 127]).is_err());
        assert!(decode_input(&[INPUT, 2, 0, b'a']).is_err());
    }
}
