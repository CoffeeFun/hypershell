//! Disposable worker paths under exact handles. A flushed marker blocks
//! further admissions after an interrupted transaction; never sweep by name.
use crate::{
    legacy_acl::FileIdentity,
    legacy_journal_dir::{verify_record_security, TrustedJournalDir},
    legacy_journal_io::{open_namespace_record, retire_record, JournalOpen},
};
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{self, Read, Write},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            NtCreateFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
            FILE_SYNCHRONOUS_IO_NONALERT,
        },
    },
    Win32::{
        Foundation::{
            LocalFree, RtlNtStatusToDosError, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
            UNICODE_STRING,
        },
        Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        },
        Storage::FileSystem::{
            DELETE, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
            READ_CONTROL, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

const MAX_OBJECTS: usize = 1024;
const MAX_DEPTH: usize = 16;

pub(crate) struct Namespace {
    marker: File,
    marker_text: Vec<u8>,
    reservations: Vec<File>,
    scratch: Option<(PathBuf, File)>,
}

impl Namespace {
    pub(crate) fn begin(
        root: &TrustedJournalDir,
        install_path: &Path,
        workspace: BorrowedHandle<'_>,
        workspace_path: &Path,
        workspace_id: FileIdentity,
        reserved: &[PathBuf],
        scratch: &Path,
        worker: &str,
    ) -> io::Result<Self> {
        crate::legacy_identity::pinned_sid(worker)?;
        let (scratch_parent, scratch_name) = scratch_target(root, install_path, scratch)?;
        let header = RecoveryHeader {
            boot: crate::legacy_boot::current()?,
            stamp: crate::legacy_boot::random_marker()?,
            workspace: checked_text(workspace_path)?,
            workspace_serial: workspace_id.volume_serial,
            workspace_file: workspace_id.file_index,
            reserved: reserved
                .iter()
                .map(|p| checked_text(p))
                .collect::<io::Result<_>>()?,
            scratch: checked_text(scratch)?,
        };
        let mut marker_text = format!(
            "HSLNAMESPACE3\n{}\n",
            serde_json::to_string(&header).map_err(io::Error::other)?
        )
        .into_bytes();
        // Reserve space for every bounded full-path receipt before any mutation.
        let receipts_bytes = header
            .reserved
            .iter()
            .chain([&header.scratch])
            .map(|p| 27 + p.len())
            .sum::<usize>();
        if marker_text.len() + receipts_bytes > 4096 {
            return Err(io::Error::other("Legacy namespace record limit"));
        }
        let mut marker =
            open_namespace_record(root.as_handle(), JournalOpen::CreateNew).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("Legacy namespace requires a fresh transaction: {e}"),
                )
            })?;
        verify_record_security(&marker)?;
        marker.write_all(&marker_text)?;
        marker.sync_all()?;

        let mut reservations = Vec::new();
        let setup = (|| -> io::Result<(PathBuf, File)> {
            for (slot, name) in reserved.iter().enumerate() {
                let leaf = name
                    .file_name()
                    .and_then(OsStr::to_str)
                    .filter(|name| matches!(*name, ".git" | ".agents" | ".codex"))
                    .ok_or_else(|| io::Error::other("unexpected reserved Legacy name"))?;
                let directory = create_protected(
                    workspace,
                    OsStr::new(leaf),
                    &header.directory_sddl(slot, None),
                )?;
                record_created(&mut marker, &mut marker_text, name, &directory)?;
                reservations.push(directory);
            }
            let directory = create_protected(
                scratch_parent,
                OsStr::new(scratch_name),
                &header.directory_sddl(3, Some(worker)),
            )?;
            record_created(&mut marker, &mut marker_text, scratch, &directory)?;
            Ok((scratch.to_owned(), directory))
        })();
        let scratch = match setup {
            Ok(scratch) => Some(scratch),
            Err(error) => {
                // Don't clear the marker on an uncertain create/persistence
                // failure; preserve identities for trusted recovery.
                return Err(error);
            }
        };
        Ok(Self {
            marker,
            marker_text,
            reservations,
            scratch,
        })
    }

    pub(crate) fn task_scratch(&self, leaf: &OsStr, logon: &str) -> io::Result<TaskScratch> {
        let (root, handle) = self
            .scratch
            .as_ref()
            .ok_or_else(|| io::Error::other("missing Legacy scratch"))?;
        // The protected child grants access to exactly one logon session.
        // The worker account cannot delete or replace this directory through
        // the parent because the shared scratch ACL omits DELETE_CHILD.
        // DELETE is inherit-only: tasks can remove their own temporary
        // files and subdirectories while the broker retains the task root.
        let acl = format!(
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;;FA;;;BA)(A;OICI;0x1201bf;;;{logon})(A;OICIIO;0x10000;;;{logon})"
        );
        let directory = create_protected(handle.as_handle(), leaf, &acl)?;
        Ok(TaskScratch {
            path: root.join(leaf),
            directory,
        })
    }

    /// Caller may only invoke this once the same Job is confirmed empty and
    /// filesystem ACLs restored. A failed cleanup leaves the admission marker.
    pub(crate) fn finish(mut self, root: &TrustedJournalDir) -> io::Result<()> {
        let (path, scratch) = self
            .scratch
            .take()
            .ok_or_else(|| io::Error::other("missing Legacy scratch"))?;
        let mut left = MAX_OBJECTS;
        remove_descendants(&scratch, &path, 0, &mut left)
            .map_err(|error| io::Error::other(format!("Legacy scratch contents: {error}")))?;
        retire_record(scratch)
            .map_err(|error| io::Error::other(format!("Legacy scratch directory: {error}")))?;
        for directory in self.reservations.drain(..).rev() {
            // No recurse: these are protected reserved names; a surprise
            // entry blocks cleanup rather than losing a caller's file.
            retire_record(directory).map_err(|error| {
                io::Error::other(format!("Legacy protected reservation retirement: {error}"))
            })?;
        }
        retire_marker(root, self.marker, &self.marker_text)
    }
}

pub(crate) struct TaskScratch {
    path: PathBuf,
    directory: File,
}

impl TaskScratch {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn finish(self) -> io::Result<()> {
        let mut left = MAX_OBJECTS;
        remove_descendants(&self.directory, &self.path, 0, &mut left)?;
        retire_record(self.directory)
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RecoveryHeader {
    boot: [u8; 16],
    stamp: [u8; 16],
    workspace: String,
    workspace_serial: u32,
    workspace_file: u64,
    reserved: Vec<String>,
    scratch: String,
}

impl RecoveryHeader {
    fn directory_sddl(&self, slot: usize, worker: Option<&str>) -> String {
        let [a, b, c, d] = std::array::from_fn(|i| {
            u32::from_le_bytes(self.stamp[i * 4..i * 4 + 4].try_into().unwrap())
        });
        // Created atomically with the directory, before any receipt can be
        // appended. A non-inheriting zero-mask ACE conveys no access. A
        // different slot cannot be mistaken for this directory.
        let stamp = format!("(A;;0x0;;;S-1-9-{a}-{b}-{c}-{d}-{slot})");
        match worker {
            None => format!("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA){stamp}"),
            Some(worker) => format!(
                "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;;FA;;;BA)(A;OICI;0x1201bf;;;{worker}){stamp}"
            ),
        }
    }
}

fn checked_text(path: &Path) -> io::Result<String> {
    path.to_str()
        .filter(|s| !s.contains(['\r', '\n']) && !s.contains('\0'))
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("Legacy namespace path is not canonical text"))
}

fn read_recovery_marker(root: &TrustedJournalDir) -> io::Result<(File, Vec<u8>, RecoveryHeader)> {
    let mut marker = open_namespace_record(root.as_handle(), JournalOpen::Read)?;
    verify_record_security(&marker)?;
    let mut bytes = Vec::new();
    (&mut marker).take(4097).read_to_end(&mut bytes)?;
    let header = parse_recovery_header(&bytes)?;
    Ok((marker, bytes, header))
}

fn complete_lines(bytes: &[u8]) -> io::Result<&[u8]> {
    bytes
        .iter()
        .rposition(|b| *b == b'\n')
        .filter(|_| bytes.len() <= 4096)
        .map(|end| &bytes[..=end])
        .ok_or_else(|| io::Error::other("invalid Legacy namespace record framing"))
}

fn parse_recovery_header(bytes: &[u8]) -> io::Result<RecoveryHeader> {
    let text = complete_lines(bytes)?;
    let text = std::str::from_utf8(text).map_err(io::Error::other)?;
    let (line, _) = text
        .strip_prefix("HSLNAMESPACE3\n")
        .and_then(|body| body.split_once('\n'))
        .ok_or_else(|| {
            io::Error::other("Legacy namespace recovery record is incomplete or unsupported")
        })?;
    let header: RecoveryHeader = serde_json::from_str(line).map_err(io::Error::other)?;
    if header.boot == [0; 16] || header.stamp == [0; 16] || header.reserved.len() > 3 {
        return Err(io::Error::other("invalid Legacy namespace recovery header"));
    }
    Ok(header)
}

pub(crate) fn from_earlier_boot(root: &TrustedJournalDir, boot: [u8; 16]) -> io::Result<bool> {
    let (_, _, header) = read_recovery_marker(root)?;
    Ok(header.boot != boot)
}

/// A run record is written only after all namespace receipts were flushed.
pub(crate) fn require_completed_creation(root: &TrustedJournalDir) -> io::Result<()> {
    let (_, bytes, header) = read_recovery_marker(root)?;
    if !bytes.ends_with(b"\n") || bytes.split(|b| *b == b'\n').count() != header.reserved.len() + 4
    {
        return Err(io::Error::other(
            "pending Legacy workload lacks complete creation receipts",
        ));
    }
    Ok(())
}

pub(crate) fn pin_recovery_workspace(
    root: &TrustedJournalDir,
    caller: &[u8; 28],
    boot: [u8; 16],
) -> io::Result<crate::legacy_file_plan::PinnedRegistrationObject> {
    let (_, _, header) = read_recovery_marker(root)?;
    checked_recovery_workspace(root, caller, boot, &header)
}

fn checked_recovery_workspace(
    root: &TrustedJournalDir,
    caller: &[u8; 28],
    boot: [u8; 16],
    header: &RecoveryHeader,
) -> io::Result<crate::legacy_file_plan::PinnedRegistrationObject> {
    if header.boot == boot {
        return Err(io::Error::other(
            "Legacy recovery requires a full Windows restart",
        ));
    }
    let workspace = Path::new(&header.workspace);
    let workspace =
        crate::legacy_registration::Registration::pin_recovery_workspace(root, workspace, caller)?;
    if workspace.object.identity.volume_serial != header.workspace_serial
        || workspace.object.identity.file_index != header.workspace_file
        || header.workspace_serial != root.volume_serial()
    {
        return Err(io::Error::other(
            "Legacy recovery workspace identity changed",
        ));
    }
    Ok(workspace)
}

pub(crate) fn recover(
    root: &TrustedJournalDir,
    install_path: &Path,
    caller: &[u8; 28],
    worker: &str,
    boot: [u8; 16],
) -> io::Result<()> {
    use crate::legacy_file_plan::same_local_path;
    let (marker, bytes, header) = read_recovery_marker(root)?;
    let workspace = checked_recovery_workspace(root, caller, boot, &header)?;
    let mut targets = std::collections::BTreeMap::new();
    for (slot, path) in header.reserved.iter().enumerate() {
        let path = Path::new(path);
        let leaf = path
            .file_name()
            .and_then(OsStr::to_str)
            .filter(|name| matches!(*name, ".git" | ".agents" | ".codex"))
            .ok_or_else(|| io::Error::other("invalid Legacy reserved recovery name"))?;
        if !same_local_path(
            path.parent().unwrap_or(Path::new("")),
            Path::new(&header.workspace),
        )? || targets
            .insert(leaf, (path, workspace.handle(), false, slot, None))
            .is_some()
        {
            return Err(io::Error::other("invalid Legacy reserved recovery path"));
        }
    }
    let scratch = Path::new(&header.scratch);
    let (scratch_parent, leaf) = scratch_target(root, install_path, scratch)?;
    if targets
        .insert(leaf, (scratch, scratch_parent, true, 3, None))
        .is_some()
    {
        return Err(io::Error::other("invalid Legacy scratch recovery path"));
    }
    // Complete receipts remain authoritative. Directories from a creation
    // interrupted before its receipt require independent creation proof.
    // A service interrupted while appending can leave a torn last receipt.
    // An authenticated incomplete line supplies no identity; its directory
    // can only be retired by the original creation descriptor and if empty.
    // The caller separately requires complete receipts if a workload ran.
    let text = std::str::from_utf8(complete_lines(&bytes)?).map_err(io::Error::other)?;
    for line in text.lines().skip(2) {
        let mut fields = line.splitn(3, ':');
        let serial = fields.next().and_then(|s| u32::from_str_radix(s, 16).ok());
        let index = fields.next().and_then(|s| u64::from_str_radix(s, 16).ok());
        let path = fields.next().map(Path::new);
        let Some((serial, index, path)) = serial.zip(index).zip(path).map(|((a, b), c)| (a, b, c))
        else {
            return Err(io::Error::other("invalid Legacy namespace receipt"));
        };
        let leaf = path.file_name().and_then(OsStr::to_str).unwrap_or_default();
        let (expected, _, _, _, id) = targets
            .get_mut(leaf)
            .ok_or_else(|| io::Error::other("unexpected Legacy namespace receipt"))?;
        if *expected != path || id.is_some() || index == 0 || serial != root.volume_serial() {
            return Err(io::Error::other(
                "invalid Legacy namespace receipt identity",
            ));
        }
        *id = Some(FileIdentity {
            volume_serial: serial,
            file_index: index,
            directory: true,
        });
    }

    // Validate all handles before touching any target. For a missing recorded
    // target, also verify it did not move elsewhere on the pinned volume.
    let mut pinned = Vec::new();
    for (leaf, (path, parent, is_scratch, slot, id)) in targets {
        match relative(parent, OsStr::new(leaf), null_mut(), false) {
            Ok(file) => {
                let actual = FileIdentity::inspect(&file)?;
                if !actual.directory
                    || actual.volume_serial != root.volume_serial()
                    || id.is_some_and(|expected| actual != expected)
                {
                    return Err(io::Error::other(
                        "Legacy recovery directory identity differs",
                    ));
                }
                if !is_scratch || id.is_none() {
                    let sddl = header.directory_sddl(slot, is_scratch.then_some(worker));
                    with_descriptor(&sddl, |descriptor| {
                        // SAFETY: with_descriptor owns the native descriptor.
                        if unsafe { crate::legacy_acl::has_creation_descriptor(&file, descriptor) }?
                        {
                            Ok(())
                        } else {
                            Err(io::Error::other(
                                "Legacy recovery directory creation stamp differs",
                            ))
                        }
                    })?;
                }
                // No recursion without a receipt: the worker cannot have
                // started before all receipts were flushed. Delete only empty.
                pinned.push((path, file, is_scratch && id.is_some()));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if let Some(id) = id {
                    match crate::legacy_run_record::open_by_id(root, id, FILE_READ_ATTRIBUTES) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                        Err(error) => return Err(error),
                        Ok(_) => return Err(io::Error::other("Legacy recovery directory moved")),
                    }
                }
            }
            Err(error) => return Err(error),
        }
    }

    for (path, file, is_scratch) in pinned {
        if is_scratch {
            remove_descendants(&file, path, 0, &mut { MAX_OBJECTS })?;
        }
        // Protected reservations are deleted only if empty.
        retire_record(file)?;
    }
    retire_marker(root, marker, &bytes)
}

// Creation and crash recovery must resolve exactly the same anchored parent.
// Never open a parent supplied by a recovery record. FILE_CREATE and the
// protected creation DACL prevent use of any pre-existing ProgramData entry.
fn scratch_target<'a, 'b>(
    root: &'a TrustedJournalDir,
    install: &Path,
    scratch: &'b Path,
) -> io::Result<(BorrowedHandle<'a>, &'b str)> {
    let leaf = scratch.file_name().and_then(OsStr::to_str)
        .filter(|name| scratch_leaf(name))
        .ok_or_else(|| io::Error::other("invalid Legacy scratch name"))?;
    let parent = scratch.parent().ok_or_else(|| io::Error::other("missing scratch parent"))?;
    let handle = if crate::legacy_file_plan::same_local_path(parent, install)? {
        root.as_handle()
    } else if crate::legacy_file_plan::same_local_path(parent, &crate::legacy_installation::program_data()?)? {
        root.program_data_anchor()?
    } else {
        return Err(io::Error::other("invalid Legacy scratch parent"));
    };
    Ok((handle, leaf))
}

fn scratch_leaf(name: &str) -> bool {
    name.starts_with("hypershell-")
        && name.len() < 64
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn retire_marker(root: &TrustedJournalDir, marker: File, expected: &[u8]) -> io::Result<()> {
    let id = FileIdentity::inspect(&marker)?;
    drop(marker);
    let mut marker = open_namespace_record(root.as_handle(), JournalOpen::Retire)?;
    verify_record_security(&marker)?;
    let mut observed = Vec::new();
    (&mut marker).take(4097).read_to_end(&mut observed)?;
    if FileIdentity::inspect(&marker)? != id || observed != expected {
        return Err(io::Error::other("Legacy namespace record changed"));
    }
    retire_record(marker)
}

fn record_created(
    marker: &mut File,
    bytes: &mut Vec<u8>,
    path: &Path,
    file: &File,
) -> io::Result<()> {
    let id = FileIdentity::inspect(file)?;
    if !id.directory {
        return Err(io::Error::other("expected Legacy directory identity"));
    }
    let entry = format!(
        "{:08x}:{:016x}:{}\n",
        id.volume_serial,
        id.file_index,
        path.display()
    );
    if bytes.len() + entry.len() > 4096 {
        return Err(io::Error::other("Legacy namespace record limit"));
    }
    marker.write_all(entry.as_bytes())?;
    marker.sync_all()?;
    bytes.extend_from_slice(entry.as_bytes());
    Ok(())
}

fn create_protected(parent: BorrowedHandle<'_>, name: &OsStr, sddl: &str) -> io::Result<File> {
    with_descriptor(sddl, |sd| relative(parent, name, sd, true))
}

fn with_descriptor<T>(
    sddl: &str,
    apply: impl FnOnce(*mut core::ffi::c_void) -> io::Result<T>,
) -> io::Result<T> {
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut sd = null_mut();
    // SAFETY: bounded NUL-terminated descriptor and live out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let result = apply(sd);
    unsafe {
        LocalFree(sd);
    }
    result
}

fn relative(
    parent: BorrowedHandle<'_>,
    name: &OsStr,
    descriptor: *mut core::ffi::c_void,
    create: bool,
) -> io::Result<File> {
    let mut wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty()
        || wide.len() > 255
        || wide == [46]
        || wide == [46, 46]
        || wide.iter().any(|c| matches!(c, 0 | 0x2f | 0x3a | 0x5c))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relative Legacy namespace leaf",
        ));
    }
    let length = (wide.len() * 2) as u16;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.as_raw_handle(),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor.cast(),
        ..Default::default()
    };
    let mut raw = null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: live parent handle, local one-component relative no-follow,
    // live outputs. Never opens an alias following a workload's reparse.
    let code = unsafe {
        NtCreateFile(
            &mut raw,
            DELETE | READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attrs,
            &mut status,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            if create { FILE_CREATE } else { FILE_OPEN },
            FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | if create { FILE_DIRECTORY_FILE } else { 0 },
            null(),
            0,
        )
    };
    if code < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(code) } as i32,
        ));
    }
    if raw.is_null() {
        return Err(io::Error::other("Legacy namespace returned no handle"));
    }
    Ok(unsafe { File::from_raw_handle(raw) })
}

fn remove_descendants(root: &File, path: &Path, depth: usize, left: &mut usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Err(io::Error::other("Legacy scratch depth exceeded"));
    }
    let entries = fs::read_dir(path).map_err(|error| {
        io::Error::other(format!(
            "Legacy directory enumeration at depth {depth}: {error}"
        ))
    })?;
    for entry in entries {
        if *left == 0 {
            return Err(io::Error::other("Legacy scratch entry count exceeded"));
        }
        *left -= 1;
        let entry = entry?;
        let file =
            relative(root.as_handle(), &entry.file_name(), null_mut(), false).map_err(|error| {
                io::Error::other(format!(
                    "Legacy scratch object open at depth {depth}: {error}"
                ))
            })?;
        // An unexpected alias, link or reparse keeps the run fail-closed.
        if FileIdentity::inspect(&file)?.directory {
            remove_descendants(&file, &entry.path(), depth + 1, left)?;
        }
        retire_record(file).map_err(|error| {
            io::Error::other(format!(
                "Legacy scratch object retirement at depth {depth}: {error}"
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires SYSTEM in a disposable Windows VM"]
    fn stamped_directory_is_recognized_before_receipt() -> io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        crate::legacy_account_secret::require_system()?;
        let root = std::env::temp_dir().join(format!(
            "hypershell-directory-stamp-test-{}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        let result = (|| -> io::Result<()> {
            let parent = fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&root)?;
            let mut header = RecoveryHeader {
                boot: [1; 16],
                stamp: [2; 16],
                workspace: String::new(),
                workspace_serial: 0,
                workspace_file: 0,
                reserved: Vec::new(),
                scratch: String::new(),
            };
            let check = |file: &File, sddl: &str| {
                with_descriptor(sddl, |sd| {
                    // SAFETY: with_descriptor owns the descriptor.
                    unsafe { crate::legacy_acl::has_creation_descriptor(file, sd) }
                })
            };
            for (slot, worker) in [(0, None), (3, Some("S-1-5-32-545"))] {
                let sddl = header.directory_sddl(slot, worker);
                let target = OsStr::new("target");
                drop(create_protected(parent.as_handle(), target, &sddl)?);
                let file = relative(parent.as_handle(), target, null_mut(), false)?;
                let matched = check(&file, &sddl)?;
                let wrong_slot = check(&file, &header.directory_sddl(slot + 1, worker))?;
                header.stamp = [3; 16];
                let wrong_stamp = check(&file, &header.directory_sddl(slot, worker))?;
                header.stamp = [2; 16];
                retire_record(file)?;
                assert!(matched);
                assert!(!wrong_slot);
                assert!(!wrong_stamp);
            }
            let ordinary = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";
            let substitute = create_protected(parent.as_handle(), OsStr::new("target"), ordinary)?;
            let accepted = check(&substitute, &header.directory_sddl(0, None))?;
            retire_record(substitute)?;
            assert!(!accepted);
            Ok(())
        })();
        fs::remove_dir_all(&root)?;
        result
    }

    #[test]
    fn recovery_header_requires_version_complete_framing_and_boot_marker() {
        let mut record = RecoveryHeader {
            boot: [7; 16],
            stamp: [1; 16],
            workspace: "C:/Projects/Test".into(),
            workspace_serial: 123,
            workspace_file: 456,
            reserved: vec!["C:/Projects/Test/.git".into()],
            scratch: "C:/ProgramData/HyperShell/Legacy/hypershell-test".into(),
        };
        let encode = |record: &RecoveryHeader| {
            format!(
                "HSLNAMESPACE3\n{}\n",
                serde_json::to_string(record).unwrap()
            )
            .into_bytes()
        };
        let bytes = encode(&record);
        assert_eq!(parse_recovery_header(&bytes).unwrap().boot, [7; 16]);
        assert!(parse_recovery_header(&bytes[..bytes.len() - 1]).is_err());
        assert!(parse_recovery_header(b"HSLNAMESPACE1\n").is_err());
        let mut torn = bytes.clone();
        torn.extend(b"0000007b:00000000000001");
        torn.push(0xff);
        assert_eq!(complete_lines(&torn).unwrap(), bytes);
        assert_eq!(parse_recovery_header(&torn).unwrap().stamp, [1; 16]);
        assert_ne!(
            record.directory_sddl(0, None),
            record.directory_sddl(1, None)
        );
        assert!(record.directory_sddl(0, None).contains("(A;;0x0;;;"));
        record.boot = [0; 16];
        assert!(parse_recovery_header(&encode(&record)).is_err());
    }
}
