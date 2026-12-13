//! Windows source-process identity resolution.

use super::windows_tree::{SnapshotProcess, application_names};
use std::{
    collections::HashMap,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
        Threading::{GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    },
};

/// Resolve the executable names of a PID and its live application ancestors.
///
/// `PROCESSENTRY32W::szExeFile` comes from the system-wide ToolHelp snapshot and
/// does not require opening the target process. This matters for games guarded
/// by anti-cheat software: even an elevated caller can be denied an
/// `OpenProcess` handle while the process and its sockets remain visible in the
/// system tables. Ancestors are returned as well so selecting a launcher or a
/// Task Manager-style application root also covers the child processes that
/// actually own the game's TCP/UDP sockets.
pub(super) fn process_names(pid: u32) -> Vec<String> {
    if pid == 0 {
        return Vec::new();
    }

    let mut names = application_names(toolhelp_processes(), pid, creation_time);

    // A process can start or exit while ToolHelp is taking its snapshot. Keep
    // the path query as a narrow fallback for that race and older environments
    // where snapshot creation fails.
    if names.is_empty()
        && let Some(path) = process_path_from_handle(pid)
        && let Some(name) = std::path::Path::new(&path).file_name().and_then(|name| name.to_str())
    {
        names.push(name.to_owned());
    }
    let profile = crate::ProcessProfile::WeGame;
    if profile.matches_names(&names) || process_path_from_handle(pid).is_some_and(|path| profile.matches_path(&path)) {
        names.push(profile.rule().to_owned());
    }
    names
}

fn toolhelp_processes() -> HashMap<u32, SnapshotProcess> {
    // SAFETY: the returned snapshot handle is validated, used only by the
    // ToolHelp iteration functions, and closed exactly once before returning.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return HashMap::new();
    }

    let mut processes = HashMap::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `entry.dwSize` identifies the exact structure version and `entry`
    // remains writable for the complete iteration.
    let mut available = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while available {
        let end = entry
            .szExeFile
            .iter()
            .position(|character| *character == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        processes.insert(
            entry.th32ProcessID,
            SnapshotProcess {
                name,
                parent_pid: entry.th32ParentProcessID,
            },
        );
        // SAFETY: same valid snapshot and writable entry as Process32FirstW.
        available = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: `snapshot` is a valid owned handle and is not used afterwards.
    unsafe { CloseHandle(snapshot) };
    processes
}

fn open_process(pid: u32) -> Option<OwnedHandle> {
    // SAFETY: OpenProcess returns null on failure and otherwise transfers one
    // process handle, closed exactly once by OwnedHandle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: the non-null handle above is newly owned.
    Some(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn creation_time(pid: u32) -> Option<u64> {
    let handle = open_process(pid)?;
    let mut start = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the handle remains live and the four writable outputs are distinct.
    let ok = unsafe { GetProcessTimes(handle.as_raw_handle(), &mut start, &mut exit, &mut kernel, &mut user) };
    (ok != 0).then(|| (u64::from(start.dwHighDateTime) << 32) | u64::from(start.dwLowDateTime))
}

/// Resolve a PID through a process handle when ToolHelp missed it.
///
/// Uses `PROCESS_QUERY_LIMITED_INFORMATION`, which the elevated context that TUN
/// setup already requires can normally open for other processes. Protected
/// processes may still reject it, which is why ToolHelp is the primary source.
fn process_path_from_handle(pid: u32) -> Option<String> {
    let handle = open_process(pid)?;
    // Windows extended paths can exceed MAX_PATH.
    let mut buf = vec![0u16; 32_768];
    let mut size = buf.len() as u32;
    // SAFETY: the handle and the buffer of size UTF-16 units stay valid for the call.
    let ok = unsafe { QueryFullProcessImageNameW(handle.as_raw_handle(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size) };
    if ok == 0 || size == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(buf.get(..size as usize)?))
}
