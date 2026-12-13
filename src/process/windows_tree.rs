//! Windows application boundaries shared by TCP, UDP and DNS attribution.

use std::collections::HashMap;

#[derive(Debug)]
pub(super) struct SnapshotProcess {
    pub name: String,
    pub parent_pid: u32,
}

/// Keep these boundaries in sync with the desktop application picker. A shell
/// can own a socket, but its other children are independent applications.
fn is_boundary(name: &str) -> bool {
    matches!(
        crate::normalize_process_name(name).as_str(),
        "cipherrelay"
            | "cmd"
            | "conhost"
            | "csrss"
            | "explorer"
            | "openconsole"
            | "powershell"
            | "proxy_ui"
            | "pwsh"
            | "services"
            | "sihost"
            | "smss"
            | "svchost"
            | "system"
            | "taskhostw"
            | "wininit"
            | "winlogon"
            | "windowsterminal"
    )
}

pub(super) fn application_names(
    mut processes: HashMap<u32, SnapshotProcess>,
    pid: u32,
    created: impl Fn(u32) -> Option<u64>,
) -> Vec<String> {
    let Some(owner) = processes.remove(&pid) else { return Vec::new() };
    let mut names = Vec::new();
    if owner.name.is_empty() {
        return names;
    }
    let boundary = is_boundary(&owner.name);
    names.push(owner.name);
    if boundary {
        return names;
    }

    // A ToolHelp parent PID outlives its process and may now name an unrelated
    // application. Some protected games deny handle access, so keep using the
    // snapshot for those links. Removing rows also terminates cycles.
    let mut child_created = created(pid);
    let mut parent_pid = owner.parent_pid;
    while parent_pid != 0
        && let Some(parent) = processes.remove(&parent_pid)
    {
        if parent.name.is_empty() || is_boundary(&parent.name) {
            break;
        }
        let parent_created = created(parent_pid);
        if matches!((child_created, parent_created), (Some(child), Some(start)) if start > child) {
            break;
        }
        names.push(parent.name);
        parent_pid = parent.parent_pid;
        child_created = parent_created;
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_live_application_ancestors_can_pass_on_bypass() {
        let row = |name: &str, parent_pid| SnapshotProcess {
            name: name.into(),
            parent_pid,
        };
        let tree = || {
            HashMap::from([
                (1, row("WeChat.exe", 0)),
                (2, row("Explorer.EXE", 1)),
                (3, row("Chrome.exe", 2)),
                (4, row("Chrome.exe", 3)),
                (5, row("WeGame.exe", 2)),
                (6, row("game.exe", 5)),
                (7, row("browser.exe", 1)),
            ])
        };
        // The socket owner is still eligible for an explicit rule.
        assert_eq!(application_names(tree(), 2, |_| None), ["Explorer.EXE"]);
        assert_eq!(application_names(tree(), 4, |_| None), ["Chrome.exe", "Chrome.exe"]);
        assert_eq!(application_names(tree(), 6, |_| None), ["game.exe", "WeGame.exe"]);
        let started = |pid| Some(if pid == 1 { 100 } else { u64::from(pid) });
        assert_eq!(application_names(tree(), 7, started), ["browser.exe"]);
        assert_eq!(application_names(tree(), 6, started), ["game.exe", "WeGame.exe"]);
    }
}
