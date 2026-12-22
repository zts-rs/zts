//! What still runs in the sandbox after the program zts started has ended.
//!
//! An installer or a game launcher starts the game and closes itself. The sandbox ends with `zts-init`, so `zts-init`
//! stays while such a program is still running. Helpers that stay behind on their own (Wine's services, a D-Bus
//! daemon) do not count: nobody would ever end them.

use std::fs;
use std::path::Path;

/// Wine starts these itself, from its own system folder, and keeps them until its server ends.
const WINE_SERVICES: &[&str] =
    &["services.exe", "winedevice.exe", "plugplay.exe", "svchost.exe", "rpcss.exe", "lsass.exe", "conhost.exe", "tabtip.exe", "winemenubuilder.exe", "wineboot.exe"];

/// Session helpers a Linux program may start and leave behind (only the ones of the system, below `/usr`).
const DAEMONS: &[&str] = &[
    "wineserver", "wineserver64", "dbus-daemon", "dbus-broker", "dbus-broker-launch", "dbus-launch", "at-spi-bus-launcher", "at-spi2-registryd", "gvfsd", "gvfsd-fuse",
    "dconf-service", "gconfd-2", "pulseaudio", "pipewire", "wireplumber", "gpg-agent", "ssh-agent", "xdg-desktop-portal", "xdg-document-portal", "xdg-permission-store",
];

/// `exe`: the process's binary; `args`: its command line. True for a helper that is not waited for.
fn is_helper(exe: &str, args: &[&str]) -> bool {
    let base = exe.rsplit('/').next().unwrap_or(exe);
    if exe.starts_with("/usr/") && DAEMONS.contains(&base) {
        return true;
    }
    if !base.starts_with("wine") {
        return false;
    }
    let program = args.first().map(|a| a.to_lowercase()).unwrap_or_default();
    let Some(name) = [r"c:\windows\system32\", r"c:\windows\syswow64\"].iter().find_map(|d| program.strip_prefix(d)) else { return false };
    WINE_SERVICES.contains(&name) || (name == "explorer.exe" && args.get(1).is_some_and(|a| a.to_lowercase().starts_with("/desktop")))
}

/// The programs that are still running, by process id. `proc_dir` is `/proc` of the sandbox, `me` is `zts-init`
/// (never listed, and neither is process 1, which is bwrap).
pub fn programs(proc_dir: &Path, me: u32) -> Vec<u32> {
    let Ok(entries) = fs::read_dir(proc_dir) else { return Vec::new() };
    let mut left: Vec<u32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&pid| pid != 1 && pid != me)
        .filter(|pid| {
            let dir = proc_dir.join(pid.to_string());
            // `pid (name) state …`; the name may hold anything, so look behind its last bracket. No file: it is gone.
            let Ok(stat) = fs::read(dir.join("stat")) else { return false };
            let stat = String::from_utf8_lossy(&stat).into_owned();
            if stat.rsplit(") ").next().is_some_and(|s| s.starts_with(['Z', 'X'])) {
                return false;
            }
            let exe = fs::read_link(dir.join("exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            let cmdline = String::from_utf8_lossy(&fs::read(dir.join("cmdline")).unwrap_or_default()).into_owned();
            !is_helper(&exe, &cmdline.split('\0').collect::<Vec<_>>())
        })
        .collect();
    left.sort_unstable();
    left
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINE: &str = "/usr/lib/wine/x86_64-unix/wine-preloader";

    fn proc_dir(tag: &str, list: &[(u32, char, &str, &str)]) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("zts-leftover-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sys")).unwrap();
        for (pid, state, exe, args) in list {
            let p = d.join(pid.to_string());
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("stat"), format!("{pid} (a) R b) {state} 1 1")).unwrap();
            fs::write(p.join("cmdline"), args.replace('|', "\0")).unwrap();
            if !exe.is_empty() {
                std::os::unix::fs::symlink(exe, p.join("exe")).unwrap();
            }
        }
        d
    }

    #[test]
    fn a_game_its_launcher_started_is_still_running_and_wines_own_services_are_not_programs() {
        let d = proc_dir(
            "wine",
            &[
                (1, 'S', "/usr/bin/bwrap", "bwrap"),
                (2, 'S', "/run/zts/init", "/run/zts/init"),
                (5, 'S', "/usr/bin/wineserver", "/usr/lib/wine/../../bin/wineserver"),
                (6, 'S', WINE, r"C:\windows\system32\services.exe|||"),
                (7, 'S', WINE, r"C:\windows\system32\svchost.exe|-k|LocalServiceNetworkRestricted"),
                (8, 'S', WINE, r"C:\windows\system32\explorer.exe|/desktop|"),
                (9, 'S', WINE, r"C:\Program Files\G\game.exe|-fast"),
                (10, 'Z', "", ""),
            ],
        );
        assert_eq!(programs(&d, 2), vec![9]);
        fs::remove_dir_all(&d).unwrap();
    }

    /// A program may call itself like a service or open Wine's file manager: only Wine's own copies are left out.
    #[test]
    fn a_program_with_the_name_of_a_service_still_counts() {
        let d = proc_dir(
            "names",
            &[
                (3, 'S', WINE, r"C:\Games\services.exe"),
                (4, 'S', WINE, r"C:\windows\system32\explorer.exe|C:\Games"),
                (5, 'S', "/home/zts/dbus-daemon", "dbus-daemon"),
                (6, 'S', "/usr/bin/python3", "python3|/app/game.py"),
                (7, 'S', "", "unknown"),
            ],
        );
        assert_eq!(programs(&d, 2), vec![3, 4, 5, 6, 7]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn session_daemons_of_the_system_do_not_keep_the_sandbox_open() {
        let d = proc_dir("linux", &[(3, 'S', "/usr/bin/dbus-daemon", "dbus-daemon|--session"), (4, 'S', "/usr/lib/at-spi2-registryd", "x")]);
        assert_eq!(programs(&d, 2), Vec::<u32>::new());
        fs::remove_dir_all(&d).unwrap();
    }
}
