//! External-tool diagnostics. Anything that needs a missing tool fails with
//! [`crate::EX_UNAVAILABLE`] (69) and a message saying what to install.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{Result, ZtsError};
use crate::profile::{AppKind, AudioMode, DisplayMode, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    Sandbox,
    WindowsApps,
    Display,
    Audio,
    LabBuild,
    LabWindowsBuild,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolRequirement {
    pub name: &'static str,
    pub binary: &'static str,
    pub purpose: &'static str,
    /// Its package on Arch, Debian and Ubuntu, Fedora, and openSUSE.
    pub packages: [&'static str; 4],
    pub feature: Feature,
}

/// A kind of Linux system, by how it installs packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum System {
    Arch,
    Debian,
    Fedora,
    Suse,
}

/// What `/etc/os-release` says the system is, or is like.
fn system(os_release: &str) -> Option<System> {
    let of = |key: &str| os_release.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(|v| v.trim_matches(['"', '\'']).to_lowercase()).unwrap_or_default();
    let known = |name: &str| match name {
        "arch" => Some(System::Arch),
        "debian" | "ubuntu" => Some(System::Debian),
        "fedora" | "rhel" => Some(System::Fedora),
        n if n == "suse" || n.starts_with("opensuse") => Some(System::Suse),
        _ => None,
    };
    known(&of("ID")).or_else(|| of("ID_LIKE").split_whitespace().find_map(known))
}

impl ToolRequirement {
    /// How to install it on this computer.
    pub fn install_hint(&self) -> String {
        install(self.packages)
    }
}

/// The command that installs a package on this computer; `packages`: its name on Arch, on Debian and Ubuntu, on Fedora,
/// and on openSUSE.
pub fn install(packages: [&str; 4]) -> String {
    install_on(system(&std::fs::read_to_string("/etc/os-release").unwrap_or_default()), packages)
}

fn install_on(system: Option<System>, [arch, debian, fedora, suse]: [&str; 4]) -> String {
    match system {
        Some(System::Arch) => format!("sudo pacman -S {arch}"),
        Some(System::Debian) if debian.contains(":i386") => format!("sudo dpkg --add-architecture i386 && sudo apt update && sudo apt install {debian}"),
        Some(System::Debian) => format!("sudo apt install {debian}"),
        Some(System::Fedora) => format!("sudo dnf install {fedora}"),
        Some(System::Suse) => format!("sudo zypper install {suse}"),
        None => format!("the package {arch} (its name may differ on this system)"),
    }
}

pub const BWRAP: ToolRequirement = ToolRequirement {
    name: "bubblewrap",
    binary: "bwrap",
    purpose: "namespace sandbox (mounts, pid/ipc/uts/net namespaces)",
    packages: ["bubblewrap", "bubblewrap", "bubblewrap", "bubblewrap"],
    feature: Feature::Sandbox,
};
pub const WINE: ToolRequirement = ToolRequirement {
    name: "Wine",
    binary: "wine",
    purpose: "running Windows (.exe) apps",
    packages: ["wine", "wine wine32:i386", "wine", "wine"],
    feature: Feature::WindowsApps,
};
pub const GAMESCOPE: ToolRequirement = ToolRequirement {
    name: "gamescope",
    binary: "gamescope",
    purpose: "the best window for games (without it, Xwayland or Xephyr shows them)",
    packages: ["gamescope", "gamescope", "gamescope", "gamescope"],
    feature: Feature::Display,
};
pub const XWAYLAND: ToolRequirement = ToolRequirement {
    name: "Xwayland",
    binary: "Xwayland",
    purpose: "the app's window",
    packages: ["xorg-xwayland", "xwayland", "xorg-x11-server-Xwayland", "xwayland"],
    feature: Feature::Display,
};
pub const XEPHYR: ToolRequirement = ToolRequirement {
    name: "Xephyr",
    binary: "Xephyr",
    purpose: "the app's window",
    packages: ["xorg-server-xephyr", "xserver-xephyr", "xorg-x11-server-Xephyr", "xorg-x11-server-extra"],
    feature: Feature::Display,
};
pub const PW_CAT: ToolRequirement = ToolRequirement {
    name: "PipeWire pw-cat",
    binary: "pw-cat",
    purpose: "sound",
    packages: ["pipewire", "pipewire-bin", "pipewire-utils", "pipewire-tools"],
    feature: Feature::Audio,
};
pub const CC: ToolRequirement = ToolRequirement {
    name: "C compiler",
    binary: "cc",
    purpose: "building the lab decoys",
    packages: ["gcc", "gcc", "gcc", "gcc"],
    feature: Feature::LabBuild,
};
pub const MINGW: ToolRequirement = ToolRequirement {
    name: "MinGW-w64",
    binary: "x86_64-w64-mingw32-gcc",
    purpose: "building the Windows lab decoy",
    packages: ["mingw-w64-gcc", "gcc-mingw-w64-x86-64", "mingw64-gcc", "mingw64-cross-gcc"],
    feature: Feature::LabWindowsBuild,
};

pub const WINESERVER: ToolRequirement = ToolRequirement {
    name: "Wine server",
    binary: "wineserver",
    purpose: "flushing the Wine prefix on clean exit",
    packages: ["wine", "wine", "wine", "wine"],
    feature: Feature::WindowsApps,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolStatus {
    pub req: ToolRequirement,
    pub path: Option<PathBuf>,
}

impl ToolStatus {
    pub fn found(&self) -> bool {
        self.path.is_some()
    }
}

/// Tools a profile needs at launch time.
pub fn requirements_for(profile: &Profile) -> Vec<ToolRequirement> {
    let mut v = vec![BWRAP];
    if profile.app.kind == AppKind::Windows {
        v.extend([WINE, WINESERVER]);
    }
    if profile.display.mode == DisplayMode::Gamescope {
        v.push(GAMESCOPE);
    }
    if profile.audio.mode == AudioMode::OutputOnly {
        v.push(PW_CAT);
    }
    v
}

pub struct ToolCheck {
    search_path: OsString,
}

impl ToolCheck {
    pub fn from_env() -> Self {
        ToolCheck { search_path: std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into()) }
    }

    pub fn with_path(path: impl Into<OsString>) -> Self {
        ToolCheck { search_path: path.into() }
    }

    /// Look up an executable in PATH. Only absolute PATH entries are used
    /// (a relative entry like `.` would let the cwd shadow system tools).
    pub fn find(&self, binary: &str) -> Option<PathBuf> {
        if binary.contains('/') {
            return None;
        }
        std::env::split_paths(&self.search_path)
            .filter(|d| d.is_absolute())
            .map(|d| d.join(binary))
            .find(|p| is_executable(p))
    }

    pub fn check(&self, reqs: &[ToolRequirement]) -> Vec<ToolStatus> {
        reqs.iter().map(|r| ToolStatus { req: r.clone(), path: self.find(r.binary) }).collect()
    }

    /// All found → `Ok(statuses)`; anything missing → `ToolsMissing` (exit 69).
    pub fn require(&self, reqs: &[ToolRequirement]) -> Result<Vec<ToolStatus>> {
        let st = self.check(reqs);
        if st.iter().all(ToolStatus::found) {
            Ok(st)
        } else {
            Err(ZtsError::ToolsMissing(st))
        }
    }
}

fn is_executable(p: &Path) -> bool {
    match std::fs::metadata(p) {
        Ok(m) if m.is_file() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                m.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
        _ => false,
    }
}

/// Human-readable table for `zts doctor` and skipped lab steps.
pub fn render(statuses: &[ToolStatus]) -> String {
    let mut s = String::new();
    for t in statuses {
        match &t.path {
            Some(p) => s.push_str(&format!("  [ok]      {:<24} {}\n", t.req.binary, p.display())),
            None => s.push_str(&format!(
                "  [missing] {:<24} needed for {} — install: {}\n",
                t.req.binary, t.req.purpose, t.req.install_hint()
            )),
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_tool_is_named_by_the_package_of_this_system() {
        let on = |release: &str| install_on(system(release), PW_CAT.packages);
        assert_eq!(on("NAME=\"Arch Linux\"\nID=arch\n"), "sudo pacman -S pipewire");
        assert_eq!(on("ID=ubuntu\nID_LIKE=debian\n"), "sudo apt install pipewire-bin");
        assert_eq!(on("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"), "sudo apt install pipewire-bin");
        assert_eq!(on("ID=\"fedora\"\n"), "sudo dnf install pipewire-utils");
        assert_eq!(on("ID=nobara\nID_LIKE=\"rhel centos fedora\"\n"), "sudo dnf install pipewire-utils");
        assert_eq!(on("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n"), "sudo zypper install pipewire-tools");
        assert_eq!(on("ID=cachyos\nID_LIKE=arch\n"), "sudo pacman -S pipewire");
        assert_eq!(install_on(Some(System::Debian), WINE.packages), "sudo dpkg --add-architecture i386 && sudo apt update && sudo apt install wine wine32:i386");
        assert!(on("ID=void\n").contains("the package pipewire"));
        assert!(on("").contains("the package pipewire"));
    }

    #[test]
    fn missing_tool_exits_69() {
        let tc = ToolCheck::with_path("/nonexistent-zts-dir");
        let err = tc.require(&[WINE, GAMESCOPE]).unwrap_err();
        assert_eq!(err.exit_code(), crate::EX_UNAVAILABLE);
        let msg = err.to_string();
        assert!(msg.contains("wine") && msg.contains("gamescope") && msg.contains("install"), "{msg}");
    }

    #[test]
    fn finds_sh_and_ignores_relative_path_entries() {
        // A private folder with one fake tool, so the test needs no `sh` (Windows has none).
        let dir = std::env::temp_dir().join(format!("zts-tools-{}", crate::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("zts-fake-tool");
        std::fs::write(&tool, b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::join_paths([PathBuf::from("."), dir.clone()]).unwrap();
        let tc = ToolCheck::with_path(path);
        assert_eq!(tc.find("zts-fake-tool"), Some(tool.clone()));
        assert!(tc.find("../zts-fake-tool").is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(tc.find("zts-fake-tool").is_none(), "a file without the exec bit is not a tool");
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(ToolCheck::with_path(".").find("Cargo.toml").is_none());
    }

    #[test]
    fn profile_requirements() {
        let mut p = Profile::new("x", AppKind::Windows, "a.exe", &"0".repeat(64));
        p.display.mode = DisplayMode::Gamescope;
        p.audio.mode = AudioMode::OutputOnly;
        let names: Vec<_> = requirements_for(&p).iter().map(|r| r.binary).collect();
        assert_eq!(names, ["bwrap", "wine", "wineserver", "gamescope", "pw-cat"]);
    }
}
