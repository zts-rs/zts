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
    pub install_hint: &'static str,
    pub feature: Feature,
}

pub const BWRAP: ToolRequirement = ToolRequirement {
    name: "bubblewrap",
    binary: "bwrap",
    purpose: "namespace sandbox (mounts, pid/ipc/uts/net namespaces)",
    install_hint: "pacman -S bubblewrap",
    feature: Feature::Sandbox,
};
pub const WINE: ToolRequirement = ToolRequirement {
    name: "Wine",
    binary: "wine",
    purpose: "running Windows (.exe) apps",
    install_hint: "pacman -S wine (needs [multilib] for 32-bit apps)",
    feature: Feature::WindowsApps,
};
pub const GAMESCOPE: ToolRequirement = ToolRequirement {
    name: "gamescope",
    binary: "gamescope",
    purpose: "isolated nested display ([display] mode = \"gamescope\")",
    install_hint: "pacman -S gamescope",
    feature: Feature::Display,
};
pub const PW_CAT: ToolRequirement = ToolRequirement {
    name: "PipeWire pw-cat",
    binary: "pw-cat",
    purpose: "output-only audio relay ([audio] mode = \"output-only\")",
    install_hint: "pacman -S pipewire",
    feature: Feature::Audio,
};
pub const CC: ToolRequirement = ToolRequirement {
    name: "C compiler",
    binary: "cc",
    purpose: "building the lab decoys",
    install_hint: "pacman -S gcc",
    feature: Feature::LabBuild,
};
pub const MINGW: ToolRequirement = ToolRequirement {
    name: "MinGW-w64",
    binary: "x86_64-w64-mingw32-gcc",
    purpose: "building the Windows lab decoy",
    install_hint: "pacman -S mingw-w64-gcc",
    feature: Feature::LabWindowsBuild,
};

pub const WINESERVER: ToolRequirement = ToolRequirement {
    name: "Wine server",
    binary: "wineserver",
    purpose: "flushing the Wine prefix on clean exit",
    install_hint: "pacman -S wine",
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
                t.req.binary, t.req.purpose, t.req.install_hint
            )),
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_tool_exits_69() {
        let tc = ToolCheck::with_path("/nonexistent-zts-dir");
        let err = tc.require(&[WINE, GAMESCOPE]).unwrap_err();
        assert_eq!(err.exit_code(), crate::EX_UNAVAILABLE);
        let msg = err.to_string();
        assert!(msg.contains("wine") && msg.contains("gamescope") && msg.contains("pacman -S"), "{msg}");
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
