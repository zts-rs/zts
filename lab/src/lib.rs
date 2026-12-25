//! zts lab helpers: gating, decoy builds, result parsing and a report type
//! that keeps **containment** assertions (the boundary held) separate from
//! **telemetry** assertions (we saw it and the policy reacted).
//!
//! The tests themselves live in `tests/lab.rs` and only compile with
//! `--features lab`; they only execute with `ZTS_LAB=1` and the marker file.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Re-exported so lab tests build against the same (test-hooks) backend.
pub use zts_linux;

pub const MARKER_NAME: &str = "ZTS_LAB_MARKER";
pub const MARKER_MAGIC: &str = "zts-lab-marker-v1";

pub fn lab_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn marker_path() -> PathBuf {
    lab_dir().join(MARKER_NAME)
}

/// `Ok` only with `ZTS_LAB=1` and an intact marker file.
pub fn gate() -> Result<(), String> {
    if std::env::var("ZTS_LAB").as_deref() != Ok("1") {
        return Err("ZTS_LAB=1 is not set (lab tests are opt-in)".into());
    }
    match std::fs::read_to_string(marker_path()) {
        Ok(s) if s.starts_with(MARKER_MAGIC) => Ok(()),
        Ok(_) => Err(format!("{} does not start with {MARKER_MAGIC}", marker_path().display())),
        Err(e) => Err(format!("{}: {e}", marker_path().display())),
    }
}

/// Workspace `target/` directory, derived from the running test binary
/// (`target/<profile>/deps/<bin>`).
pub fn target_dir() -> PathBuf {
    if let Some(t) = std::env::var_os("CARGO_TARGET_DIR") {
        return PathBuf::from(t);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent()?.parent()?.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| lab_dir().join("../target"))
}

pub fn work_dir() -> PathBuf {
    target_dir().join("zts-lab")
}

pub struct Built {
    pub zts: PathBuf,
    pub zts_init: PathBuf,
    pub decoy: PathBuf,
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} failed ({}):\n{}", out.status, String::from_utf8_lossy(&out.stderr)))
    }
}

/// Let `make` write a program somewhere, and put it at `to` in one step: another process of the lab
/// may be copying or starting the one that is there now.
fn put(to: &Path, make: impl FnOnce(&Path) -> Result<(), String>) -> Result<(), String> {
    let new = to.with_extension(format!("{}.new", std::process::id()));
    make(&new)?;
    std::fs::rename(&new, to).map_err(|e| format!("{}: {e}", to.display()))
}

/// Build `zts`, `zts-init` (separate target dir, so it never waits on the
/// lock held by the running `cargo test`) and the Linux decoy. Once per process.
pub fn build_all() -> Result<&'static Built, String> {
    static B: OnceLock<Result<Built, String>> = OnceLock::new();
    B.get_or_init(|| {
        let work = work_dir();
        std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let bins = work.join("bins");
        run(Command::new(&cargo)
            .current_dir(lab_dir().join(".."))
            .args(["build", "--quiet", "-p", "zts-linux", "-p", "zts-cli", "--bins", "--target-dir"])
            .arg(&bins))?;
        let cc = zts_core::tools::ToolCheck::from_env()
            .find("cc")
            .ok_or("cc not found (install gcc) — needed to build the lab decoy")?;
        let decoy = work.join("zts-decoy");
        put(&decoy, |new| run(Command::new(cc).args(["-O2", "-Wall", "-o"]).arg(new).arg(lab_dir().join("decoys/decoy.c"))))?;
        Ok(Built { zts: bins.join("debug/zts"), zts_init: bins.join("debug/zts-init"), decoy })
    })
    .as_ref()
    .map_err(|e| e.clone())
}

/// Build the Windows decoy with MinGW. `Err` = tool missing or build failed.
pub fn build_win_decoy() -> Result<PathBuf, String> {
    let gcc = zts_core::tools::ToolCheck::from_env()
        .find(zts_core::tools::MINGW.binary)
        .ok_or("x86_64-w64-mingw32-gcc not found")?;
    let out = work_dir().join("win_decoy.exe");
    put(&out, |new| run(Command::new(gcc).args(["-O2", "-o"]).arg(new).arg(lab_dir().join("decoys/win_decoy.c")).arg("-lws2_32")))?;
    Ok(out)
}

/// Build the Windows launch-gate probe with MinGW. `Err` = tool missing or build failed.
pub fn build_win_probe() -> Result<PathBuf, String> {
    let gcc = zts_core::tools::ToolCheck::from_env()
        .find(zts_core::tools::MINGW.binary)
        .ok_or("x86_64-w64-mingw32-gcc not found")?;
    std::fs::create_dir_all(work_dir()).map_err(|e| e.to_string())?;
    let out = work_dir().join("zts-probe.exe");
    put(&out, |new| {
        run(Command::new(gcc)
            .args(["-O2", "-Wall", "-Wextra", "-Werror", "-municode", "-o"])
            .arg(new)
            .arg(lab_dir().join("decoys/win_probe.c"))
            .arg("-lws2_32"))
    })?;
    Ok(out)
}

/// `KEY value...` lines → (key, rest).
pub fn parse_results(s: &str) -> Vec<(String, String)> {
    s.lines()
        .filter_map(|l| {
            let mut it = l.splitn(2, ' ');
            let k = it.next()?.trim();
            (!k.is_empty()).then(|| (k.to_string(), it.next().unwrap_or("").trim().to_string()))
        })
        .collect()
}

pub fn values<'a>(r: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    r.iter().filter(|(k, _)| k == key).map(|(_, v)| v.as_str()).collect()
}

pub fn first<'a>(r: &'a [(String, String)], key: &str) -> Option<&'a str> {
    values(r, key).into_iter().next()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Pass,
    Fail,
    Skip,
}

/// Collects checks in two separate groups and fails the test at `finish`
/// if any containment or (non-skipped) telemetry check failed.
pub struct Report {
    name: String,
    containment: Vec<(String, Verdict, String)>,
    telemetry: Vec<(String, Verdict, String)>,
}

impl Report {
    pub fn new(name: &str) -> Self {
        Report { name: name.into(), containment: Vec::new(), telemetry: Vec::new() }
    }

    pub fn containment(&mut self, check: &str, ok: bool, detail: impl Into<String>) -> &mut Self {
        self.containment.push((check.into(), if ok { Verdict::Pass } else { Verdict::Fail }, detail.into()));
        self
    }

    pub fn containment_skipped(&mut self, check: &str, why: impl Into<String>) -> &mut Self {
        self.containment.push((check.into(), Verdict::Skip, why.into()));
        self
    }

    pub fn telemetry(&mut self, check: &str, ok: bool, detail: impl Into<String>) -> &mut Self {
        self.telemetry.push((check.into(), if ok { Verdict::Pass } else { Verdict::Fail }, detail.into()));
        self
    }

    pub fn telemetry_skipped(&mut self, check: &str, why: impl Into<String>) -> &mut Self {
        self.telemetry.push((check.into(), Verdict::Skip, why.into()));
        self
    }

    pub fn render(&self) -> String {
        let mut s = format!("=== {} ===\n", self.name);
        for (title, rows) in [("containment (boundary held)", &self.containment), ("telemetry (detected + policy response)", &self.telemetry)] {
            s.push_str(&format!("  {title}:\n"));
            if rows.is_empty() {
                s.push_str("    (none)\n");
            }
            for (c, v, d) in rows {
                let tag = match v {
                    Verdict::Pass => "PASS",
                    Verdict::Fail => "FAIL",
                    Verdict::Skip => "SKIP",
                };
                s.push_str(&format!("    [{tag}] {c}: {d}\n"));
            }
        }
        s
    }

    pub fn finish(&self) {
        let text = self.render();
        println!("{text}");
        let c_fail = self.containment.iter().filter(|r| r.1 == Verdict::Fail).count();
        let t_fail = self.telemetry.iter().filter(|r| r.1 == Verdict::Fail).count();
        assert!(c_fail == 0 && t_fail == 0, "{} containment and {} telemetry check(s) failed\n{text}", c_fail, t_fail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_parsing() {
        let r = parse_results("MODE fs\nHIDDEN /x 2\n\nVISIBLE /usr\nHIDDEN /y 2\n");
        assert_eq!(first(&r, "MODE"), Some("fs"));
        assert_eq!(values(&r, "HIDDEN"), ["/x 2", "/y 2"]);
    }

    #[test]
    fn report_keeps_groups_apart() {
        let mut r = Report::new("demo");
        r.containment("a", true, "ok").telemetry_skipped("b", "no seccomp");
        let s = r.render();
        assert!(s.find("containment").unwrap() < s.find("[PASS] a").unwrap());
        assert!(s.find("telemetry").unwrap() < s.find("[SKIP] b").unwrap());
        r.finish();
    }

    #[test]
    #[should_panic(expected = "1 containment")]
    fn containment_failure_fails() {
        Report::new("x").containment("boundary", false, "leaked").finish();
    }

    #[test]
    fn gate_requires_env() {
        if std::env::var("ZTS_LAB").as_deref() != Ok("1") {
            assert!(gate().is_err());
        }
        assert!(marker_path().is_file(), "marker file must ship with the lab");
    }

    #[test]
    fn a_program_being_built_again_can_still_be_copied_whole() {
        let dir = std::env::temp_dir().join(format!("zts-lab-put-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("program.exe");
        std::fs::write(&program, "old").unwrap();
        put(&program, |new| {
            std::fs::write(new, "").unwrap();
            assert_eq!(std::fs::read_to_string(&program).unwrap(), "old", "still whole while the new one is written");
            std::fs::write(new, "new").map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&program).unwrap(), "new");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
