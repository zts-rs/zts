//! What became of a run, for the launcher: `zts run --report <file>` writes one of these when it ends.
//!
//! The exit code alone says too little (every refusal is a 1, a 65, a 69 or a 77, and a crash is a 1), and the
//! launcher has no terminal in which zts's own words could be read.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::needs;

/// A report is a few short texts; anything larger is not one.
const LIMIT: u64 = 64 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RunReport {
    /// Why zts refused the run or broke it off, in its own words.
    pub error: Option<String>,
    /// The title's own exit code (on Windows an NTSTATUS arrives as a negative number).
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// A decision of the run was `kill`.
    pub policy_stop: bool,
    /// How long the title itself ran, without zts's checks before it. `None`: it was never started.
    pub ran_ms: Option<u64>,
    /// What the title's own output says about its end. The title wrote it: it is shown, never acted on.
    pub clue: Option<String>,
    /// Something about this PC that keeps many apps from working and may be the reason.
    pub hint: Option<String>,
}

impl RunReport {
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        std::fs::write(path, serde_json::to_vec(self)?)
    }

    /// The report at `path`; `None` if there is none that can be read.
    pub fn load(path: &Path) -> Option<Self> {
        let mut text = Vec::new();
        File::open(path).ok()?.take(LIMIT + 1).read_to_end(&mut text).ok()?;
        if text.len() as u64 > LIMIT {
            return None;
        }
        serde_json::from_slice(&text).ok()
    }

    /// Why the title ended with an error, in words for someone who does not know the codes. `None`: nothing is known
    /// beyond the code itself.
    pub fn why_it_ended(&self) -> Option<String> {
        if self.exit_code == Some(0) {
            return None;
        }
        if self.clue.is_some() {
            return self.clue.clone();
        }
        let known = match (self.exit_code, self.signal) {
            (Some(code), _) if code < 0 => Some(windows_end(code as u32)),
            // zts-init and shells hand on a signal as 128 + its number.
            (Some(code @ 129..=159), _) if cfg!(not(windows)) => signal_end(code - 128),
            (None, Some(signal)) => signal_end(signal),
            _ => None,
        };
        match (known, &self.hint) {
            (Some(known), Some(hint)) => Some(format!("{known}. {}", sentence(hint))),
            (known, hint) => known.or_else(|| hint.clone()),
        }
    }
}

/// `text` with a capital letter at its start.
pub fn sentence(text: &str) -> String {
    let mut rest = text.chars();
    rest.next().map(|first| first.to_uppercase().chain(rest).collect()).unwrap_or_default()
}

fn windows_end(status: u32) -> String {
    let what = match status {
        0xC000_0135 => "a file it needs (a .dll) is missing",
        0xC000_0138 | 0xC000_0139 => "one of its .dll files is the wrong version",
        0xC000_007B => "one of its .dll files is damaged, or made for the other kind of Windows program (32-bit or 64-bit)",
        0xC000_0142 => "one of its .dll files could not start",
        0xC000_001D => "it needs a newer processor than this computer has",
        0xC000_0017 | 0xC000_012D => "there was not enough free memory",
        0xE043_4352 => "it crashed (an error in its .NET code)",
        _ => "it crashed",
    };
    format!("{what} (code 0x{status:08X})")
}

fn signal_end(signal: i32) -> Option<String> {
    Some(match signal {
        4 => "it needs a newer processor than this computer has (signal 4)".into(),
        5 | 6 | 7 | 8 | 11 | 31 => format!("it crashed (signal {signal})"),
        _ => return None,
    })
}

/// What the end of a program's output (stderr) says about why it ended, if it is one of the messages that name the
/// cause: a missing library, a too old system. Anything else a game prints is noise.
pub fn clue(output: &str) -> Option<String> {
    for line in output.lines() {
        if let Some(version) = between(line, "version `GLIBC_", "' not found") {
            return Some(format!("it needs a newer Linux system (GLIBC_{})", plain(version)));
        }
        if line.contains("Wine Mono is not installed") {
            return Some("it is made for the .NET Framework, which Wine only has with the wine-mono package".into());
        }
        if let Some(library) = between(line, "error while loading shared libraries: ", ":") {
            return Some(format!("{} is missing", plain(library)));
        }
    }
    let missing = missing_dlls(output);
    (!missing.is_empty()).then(|| needs::are_missing(&missing))
}

/// The `.dll` files that Wine did not find and that kept the program from starting.
pub fn missing_dlls(output: &str) -> Vec<String> {
    // Wine names every library it did not find, also for a part the program can do without.
    if !output.contains("err:module:loader_init Importing dlls for") {
        return Vec::new();
    }
    let mut missing: Vec<String> = Vec::new();
    for library in output.lines().filter_map(|line| between(line, "err:module:import_dll Library ", " (which is needed by")) {
        let library = plain(library);
        if !missing.contains(&library) {
            missing.push(library);
        }
    }
    missing
}

fn between<'a>(line: &'a str, from: &str, to: &str) -> Option<&'a str> {
    Some(line.split_once(from)?.1.split_once(to)?.0)
}

/// Why a title without a window could not go on: it asked for one.
pub fn no_window_clue(output: &str) -> Option<String> {
    const SAYS: &[&str] = &["cannot open display", "can't open display", "unable to open display", "could not open display", "cannot connect to x server", "failed to open display", "no protocol specified", "could not connect to display", "missing x server or $display", "couldn't open x11 display"];
    let output = output.to_lowercase();
    SAYS.iter().any(|says| output.contains(says)).then(|| "it needs a window, and this app has none: turn Window on in its settings".into())
}

/// A name a title wrote, for the page and the terminal: printable ASCII and letters only, and short.
pub(crate) fn plain(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_graphic() || *c == ' ' || c.is_alphanumeric()).take(60).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_that_found_no_screen_says_so_in_many_ways() {
        for says in ["browser_x64: cannot connect to X server ", "Error: Can't open display: ", "Gtk-WARNING **: cannot open display: ", "qt.qpa.xcb: could not connect to display"] {
            assert!(no_window_clue(says).unwrap().contains("Window"), "{says}");
        }
        assert_eq!(no_window_clue("display settings loaded"), None);
    }

    #[test]
    fn a_missing_library_is_named() {
        let linux = "starting\n/app/game: error while loading shared libraries: libSDL2-2.0.so.0: cannot open shared object file: No such file or directory\n";
        assert_eq!(clue(linux).as_deref(), Some("libSDL2-2.0.so.0 is missing"));

        let wine = "MESA-EGL: warning: egl: failed to create dri2 screen\n\
                    0024:err:module:import_dll Library d3dx9_43.dll (which is needed by L\"Z:\\\\app\\\\game.exe\") not found\n\
                    0024:err:module:import_dll Library XINPUT1_3.dll (which is needed by L\"Z:\\\\app\\\\game.exe\") not found\n\
                    0024:err:module:loader_init Importing dlls for L\"Z:\\\\app\\\\game.exe\" failed, status c0000135\n";
        assert_eq!(clue(wine).as_deref(), Some("d3dx9_43.dll and XINPUT1_3.dll are missing"));
        assert_eq!(missing_dlls(wine), ["d3dx9_43.dll", "XINPUT1_3.dll"]);
        assert_eq!(missing_dlls(linux), [""; 0]);
    }

    /// Wine also says so about parts of a program that it can do without; only a program that then could not start
    /// (`loader_init`) ended because of it.
    #[test]
    fn a_library_the_program_did_without_is_no_cause() {
        let wine = "0024:err:module:import_dll Library extra.dll (which is needed by L\"Z:\\\\app\\\\plugin.dll\") not found\nlevel 1 loaded\n";
        assert_eq!(clue(wine), None);
        assert_eq!(missing_dlls(wine), [""; 0]);
        assert_eq!(clue("[gamescope] [Info]  vulkan: selecting physical device\nALSA lib pcm.c: Unknown PCM\n"), None);
        assert_eq!(clue(""), None);
    }

    #[test]
    fn a_dotnet_program_without_mono_says_what_to_install() {
        let mono = "0024:err:mscoree:CLRRuntimeInfo_GetRuntimeHost Wine Mono is not installed\n";
        let says = clue(mono).unwrap();
        assert!(says.contains(".NET Framework") && says.contains("wine-mono"), "{says}");
    }

    #[test]
    fn a_game_made_for_a_newer_linux_says_so() {
        let glibc = "./game: /usr/lib/libc.so.6: version `GLIBC_2.99' not found (required by ./game)\n";
        assert_eq!(clue(glibc).as_deref(), Some("it needs a newer Linux system (GLIBC_2.99)"));
    }

    /// The text comes from the title: it is cut, and control characters never reach the page or a terminal.
    #[test]
    fn a_clue_is_short_and_plain() {
        let long = format!("x: error while loading shared libraries: {}: cannot open shared object file\n", "a".repeat(5000));
        assert!(clue(&long).unwrap().chars().count() <= 220, "{}", clue(&long).unwrap().len());
        let escape = "x: error while loading shared libraries: lib\u{1b}[31m\u{202e}a.so: cannot open shared object file\n";
        assert_eq!(clue(escape).as_deref(), Some("lib[31ma.so is missing"));
        let many: String = (0..40).map(|n| format!("0024:err:module:import_dll Library a{n}.dll (which is needed by L\"g\") not found\n")).collect::<String>() + "0024:err:module:loader_init Importing dlls for L\"g\" failed, status c0000135\n";
        assert_eq!(clue(&many).as_deref(), Some("a0.dll, a1.dll, a2.dll and 37 more are missing"));
    }

    #[test]
    fn the_well_known_ways_a_windows_program_dies_are_told_in_words() {
        let ended = |code: u32| RunReport { exit_code: Some(code as i32), ran_ms: Some(10), ..RunReport::default() }.why_it_ended();
        for (code, says) in [
            (0xC000_0135, "missing"),
            (0xC000_0139, "wrong version"),
            (0xC000_007B, "32-bit"),
            (0xC000_0005, "crashed"),
            (0xC000_0409, "crashed"),
            (0xE06D_7363, "crashed"),
            (0xE043_4352, ".NET"),
            (0xC000_001D, "processor"),
            (0xC000_012D, "memory"),
        ] {
            let why = ended(code).unwrap_or_else(|| panic!("0x{code:08X} says nothing"));
            assert!(why.contains(says), "0x{code:08X}: {why}");
            assert!(why.contains(&format!("0x{code:08X}")), "the code is there to search for: {why}");
        }
        // An unknown NTSTATUS is still a crash that can be looked up; a program's own small code is not explained.
        assert!(ended(0xC000_9999).unwrap().contains("0xC0009999"));
        assert_eq!(ended(1), None);
        assert_eq!(ended(0), None);
    }

    #[test]
    fn a_linux_program_ended_by_a_signal_says_which() {
        let ended = |signal: i32| RunReport { signal: Some(signal), ran_ms: Some(10), ..RunReport::default() }.why_it_ended();
        assert!(ended(11).unwrap().contains("crashed"));
        assert!(ended(6).unwrap().contains("crashed"));
        assert!(ended(4).unwrap().contains("processor"));
        assert_eq!(ended(15), None, "someone asked it to end");
        // zts-init and shells forward a signal as 128 + its number.
        let coded = |code: i32| RunReport { exit_code: Some(code), ran_ms: Some(10), ..RunReport::default() }.why_it_ended();
        if cfg!(not(windows)) {
            assert!(coded(139).unwrap().contains("crashed"));
        }
    }

    /// What may be the reason is told after what is known, and alone when nothing is.
    #[test]
    fn a_hint_about_the_pc_is_added_to_what_is_known() {
        let ended = |code: i32, clue: Option<&str>| RunReport { exit_code: Some(code), clue: clue.map(Into::into), hint: Some("this PC has no graphics driver".into()), ..RunReport::default() }.why_it_ended();
        assert_eq!(ended(0xC000_0005_u32 as i32, None).as_deref(), Some("it crashed (code 0xC0000005). This PC has no graphics driver"));
        assert_eq!(ended(1, None).as_deref(), Some("this PC has no graphics driver"));
        assert_eq!(ended(1, Some("a.dll is missing")).as_deref(), Some("a.dll is missing"), "the reason is known");
        assert_eq!(ended(0, None), None);
    }

    #[test]
    fn what_the_program_said_itself_wins_over_its_code() {
        let r = RunReport { exit_code: Some(127), clue: Some("libfoo.so is missing".into()), ran_ms: Some(10), ..RunReport::default() };
        assert_eq!(r.why_it_ended().as_deref(), Some("libfoo.so is missing"));
        // A clean end needs no reason, whatever was printed on the way.
        let fine = RunReport { exit_code: Some(0), clue: Some("libfoo.so is missing".into()), ran_ms: Some(10), ..RunReport::default() };
        assert_eq!(fine.why_it_ended(), None);
    }

    #[test]
    fn a_report_is_read_back_and_anything_else_is_none() {
        let dir = std::env::temp_dir().join(format!("zts-report-{}", crate::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("run.json");
        assert_eq!(RunReport::load(&path), None, "none yet");
        let report = RunReport { error: Some("a \"quoted\" reason\n  - one".into()), exit_code: Some(-1073741515), policy_stop: true, ..RunReport::default() };
        report.save(&path).unwrap();
        assert_eq!(RunReport::load(&path), Some(report));
        RunReport::default().save(&path).unwrap();
        assert_eq!(RunReport::load(&path), Some(RunReport::default()), "a second run replaces the first one's");
        std::fs::write(&path, b"{ half").unwrap();
        assert_eq!(RunReport::load(&path), None);
        std::fs::write(&path, vec![b' '; LIMIT as usize + 1]).unwrap();
        assert_eq!(RunReport::load(&path), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
