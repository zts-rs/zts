//! Which files of a title's box are offered as "the program to start" once an installer has run in it. Both backends
//! search their own box; what they leave out by name is the same.

/// How much one search looks at. A box that is larger still answers, with what was found until then.
pub const MAX_ENTRIES: usize = 200_000;
/// How many folders below the drive root are searched.
pub const MAX_DEPTH: usize = 12;
/// How many programs one answer holds.
pub const MAX_FOUND: usize = 200;

/// Folder names that never hold the program itself (compared without case).
const SKIPPED_FOLDERS: &[&str] = &["$recycle.bin", "system volume information", "package cache", "_commonredist", "_redist", "redist", "vcredist", "directx"];
/// Beginnings and parts of the names of uninstallers, runtimes, crash reporters and zts's own probe files.
const SKIPPED_STARTS: &[&str] = &["unins", "vcredist", "vc_redist", "dxsetup", "dxwebsetup", "dotnet", "ndp4", "oalinst", "physx", "windowsdesktop-runtime", "zts-probe"];
const SKIPPED_PARTS: &[&str] = &["crashhandler", "crashpad", "crashreport", "crashsender"];

/// Whether a file called `name` is worth offering: an `.exe` that is no uninstaller, runtime or crash reporter.
pub fn is_program_name(name: &str) -> bool {
    let n = name.to_lowercase();
    n.ends_with(".exe") && !SKIPPED_STARTS.iter().any(|s| n.starts_with(s)) && !SKIPPED_PARTS.iter().any(|s| n.contains(s))
}

/// Whether a folder called `name` is left out wherever it is.
pub fn is_skipped_folder(name: &str) -> bool {
    SKIPPED_FOLDERS.contains(&name.to_lowercase().as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_game_is_offered_and_what_comes_with_it_is_not() {
        for yes in ["game.exe", "Game.EXE", "pyrogenesis.exe", "Launcher.exe"] {
            assert!(is_program_name(yes), "{yes}");
        }
        for no in ["unins000.exe", "Uninstall.exe", "VC_redist.x64.exe", "UnityCrashHandler64.exe", "dxsetup.exe", "readme.txt", "zts-probe-1.exe"] {
            assert!(!is_program_name(no), "{no}");
        }
        assert!(is_skipped_folder("_CommonRedist") && !is_skipped_folder("bin"));
    }
}
