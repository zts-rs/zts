//! Taking a downloaded archive apart on Windows: with 7-Zip or WinRAR's UnRAR from the folder it was installed to, or
//! the 7-Zip that zts's installer brings, or with the `tar.exe` of Windows. Only programs that an administrator put there are started.

use zts_core::unpack::Program;

use crate::winpath;

/// Where an installed program says it is (`HKEY_LOCAL_MACHINE`).
#[derive(Debug, Default, Clone)]
pub struct Installed {
    /// `Path64` or `Path` of 7-Zip: its folder.
    pub seven_zip: Option<String>,
    /// `exe64` or `exe32` of WinRAR: its program.
    pub winrar: Option<String>,
    /// The folder of zts itself.
    pub zts: Option<String>,
}

/// Where `program` can be, the best place first.
pub fn places(program: Program, system_drive: char, windows_dir: &str, installed: &Installed) -> Vec<String> {
    let programs = |folder: &str| [format!("{system_drive}:\\Program Files\\{folder}"), format!("{system_drive}:\\Program Files (x86)\\{folder}")];
    let folders = |told: Option<String>, usual: &str| told.into_iter().chain(programs(usual)).filter(|f| zts_core::profile::validate_windows_path(f).is_ok());
    match program {
        Program::SevenZip => folders(installed.seven_zip.as_ref().map(|f| f.trim_end_matches('\\').to_string()), "7-Zip")
            .chain(installed.zts.as_ref().map(|f| winpath::join(f, "7-Zip")))
            .map(|f| winpath::join(&f, "7z.exe"))
            .collect(),
        Program::Unrar => {
            let told = installed.winrar.as_ref().and_then(|exe| exe.rsplit_once('\\')).map(|(folder, _)| folder.to_string());
            folders(told, "WinRAR").map(|f| winpath::join(&f, "UnRAR.exe")).collect()
        }
        // (It is libarchive's.)
        Program::Bsdtar => vec![winpath::join(&winpath::join(windows_dir, "System32"), "tar.exe")],
        Program::Tar | Program::Unzip => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_looked_for_where_it_says_it_is_and_where_it_usually_is() {
        let told = Installed { seven_zip: Some("D:\\Tools\\7-Zip\\".into()), winrar: Some("D:\\WinRAR\\WinRAR.exe".into()), zts: None };
        let at = |program, told: &Installed| places(program, 'C', "C:\\Windows", told);
        assert_eq!(at(Program::SevenZip, &told)[..2], ["D:\\Tools\\7-Zip\\7z.exe", "C:\\Program Files\\7-Zip\\7z.exe"]);
        assert_eq!(at(Program::SevenZip, &Installed::default()), ["C:\\Program Files\\7-Zip\\7z.exe", "C:\\Program Files (x86)\\7-Zip\\7z.exe"]);
        // The one that came with zts, after one the user may keep up to date.
        let ours = Installed { zts: Some("C:\\Program Files\\zts".into()), ..Installed::default() };
        assert_eq!(at(Program::SevenZip, &ours)[1..], ["C:\\Program Files (x86)\\7-Zip\\7z.exe", "C:\\Program Files\\zts\\7-Zip\\7z.exe"]);
        assert_eq!(at(Program::Unrar, &ours).len(), 2);
        assert_eq!(at(Program::Unrar, &told)[0], "D:\\WinRAR\\UnRAR.exe");
        assert_eq!(at(Program::Bsdtar, &told), ["C:\\Windows\\System32\\tar.exe"]);
        // Another computer, or a folder relative to who knows what.
        for odd in ["\\\\server\\share", "7-Zip", ""] {
            assert_eq!(at(Program::SevenZip, &Installed { seven_zip: Some(odd.into()), ..told.clone() }).len(), 2, "{odd}");
        }
    }
}
