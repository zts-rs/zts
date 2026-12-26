//! Taking a downloaded archive apart on Linux: the program that does it runs in a sandbox of its own, without a network. It
//! sees the parts of the archive, the folder it writes to and the programs of the system.

use std::ffi::OsString;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use zts_core::tools::{self, ToolCheck};
use zts_core::unpack::{Host, Program};
use zts_core::{Result, ZtsError};

use crate::allowed;
use crate::bwrap::{bwrap_supports, BwrapBuilder, HostGuard};

pub struct Unpacker {
    bwrap: PathBuf,
    disable_userns: bool,
    tools: ToolCheck,
}

impl Unpacker {
    /// Refuses with the reason when this computer can make no sandbox: nothing is unpacked without one.
    pub fn new(zts: Option<&Path>) -> Result<Unpacker> {
        let tools = ToolCheck::from_env();
        let found = tools.require(&[tools::BWRAP])?;
        let bwrap = found[0].path.clone().expect("required");
        allowed::sandbox(&bwrap, zts).map_err(ZtsError::Sandbox)?;
        Ok(Unpacker { disable_userns: bwrap_supports(&bwrap, "--disable-userns"), bwrap, tools })
    }

    fn argv(&self, tool: &Path, arguments: &[OsString], archive: &[PathBuf], out: &Path) -> Result<Vec<String>> {
        let whole = |p: &Path| std::fs::canonicalize(p).map_err(|e| ZtsError::io(format!("reading {}", p.display()), e));
        let text = |p: &Path| p.to_str().map(str::to_string).ok_or_else(|| ZtsError::Unsupported(format!("{}: its name is not UTF-8. Rename it and try again", p.display())));
        let (tool, out) = (whole(tool)?, whole(out)?);
        let mut shown = vec![tool.clone(), out.clone()];
        for part in archive {
            shown.push(whole(part)?);
        }
        let mut b = BwrapBuilder::new(self.bwrap.clone(), HostGuard::from_env(shown));
        b.isolation(self.disable_userns);
        b.system_base()?;
        b.proc("/proc").dev("/dev").tmpfs("/tmp");
        if !tool.starts_with("/usr") {
            b.ro_bind(&tool, &text(&tool)?)?;
        }
        // Every part is where the program looks for it: next to the first one, under its own name.
        for part in archive {
            b.ro_bind(&whole(part)?, &format!("{IN}/{}", text(Path::new(part.file_name().unwrap_or_default()))?))?;
        }
        b.bind(&out, OUT)?;
        b.setenv("PATH", "/usr/bin:/bin").setenv("LC_ALL", "C.UTF-8").setenv("HOME", "/tmp").chdir(OUT);
        let mut command = vec![text(&tool)?];
        for word in arguments {
            command.push(word.to_str().map(str::to_string).ok_or_else(|| ZtsError::Unsupported("the archive's name is not UTF-8. Rename it and try again".into()))?);
        }
        Ok(b.finish(&command)?.argv)
    }
}

/// Where the archive and the folder are in the sandbox: nothing there tells where they are outside.
const IN: &str = "/in";
const OUT: &str = "/out";

impl Host for Unpacker {
    fn find(&self, program: Program) -> Option<PathBuf> {
        program.names().iter().find_map(|name| self.tools.find(name))
    }

    fn places(&self, archive: &Path, _: &Path) -> (PathBuf, PathBuf) {
        (Path::new(IN).join(archive.file_name().unwrap_or_default()), OUT.into())
    }

    fn command(&self, tool: &Path, arguments: &[OsString], archive: &[PathBuf], out: &Path) -> Result<Command> {
        let argv = self.argv(tool, arguments, archive, out)?;
        let mut command = Command::new(&argv[0]);
        command.args(&argv[1..]).env_clear();
        Ok(command)
    }

    fn names_of(&self, file: &Path) -> io::Result<u64> {
        std::fs::symlink_metadata(file).map(|m| m.nlink())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zts_core::archive::Archive;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn dir() -> Dir {
        let d = std::env::temp_dir().join(format!("zts-unpacker-{}", zts_core::canary::random_token()));
        fs::create_dir_all(d.join("out")).unwrap();
        Dir(d)
    }

    #[test]
    fn the_program_sees_the_archive_and_the_folder_and_has_no_network() {
        let d = dir();
        for name in ["a b.part1.rar", "a b.part2.rar", "private.txt"] {
            fs::write(d.0.join(name), "x").unwrap();
        }
        let unpacker = Unpacker { bwrap: "/usr/bin/bwrap".into(), disable_userns: true, tools: ToolCheck::from_env() };
        let parts = Archive::at(&d.0.join("a b.part2.rar")).unwrap().unwrap().volumes;
        let argv = unpacker.argv(Path::new("/usr/bin/env"), &["x".into()], &parts, &d.0.join("out")).unwrap();
        let all = argv.join("\n");
        for needed in ["--unshare-net", "--die-with-parent", "--clearenv", "--new-session", "--disable-userns"] {
            assert!(argv.iter().any(|a| a == needed), "{needed}");
        }
        let here = fs::canonicalize(&d.0).unwrap();
        for n in [1, 2] {
            assert!(all.contains(&format!("--ro-bind\n{0}/a b.part{n}.rar\n/in/a b.part{n}.rar", here.display())), "{all}");
        }
        assert!(all.contains(&format!("--bind\n{}/out\n/out", here.display())));
        assert_eq!(all.matches(here.to_str().unwrap()).count(), 3, "nothing else of that folder: {all}");
    }

    /// With the real programs of this computer, as far as there are any.
    #[test]
    fn a_real_archive_is_unpacked_in_the_sandbox() {
        let Ok(unpacker) = Unpacker::new(None) else { return eprintln!("skipped: no sandbox here") };
        let d = dir();
        fs::create_dir_all(d.0.join("Valley")).unwrap();
        fs::write(d.0.join("Valley/valley.exe"), "MZ").unwrap();
        let made = Command::new("tar").args(["-czf", "a [1]*.tar.gz", "Valley"]).current_dir(&d.0).status();
        if !made.is_ok_and(|s| s.success()) {
            return eprintln!("skipped: no tar here");
        }
        let archive = Archive::at(&d.0.join("a [1]*.tar.gz")).unwrap().unwrap();
        zts_core::unpack::unpack(&archive, &d.0.join("out"), None, &unpacker, &|_| {}).unwrap();
        assert_eq!(fs::read_to_string(d.0.join("out/Valley/valley.exe")).unwrap(), "MZ");
    }
}
