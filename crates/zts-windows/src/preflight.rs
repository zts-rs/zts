//! Windows preflight: the core checks (hashes, manifest, PE) plus a walk
//! of the title's files that refuses any reparse point (symlinks, junctions,
//! cloud placeholders, app execution aliases, …) and any alternate data stream.

use std::fs;
use std::path::Path;

use zts_core::preflight::{ManifestEntry, PreflightChecker, PreflightReport, Verified};
use zts_core::{Result, ZtsError};

use crate::host::FileProbe;

pub struct WindowsPreflight<'a> {
    pub core: PreflightChecker<'a>,
    pub probe: &'a dyn FileProbe,
}

impl WindowsPreflight<'_> {
    pub fn run(&self) -> Result<PreflightReport> {
        Ok(self.run_recording()?.0)
    }

    /// See [`PreflightChecker::run_recording`]. The walk for links and streams reads no contents and is always done.
    pub fn run_recording(&self) -> Result<(PreflightReport, Verified)> {
        let (mut report, stamps) = self.core.run_recording()?;
        // The manifest records symlinks without following them; on Windows
        // any link in the title is refused.
        if let Some(m) = self.core.manifest {
            for (rel, e) in &m.files {
                if let ManifestEntry::Symlink { .. } = e {
                    report.problems.push(format!("{rel}: symbolic links are not allowed in a Windows title"));
                }
            }
        }
        let mut problems = Vec::new();
        self.walk(self.core.app_root, self.core.app_root, &mut problems)?;
        if self.core.mods_root.exists() {
            self.walk(self.core.mods_root, self.core.mods_root, &mut problems)?;
        }
        for p in problems {
            if !report.problems.contains(&p) {
                report.problems.push(p);
            }
        }
        Ok((report, stamps))
    }

    fn walk(&self, root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
        let rd = fs::read_dir(dir).map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
        for e in rd {
            let e = e.map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
            let p = e.path();
            let rel = p.strip_prefix(root).unwrap_or(&p).display().to_string();
            let io = |what: &str, err| ZtsError::io(format!("{what} {}", p.display()), err);
            let md = fs::symlink_metadata(&p).map_err(|err| io("reading", err))?;
            let reparse = self.probe.is_reparse_point(&p).map_err(|err| io("checking", err))?;
            if md.file_type().is_symlink() || reparse {
                out.push(format!("{rel}: reparse point (link, junction or placeholder) is not allowed; it is never followed"));
                continue;
            }
            for s in self.probe.alternate_streams(&p).map_err(|err| io("listing streams of", err))? {
                // Zone.Identifier (mark of the web) is metadata, not content.
                if !s.eq_ignore_ascii_case(":Zone.Identifier:$DATA") {
                    out.push(format!("{rel}: alternate data stream {s} is not allowed"));
                }
            }
            if md.is_dir() {
                self.walk(root, &p, out)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io;
    use std::path::PathBuf;
    use zts_core::canary::random_token;
    use zts_core::hash::sha256_bytes;
    use zts_core::preflight::Manifest;
    use zts_core::profile::{AppKind, Profile};

    #[derive(Default)]
    struct Probe {
        reparse: BTreeSet<PathBuf>,
        streams: BTreeMap<PathBuf, Vec<String>>,
    }
    impl FileProbe for Probe {
        fn is_reparse_point(&self, p: &Path) -> io::Result<bool> {
            Ok(self.reparse.contains(p))
        }
        fn alternate_streams(&self, p: &Path) -> io::Result<Vec<String>> {
            Ok(self.streams.get(p).cloned().unwrap_or_default())
        }
    }

    fn app() -> (PathBuf, PathBuf, Profile, Manifest) {
        let d = std::env::temp_dir().join(format!("zts-wpf-{}", random_token()));
        let files = d.join("files");
        fs::create_dir_all(files.join("data")).unwrap();
        fs::write(files.join("Game.exe"), b"not really a PE").unwrap();
        fs::write(files.join("data/level.pak"), b"lvl").unwrap();
        let p = Profile::new("demo", AppKind::Linux, "Game.exe", &sha256_bytes(b"not really a PE"));
        let m = Manifest::generate(&files).unwrap();
        (d, files, p, m)
    }

    fn run(files: &Path, p: &Profile, m: &Manifest, probe: &Probe) -> PreflightReport {
        let mods = files.parent().unwrap().join("mods");
        WindowsPreflight { core: PreflightChecker { profile: p, app_root: files, mods_root: &mods, manifest: Some(m), verified: None }, probe }.run().unwrap()
    }

    #[test]
    fn clean_tree_passes() {
        let (d, files, p, m) = app();
        let r = run(&files, &p, &m, &Probe::default());
        assert!(r.passed(), "{:?}", r.blocking());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn reparse_points_and_streams_are_refused() {
        let (d, files, p, m) = app();
        let mut probe = Probe::default();
        probe.reparse.insert(files.join("data"));
        probe.streams.insert(files.join("Game.exe"), vec![":Zone.Identifier:$DATA".into(), ":payload:$DATA".into()]);
        let r = run(&files, &p, &m, &probe);
        let b = r.blocking();
        assert!(b.iter().any(|m| m.contains("reparse") && m.contains("data")), "{b:?}");
        assert!(b.iter().any(|m| m.contains("alternate data stream") && m.contains("payload")), "{b:?}");
        fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused_even_if_recorded_in_the_manifest() {
        let (d, files, p, _) = app();
        std::os::unix::fs::symlink("Game.exe", files.join("link.exe")).unwrap();
        let m = Manifest::generate(&files).unwrap();
        let r = run(&files, &p, &m, &Probe::default());
        assert!(r.blocking().iter().any(|x| x.contains("link.exe")), "{:?}", r.blocking());
        fs::remove_dir_all(d).unwrap();
    }
}
