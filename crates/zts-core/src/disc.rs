//! Images of discs in the kinds that older downloads come in: `.bin` with a `.cue`, `.mdf` with a `.mds`, `.img` with a
//! `.ccd`, `.nrg`. Most of them hold each sector as it lies on the disc, with what a drive needs around the data of the
//! files. The programs that take archives apart know only the plain kind (`.iso`), so zts leaves the rest away for them.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::preflight::{Manifest, ManifestEntry};
use crate::programs::is_installer_part;

/// How much of a sector is data of the files.
const DATA: usize = 2048;
/// The sector that says what kind of disc it is.
const SAYS: u64 = 16;
/// How long a sector is and where the data begins in it: plain; with what is around it on a disc (mode 1, mode 2), also
/// with the subchannel after it (`.mdf`); without the first 16 bytes.
const SECTORS: [(u64, u64); 6] = [(2048, 0), (2352, 16), (2352, 24), (2448, 16), (2448, 24), (2336, 8)];
/// The sectors before the first one: `.nrg` can have the pause of two seconds.
const GAPS: [u64; 2] = [0, 150];

/// The file in which Wine looks for the name of the drive that a folder is shown as.
pub const LABEL: &str = ".windows-label";
/// What a disc has that starts by itself.
const STARTS: &str = "autorun.inf";

/// Where the data of the files is in an image.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    start: u64,
    sector: u64,
    data: u64,
}

impl Layout {
    /// `None`: this is no image of a disc with files on it.
    pub fn of(image: &mut (impl Read + Seek)) -> io::Result<Option<Layout>> {
        for gap in GAPS {
            for (sector, data) in SECTORS {
                image.seek(SeekFrom::Start((gap + SAYS) * sector + data))?;
                let mut says = Vec::new();
                image.by_ref().take(6).read_to_end(&mut says)?;
                if matches!(says.get(1..), Some(b"CD001" | b"BEA01")) {
                    return Ok(Some(Layout { start: gap * sector, sector, data }));
                }
            }
        }
        Ok(None)
    }

    /// Other programs can read it as it is.
    pub fn is_plain(&self) -> bool {
        self.start == 0 && self.sector == DATA as u64
    }

    /// What the disc is called: the name with small letters too, if it has one, as Windows shows it.
    pub fn label(&self, image: &mut (impl Read + Seek)) -> io::Result<Option<String>> {
        let mut label = None;
        for sector in SAYS..SAYS + 16 {
            image.seek(SeekFrom::Start(self.start + sector * self.sector + self.data))?;
            let mut says = Vec::new();
            image.by_ref().take(DATA as u64).read_to_end(&mut says)?;
            let (Some(b"CD001"), Some(name)) = (says.get(1..6), says.get(40..72)) else { break };
            let name: String = match says[0] {
                1 => name.iter().map(|b| char::from(*b)).collect(),
                2 if matches!(says.get(88..91), Some(b"%/@" | b"%/C" | b"%/E")) => {
                    char::decode_utf16(name.as_chunks::<2>().0.iter().map(|two| u16::from_be_bytes(*two))).flatten().collect()
                }
                255 => break,
                _ => continue,
            };
            let name: String = name.chars().filter(|c| !c.is_control()).collect();
            label = Some(name.trim().to_string()).filter(|name| !name.is_empty()).or(label);
        }
        Ok(label)
    }

    /// Writes the data of all sectors, one after the other. (Music at the end of the disc becomes noise that no file is in.)
    pub fn plain(&self, image: &mut (impl Read + Seek), to: &mut impl Write) -> io::Result<()> {
        image.seek(SeekFrom::Start(self.start))?;
        let (sector, data) = (self.sector as usize, self.data as usize);
        let mut some = Vec::new();
        loop {
            some.clear();
            image.by_ref().take(self.sector * 256).read_to_end(&mut some)?;
            let mut done = 0;
            for one in some.chunks_exact(sector) {
                to.write_all(&one[data..data + DATA])?;
                done += sector;
            }
            if done < sector * 256 {
                return Ok(());
            }
        }
    }
}

/// Has the folder `unpacked` keep what the image `image` was called, for [`root_above`] and Wine.
pub fn keep_label(image: &Path, unpacked: &Path) -> io::Result<()> {
    let mut image = File::open(image)?;
    let label = match Layout::of(&mut image)? {
        Some(layout) => layout.label(&mut image)?,
        None => None,
    };
    label.map_or(Ok(()), |label| note_label(unpacked, &label))
}

/// Has the folder `root` say that it was a disc called `label`, if it does not have such a file already.
pub fn note_label(root: &Path, label: &str) -> io::Result<()> {
    match File::create_new(root.join(LABEL)) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        file => writeln!(file?, "{label}"),
    }
}

/// The first line [`keep_label`] wrote into the disc's folder `root`, as long as a disc's name can be.
#[cfg(unix)]
pub fn kept_label(root: &Path) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    // (The app may have put a link or a pipe there.)
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(root.join(LABEL)).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut label = Vec::new();
    file.take(256).read_to_end(&mut label).ok()?;
    let label: String = String::from_utf8_lossy(&label).lines().next()?.trim().chars().take(32).collect();
    Some(label).filter(|label| !label.is_empty())
}

/// Whether the disc that is open at `root` holds nothing that the app with the files `known` does not have already, by
/// name and size: its own disc, or another one of the same game. What belongs to its installer `setup` counts as known: zts
/// gives that room back ([`crate::store::Store::free_spare`]).
pub fn has_only(root: &Path, known: &Manifest, setup: &str) -> bool {
    let last = |path: &str| path.rsplit('/').next().unwrap_or_default().to_lowercase();
    let known: HashSet<(String, u64)> = known.files.iter().filter_map(|(path, entry)| match entry {
        ManifestEntry::File { size, .. } => Some((last(path), *size)),
        _ => None,
    }).collect();
    let mut any = false;
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(folder) else { return false };
        for entry in entries {
            // (Of a link this says neither file nor folder.)
            let Some((entry, about)) = entry.ok().and_then(|e| e.metadata().ok().map(|m| (e, m))) else { return false };
            let name = entry.file_name().to_string_lossy().into_owned();
            if about.is_dir() {
                folders.push(entry.path());
            } else if about.is_file() && known.contains(&(name.to_lowercase(), about.len())) {
                any = true;
            } else if !(about.is_file() && is_installer_part(setup, &name)) {
                return false;
            }
        }
    }
    any
}

/// Whether `folder` is what was on a disc.
pub fn is_root(folder: &Path) -> bool {
    let says = |name: &str| name == LABEL || name.eq_ignore_ascii_case(STARTS);
    std::fs::read_dir(folder).into_iter().flatten().flatten().any(|e| e.file_name().to_str().is_some_and(says) && e.file_type().is_ok_and(|t| t.is_file()))
}

/// The disc that `file` came on: the nearest folder above it that is one, no higher than `top`.
pub fn root_above(file: &Path, top: &Path) -> Option<PathBuf> {
    file.ancestors().skip(1).take_while(|folder| folder.starts_with(top)).find(|folder| is_root(folder)).map(Path::to_path_buf)
}

/// Whether `name` ends like an image. What is in the file says whether it is one: games have such files of their own.
pub fn may_be_image(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, ending)| !stem.is_empty() && ["bin", "img", "mdf", "nrg"].iter().any(|e| ending.eq_ignore_ascii_case(e)))
}

/// What the file `path` holds, if it is named like an image and is one.
pub fn image_at(path: &Path) -> io::Result<Option<Layout>> {
    if !path.file_name().and_then(|n| n.to_str()).is_some_and(may_be_image) {
        return Ok(None);
    }
    Layout::of(&mut File::open(path)?)
}

/// Writes the image at `from` to the new file `to` in the plain kind.
pub fn write_plain(layout: Layout, from: &Path, to: &Path) -> io::Result<()> {
    let mut plain = BufWriter::with_capacity(1 << 20, File::create_new(to)?);
    layout.plain(&mut File::open(from)?, &mut plain)?;
    plain.flush()
}

/// The image that the small file `name` next to it (a `.cue`, `.mds` or `.ccd` that says `text`) belongs to, among the files
/// `all` there; `Err`: how it is called, and it is not there. `None`: `name` is no such file.
pub fn named_by(name: &str, text: &str, all: &[String]) -> Option<Result<String, String>> {
    let (stem, ending) = name.rsplit_once('.')?;
    let usual = match ending.to_lowercase().as_str() {
        "cue" => "bin",
        "mds" => "mdf",
        "ccd" => "img",
        _ => return None,
    };
    let said = || {
        let files = || text.lines().map(str::trim).filter(|line| line.get(..5).is_some_and(|word| word.eq_ignore_ascii_case("file ")));
        let line = files().find(|line| line.to_lowercase().ends_with("binary")).or_else(|| files().next())?[5..].trim();
        let path = match line.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next()?,
            None => line.rsplit_once(' ').map_or(line, |(path, _)| path),
        };
        path.rsplit(['/', '\\']).next().map(str::to_string)
    };
    let beside = format!("{stem}.{usual}");
    let said = if usual == "bin" { said().unwrap_or_else(|| beside.clone()) } else { beside.clone() };
    let there = |wanted: &str| all.iter().find(|n| n.to_lowercase() == wanted.to_lowercase()).cloned();
    Some(there(&said).or_else(|| there(&beside)).ok_or(said))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// An image of `n` sectors, each filled with its number; the one that says what is on the disc says `is`.
    fn image(n: u8, gap: usize, before: usize, after: usize, is: &[u8]) -> Vec<u8> {
        let mut all = vec![0; gap * (before + DATA + after)];
        for i in 0..n {
            let mut data = vec![i; DATA];
            if i == 16 {
                data[..6].copy_from_slice(is);
            }
            all.extend(vec![0xAA; before]);
            all.extend(data);
            all.extend(vec![0xEE; after]);
        }
        all
    }

    #[test]
    fn the_data_of_the_files_is_found_in_every_kind_of_image() {
        for (gap, before, after) in [(0, 0, 0), (0, 16, 288), (0, 24, 280), (0, 16, 384), (0, 24, 376), (0, 8, 280), (150, 0, 0), (150, 16, 288)] {
            for is in [b"\x01CD001", b"\x00BEA01"] {
                let bytes = image(20, gap, before, after, is);
                let layout = Layout::of(&mut Cursor::new(&bytes)).unwrap().unwrap_or_else(|| panic!("{gap} {before} {after}"));
                assert_eq!(layout.is_plain(), gap == 0 && before == 0, "{gap} {before} {after}");
                let mut plain = Vec::new();
                layout.plain(&mut Cursor::new(&bytes), &mut plain).unwrap();
                assert!(plain == image(20, 0, 0, 0, is), "{gap} {before} {after}");
            }
        }
    }

    /// One of the sectors that say what is on a disc (`kind`: 1 plain, 2 with long names, 255 the last one).
    fn says(kind: u8, label: &[u8], long: bool) -> Vec<u8> {
        let mut sector = vec![0; DATA];
        sector[0] = kind;
        sector[1..6].copy_from_slice(b"CD001");
        sector[40..72].fill(b' ');
        sector[40..40 + label.len()].copy_from_slice(label);
        if long {
            sector[88..91].copy_from_slice(b"%/E");
        }
        sector
    }

    #[test]
    fn a_disc_is_called_what_windows_calls_it() {
        let wide = |name: &str| name.encode_utf16().flat_map(u16::to_be_bytes).collect::<Vec<u8>>();
        let long = wide("Space Välley 2  ");
        let cases = [
            (vec![says(1, b"SPACE_VALLEY", false), says(255, b"", false), says(1, b"AFTER_THE_END", false)], Some("SPACE_VALLEY")),
            (vec![says(1, b"SPACE_VAL", false), says(2, &long, true), says(255, b"", false)], Some("Space Välley 2")),
            // (That is no name with long letters: another program's own.)
            (vec![says(1, b"SPACE_VAL", false), says(2, b"OTHER", false), says(255, b"", false)], Some("SPACE_VAL")),
            (vec![says(1, b"A\r\n\0B", false)], Some("AB")),
            (vec![says(1, b"", false), says(255, b"", false)], None),
        ];
        for (gap, before, after) in [(0, 0, 0), (0, 16, 288), (150, 24, 376)] {
            for (sectors, name) in &cases {
                let mut bytes = image(16, gap, before, after, b"");
                for data in sectors {
                    bytes.extend([vec![0xAA; before], data.clone(), vec![0xEE; after]].concat());
                }
                let mut image = Cursor::new(&bytes);
                let layout = Layout::of(&mut image).unwrap().unwrap();
                assert_eq!(layout.label(&mut image).unwrap().as_deref(), *name, "{gap} {before} {after}");
            }
        }
    }

    #[test]
    fn the_disc_of_a_program_is_the_nearest_folder_that_says_so() {
        let top = std::env::temp_dir().join(format!("zts-disc-{}", crate::canary::random_token()));
        for folder in ["Game/bin", "Game/two/CD", "Plain"] {
            std::fs::create_dir_all(top.join(folder)).unwrap();
        }
        let of = |file: &str| root_above(&top.join(file), &top).map(|disc| disc.strip_prefix(&top).unwrap().to_path_buf());
        assert_eq!(of("Game/bin/setup.exe"), None);
        std::fs::write(top.join("Game").join(LABEL), "GAME\n").unwrap();
        std::fs::write(top.join("Game/two/CD/AutoRun.INF"), "").unwrap();
        assert_eq!(of("Game/bin/setup.exe"), Some("Game".into()));
        assert_eq!(of("Game/two/CD/setup.exe"), Some("Game/two/CD".into()));
        assert_eq!(of("Plain/setup.exe"), None);
        // Nothing above the app's own folder counts.
        assert_eq!(root_above(&top.join("Game/bin/setup.exe"), &top.join("Game/bin")), None);
        std::fs::write(top.join("autorun.inf"), "").unwrap();
        assert_eq!(of("Plain/setup.exe"), Some("".into()));
        std::fs::remove_dir_all(&top).unwrap();
    }

    /// An app may write into its own folder, and zts reads this outside the sandbox.
    #[cfg(unix)]
    #[test]
    fn only_a_file_of_the_folder_itself_says_what_a_disc_is_called() {
        let top = std::env::temp_dir().join(format!("zts-label-{}", crate::canary::random_token()));
        std::fs::create_dir_all(&top).unwrap();
        let label = top.join(LABEL);
        assert_eq!(kept_label(&top), None);
        std::fs::write(&label, " Old Game \r\nmore").unwrap();
        assert_eq!(kept_label(&top).as_deref(), Some("Old Game"));
        std::fs::write(&label, "x".repeat(5000)).unwrap();
        assert_eq!(kept_label(&top).map(|l| l.len()), Some(32));
        std::fs::write(&label, "\n").unwrap();
        assert_eq!(kept_label(&top), None);
        std::fs::rename(&label, top.join("private")).unwrap();
        std::os::unix::fs::symlink("private", &label).unwrap();
        std::fs::write(top.join("private"), "SECRET").unwrap();
        assert_eq!(kept_label(&top), None);
        std::fs::remove_file(&label).unwrap();
        let name = std::ffi::CString::new(label.to_str().unwrap()).unwrap();
        // SAFETY: a plain system call with a name of our own.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(kept_label(&top), None, "and nobody waits for it");
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn a_disc_with_the_files_of_the_app_is_its_own_and_any_other_is_not() {
        let top = std::env::temp_dir().join(format!("zts-own-disc-{}", crate::canary::random_token()));
        let (disc, app) = (top.join("disc"), top.join("app"));
        for folder in ["disc/DATA", "app/Game/Data", "app/Game CD2"] {
            std::fs::create_dir_all(top.join(folder)).unwrap();
        }
        std::fs::write(app.join("Game/setup.exe"), "MZ").unwrap();
        std::fs::write(app.join("Game/Data/one.cab"), "123").unwrap();
        std::fs::write(app.join("Game CD2/readme.txt"), "the second").unwrap();
        let known = crate::preflight::Manifest::generate(&app).unwrap();
        assert!(!has_only(&disc, &known, "setup.exe"), "nothing is on it");
        // (The second disc of a game was unpacked into the same folder.)
        std::fs::write(disc.join("DATA/ONE.CAB"), "123").unwrap();
        std::fs::write(disc.join("README.TXT"), "the second").unwrap();
        assert!(has_only(&disc, &known, "setup.exe"));
        std::fs::write(disc.join("README.TXT"), "another").unwrap();
        assert!(!has_only(&disc, &known, "setup.exe"), "another size");
        std::fs::remove_file(disc.join("README.TXT")).unwrap();
        // The installer's data can have been taken away since, when the game was installed.
        std::fs::write(disc.join("setup-1.bin"), "packed").unwrap();
        assert!(has_only(&disc, &known, "setup.exe") && !has_only(&disc, &known, "other.exe"));
        std::fs::write(disc.join("DATA/photo.jpg"), "123").unwrap();
        assert!(!has_only(&disc, &known, "setup.exe"), "another name");
        assert!(!has_only(&top.join("gone"), &known, "setup.exe"));
        #[cfg(unix)]
        {
            std::fs::rename(disc.join("DATA/photo.jpg"), top.join("photo.jpg")).unwrap();
            assert!(has_only(&disc, &known, "setup.exe"));
            std::os::unix::fs::symlink(&app, disc.join("DATA/one.cab")).unwrap();
            assert!(!has_only(&disc, &known, "setup.exe"), "a link leads somewhere else");
        }
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn what_is_no_disc_is_not_taken_for_one() {
        for bytes in [Vec::new(), vec![0; 100], image(20, 0, 0, 0, b"\x01CD002"), image(12, 0, 16, 288, b"\x01CD001"), vec![b'C'; 80_000]] {
            assert!(Layout::of(&mut Cursor::new(bytes)).unwrap().is_none());
        }
    }

    /// The last sector was not downloaded to its end.
    #[test]
    fn a_cut_image_gives_the_sectors_that_are_there() {
        let mut bytes = image(20, 0, 16, 288, b"\x01CD001");
        bytes.truncate(bytes.len() - 1000);
        let layout = Layout::of(&mut Cursor::new(&bytes)).unwrap().unwrap();
        let mut plain = Vec::new();
        layout.plain(&mut Cursor::new(&bytes), &mut plain).unwrap();
        assert_eq!(plain.len(), 19 * DATA);
    }

    #[test]
    fn the_small_file_next_to_an_image_says_which_one_it_is() {
        let cue = "REM x\r\n  file \"Game (Disc 1).BIN\" BINARY\r\n TRACK 01 MODE1/2352\r\nFILE \"music 02.wav\" WAVE\r\n";
        let all: Vec<String> = ["game (disc 1).bin", "Other.bin", "Game.mdf", "G.img", "g.sub"].iter().map(|n| n.to_string()).collect();
        assert_eq!(named_by("Game.cue", cue, &all), Some(Ok("game (disc 1).bin".into())));
        assert_eq!(named_by("other.cue", "no file line", &all), Some(Ok("Other.bin".into())));
        assert_eq!(named_by("Game.MDS", "", &all), Some(Ok("Game.mdf".into())));
        assert_eq!(named_by("g.ccd", "", &all), Some(Ok("G.img".into())));
        // The image was not downloaded, or it has a path that leads to somewhere else.
        assert_eq!(named_by("x.cue", "FILE \"x.bin\" BINARY", &all), Some(Err("x.bin".into())));
        assert_eq!(named_by("x.cue", "FILE \"C:\\rips\\Other.bin\" BINARY", &all), Some(Ok("Other.bin".into())));
        assert_eq!(named_by("x.mds", "", &all), Some(Err("x.mdf".into())));
        assert_eq!(named_by("Game.exe", "", &all), None);
    }
}
