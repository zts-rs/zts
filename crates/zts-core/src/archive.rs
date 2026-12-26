//! Which files are archives, and which files belong to one that comes in parts.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::{disc, Result, ZtsError};

/// What kind of archive it is: which programs can take it apart depends on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Zip,
    Rar,
    SevenZip,
    /// A tape archive, compressed or not.
    Tar,
    /// An image of a disc.
    Disc,
    Other,
}

/// An archive on the disk with every file that belongs to it.
#[derive(Clone, Debug)]
pub struct Archive {
    pub kind: Kind,
    /// The file a program that unpacks it opens.
    pub first: PathBuf,
    /// All parts that are there, `first` included.
    pub volumes: Vec<PathBuf>,
    /// The names of parts that have to be there and are not.
    pub missing: Vec<String>,
    /// This is the first disc of an app that comes on several: the others, in order.
    pub discs: Vec<Archive>,
}

/// How the parts of an archive are named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    /// One file.
    Single,
    /// `x.part1.rar` (or `.exe`: a program that unpacks the others), `x.part2.rar`, ...
    PartRar,
    /// `x.rar`, `x.r00`, `x.r01`, ..., `x.r99`, `x.s00`, ...
    OldRar,
    /// `x.z01`, `x.z02`, ..., `x.zip`
    SplitZip,
    /// `x.7z.001`, `x.7z.002`, ...
    Numbered,
}

/// The place of a file in its archive.
struct Part {
    kind: Kind,
    row: Row,
    /// What all parts have in common, in lower case.
    of: String,
    number: u32,
}

fn number(digits: &str) -> Option<u32> {
    ((1..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())).then(|| digits.parse().ok()).flatten()
}

fn part(name: &str) -> Option<Part> {
    let name = name.to_lowercase();
    let (stem, ending) = name.rsplit_once('.').filter(|(stem, _)| !stem.is_empty())?;
    let of = |kind, row, of: &str, number| Some(Part { kind, row, of: of.to_string(), number });
    let single = |kind| of(kind, Row::Single, &name, 0);
    if ending.len() == 3 && number(ending).is_some_and(|n| n > 0) {
        let kind = part(stem).map_or(Kind::Other, |inner| inner.kind);
        return of(kind, Row::Numbered, stem, number(ending)?);
    }
    if let Some(n) = ending.get(1..).filter(|digits| digits.len() == 2).and_then(number) {
        match ending.as_bytes()[0] {
            b'r' => return of(Kind::Rar, Row::OldRar, stem, n + 1),
            b's' => return of(Kind::Rar, Row::OldRar, stem, n + 101),
            b'z' if n > 0 => return of(Kind::Zip, Row::SplitZip, stem, n),
            _ => return None,
        }
    }
    match ending {
        "rar" => match stem.rsplit_once(".part").and_then(|(of, n)| Some((of, number(n)?))) {
            Some((before, n)) => of(Kind::Rar, Row::PartRar, before, n),
            None => of(Kind::Rar, Row::OldRar, stem, 0),
        },
        "exe" => stem.rsplit_once(".part").filter(|(_, n)| number(n) == Some(1)).and_then(|(before, _)| of(Kind::Rar, Row::PartRar, before, 1)),
        "zip" => of(Kind::Zip, Row::SplitZip, stem, 0),
        "7z" => single(Kind::SevenZip),
        "tar" | "tgz" | "tbz" | "tbz2" | "txz" | "tzst" => single(Kind::Tar),
        "gz" | "bz2" | "xz" | "zst" if stem.ends_with(".tar") => single(Kind::Tar),
        "iso" => single(Kind::Disc),
        "gz" | "bz2" | "xz" | "zst" | "lzh" | "lha" | "arj" | "cab" => single(Kind::Other),
        _ => None,
    }
}

/// For a file or folder whose name says that it is one of several discs (`Game CD2.iso`): the name without the number, in
/// lower case, and the number.
fn disc_number(name: &str) -> Option<(String, u32)> {
    let name = name.to_lowercase();
    ["cd", "dvd", "disc", "disk"].iter().find_map(|word| {
        name.match_indices(word).find_map(|(at, _)| {
            let (before, after) = (&name[..at], &name[at + word.len()..]);
            let digits = after.strip_prefix([' ', '_', '-', '.']).unwrap_or(after);
            let rest = digits.trim_start_matches(|c: char| c.is_ascii_digit());
            let n = &digits[..digits.len() - rest.len()];
            let apart = !before.ends_with(char::is_alphanumeric) && !rest.starts_with(char::is_alphanumeric);
            (apart && n.len() <= 2).then(|| number(n)).flatten().map(|n| (format!("{before}{word}#{rest}"), n))
        })
    })
}

/// Whether `name` is an archive or a part of one that zts can unpack (with the help of a program that can).
pub fn is_archive(name: &str) -> bool {
    part(name).is_some()
}

impl Archive {
    /// The archive that the file `path` belongs to, with the other discs of the same app; `None` when it is none that can be
    /// unpacked.
    pub fn at(path: &Path) -> Result<Option<Archive>> {
        Ok(Archive::alone(path)?.map(Archive::with_discs))
    }

    /// This one among the discs it belongs to: the first of them. They lie next to one another (`Game CD1.iso`), or each in
    /// a folder of its own (`CD1`).
    fn with_discs(self) -> Archive {
        let folder = self.first.parent().unwrap_or(Path::new("")).to_path_buf();
        let listed = |folder: &Path| std::fs::read_dir(if folder.as_os_str().is_empty() { Path::new(".") } else { folder }).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect::<Vec<_>>();
        let folder_name = folder.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let (this, place, own_folder) = if let Some(this) = disc_number(&self.name()) {
            (this, folder, false)
        } else if let Some(this) = disc_number(folder_name) {
            (this, folder.parent().unwrap_or(Path::new("")).to_path_buf(), true)
        } else {
            return self;
        };
        let others = listed(&place).into_iter().filter_map(|n| Some((disc_number(&n)?, place.join(&n)))).filter(|((of, n), _)| *of == this.0 && *n != this.1);
        let archive_at = |path: &Path| if own_folder { biggest_of(path) } else { Archive::alone(path).ok()? };
        let mut discs: Vec<(u32, Archive)> = others.filter_map(|((_, n), path)| Some((n, archive_at(&path)?))).collect();
        discs.push((this.1, self));
        discs.sort_by(|a, b| (a.0, &a.1.first).cmp(&(b.0, &b.1.first)));
        discs.dedup_by_key(|(n, _)| *n);
        let mut discs = discs.into_iter().map(|(_, archive)| archive);
        let mut first = discs.next().expect("this one at least");
        first.discs = discs.collect();
        first.missing.extend(first.discs.iter().flat_map(|disc| disc.missing.clone()));
        first
    }

    /// All its files, and those of the other discs.
    pub fn files(&self) -> impl Iterator<Item = &PathBuf> {
        self.volumes.iter().chain(self.discs.iter().flat_map(|disc| &disc.volumes))
    }

    /// What tells this disc from the others: its own name, or the one of its folder.
    pub fn disc_name(&self) -> String {
        let folder = self.first.parent().and_then(Path::file_name).map(|n| n.to_string_lossy().into_owned());
        folder.filter(|name| disc_number(&self.name()).is_none() && disc_number(name).is_some()).unwrap_or_else(|| self.title())
    }

    fn alone(path: &Path) -> Result<Option<Archive>> {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return Ok(None) };
        let ending = name.rsplit_once('.').map(|(_, ending)| ending.to_lowercase()).unwrap_or_default();
        let beside_image = ["cue", "mds", "ccd"].contains(&ending.as_str());
        if !is_archive(name) && !beside_image {
            return Archive::image(path);
        }
        let folder = path.parent().unwrap_or(Path::new(""));
        let reading = |e| ZtsError::io(format!("reading {}", folder.display()), e);
        let mut names = Vec::new();
        for entry in std::fs::read_dir(if folder.as_os_str().is_empty() { Path::new(".") } else { folder }).map_err(reading)? {
            let entry = entry.map_err(reading)?;
            // (A link is what it leads to: the program that unpacks opens it.)
            if entry.path().is_file() {
                names.extend(entry.file_name().into_string());
            }
        }
        if beside_image {
            let mut text = Vec::new();
            File::open(path).and_then(|f| f.take(64 << 10).read_to_end(&mut text)).map_err(|e| ZtsError::io(format!("reading {}", path.display()), e))?;
            let image = disc::named_by(name, &String::from_utf8_lossy(&text), &names);
            return match image {
                Some(Ok(image)) => Archive::image(&folder.join(image)),
                Some(Err(gone)) => Ok(Some(Archive { kind: Kind::Disc, first: path.into(), volumes: vec![path.into()], missing: vec![gone], discs: Vec::new() })),
                None => Ok(None),
            };
        }
        Ok(Archive::among(folder, &names, name))
    }

    /// The image of a disc that the file `path` is, if what is in it says so.
    fn image(path: &Path) -> Result<Option<Archive>> {
        let image = disc::image_at(path).map_err(|e| ZtsError::io(format!("reading {}", path.display()), e))?;
        Ok(image.map(|_| Archive { kind: Kind::Disc, first: path.into(), volumes: vec![path.into()], missing: Vec::new(), discs: Vec::new() }))
    }

    /// [`Archive::at`] with the `names` of the files in `folder`.
    fn among(folder: &Path, names: &[String], chosen: &str) -> Option<Archive> {
        let this = part(chosen)?;
        let mut parts: Vec<(u32, &str)> = match this.row {
            Row::Single => vec![(0, chosen)],
            row => names.iter().filter_map(|name| part(name).filter(|p| p.row == row && p.of == this.of).map(|p| (p.number, name.as_str()))).collect(),
        };
        if !parts.iter().any(|(_, name)| *name == chosen) {
            parts.push((this.number, chosen));
        }
        parts.sort();
        parts.dedup_by_key(|(number, _)| *number);
        // (A program by itself is one to start.)
        if chosen.to_lowercase().ends_with(".exe") && parts.len() == 1 {
            return None;
        }
        let first = if matches!(this.row, Row::PartRar | Row::Numbered) { 1 } else { 0 };
        let last = parts.last()?.0;
        let is_there = |n: u32| parts.iter().any(|(number, _)| *number == n);
        let missing = (first..=last).filter(|n| !is_there(*n)).map(|n| spell(chosen, &this, n)).collect();
        // A set of zip parts is opened by its last one, which is called .zip (number 0 here).
        let opened = parts.iter().find(|(number, _)| *number == first).unwrap_or(&parts[0]).1;
        Some(Archive { kind: this.kind, first: folder.join(opened), volumes: parts.iter().map(|(_, name)| folder.join(name)).collect(), missing, discs: Vec::new() })
    }

    /// The name to call it by.
    pub fn name(&self) -> String {
        self.first.file_name().unwrap_or_default().to_string_lossy().into_owned()
    }

    /// All its files together, in bytes.
    pub fn size(&self) -> u64 {
        self.files().filter_map(|v| std::fs::metadata(v).ok()).map(|m| m.len()).sum()
    }

    /// Its name without the endings that say what it is: what the app in it is probably called.
    pub fn title(&self) -> String {
        let name = self.name();
        let title = part(&name).map_or_else(|| name.rfind('.').unwrap_or(name.len()), |p| match p.row {
            Row::Single | Row::Numbered => {
                let stem = if p.row == Row::Numbered { &p.of } else { name.rsplit_once('.').map_or(name.as_str(), |(stem, _)| stem) };
                stem.strip_suffix(".tar").or_else(|| part(stem).and_then(|_| stem.rsplit_once('.')).map(|(s, _)| s)).unwrap_or(stem).len()
            }
            _ => p.of.len(),
        });
        // (Lower case can be longer or shorter than what it was made of.)
        let title = name.get(..title).unwrap_or(&name);
        // All the discs are one app.
        let one = disc_number(title).filter(|_| !self.discs.is_empty()).and_then(|(of, _)| {
            let at = of.find('#')?;
            let word = ["cd", "dvd", "disc", "disk"].iter().find(|word| of[..at].ends_with(*word))?;
            title.get(..at - word.len()).map(|before| before.trim_end_matches([' ', '_', '-', '.', '(', '['])).filter(|before| !before.is_empty())
        });
        one.unwrap_or(title).to_string()
    }
}

/// How part `n` of the archive that `chosen` belongs to is called.
fn spell(chosen: &str, this: &Part, n: u32) -> String {
    let stem = chosen.get(..this.of.len()).unwrap_or(&this.of);
    match this.row {
        Row::PartRar => {
            let digits = chosen.len().saturating_sub(stem.len() + ".part.rar".len());
            format!("{stem}.part{n:0digits$}.rar")
        }
        Row::OldRar if n == 0 => format!("{stem}.rar"),
        Row::OldRar if n <= 100 => format!("{stem}.r{:02}", n - 1),
        Row::OldRar => format!("{stem}.s{:02}", n - 101),
        Row::SplitZip if n == 0 => format!("{stem}.zip"),
        Row::SplitZip => format!("{stem}.z{n:02}"),
        Row::Numbered | Row::Single => format!("{stem}.{n:03}"),
    }
}

/// Whether the set `archive` is one, for names that many files have (`pak.001`): the first bytes say so.
fn is_one(archive: &Archive) -> bool {
    let numbered = archive.first.extension().is_some_and(|e| e.to_str().is_some_and(|e| number(e).is_some()));
    if archive.kind != Kind::Other || !numbered {
        return true;
    }
    let mut head = [0; 8];
    let read = File::open(&archive.first).and_then(|mut f| f.read(&mut head)).unwrap_or(0);
    [&b"PK\x03\x04"[..], b"PK\x07\x08", b"Rar!\x1A\x07", b"7z\xBC\xAF\x27\x1C", b"\x1F\x8B\x08", b"\xFD7zXZ", b"BZh", b"MSCF"].iter().any(|start| head[..read].starts_with(start))
}

/// The biggest archive that lies in `folder` itself, with the other discs that belong to it.
pub fn biggest_in(folder: &Path) -> Option<Archive> {
    biggest_of(folder).map(Archive::with_discs)
}

fn biggest_of(folder: &Path) -> Option<Archive> {
    let mut names: Vec<String> = std::fs::read_dir(folder).ok()?.flatten().filter(|e| e.path().is_file()).filter_map(|e| e.file_name().into_string().ok()).collect();
    names.sort();
    let (archives, others): (Vec<_>, Vec<_>) = names.into_iter().partition(|n| is_archive(n));
    let images = others.iter().filter(|n| disc::may_be_image(n)).filter_map(|n| Archive::image(&folder.join(n)).ok()?);
    let sets = archives.iter().filter_map(|name| Archive::among(folder, &archives, name)).filter(is_one);
    sets.chain(images).max_by_key(|a| (a.size(), std::cmp::Reverse(a.first.clone())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str], chosen: &str) -> Archive {
        Archive::among(Path::new("/dl"), &names.iter().map(|n| n.to_string()).collect::<Vec<_>>(), chosen).unwrap_or_else(|| panic!("{chosen} is an archive"))
    }

    fn names(paths: &[PathBuf]) -> Vec<&str> {
        paths.iter().map(|p| p.file_name().unwrap().to_str().unwrap()).collect()
    }

    #[test]
    fn whichever_part_was_chosen_the_first_is_opened_and_all_belong_to_it() {
        let all = ["Game.part1.rar", "Game.part2.rar", "game.PART3.rar", "Game.nfo", "Other.part1.rar"];
        for chosen in ["Game.part1.rar", "Game.part2.rar", "game.PART3.rar"] {
            let a = set(&all, chosen);
            assert_eq!((names(std::slice::from_ref(&a.first)), names(&a.volumes)), (vec!["Game.part1.rar"], vec!["Game.part1.rar", "Game.part2.rar", "game.PART3.rar"]), "{chosen}");
            assert_eq!((a.kind, &a.missing[..]), (Kind::Rar, &[][..]));
        }
        let old = ["g.r00", "g.r01", "g.rar", "g.sfv"];
        assert_eq!(names(&set(&old, "g.r01").volumes), ["g.rar", "g.r00", "g.r01"]);
        assert_eq!(set(&old, "g.r01").first, Path::new("/dl/g.rar"));
        let zip = ["g.z01", "g.z02", "g.zip"];
        assert_eq!((set(&zip, "g.z01").first, set(&zip, "g.zip").kind), (PathBuf::from("/dl/g.zip"), Kind::Zip));
        assert_eq!(set(&zip, "g.zip").volumes.len(), 3);
        let seven = ["g.7z.001", "g.7z.002", "g.7z.003"];
        assert_eq!((set(&seven, "g.7z.002").first, set(&seven, "g.7z.002").kind), (PathBuf::from("/dl/g.7z.001"), Kind::SevenZip));
    }

    /// The first part of a RAR can be a program that unpacks the others.
    #[test]
    fn a_first_part_that_is_a_program_belongs_to_its_archive() {
        let all = ["g.part1.exe", "g.part2.rar", "g.part3.rar", "h.part1.exe"];
        for chosen in ["g.part1.exe", "g.part2.rar"] {
            let a = set(&all, chosen);
            assert_eq!((names(&a.volumes), a.kind), (vec!["g.part1.exe", "g.part2.rar", "g.part3.rar"], Kind::Rar), "{chosen}");
            assert_eq!((&a.first, a.title(), a.missing.len()), (&PathBuf::from("/dl/g.part1.exe"), "g".to_string(), 0));
        }
        assert_eq!(set(&["g.part1.exe", "g.part3.rar"], "g.part1.exe").missing, ["g.part2.rar"]);
    }

    #[test]
    fn the_discs_of_one_game_are_told_by_their_number() {
        let of = disc_number;
        for (one, two) in [("Old Game CD1.iso", "Old Game CD2.iso"), ("game_disc_1.bin", "GAME_DISC_2.bin"), ("Game (Disc 1).iso", "Game (Disc 2).iso"), ("CD1", "CD2"), ("g-dvd01.iso", "g-dvd02.iso"), ("g.disk1.part1.rar", "g.disk2.part1.rar")] {
            let (a, b) = (of(one).unwrap(), of(two).unwrap());
            assert_eq!((a.1, b.1, a.0), (1, 2, b.0), "{one}");
        }
        for no in ["Game.iso", "abcd1.iso", "disco 1.iso", "Game 2.iso", "cd.iso", "cd1x.iso", "disc 1999.iso"] {
            assert_eq!(of(no), None, "{no}");
        }
        assert_ne!(of("a cd1.iso").unwrap().0, of("b cd2.iso").unwrap().0);
    }

    #[test]
    fn parts_that_are_not_there_are_named() {
        assert_eq!(set(&["g.part1.rar", "g.part3.rar"], "g.part1.rar").missing, ["g.part2.rar"]);
        assert_eq!(set(&["g.part02.rar", "g.part03.rar"], "g.part03.rar").missing, ["g.part01.rar"]);
        assert_eq!(set(&["g.r00", "g.r02"], "g.r00").missing, ["g.rar", "g.r01"]);
        assert_eq!(set(&["g.z01"], "g.z01").missing, ["g.zip"]);
        // (A number no set reaches is part of the name.)
        assert!(set(&["g.part4000000000.rar"], "g.part4000000000.rar").missing.is_empty());
        assert_eq!(set(&["g.7z.001", "g.7z.004"], "g.7z.001").missing, ["g.7z.002", "g.7z.003"]);
    }

    #[test]
    fn single_archives_and_disc_images() {
        for (name, kind) in [("a.zip", Kind::Zip), ("a.RAR", Kind::Rar), ("a.7z", Kind::SevenZip), ("a.tar.gz", Kind::Tar), ("a.tgz", Kind::Tar), ("a.tar", Kind::Tar), ("a.iso", Kind::Disc), ("a.gz", Kind::Other), ("a.lzh", Kind::Other)] {
            assert_eq!(set(&[name, "b.zip"], name).kind, kind, "{name}");
            assert_eq!(set(&[name, "b.zip"], name).volumes.len(), 1);
        }
        // Nothing here can take these apart, and a plain number is no archive by itself.
        for no in ["a.exe", "a.bin", "a.001x", "a.cue", "a.mdf", "readme", "a.part1.exe", "a.part2.exe", "a.000", ".zip", "a.part4000000000.rar.x"] {
            assert!(Archive::among(Path::new("/dl"), &[no.to_string()], no).is_none(), "{no}");
        }
    }

    /// Old games come as images of their disc: `.bin` and `.cue`, `.mdf` and `.mds`, `.img` and `.ccd`, `.nrg`. By their
    /// names alone they could be anything (`setup-1.bin`, the `gta3.img` of a game).
    #[test]
    fn an_image_of_a_disc_is_told_by_what_is_in_it() {
        let dir = std::env::temp_dir().join(format!("zts-archive-{}", crate::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut raw = vec![0; 20 * 2352];
        raw[16 * 2352 + 16..][..6].copy_from_slice(b"\x01CD001");
        for name in ["Old Game (1999).bin", "g.mdf", "h.img", "i.nrg"] {
            std::fs::write(dir.join(name), &raw).unwrap();
        }
        for (name, text) in [("Old Game (1999).cue", "FILE \"Old Game (1999).bin\" BINARY"), ("g.mds", ""), ("gone.cue", "FILE \"gone.bin\" BINARY"), ("setup-1.bin", "data"), ("gta3.img", "VER2")] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let at = |name: &str| Archive::at(&dir.join(name)).unwrap();
        for (name, image) in [("Old Game (1999).bin", "Old Game (1999).bin"), ("Old Game (1999).cue", "Old Game (1999).bin"), ("g.mdf", "g.mdf"), ("g.mds", "g.mdf"), ("h.img", "h.img"), ("i.nrg", "i.nrg")] {
            let archive = at(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!((archive.kind, &archive.first, archive.volumes.len()), (Kind::Disc, &dir.join(image), 1), "{name}");
        }
        assert_eq!(at("Old Game (1999).cue").unwrap().title(), "Old Game (1999)");
        assert_eq!(at("gone.cue").unwrap().missing, ["gone.bin"]);
        for no in ["setup-1.bin", "gta3.img"] {
            assert!(at(no).is_none(), "{no}");
        }
        std::fs::write(dir.join("Old Game (1999).bin"), [&raw[..], &raw[..]].concat()).unwrap();
        assert_eq!(biggest_in(&dir).unwrap().first, dir.join("Old Game (1999).bin"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_name_of_what_is_in_it() {
        for (file, title) in [("Space Valley (v1.0).7z", "Space Valley (v1.0)"), ("Game.Of.Rocks.part01.rar", "Game.Of.Rocks"), ("g.tar.gz", "g"), ("g.7z.001", "g"), ("g.tgz", "g"), ("G.R00", "G"), ("لعبة.zip", "لعبة")] {
            assert_eq!(set(&[file], file).title(), title, "{file}");
        }
    }

    #[test]
    fn a_folder_that_holds_only_archives_offers_the_biggest_one() {
        let dir = std::env::temp_dir().join(format!("zts-archive-{}", crate::canary::random_token()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        for (name, size) in [("small.zip", 10), ("g.part1.rar", 60), ("g.part2.rar", 60), ("sub/other.7z", 100), ("info.nfo", 500)] {
            std::fs::write(dir.join(name), vec![0; size]).unwrap();
        }
        assert_eq!(biggest_in(&dir).unwrap().first, dir.join("g.part1.rar"));
        assert!(Archive::at(&dir.join("info.nfo")).unwrap().is_none());
        assert_eq!(Archive::at(&dir.join("g.part2.rar")).unwrap().unwrap().volumes.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
