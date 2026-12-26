//! The picture of a Windows program, for its card in the launcher.
//!
//! The program is not trusted, and this is read outside its sandbox. So nothing but memory-safe code sees its bytes, what
//! is read is bounded, and what leaves here is a picture zts encoded itself: neither the launcher's page nor the desktop
//! ever opens one that came with the program.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// The largest side a picture is given out with.
pub const SIDE: u32 = 96;
/// The largest side one can have in a program.
const MOST_SIDE: u32 = 256;
/// How many entries of a folder of resources are looked at.
const MOST_ENTRIES: usize = 4096;
/// More bytes than any 256 × 256 picture has.
const MOST_BYTES: u32 = 1 << 20;

/// A square picture, four bytes (red, green, blue, alpha) per pixel, from the top left on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icon {
    pub side: u32,
    pub rgba: Vec<u8>,
}

/// The picture Windows shows for `program`, no larger than [`SIDE`]. `None`: it has none that can be read.
pub fn of(program: &Path) -> Option<Icon> {
    read(&mut std::fs::File::open(program).ok()?)
}

fn read(program: &mut (impl Read + Seek)) -> Option<Icon> {
    let (mut image, root) = Image::open(program)?;
    let kinds = image.folder(root, 0)?;
    let of_kind = |kind| kinds.iter().find(|(id, _)| *id == kind).map(|(_, to)| *to);
    let (icons, groups) = (of_kind(3)?, of_kind(14)?);
    let icons = image.folder(root, icons)?;
    // The first group is the one Windows shows.
    let first = image.folder(root, groups)?.first()?.1;
    let group = image.content(root, first)?;
    // One picture in several sizes: side, colours, number.
    let mut sizes: Vec<(u32, u16, u32)> = group
        .get(6..)?
        .as_chunks::<14>()
        .0
        .iter()
        .take(u16_at(&group, 4)?.into())
        .map(|e| (if e[0] == 0 { MOST_SIDE } else { e[0].into() }, u16::from_le_bytes([e[6], e[7]]), u16::from_le_bytes([e[12], e[13]]).into()))
        .collect();
    // The smallest that is large enough for a card, else the largest; more colours first.
    sizes.sort_by_key(|&(side, bits, _)| (side < 64, if side < 64 { MOST_SIDE - side } else { side }, u16::MAX - bits));
    sizes.into_iter().take(16).find_map(|(_, _, number)| {
        let at = icons.iter().find(|(id, _)| *id == number)?.1;
        decoded(&image.content(root, at)?)
    })
}

/// A program file, read by the addresses its parts have in memory.
struct Image<'a, F> {
    file: &'a mut F,
    /// Address, place in the file, length.
    sections: Vec<(u32, u32, u32)>,
}

impl<'a, F: Read + Seek> Image<'a, F> {
    /// With the address of the resources.
    fn open(file: &'a mut F) -> Option<(Self, u32)> {
        let mut image = Image { file, sections: Vec::new() };
        let dos = image.at(0, 64)?;
        let pe = u32_at(&dos, 0x3c)?;
        let head = image.at(pe.into(), 24)?;
        if !dos.starts_with(b"MZ") || !head.starts_with(b"PE\0\0") {
            return None;
        }
        let (count, optional) = (u16_at(&head, 6)?, u16_at(&head, 20)?);
        let options = image.at(u64::from(pe) + 24, optional.into())?;
        let directories = if u16_at(&options, 0)? == 0x20b { 112 } else { 96 };
        let resources = u32_at(&options, directories + 16).filter(|at| *at != 0)?;
        let table = image.at(u64::from(pe) + 24 + u64::from(optional), u32::from(count.min(96)) * 40)?;
        image.sections = table.as_chunks::<40>().0.iter().filter_map(|s| Some((u32_at(s, 12)?, u32_at(s, 20)?, u32_at(s, 16)?))).collect();
        Some((image, resources))
    }

    fn at(&mut self, place: u64, len: u32) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        self.file.seek(SeekFrom::Start(place)).ok()?;
        self.file.take(len.into()).read_to_end(&mut bytes).ok()?;
        (len <= MOST_BYTES && bytes.len() == len as usize).then_some(bytes)
    }

    fn bytes(&mut self, address: u32, len: u32) -> Option<Vec<u8>> {
        let (from, place, _) = *self.sections.iter().find(|(from, _, size)| address >= *from && u64::from(address - from) + u64::from(len) <= u64::from(*size))?;
        self.at(u64::from(place) + u64::from(address - from), len)
    }

    /// The numbers in a folder of the resources and where each leads. (A name instead of a number is some large number.)
    fn folder(&mut self, root: u32, at: u32) -> Option<Vec<(u32, u32)>> {
        let at = root.checked_add(at & !DOWN)?;
        let head = self.bytes(at, 16)?;
        let count = (usize::from(u16_at(&head, 12)?) + usize::from(u16_at(&head, 14)?)).min(MOST_ENTRIES);
        let entries = self.bytes(at.checked_add(16)?, count as u32 * 8)?;
        Some(entries.as_chunks::<8>().0.iter().filter_map(|e| Some((u32_at(e, 0)?, u32_at(e, 4)?))).collect())
    }

    /// What a number leads to: a folder of languages, of which the first is taken.
    fn content(&mut self, root: u32, at: u32) -> Option<Vec<u8>> {
        let entry = self.folder(root, at)?.first()?.1;
        let entry = self.bytes(root.checked_add(entry)?, 16)?;
        self.bytes(u32_at(&entry, 0)?, u32_at(&entry, 4)?)
    }
}

/// Set where an entry leads to another folder.
const DOWN: u32 = 1 << 31;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn decoded(bytes: &[u8]) -> Option<Icon> {
    let icon = if bytes.starts_with(b"\x89PNG") { png_picture(bytes)? } else { bitmap(bytes)? };
    Some(if icon.side > SIDE { icon.smaller() } else { icon })
}

fn png_picture(bytes: &[u8]) -> Option<Icon> {
    use png::{ColorType, Transformations};
    let mut decoder = png::Decoder::new_with_limits(std::io::Cursor::new(bytes), png::Limits { bytes: MOST_BYTES as usize });
    decoder.set_transformations(Transformations::EXPAND | Transformations::STRIP_16 | Transformations::ALPHA);
    let mut reader = decoder.read_info().ok()?;
    let side = reader.info().width;
    if side == 0 || side > MOST_SIDE || reader.info().height != side {
        return None;
    }
    let mut out = vec![0; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut out).ok()?;
    out.truncate(frame.buffer_size());
    let rgba = match frame.color_type {
        ColorType::Rgba => out,
        ColorType::GrayscaleAlpha => out.as_chunks::<2>().0.iter().flat_map(|p| [p[0], p[0], p[0], p[1]]).collect(),
        _ => return None,
    };
    (rgba.len() == (side * side * 4) as usize).then_some(Icon { side, rgba })
}

/// The older kind: a head, a palette, the rows from the bottom up, and a mask of what is see-through.
fn bitmap(bytes: &[u8]) -> Option<Icon> {
    let (head, side, twice) = (u32_at(bytes, 0)? as usize, u32_at(bytes, 4)?, u32_at(bytes, 8)?);
    let (bits, packed, used) = (usize::from(u16_at(bytes, 14)?), u32_at(bytes, 16)?, u32_at(bytes, 32)? as usize);
    if !(40..=256).contains(&head) || !(1..=MOST_SIDE).contains(&side) || twice != side * 2 || packed != 0 {
        return None;
    }
    let colours = match bits {
        1 | 4 | 8 if used <= 1 << bits => if used == 0 { 1 << bits } else { used },
        24 | 32 => used.min(256),
        _ => return None,
    };
    let n = side as usize;
    let palette = bytes.get(head..head + colours * 4)?;
    let rows = &bytes[head + colours * 4..];
    let (row, mask_row) = ((n * bits).div_ceil(32) * 4, n.div_ceil(32) * 4);
    if rows.len() < row * n {
        return None;
    }
    let mask = &rows[row * n..];
    let hidden = |x: usize, y: usize| mask.get(mask_row * (n - 1 - y) + x / 8).is_some_and(|b| b >> (7 - x % 8) & 1 == 1);
    let mut rgba = Vec::with_capacity(n * n * 4);
    for y in 0..n {
        let line = &rows[row * (n - 1 - y)..][..row];
        for x in 0..n {
            let colour = match bits {
                24 | 32 => &line[x * bits / 8..][..3],
                _ => {
                    let number = line[x * bits / 8] >> (8 - bits - x * bits % 8) & (0xffu8 >> (8 - bits));
                    palette.get(usize::from(number) * 4..)?.get(..3)?
                }
            };
            rgba.extend([colour[2], colour[1], colour[0], if bits == 32 { line[x * 4 + 3] } else { 255 }]);
        }
    }
    // (Many of the 32-bit ones leave the alpha at 0 and mean the mask.)
    if bits != 32 || rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 0) {
        for (i, pixel) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            pixel[3] = if hidden(i % n, i / n) { 0 } else { 255 };
        }
    }
    Some(Icon { side, rgba })
}

impl Icon {
    /// Made [`SIDE`] wide: every pixel is the mean of the ones it stands for.
    fn smaller(&self) -> Icon {
        let (from, to) = (self.side as usize, SIDE as usize);
        let range = |i: usize| i * from / to..((i + 1) * from).div_ceil(to);
        let mut rgba = Vec::with_capacity(to * to * 4);
        for (y, x) in (0..to).flat_map(|y| (0..to).map(move |x| (y, x))) {
            let mut sum = [0u32; 5];
            for p in range(y).flat_map(|y| range(x).map(move |x| (y * from + x) * 4)) {
                let alpha = u32::from(self.rgba[p + 3]);
                (0..3).for_each(|c| sum[c] += u32::from(self.rgba[p + c]) * alpha);
                sum[3] += alpha;
                sum[4] += 1;
            }
            let colour = |c: usize| sum[c].checked_div(sum[3]).unwrap_or(0) as u8;
            rgba.extend([colour(0), colour(1), colour(2), (sum[3] / sum[4]) as u8]);
        }
        Icon { side: SIDE, rgba }
    }

    /// The picture as a PNG file.
    pub fn png(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut encoder = png::Encoder::new(&mut out, self.side, self.side);
        encoder.set_color(png::ColorType::Rgba);
        let mut writer = encoder.write_header().expect("a picture has a side");
        writer.write_image_data(&self.rgba).expect("four bytes per pixel");
        writer.finish().expect("writing to memory");
        out
    }
}

/// `bytes` as text (base64), as a page takes them.
pub fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for three in bytes.chunks(3) {
        let bits = three.iter().fold(0, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - three.len()));
        for i in 0..4 {
            text.push(if i > three.len() { '=' } else { LETTERS[(bits >> (18 - 6 * i) & 63) as usize].into() });
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::needs::sample::{bitmap, with_pictures as program};

    #[test]
    fn bytes_become_text() {
        for (bytes, text) in [(&b""[..], ""), (b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"), (b"foobar", "Zm9vYmFy"), (&[0xfb, 0xff, 0xfe], "+//+")] {
            assert_eq!(base64(bytes), text);
        }
    }

    /// One colour, only the bottom left pixel is another one.
    fn plain(side: u32, [r, g, b, a]: [u8; 4]) -> Vec<u8> {
        let mut rows = [b, g, r, a].repeat((side * side) as usize);
        rows[..4].copy_from_slice(&[1, 2, 3, 255]);
        bitmap(side, 32, &[], &rows, &[])
    }

    fn look(bytes: &[u8]) -> Option<Icon> {
        let path = std::env::temp_dir().join(format!("zts-icon-{}.exe", crate::canary::random_token()));
        std::fs::write(&path, bytes).unwrap();
        let icon = of(&path);
        std::fs::remove_file(path).unwrap();
        icon
    }

    fn pixel(icon: &Icon, x: u32, y: u32) -> [u8; 4] {
        let at = ((y * icon.side + x) * 4) as usize;
        icon.rgba[at..at + 4].try_into().unwrap()
    }

    #[test]
    fn the_picture_that_fits_best_is_taken() {
        let of_side = |side| (side, 32, plain(side, [side as u8, 9, 8, 255]));
        let icon = look(&program(&[of_side(16), of_side(64), of_side(48), of_side(128)])).unwrap();
        assert_eq!((icon.side, pixel(&icon, 5, 0)), (64, [64, 9, 8, 255]));
        assert_eq!((pixel(&icon, 0, 63), pixel(&icon, 0, 0)), ([3, 2, 1, 255], [64, 9, 8, 255]), "the last row comes first");
        assert_eq!(look(&program(&[of_side(16), of_side(32)])).unwrap().side, 32);
        assert_eq!(look(&crate::needs::sample::pe(true, &[])), None);
        assert_eq!(look(b"#!/bin/sh"), None);
    }

    #[test]
    fn old_pictures_have_a_palette_and_a_mask() {
        // Eight pixels a row: the left half is colour 1, the right half colour 0; the top row is see-through.
        let palette = [30, 20, 10, 0, 60, 50, 40, 0];
        let mask: Vec<u8> = (0..8).flat_map(|row| [if row == 7 { 0xff } else { 0 }, 0, 0, 0]).collect();
        let icon = look(&program(&[(8, 1, bitmap(8, 1, &palette, &[0xf0, 0, 0, 0].repeat(8), &mask))])).unwrap();
        assert_eq!([pixel(&icon, 0, 3), pixel(&icon, 7, 3), pixel(&icon, 0, 0)], [[40, 50, 60, 255], [10, 20, 30, 255], [40, 50, 60, 0]]);
        let four = look(&program(&[(8, 4, bitmap(8, 4, &palette, &[0x11, 0x11, 0, 0].repeat(8), &mask))])).unwrap();
        assert_eq!(four.rgba, icon.rgba);
        // 32 bits without any alpha: the mask says it then too.
        let rows = [60, 50, 40, 0].repeat(64);
        let none = look(&program(&[(8, 32, bitmap(8, 32, &[], &rows, &mask))])).unwrap();
        assert_eq!([pixel(&none, 0, 3), pixel(&none, 0, 0)], [[40, 50, 60, 255], [40, 50, 60, 0]]);
    }

    #[test]
    fn a_large_one_is_made_smaller() {
        let mut half = Icon { side: 256, rgba: [200, 100, 50, 255].repeat(256 * 256) };
        half.rgba[..256 * 128 * 4].fill(0);
        let icon = look(&program(&[(256, 32, half.png())])).unwrap();
        assert_eq!((icon.side, icon.rgba.len()), (SIDE, (SIDE * SIDE * 4) as usize));
        assert_eq!([pixel(&icon, 3, 90), pixel(&icon, 3, 3)], [[200, 100, 50, 255], [0, 0, 0, 0]]);
        // What zts gives out can be read again.
        assert_eq!(look(&program(&[(96, 32, icon.png())])).unwrap(), icon);
    }

    /// The program may be made to break its reader.
    #[test]
    fn a_damaged_one_does_no_harm() {
        let whole = program(&[(8, 32, plain(8, [1, 2, 3, 255])), (8, 1, bitmap(8, 1, &[0; 8], &[0; 32], &[0; 32])), (16, 32, Icon { side: 16, rgba: vec![7; 1024] }.png())]);
        assert!(look(&whole).is_some());
        let mut seed = 7u32;
        let mut next = |below: usize| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 8) as usize % below
        };
        for round in 0..6000 {
            let mut b = whole.clone();
            // Half of them in the resources, where every number is read.
            for _ in 0..1 + round % 4 {
                let at = if round % 2 == 0 { next(b.len()) } else { 0x1000 + next(b.len() - 0x1000) };
                b[at] = [0, 1, 0x7f, 0x80, 0xff, next(256) as u8][next(6)];
            }
            b.truncate(if round % 5 == 0 { next(b.len()) } else { b.len() });
            if let Some(icon) = read(&mut std::io::Cursor::new(b)) {
                assert!(icon.side <= SIDE && icon.rgba.len() == (icon.side * icon.side * 4) as usize);
            }
        }
    }
}
