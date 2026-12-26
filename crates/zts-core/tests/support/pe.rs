//! A small Windows program for tests (used by the tests of `zts-core` and `zts-windows`).

/// A program or library that names `dlls`.
pub fn pe(is_64: bool, dlls: &[&str]) -> Vec<u8> {
    let mut b = vec![0u8; 0x1000];
    let put = |b: &mut Vec<u8>, at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
    put(&mut b, 0, b"MZ");
    put(&mut b, 0x3c, &0x80u32.to_le_bytes());
    put(&mut b, 0x80, b"PE\0\0");
    let (machine, optional, magic) = if is_64 { (0x8664u16, 240u16, 0x20bu16) } else { (0x14c, 224, 0x10b) };
    put(&mut b, 0x84, &machine.to_le_bytes());
    put(&mut b, 0x86, &1u16.to_le_bytes());
    put(&mut b, 0x94, &optional.to_le_bytes());
    put(&mut b, 0x96, &0x0102u16.to_le_bytes());
    let opt = 0x98;
    put(&mut b, opt, &magic.to_le_bytes());
    put(&mut b, opt + 16, &0x1000u32.to_le_bytes());
    put(&mut b, opt + 32, &0x1000u32.to_le_bytes());
    put(&mut b, opt + 36, &0x200u32.to_le_bytes());
    put(&mut b, opt + 56, &0x3000u32.to_le_bytes());
    put(&mut b, opt + 60, &0x200u32.to_le_bytes());
    put(&mut b, opt + 68, &2u16.to_le_bytes());
    let directories = opt + if is_64 { 112 } else { 96 };
    put(&mut b, directories - 4, &16u32.to_le_bytes());
    // One section holds the import table: a descriptor per library, then for each an empty list and its name.
    put(&mut b, directories + 8, &0x1000u32.to_le_bytes());
    put(&mut b, directories + 12, &(20 * (dlls.len() as u32 + 1)).to_le_bytes());
    let section = opt + optional as usize;
    put(&mut b, section, b".idata");
    put(&mut b, section + 8, &0xe00u32.to_le_bytes());
    put(&mut b, section + 12, &0x1000u32.to_le_bytes());
    put(&mut b, section + 16, &0xe00u32.to_le_bytes());
    put(&mut b, section + 20, &0x200u32.to_le_bytes());
    put(&mut b, section + 36, &0x6000_0020u32.to_le_bytes());
    let mut at = 20 * (dlls.len() + 1);
    for (i, dll) in dlls.iter().enumerate() {
        // The list holds one function by number, then its end.
        let entry: Vec<u8> = if is_64 { (0x8000_0000_0000_0001u64).to_le_bytes().to_vec() } else { 0x8000_0001u32.to_le_bytes().to_vec() };
        put(&mut b, 0x200 + at, &entry);
        let descriptor = 0x200 + i * 20;
        put(&mut b, descriptor, &(0x1000 + at as u32).to_le_bytes());
        put(&mut b, descriptor + 16, &(0x1000 + at as u32).to_le_bytes());
        put(&mut b, descriptor + 12, &(0x1000 + at as u32 + 16).to_le_bytes());
        put(&mut b, 0x200 + at + 16, dll.as_bytes());
        at += 16 + 32;
    }
    b
}

/// A driver for Windows itself.
#[allow(dead_code)]
pub fn driver(is_64: bool) -> Vec<u8> {
    let mut b = pe(is_64, &["ntoskrnl.exe"]);
    b[0x98 + 68] = 1;
    b
}

/// A program with these pictures in it: side, bits per pixel, bytes.
#[allow(dead_code)]
pub fn with_pictures(pictures: &[(u32, u16, Vec<u8>)]) -> Vec<u8> {
    let mut group = [0u16, 1, pictures.len() as u16].map(u16::to_le_bytes).concat();
    for (i, (side, bits, bytes)) in pictures.iter().enumerate() {
        group.extend([*side as u8, *side as u8, 0, 0, 1, 0]);
        group.extend(bits.to_le_bytes());
        group.extend((bytes.len() as u32).to_le_bytes());
        group.extend((i as u16 + 1).to_le_bytes());
    }
    let blobs: Vec<&[u8]> = pictures.iter().map(|p| &p.2[..]).chain([&group[..]]).collect();
    let n = pictures.len();
    const RVA: u32 = 0x1e00;
    const DOWN: u32 = 1 << 31;
    let folder = |ids: &[(u32, u32)]| {
        let mut b = vec![0u8; 14];
        b.extend((ids.len() as u16).to_le_bytes());
        ids.iter().for_each(|(id, to)| b.extend([id.to_le_bytes(), to.to_le_bytes()].concat()));
        b
    };
    let (icons, groups) = (32, 32 + 16 + 8 * n as u32);
    let languages = groups + 24;
    let entries = languages + 24 * (n as u32 + 1);
    let mut at = entries + 16 * (n as u32 + 1);
    let mut r = folder(&[(3, icons | DOWN), (14, groups | DOWN)]);
    r.extend(folder(&(0..n as u32).map(|i| (i + 1, (languages + 24 * i) | DOWN)).collect::<Vec<_>>()));
    r.extend(folder(&[(1, (languages + 24 * n as u32) | DOWN)]));
    (0..=n as u32).for_each(|i| r.extend(folder(&[(0x409, entries + 16 * i)])));
    for blob in &blobs {
        r.extend([RVA + at, blob.len() as u32, 0, 0].map(u32::to_le_bytes).concat());
        at += blob.len() as u32;
    }
    blobs.iter().for_each(|b| r.extend(*b));

    let mut b = pe(true, &[]);
    b.extend(&r);
    let size = (b.len() as u32 - 0x200).to_le_bytes();
    let (directory, section) = (0x98 + 112 + 16, 0x98 + 240);
    b[directory..directory + 4].copy_from_slice(&RVA.to_le_bytes());
    b[directory + 4..directory + 8].copy_from_slice(&(r.len() as u32).to_le_bytes());
    b[section + 8..section + 12].copy_from_slice(&size);
    b[section + 16..section + 20].copy_from_slice(&size);
    b
}

/// A picture as programs have them: rows from the bottom up, colours as blue, green, red.
#[allow(dead_code)]
pub fn bitmap(side: u32, bits: u16, palette: &[u8], rows: &[u8], mask: &[u8]) -> Vec<u8> {
    let mut b = [40, side, side * 2].map(u32::to_le_bytes).concat();
    b.extend([1u16.to_le_bytes(), bits.to_le_bytes()].concat());
    b.extend([0u8; 16]);
    b.extend([(palette.len() / 4) as u32, 0].map(u32::to_le_bytes).concat());
    [b, palette.to_vec(), rows.to_vec(), mask.to_vec()].concat()
}
