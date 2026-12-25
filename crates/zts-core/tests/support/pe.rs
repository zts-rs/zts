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
