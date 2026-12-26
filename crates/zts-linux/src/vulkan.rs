//! Which graphics driver of this computer can do Vulkan: DXVK draws with it.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use zts_core::dxvk::{self, KINDS};
use zts_core::profile::{GpuMode, GpuSection};

use crate::gpu::Card;

/// Where drivers write down that they are there, and where their libraries are.
const NOTES: [&str; 2] = ["usr/share/vulkan/icd.d", "etc/vulkan/icd.d"];
const LIBRARIES: [&str; 6] = ["usr/lib", "usr/lib64", "usr/lib32", "usr/lib/x86_64-linux-gnu", "usr/lib/i386-linux-gnu", "usr/lib64/dri"];
/// Where Wine has its own 32-bit half. Without it, 32-bit programs draw with the 64-bit driver.
const WINE_32: [&str; 5] = ["usr/lib/wine/i386-unix", "usr/lib32/wine/i386-unix", "usr/lib/i386-linux-gnu/wine/i386-unix", "usr/lib/wine/i386-linux-gnu", "opt/wine-stable/lib/wine/i386-unix"];

/// Whether a library is a 64-bit one; `None`: it is none.
fn is_64(library: &Path) -> Option<bool> {
    let mut start = [0u8; 5];
    File::open(library).ok()?.read_exact(&mut start).ok()?;
    match start {
        [0x7f, b'E', b'L', b'F', 1] => Some(false),
        [0x7f, b'E', b'L', b'F', 2] => Some(true),
        _ => None,
    }
}

/// The word that a driver for `card` has in the name of its note.
fn is_for(name: &str, card: &Card) -> bool {
    let words: &[&str] = match card.maker.as_str() {
        "AMD" => &["radeon", "amd"],
        "Intel" => &["intel"],
        "NVIDIA" if card.devices.iter().any(|d| d == "/dev/nvidiactl") => &["nvidia"],
        "NVIDIA" => &["nouveau"],
        _ => return !name.starts_with("lvp"),
    };
    words.iter().any(|word| name.starts_with(word))
}

/// For which of the [`KINDS`] of Windows program `card` has a Vulkan driver.
pub fn kinds(card: &Card) -> Vec<&'static str> {
    kinds_under(Path::new("/"), card)
}

fn kinds_under(root: &Path, card: &Card) -> Vec<&'static str> {
    let mut has = [false, false];
    for note in NOTES.iter().filter_map(|folder| fs::read_dir(root.join(folder)).ok()).flatten().flatten() {
        if !note.file_name().to_str().is_some_and(|name| is_for(name, card)) {
            continue;
        }
        let text = fs::read(note.path()).unwrap_or_default();
        let read: serde_json::Value = serde_json::from_slice(&text).unwrap_or_default();
        let Some(library) = read["ICD"]["library_path"].as_str() else { continue };
        let places: Vec<PathBuf> = match library.strip_prefix('/') {
            Some(whole) => vec![root.join(whole)],
            None => LIBRARIES.iter().map(|folder| root.join(folder).join(library)).collect(),
        };
        for is_64 in places.iter().filter_map(|place| is_64(place)) {
            has[usize::from(!is_64)] = true;
        }
    }
    let needs_32 = WINE_32.iter().any(|folder| root.join(folder).is_dir());
    KINDS.into_iter().zip([has[0], if needs_32 { has[1] } else { has[0] }]).filter(|(_, can)| *can).map(|(kind, _)| kind).collect()
}

/// For which kinds of program a Windows app with these settings draws with the DXVK in `folder`, and what the user should
/// know if it is for none although a card is there.
pub fn dxvk_for(gpu: &GpuSection, folder: &Path, cards: &[Card], can: impl Fn(&Card) -> Vec<&'static str>) -> (Vec<&'static str>, Option<String>) {
    if gpu.mode != GpuMode::Allowlist || !gpu.dxvk {
        return Default::default();
    }
    // (A list of devices that was written by hand may be of no card that is known here.)
    let card = cards.iter().find(|card| card.devices.iter().any(|d| gpu.devices.contains(d)));
    let kinds = card.map(can).unwrap_or_else(|| KINDS.to_vec());
    let there = |kind: &&str| !dxvk::parts(folder, kind).is_empty();
    let hint = match (kinds.is_empty(), KINDS.iter().any(there)) {
        (true, true) => Some("DXVK is not used: this graphics card has no Vulkan driver here. With the one for it, games draw much faster".into()),
        (false, false) => Some("DirectX games draw much faster with DXVK, which zts does not have yet: `zts dxvk` says how to get it".into()),
        _ => None,
    };
    (kinds.into_iter().filter(there).collect(), hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_windows_app_with_a_card_draws_with_dxvk() {
        let root = std::env::temp_dir().join(format!("zts-dxvk-for-{}", zts_core::canary::random_token()));
        let amd = card("AMD", &["/dev/dri/renderD128"]);
        let on = GpuSection { mode: GpuMode::Allowlist, devices: amd.devices.clone(), ..GpuSection::default() };
        let cards = [card("Intel", &["/dev/dri/renderD129"]), amd];
        let on_amd = |kinds: &[&'static str]| { let kinds = kinds.to_vec(); move |card: &Card| if card.maker == "AMD" { kinds.clone() } else { Vec::new() } };

        let (kinds, hint) = dxvk_for(&on, &root, &cards, on_amd(&KINDS));
        assert!(kinds.is_empty() && hint.unwrap().contains("`zts dxvk`"));
        fs::create_dir_all(root.join("x64")).unwrap();
        fs::write(root.join("x64/d3d9.dll"), b"MZ").unwrap();
        assert_eq!(dxvk_for(&on, &root, &cards, on_amd(&KINDS)), (vec!["x64"], None));
        let (kinds, hint) = dxvk_for(&on, &root, &cards, on_amd(&[]));
        assert!(kinds.is_empty() && hint.unwrap().contains("Vulkan driver"));

        // Turned off, or nothing to draw on.
        for gpu in [GpuSection { dxvk: false, ..on.clone() }, GpuSection::default()] {
            assert_eq!(dxvk_for(&gpu, &root, &cards, on_amd(&KINDS)), (vec![], None));
        }
        fs::remove_dir_all(&root).unwrap();
    }

    fn card(maker: &str, devices: &[&str]) -> Card {
        Card { id: "renderD128".into(), maker: maker.into(), main: true, devices: devices.iter().map(|d| d.to_string()).collect() }
    }

    #[test]
    fn a_card_draws_with_the_driver_of_its_maker() {
        let root = std::env::temp_dir().join(format!("zts-vulkan-{}", zts_core::canary::random_token()));
        let put = |file: &str, bytes: &[u8]| {
            fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            fs::write(root.join(file), bytes).unwrap();
        };
        let note = |file: &str, library: &str| put(&format!("usr/share/vulkan/icd.d/{file}"), format!(r#"{{"ICD":{{"api_version":"1.4","library_path":"{library}"}},"file_format_version":"1.0.1"}}"#).as_bytes());
        let (elf_64, elf_32) = (b"\x7fELF\x02rest", b"\x7fELF\x01rest");
        let amd = card("AMD", &["/dev/dri/renderD128"]);
        assert_eq!(kinds_under(&root, &amd), [""; 0], "no driver at all");

        // The processor's own and another maker's draw nothing on this card, and a note alone is no driver.
        note("lvp_icd.json", "libvulkan_lvp.so");
        note("intel_icd.x86_64.json", "/usr/lib/libvulkan_intel.so");
        put("usr/lib/libvulkan_lvp.so", elf_64);
        put("usr/lib/libvulkan_intel.so", elf_64);
        note("radeon_icd.json", "libvulkan_radeon.so");
        assert_eq!(kinds_under(&root, &amd), [""; 0]);
        assert_eq!(kinds_under(&root, &card("Intel", &[])), ["x64", "x32"]);

        put("usr/lib/x86_64-linux-gnu/libvulkan_radeon.so", elf_64);
        assert_eq!(kinds_under(&root, &amd), ["x64", "x32"], "this Wine draws for both with the 64-bit driver");
        fs::create_dir_all(root.join("usr/lib/i386-linux-gnu/wine/i386-unix")).unwrap();
        assert_eq!(kinds_under(&root, &amd), ["x64"], "this one does not");
        put("usr/lib/i386-linux-gnu/libvulkan_radeon.so", elf_32);
        assert_eq!(kinds_under(&root, &amd), ["x64", "x32"]);

        // NVIDIA's own driver, or the open one.
        note("nvidia_icd.json", "libGLX_nvidia.so.0");
        put("usr/lib64/libGLX_nvidia.so.0", elf_64);
        assert_eq!(kinds_under(&root, &card("NVIDIA", &["/dev/dri/renderD128", "/dev/nvidiactl"])), ["x64"]);
        assert_eq!(kinds_under(&root, &card("NVIDIA", &["/dev/dri/renderD128"])), [""; 0]);
        fs::remove_dir_all(&root).unwrap();
    }
}
