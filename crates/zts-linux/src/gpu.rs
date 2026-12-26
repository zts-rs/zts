//! GPU exposure: software rendering by default; otherwise an explicit
//! allowlist of character devices, each re-checked at launch.

use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use zts_core::profile::{validate_device_path, GpuMode, GpuSection};
use zts_core::{Result, ZtsError};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuExposure {
    pub devices: Vec<PathBuf>,
    /// Read-only /sys subtrees libdrm needs to identify the devices.
    pub sys_ro: Vec<PathBuf>,
    pub env: Vec<(String, String)>,
    pub notes: Vec<String>,
}

/// What NVIDIA's driver reads to see that its kernel module is loaded; without it its Vulkan driver refuses to start.
pub(crate) const NVIDIA_SYS: &[&str] = &["/sys/module/nvidia/initstate", "/sys/module/nvidia/version"];

fn first_existing(cands: &[&str]) -> Option<String> {
    cands.iter().find(|p| Path::new(p).exists()).map(|s| s.to_string())
}

pub fn resolve(gpu: &GpuSection) -> Result<GpuExposure> {
    resolve_with(gpu, |p| std::fs::symlink_metadata(p).map(|m| m.file_type()))
}

pub fn resolve_with(
    gpu: &GpuSection,
    stat: impl Fn(&Path) -> std::io::Result<std::fs::FileType>,
) -> Result<GpuExposure> {
    let mut x = GpuExposure::default();
    match gpu.mode {
        GpuMode::Software => {
            x.env.push(("LIBGL_ALWAYS_SOFTWARE".into(), "1".into()));
            x.env.push(("GALLIUM_DRIVER".into(), "llvmpipe".into()));
            x.env.push(("__GLX_VENDOR_LIBRARY_NAME".into(), "mesa".into()));
            if let Some(egl) = first_existing(&["/usr/share/glvnd/egl_vendor.d/50_mesa.json"]) {
                x.env.push(("__EGL_VENDOR_LIBRARY_FILENAMES".into(), egl));
            }
            if let Some(icd) = first_existing(&[
                "/usr/share/vulkan/icd.d/lvp_icd.json",
                "/usr/share/vulkan/icd.d/lvp_icd.x86_64.json",
            ]) {
                x.env.push(("VK_DRIVER_FILES".into(), icd.clone()));
                x.env.push(("VK_ICD_FILENAMES".into(), icd));
            } else {
                x.notes.push("lavapipe (vulkan-swrast) not installed: no software Vulkan; DXVK/VKD3D games will fail".into());
            }
            x.notes.push("GPU: software rendering (llvmpipe/lavapipe), no device nodes exposed".into());
        }
        GpuMode::Allowlist => {
            for d in &gpu.devices {
                validate_device_path(d).map_err(|e| ZtsError::Validation(vec![format!("gpu.devices {d:?}: {e}")]))?;
                let p = PathBuf::from(d);
                let ft = stat(&p).map_err(|e| ZtsError::Sandbox(format!("gpu device {d}: {e}")))?;
                if ft.is_symlink() {
                    return Err(ZtsError::Sandbox(format!("gpu device {d} is a symlink; list the real node")));
                }
                if !ft.is_char_device() {
                    return Err(ZtsError::Sandbox(format!("gpu device {d} is not a character device")));
                }
                x.devices.push(p);
            }
            x.sys_ro = ["/sys/dev/char", "/sys/devices", "/sys/bus/pci"].iter().map(PathBuf::from).collect();
            if gpu.devices.iter().any(|d| d == "/dev/nvidiactl") {
                x.sys_ro.extend(NVIDIA_SYS.iter().map(PathBuf::from));
                // The screen usually belongs to the other card of a laptop: without these a program asks that one.
                for (k, v) in [("__NV_PRIME_RENDER_OFFLOAD", "1"), ("__GLX_VENDOR_LIBRARY_NAME", "nvidia"), ("__VK_LAYER_NV_optimus", "NVIDIA_only")] {
                    x.env.push((k.into(), v.into()));
                }
            }
            x.notes.push(format!(
                "GPU: allowlisted devices {:?}; read-only /sys/dev/char, /sys/devices, /sys/bus/pci (hardware info is visible)",
                gpu.devices
            ));
        }
    }
    Ok(x)
}

/// A graphics card of this computer, with the device nodes a program needs to draw on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// The render node's name (`renderD128`): what the user picks a card by.
    pub id: String,
    pub maker: String,
    /// The card the firmware shows its picture on (normally the one that drives the screen).
    pub main: bool,
    pub devices: Vec<String>,
}

/// The graphics cards of this computer, the main one first. Only cards whose device nodes could go on the allowlist.
pub fn cards() -> Vec<Card> {
    cards_under(Path::new("/sys/class/drm"), Path::new("/proc/driver/nvidia/gpus"))
}

fn cards_under(drm: &Path, nvidia: &Path) -> Vec<Card> {
    let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default().trim().to_string();
    let mut v: Vec<Card> = std::fs::read_dir(drm)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let id = e.file_name().into_string().ok().filter(|n| n.starts_with("renderD"))?;
            let device = e.path().join("device");
            let vendor = read(device.join("vendor"));
            let mut devices = vec![format!("/dev/dri/{id}")];
            let maker = match vendor.as_str() {
                "0x1002" => "AMD",
                "0x8086" => "Intel",
                "0x10de" => {
                    devices.extend(nvidia_nodes(&device, nvidia));
                    "NVIDIA"
                }
                _ => "Other",
            };
            let main = read(device.join("boot_vga")) == "1";
            devices.iter().all(|d| validate_device_path(d).is_ok()).then(|| Card { id, maker: maker.into(), main, devices })
        })
        .collect();
    v.sort_by(|a, b| (!a.main, &a.id).cmp(&(!b.main, &b.id)));
    v
}

/// The nodes NVIDIA's own driver needs besides the render node; none for a card that the open `nouveau` driver runs.
fn nvidia_nodes(device: &Path, nvidia: &Path) -> Vec<String> {
    let Some(pci) = std::fs::canonicalize(device).ok().and_then(|d| Some(d.file_name()?.to_str()?.to_string())) else { return Vec::new() };
    let info = std::fs::read_to_string(nvidia.join(pci).join("information")).unwrap_or_default();
    let minor = info.lines().find_map(|l| l.strip_prefix("Device Minor:")).and_then(|m| m.trim().parse::<u32>().ok());
    match minor {
        Some(n) => vec![format!("/dev/nvidia{n}"), "/dev/nvidiactl".into(), "/dev/nvidia-modeset".into(), "/dev/nvidia-uvm".into()],
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A laptop with two cards: the one that drives the screen comes first, and an NVIDIA card brings its driver's nodes.
    #[test]
    fn the_cards_of_this_computer_are_found_with_the_nodes_they_need() {
        let root = std::env::temp_dir().join(format!("zts-cards-{}", zts_core::canary::random_token()));
        let (drm, nvidia) = (root.join("drm"), root.join("nvidia"));
        for (node, pci, vendor, vga) in [("renderD128", "0000:01:00.0", "0x10de", "0"), ("renderD129", "0000:05:00.0", "0x1002", "1")] {
            let device = root.join("devices").join(pci);
            std::fs::create_dir_all(&device).unwrap();
            std::fs::write(device.join("vendor"), format!("{vendor}\n")).unwrap();
            std::fs::write(device.join("boot_vga"), format!("{vga}\n")).unwrap();
            std::fs::create_dir_all(drm.join(node)).unwrap();
            std::os::unix::fs::symlink(&device, drm.join(node).join("device")).unwrap();
        }
        std::fs::create_dir_all(drm.join("card1")).unwrap();
        let info = nvidia.join("0000:01:00.0");
        std::fs::create_dir_all(&info).unwrap();
        std::fs::write(info.join("information"), "Model: \t\t X\nDevice Minor: \t 0\n").unwrap();

        let v = cards_under(&drm, &nvidia);
        let short: Vec<_> = v.iter().map(|c| (c.id.as_str(), c.maker.as_str(), c.main)).collect();
        assert_eq!(short, [("renderD129", "AMD", true), ("renderD128", "NVIDIA", false)]);
        assert_eq!(v[0].devices, ["/dev/dri/renderD129"]);
        assert_eq!(v[1].devices, ["/dev/dri/renderD128", "/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-modeset", "/dev/nvidia-uvm"]);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(cards_under(&drm, &nvidia), []);
    }

    #[test]
    fn software_is_default_and_exposes_nothing() {
        let x = resolve(&GpuSection::default()).unwrap();
        assert!(x.devices.is_empty() && x.sys_ro.is_empty());
        assert!(x.env.iter().any(|(k, v)| k == "LIBGL_ALWAYS_SOFTWARE" && v == "1"));
    }

    #[test]
    fn allowlist_requires_real_char_devices() {
        let g = GpuSection { mode: GpuMode::Allowlist, devices: vec!["/dev/dri/renderD128".into()], ..GpuSection::default() };
        // A regular file / directory standing in for the device is refused.
        let reg = std::fs::metadata("/etc/hostname").or_else(|_| std::fs::metadata("/usr")).unwrap().file_type();
        assert!(resolve_with(&g, |_| Ok(reg)).is_err());
        // /dev/null is a real char device: the shape check passes.
        let chr = std::fs::metadata("/dev/null").unwrap().file_type();
        if chr.is_char_device() {
            let x = resolve_with(&g, |_| Ok(chr)).unwrap();
            assert_eq!(x.devices, vec![PathBuf::from("/dev/dri/renderD128")]);
            assert!(x.env.is_empty(), "a Mesa card needs no choice: {:?}", x.env);
            let g = GpuSection { mode: GpuMode::Allowlist, devices: vec!["/dev/dri/renderD128".into(), "/dev/nvidia0".into(), "/dev/nvidiactl".into()], ..GpuSection::default() };
            let x = resolve_with(&g, |_| Ok(chr)).unwrap();
            assert!(x.env.contains(&("__GLX_VENDOR_LIBRARY_NAME".into(), "nvidia".into())), "{:?}", x.env);
            // Without this one file NVIDIA's driver thinks its module is not loaded, and Vulkan games draw on the processor.
            assert!(x.sys_ro.contains(&"/sys/module/nvidia/initstate".into()), "{:?}", x.sys_ro);
            let guard = crate::bwrap::HostGuard::new(None, vec![]);
            assert!(x.sys_ro.iter().all(|p| guard.check(p).is_ok()));
            assert!(guard.check(Path::new("/sys/module/nvidia/sections")).is_err() && guard.check(Path::new("/sys/module")).is_err());
        }
        let wild = GpuSection { mode: GpuMode::Allowlist, devices: vec!["/dev/dri/*".into()], ..GpuSection::default() };
        assert!(resolve_with(&wild, |_| Ok(chr)).is_err());
    }
}
