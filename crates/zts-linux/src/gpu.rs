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
            x.notes.push(format!(
                "GPU: allowlisted devices {:?}; read-only /sys/dev/char, /sys/devices, /sys/bus/pci (hardware info is visible)",
                gpu.devices
            ));
        }
    }
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_is_default_and_exposes_nothing() {
        let x = resolve(&GpuSection::default()).unwrap();
        assert!(x.devices.is_empty() && x.sys_ro.is_empty());
        assert!(x.env.iter().any(|(k, v)| k == "LIBGL_ALWAYS_SOFTWARE" && v == "1"));
    }

    #[test]
    fn allowlist_requires_real_char_devices() {
        let g = GpuSection { mode: GpuMode::Allowlist, devices: vec!["/dev/dri/renderD128".into()] };
        // A regular file / directory standing in for the device is refused.
        let reg = std::fs::metadata("/etc/hostname").or_else(|_| std::fs::metadata("/usr")).unwrap().file_type();
        assert!(resolve_with(&g, |_| Ok(reg)).is_err());
        // /dev/null is a real char device: the shape check passes.
        let chr = std::fs::metadata("/dev/null").unwrap().file_type();
        if chr.is_char_device() {
            let x = resolve_with(&g, |_| Ok(chr)).unwrap();
            assert_eq!(x.devices, vec![PathBuf::from("/dev/dri/renderD128")]);
        }
        let wild = GpuSection { mode: GpuMode::Allowlist, devices: vec!["/dev/dri/*".into()] };
        assert!(resolve_with(&wild, |_| Ok(chr)).is_err());
    }
}
