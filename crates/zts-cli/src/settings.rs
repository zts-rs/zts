//! `zts settings <app>`: the window, sound and graphics card of a title (Linux). On Windows a title uses the desktop's
//! own, so there is nothing to choose.

use zts_core::profile::{AudioMode, DisplayMode, GpuMode, GpuSection, Profile};
use zts_core::{Result, ZtsError};

/// A graphics card the user can pick, with the device nodes it needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    pub id: String,
    pub maker: String,
    pub main: bool,
    pub devices: Vec<String>,
}

#[cfg(target_os = "linux")]
pub fn cards() -> Result<Vec<Card>> {
    Ok(zts_linux::gpu::cards().into_iter().map(|c| Card { id: c.id, maker: c.maker, main: c.main, devices: c.devices }).collect())
}

#[cfg(not(target_os = "linux"))]
pub fn cards() -> Result<Vec<Card>> {
    Err(ZtsError::Unsupported("window, sound and graphics card settings are for Linux: on Windows an app always uses the desktop's own".into()))
}

/// What to change; `None` leaves it as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    pub window: Option<bool>,
    pub size: Option<(u32, u32)>,
    pub fullscreen: Option<bool>,
    pub sound: Option<bool>,
    /// `off`, `on` (the main card) or a card's id.
    pub gpu: Option<String>,
}

fn on_off(option: &str, v: &str) -> Result<bool> {
    match v {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(ZtsError::Usage(format!("{option} must be on or off, not {v:?}"))),
    }
}

impl Changes {
    pub fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Changes> {
        let switch = |o: &str| get(o).map(|v| on_off(o, &v)).transpose();
        let size = get("--size")
            .map(|v| {
                v.split_once('x')
                    .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)))
                    .ok_or_else(|| ZtsError::Usage(format!("--size must look like 1920x1080, not {v:?}")))
            })
            .transpose()?;
        Ok(Changes { window: switch("--window")?, size, fullscreen: switch("--fullscreen")?, sound: switch("--sound")?, gpu: get("--gpu") })
    }

    pub fn is_empty(&self) -> bool {
        *self == Changes::default()
    }

    /// The graphics section `--gpu` asks for (`None`: unchanged). Found before anything is stored.
    fn gpu_section(&self, cards: &[Card]) -> Result<Option<GpuSection>> {
        let card = match self.gpu.as_deref() {
            None => return Ok(None),
            Some("off") => return Ok(Some(GpuSection::default())),
            Some("on") => cards.iter().find(|c| c.main).or(cards.first()).ok_or_else(|| ZtsError::NotFound("no graphics card was found on this computer".into()))?,
            Some(id) => cards.iter().find(|c| c.id == id).ok_or_else(|| {
                let known: Vec<_> = cards.iter().map(|c| format!("{} ({})", c.id, c.maker)).collect();
                ZtsError::Usage(format!("--gpu must be on, off or one of: {}", if known.is_empty() { "(no card found)".into() } else { known.join(", ") }))
            })?,
        };
        Ok(Some(GpuSection { mode: GpuMode::Allowlist, devices: card.devices.clone() }))
    }

    /// The change to make to a profile, or why it cannot be made.
    pub fn resolve(self, cards: &[Card]) -> Result<impl FnOnce(&mut Profile)> {
        let gpu = self.gpu_section(cards)?;
        Ok(move |p: &mut Profile| {
            if let Some(on) = self.window {
                p.display.mode = if on { DisplayMode::Gamescope } else { DisplayMode::None };
            }
            if let Some((w, h)) = self.size {
                (p.display.width, p.display.height) = (w, h);
            }
            if let Some(on) = self.fullscreen {
                p.display.fullscreen = on;
            }
            if let Some(on) = self.sound {
                p.audio.mode = if on { AudioMode::OutputOnly } else { AudioMode::None };
            }
            if let Some(gpu) = gpu {
                p.gpu = gpu;
            }
        })
    }
}

/// What the profile says now. `gpu` is `off`, a card's id, or `custom` for a device list written by hand.
pub fn json(p: &Profile, cards: &[Card]) -> serde_json::Value {
    let gpu = match p.gpu.mode {
        GpuMode::Software => "off",
        GpuMode::Allowlist => cards.iter().find(|c| c.devices == p.gpu.devices).map(|c| c.id.as_str()).unwrap_or("custom"),
    };
    serde_json::json!({
        "window": p.display.mode == DisplayMode::Gamescope,
        "width": p.display.width,
        "height": p.display.height,
        "fullscreen": p.display.fullscreen,
        "sound": p.audio.mode == AudioMode::OutputOnly,
        "gpu": gpu,
        "cards": cards.iter().map(|c| serde_json::json!({ "id": c.id, "maker": c.maker, "main": c.main })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zts_core::profile::AppKind;

    fn cards() -> Vec<Card> {
        let c = |id: &str, maker: &str, main, devices: &[&str]| Card { id: id.into(), maker: maker.into(), main, devices: devices.iter().map(|d| d.to_string()).collect() };
        vec![c("renderD129", "AMD", true, &["/dev/dri/renderD129"]), c("renderD128", "NVIDIA", false, &["/dev/dri/renderD128", "/dev/nvidia0"])]
    }

    fn changed(options: &[(&str, &str)]) -> Result<Profile> {
        let changes = Changes::parse(|o| options.iter().find(|(k, _)| *k == o).map(|(_, v)| v.to_string()))?;
        let mut p = Profile::new("g", AppKind::Windows, "g.exe", &"0".repeat(64));
        changes.resolve(&cards())?(&mut p);
        p.validate()?;
        Ok(p)
    }

    #[test]
    fn a_game_gets_its_window_sound_and_card() {
        let p = changed(&[("--window", "on"), ("--sound", "on"), ("--gpu", "on"), ("--size", "1920x1080"), ("--fullscreen", "on")]).unwrap();
        let v = json(&p, &cards());
        assert_eq!(
            (&v["window"], &v["width"], &v["height"], &v["fullscreen"], &v["sound"], &v["gpu"]),
            (&true.into(), &1920.into(), &1080.into(), &true.into(), &true.into(), &"renderD129".into())
        );
        assert_eq!(p.gpu.devices, ["/dev/dri/renderD129"]);
        assert_eq!(changed(&[("--gpu", "renderD128")]).unwrap().gpu.devices, ["/dev/dri/renderD128", "/dev/nvidia0"]);
    }

    #[test]
    fn what_is_not_named_stays_as_it_was() {
        let p = changed(&[("--sound", "on")]).unwrap();
        assert_eq!((p.display.mode, p.gpu.mode), (DisplayMode::None, GpuMode::Software));
        assert_eq!(json(&changed(&[("--gpu", "off")]).unwrap(), &cards())["gpu"], "off");
    }

    #[test]
    fn a_wrong_value_is_refused_with_what_is_allowed() {
        for (option, value, why) in [("--window", "yes", "on or off"), ("--size", "big", "1920x1080"), ("--gpu", "renderD7", "renderD129 (AMD)"), ("--size", "10x10", "width")] {
            let e = changed(&[(option, value)]).unwrap_err().to_string();
            assert!(e.contains(why), "{option} {value}: {e}");
        }
        let e = Changes { gpu: Some("on".into()), ..Changes::default() }.resolve(&[]).err().unwrap().to_string();
        assert!(e.contains("no graphics card"), "{e}");
    }

    #[test]
    fn a_device_list_written_by_hand_is_called_custom() {
        let mut p = changed(&[]).unwrap();
        p.gpu = GpuSection { mode: GpuMode::Allowlist, devices: vec!["/dev/dri/card0".into()] };
        assert_eq!(json(&p, &cards())["gpu"], "custom");
    }
}
