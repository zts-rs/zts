//! Output-only audio: the sandbox writes raw PCM into a FIFO; the host plays
//! it with `pw-cat`. No PipeWire/Pulse socket and no `/dev/snd` are exposed,
//! so the sandbox can neither record nor talk to the sound server.
//!
//! Inside the sandbox, ALSA's `file` plugin (via `~/.asoundrc`) feeds the
//! FIFO; Wine is pointed at its ALSA driver with `winepulse.drv=d`.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::sys::mkfifo;

pub const FIFO_IN_SANDBOX: &str = "/run/zts/audio.fifo";

pub fn create_fifo(path: &Path) -> io::Result<()> {
    mkfifo(path, 0o600)
}

/// `~/.asoundrc` contents for the sandbox home.
pub fn asoundrc(rate: u32, channels: u8) -> String {
    format!(
        "# written by zts: output-only relay, no capture device exists\n\
         pcm.!default {{\n  type plug\n  slave {{ pcm \"zts_fifo\"; format S16_LE; rate {rate}; channels {channels} }}\n}}\n\
         pcm.zts_fifo {{\n  type file\n  slave.pcm \"null\"\n  file \"{FIFO_IN_SANDBOX}\"\n  format \"raw\"\n}}\n\
         ctl.!default {{ type hw; card -1 }}\n"
    )
}

pub fn pw_cat_args(rate: u32, channels: u8) -> Vec<String> {
    vec![
        "--playback".into(),
        "--raw".into(),
        "--format".into(),
        "s16".into(),
        "--rate".into(),
        rate.to_string(),
        "--channels".into(),
        channels.to_string(),
        "--media-role".into(),
        "Game".into(),
        "-".into(),
    ]
}

/// Host-side relay. The FIFO is opened read-write so the reader never sees
/// EOF before (or between) sandbox writers.
pub struct AudioRelay {
    child: Child,
}

impl AudioRelay {
    pub fn start(pw_cat: &Path, fifo: &Path, rate: u32, channels: u8) -> io::Result<AudioRelay> {
        Self::start_program(pw_cat, &pw_cat_args(rate, channels), fifo)
    }

    fn start_program(program: &Path, args: &[String], fifo: &Path) -> io::Result<AudioRelay> {
        let f: File = OpenOptions::new().read(true).write(true).open(fifo)?;
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::from(f))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(AudioRelay { child })
    }

    pub fn stop(self) {
        drop(self);
    }
}

/// The player is ended and reaped on every way out, an early `?` in the launch included.
impl Drop for AudioRelay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asoundrc_targets_fifo_only() {
        let s = asoundrc(48000, 2);
        assert!(s.contains(FIFO_IN_SANDBOX));
        assert!(!s.contains("pulse") && !s.contains("pipewire"));
    }

    #[test]
    fn fifo_relay_plumbing() {
        let dir = std::env::temp_dir().join(format!("zts-audio-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("a.fifo");
        create_fifo(&fifo).unwrap();
        use std::os::unix::fs::FileTypeExt;
        assert!(std::fs::metadata(&fifo).unwrap().file_type().is_fifo());
        // Use `cat` as a stand-in for pw-cat: it must start and stay up (no EOF).
        let mut r = AudioRelay::start_program(Path::new("/usr/bin/cat"), &[], &fifo).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(r.child.try_wait().unwrap().is_none(), "relay exited early (EOF on FIFO)");
        r.stop();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_relay_dropped_on_an_early_return_ends_its_player() {
        // A launch error after the relay started returns early with `?`: the player must not outlive it.
        let dir = std::env::temp_dir().join(format!("zts-audio-drop-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("a.fifo");
        create_fifo(&fifo).unwrap();
        let r = AudioRelay::start_program(Path::new("/usr/bin/cat"), &[], &fifo).unwrap();
        let pid = r.child.id();
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        drop(r);
        assert!(!Path::new(&format!("/proc/{pid}")).exists(), "the player outlived its relay");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
