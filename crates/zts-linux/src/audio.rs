//! Output-only audio: the sandbox writes raw PCM into pipes; the host plays
//! them with `pw-cat`. No PipeWire/Pulse socket and no `/dev/snd` are exposed,
//! so the sandbox can neither record nor talk to the sound server.
//!
//! Inside the sandbox zts's own ALSA plugin (`alsa/zts_pcm.c`, named in
//! `~/.asoundrc`) makes one pipe per stream and hands its reading end to
//! [`StreamServer`], which starts a `pw-cat` for it: the sound server mixes
//! them. Where that plugin is not installed, ALSA's `file` plugin feeds the one
//! FIFO of [`AudioRelay`]: a single stream, with no timing of its own.
//! Wine is pointed at its ALSA driver with `winepulse.drv=d`.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::sys::mkfifo;

pub const FIFO_IN_SANDBOX: &str = "/run/zts/audio.fifo";
/// Named in `alsa/zts_pcm.c` too.
pub const SOCKET_IN_SANDBOX: &str = "/run/zts/audio.sock";
/// The plugin is at `<this>/lib/zts.so`, its 32-bit build at `<this>/lib32/zts.so` (the loader's `$LIB`).
pub const PLUGIN_DIR_IN_SANDBOX: &str = "/run/zts/alsa";
/// How many streams may play at once: enough for any game, too few to flood the sound server.
const MAX_STREAMS: usize = 16;

/// The plugin for 64-bit programs and, if it was built, for 32-bit ones; they are installed next to `zts-init`, or in
/// `lib/zts` beside its folder.
pub fn find_plugins(init: &Path) -> Option<(PathBuf, Option<PathBuf>)> {
    let bin = init.parent()?;
    [bin.to_path_buf(), bin.parent().unwrap_or(bin).join("lib/zts")].into_iter().find_map(|dir| {
        let (p64, p32) = (dir.join("zts-alsa.so"), dir.join("zts-alsa32.so"));
        p64.is_file().then(|| (p64, p32.is_file().then_some(p32)))
    })
}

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

/// The same with zts's plugin in front. A program for which it is missing (32-bit without its build) finds ALSA's own
/// `plug` under the same name, and that reads the `slave` below: the FIFO.
pub fn asoundrc_with_plugin(rate: u32, channels: u8) -> String {
    let fifo = asoundrc(rate, channels).replacen("pcm.!default", "pcm.zts_mix", 1);
    format!(
        "{fifo}pcm_type.zts {{\n  lib \"{PLUGIN_DIR_IN_SANDBOX}/$LIB/zts.so\"\n  open \"_snd_pcm_plug_open\"\n}}\n\
         pcm.zts_out {{\n  type zts\n  slave {{ pcm \"zts_fifo\"; format S16_LE; rate {rate}; channels {channels} }}\n}}\n\
         pcm.!default {{\n  type plug\n  slave.pcm \"zts_out\"\n}}\n"
    )
}

pub fn pw_cat_args(rate: u32, channels: u8) -> Vec<String> {
    stream_args(rate, channels.into(), "s16")
}

fn stream_args(rate: u32, channels: u32, format: &str) -> Vec<String> {
    vec![
        "--playback".into(),
        "--raw".into(),
        "--format".into(),
        format.into(),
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

/// What the plugin says about a stream (`struct hello`): four native-endian words.
fn stream_from(hello: &[u8; 16]) -> Option<(u32, u32, &'static str)> {
    let word = |i: usize| u32::from_ne_bytes(hello[4 * i..4 * i + 4].try_into().expect("4 bytes"));
    let format = *["s16", "s32", "f32"].get(word(3) as usize)?;
    (word(0) == 0x3141_5a54 && (8000..=192_000).contains(&word(1)) && (1..=8).contains(&word(2))).then_some((word(1), word(2), format))
}

/// Plays the streams the sandbox opens, each with a player of its own. The sandbox is not trusted: only a pipe is
/// taken, the numbers are checked, and nothing but one byte is ever sent back.
pub struct StreamServer {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StreamServer {
    pub fn start(pw_cat: &Path, socket: &Path) -> io::Result<StreamServer> {
        Self::start_with(socket, {
            let pw_cat = pw_cat.to_path_buf();
            move |rate, channels, format| {
                let mut c = Command::new(&pw_cat);
                c.args(stream_args(rate, channels, format));
                c
            }
        })
    }

    fn start_with(socket: &Path, player: impl Fn(u32, u32, &str) -> Command + Send + 'static) -> io::Result<StreamServer> {
        let listener = UnixListener::bind(socket)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::Builder::new().name("zts-audio".into()).spawn(move || {
            let mut players: Vec<Child> = Vec::new();
            while !stopped.load(Ordering::SeqCst) {
                // A player ends by itself when its stream is closed.
                players.retain_mut(|p| matches!(p.try_wait(), Ok(None)));
                match listener.accept() {
                    Ok((s, _)) => {
                        if players.len() < MAX_STREAMS {
                            players.extend(Self::take(s, &player));
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
            for mut p in players {
                let _ = p.kill();
                let _ = p.wait();
            }
        })?;
        Ok(StreamServer { stop, thread: Some(thread) })
    }

    /// One stream. A refusal closes the connection without an answer, and the app sees that the device is busy.
    fn take(mut s: UnixStream, player: &impl Fn(u32, u32, &str) -> Command) -> Option<Child> {
        // The accept loop waits here, so a client that says nothing must not hold it.
        s.set_nonblocking(false).ok()?;
        s.set_read_timeout(Some(Duration::from_millis(500))).ok()?;
        let mut hello = [0u8; 16];
        let (n, fd) = crate::fdpass::recv_with_fd(&s, &mut hello).ok()?;
        let (rate, channels, format) = stream_from(&hello).filter(|_| n == hello.len())?;
        let pipe = File::from(fd?);
        if !std::os::unix::fs::FileTypeExt::is_fifo(&pipe.metadata().ok()?.file_type()) || !readable(&pipe) {
            return None;
        }
        let child = player(rate, channels, format).stdin(Stdio::from(pipe)).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok()?;
        let _ = s.write_all(b"K");
        Some(child)
    }
}

fn readable(f: &File) -> bool {
    // SAFETY: F_GETFL only reads the flags of an open descriptor.
    let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
    flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY
}

impl Drop for StreamServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(words: [u32; 4]) -> [u8; 16] {
        let mut b = [0; 16];
        words.iter().enumerate().for_each(|(i, w)| b[4 * i..4 * i + 4].copy_from_slice(&w.to_ne_bytes()));
        b
    }

    #[test]
    fn only_a_sane_stream_is_played() {
        assert_eq!(stream_from(&hello([0x3141_5a54, 44_100, 2, 2])), Some((44_100, 2, "f32")));
        for bad in [[1, 44_100, 2, 0], [0x3141_5a54, 1, 2, 0], [0x3141_5a54, 44_100, 9, 0], [0x3141_5a54, 44_100, 0, 0], [0x3141_5a54, 44_100, 2, 3]] {
            assert_eq!(stream_from(&hello(bad)), None, "{bad:?}");
        }
    }

    /// Two streams at once: with one shared FIFO their samples were cut into each other.
    #[test]
    fn every_stream_gets_a_player_of_its_own_and_only_pipes_are_taken() {
        let dir = std::env::temp_dir().join(format!("zts-streams-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("audio.sock");
        let out = dir.clone();
        let server = StreamServer::start_with(&sock, move |rate, _, _| {
            let mut c = Command::new("/bin/sh");
            c.arg("-c").arg(format!("cat > '{}'", out.join(rate.to_string()).display()));
            c
        })
        .unwrap();
        let open = |rate: u32, fd: std::os::fd::RawFd| {
            let mut s = UnixStream::connect(&sock).unwrap();
            crate::fdpass::send_with_fd(&s, &hello([0x3141_5a54, rate, 2, 0]), fd).unwrap();
            let mut answer = Vec::new();
            io::Read::read_to_end(&mut s, &mut answer).unwrap();
            answer
        };
        let (r1, mut w1) = io::pipe().unwrap();
        let (r2, mut w2) = io::pipe().unwrap();
        assert_eq!(open(44_100, r1.as_raw_fd()), b"K");
        assert_eq!(open(48_000, r2.as_raw_fd()), b"K");
        w1.write_all(b"one").unwrap();
        w2.write_all(b"two").unwrap();
        // Neither a file nor the pipe's writing end is something to play.
        assert_eq!(open(8000, File::open("/etc/hostname").unwrap().as_raw_fd()), b"");
        assert_eq!(open(8000, w1.as_raw_fd()), b"");
        drop((r1, r2, w1, w2));
        let read = |rate: &str| (0..200).find_map(|_| {
            std::thread::sleep(Duration::from_millis(10));
            std::fs::read_to_string(dir.join(rate)).ok().filter(|t| !t.is_empty())
        });
        assert_eq!((read("44100").as_deref(), read("48000").as_deref()), (Some("one"), Some("two")));
        drop(server);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_plugin_is_found_next_to_init_or_in_the_library_folder_and_falls_back_to_the_fifo() {
        let root = std::env::temp_dir().join(format!("zts-plugins-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("lib/zts")).unwrap();
        let init = root.join("bin/zts-init");
        assert_eq!(find_plugins(&init), None);
        std::fs::write(root.join("lib/zts/zts-alsa.so"), b"").unwrap();
        assert_eq!(find_plugins(&init), Some((root.join("lib/zts/zts-alsa.so"), None)));
        let s = asoundrc_with_plugin(48000, 2);
        assert_eq!(s.matches("pcm.!default").count(), 1);
        assert!(s.contains(FIFO_IN_SANDBOX) && s.contains("$LIB") && !s.contains("pulse") && !s.contains("pipewire"));
        std::fs::remove_dir_all(&root).unwrap();
    }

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
