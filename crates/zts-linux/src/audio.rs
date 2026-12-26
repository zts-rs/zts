//! Output-only audio: the sandbox writes raw PCM into pipes; the host plays
//! them with `pw-cat` (or `pacat`, see [`Player`]). No PipeWire/Pulse socket and no `/dev/snd` are exposed,
//! so the sandbox can neither record nor talk to the sound server.
//!
//! Inside the sandbox zts's own ALSA plugin (`alsa/zts_pcm.c`, named in
//! `~/.asoundrc`) makes one pipe per stream and hands its reading end to
//! [`StreamServer`], which starts a player for it: the sound server mixes
//! them. Where that plugin is not installed, ALSA's `file` plugin feeds the one
//! FIFO of [`AudioRelay`]: a single stream, with no timing of its own.
//! Wine is pointed at its ALSA driver with `winepulse.drv=d`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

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

/// What the dynamic loader puts for `$LIB` below `/usr` of `root`, for 64-bit and for 32-bit programs.
pub fn lib_names(root: &Path) -> (&'static str, &'static str) {
    let usr = root.join("usr");
    if usr.join("lib/x86_64-linux-gnu").is_dir() {
        ("lib/x86_64-linux-gnu", "lib/i386-linux-gnu")
    } else if std::fs::symlink_metadata(usr.join("lib64")).is_ok_and(|m| m.is_dir()) {
        ("lib64", "lib")
    } else {
        ("lib", "lib32")
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sample {
    S16,
    S32,
    F32,
}

/// What the samples of a stream are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Format {
    pub rate: u32,
    pub channels: u32,
    pub sample: Sample,
}

impl Format {
    fn bytes_a_second(&self) -> u64 {
        u64::from(self.rate) * u64::from(self.channels) * if self.sample == Sample::S16 { 2 } else { 4 }
    }
}

/// The program that plays the sound on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Player {
    program: PathBuf,
    /// `pacat` instead of `pw-cat`.
    pulse: bool,
}

impl Player {
    /// The one for this computer's sound server, if there is one.
    pub fn of_this_computer(find: impl Fn(&str) -> Option<PathBuf>) -> Option<Player> {
        // (PipeWire writes a number there too, when it stands in for PulseAudio.)
        let pid = std::env::var_os("XDG_RUNTIME_DIR").and_then(|dir| std::fs::read_to_string(Path::new(&dir).join("pulse/pid")).ok());
        let server = pid.and_then(|pid| std::fs::read_to_string(format!("/proc/{}/comm", pid.trim().parse::<u32>().ok()?)).ok());
        Player::choose(find, server.is_some_and(|name| name.trim() == "pulseaudio"))
    }

    fn choose(find: impl Fn(&str) -> Option<PathBuf>, pulseaudio: bool) -> Option<Player> {
        let (pipewire, pulse) = (|| find("pw-cat").map(|program| Player { program, pulse: false }), || find("pacat").map(|program| Player { program, pulse: true }));
        if pulseaudio { pulse().or_else(pipewire) } else { pipewire().or_else(pulse) }
    }

    pub fn name(&self) -> &'static str {
        if self.pulse { "pacat" } else { "pw-cat" }
    }

    fn command(&self, f: Format) -> Command {
        let mut c = Command::new(&self.program);
        let (pw, pa) = match f.sample {
            Sample::S16 => ("s16", "s16le"),
            Sample::S32 => ("s32", "s32le"),
            Sample::F32 => ("f32", "float32le"),
        };
        c.args(["--playback", "--raw"]);
        if self.pulse {
            c.args([format!("--format={pa}"), format!("--rate={}", f.rate), format!("--channels={}", f.channels)]);
            // It asks for two seconds of sound otherwise.
            c.args(["--latency-msec=60", "--property=media.role=game"]);
        } else {
            c.args(["--format", pw, "--rate", &f.rate.to_string(), "--channels", &f.channels.to_string(), "--media-role", "Game", "-"]);
        }
        c
    }
}

/// One stream of sound: the pipe the samples come through, and what plays them. Where nothing does (no player, or one
/// that found no sound server), the samples are taken at the pace they would have been played at: an app that waits for
/// its sound card must not stand still.
struct Stream {
    pipe: File,
    player: Option<Child>,
    bytes_a_second: u64,
    /// Since when nothing plays, and how much was taken since.
    unheard: Option<(Instant, u64)>,
}

impl Stream {
    /// `theirs`: the end of `pipe` that the player reads.
    fn start(player: Option<Command>, pipe: File, theirs: File, format: Format) -> io::Result<Stream> {
        let player = player.and_then(|mut p| p.stdin(Stdio::from(theirs)).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok());
        Ok(Stream { pipe, player, bytes_a_second: format.bytes_a_second(), unheard: None })
    }

    /// Looks after the stream; to be asked every few milliseconds. No: it has ended.
    fn goes_on(&mut self) -> bool {
        if let Some(p) = &mut self.player {
            if matches!(p.try_wait(), Ok(None)) {
                return true;
            }
            self.player = None;
        }
        let (since, taken) = self.unheard.get_or_insert_with(|| (Instant::now(), 0));
        let due = u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX).saturating_mul(self.bytes_a_second) / 1000;
        let mut part = [0u8; 16 << 10];
        while *taken < due {
            match crate::sys::poll_one(&self.pipe, libc::POLLIN, Duration::ZERO) {
                Ok(what) if what & libc::POLLIN != 0 => {
                    let want = usize::try_from(due - *taken).unwrap_or(usize::MAX).min(part.len());
                    match (&self.pipe).read(&mut part[..want]) {
                        Ok(n) if n > 0 => *taken += n as u64,
                        _ => return false,
                    }
                }
                // Nothing to play at the moment: that time is over and not saved up.
                Ok(0) => *taken = due,
                // Nobody can write into it any more.
                _ => return false,
            }
        }
        true
    }
}

/// The player is ended and reaped on every way out, an early `?` in the launch included.
impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(p) = &mut self.player {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
}

/// How often the streams are looked after.
const LOOK: Duration = Duration::from_millis(10);

/// A thread that is told to stop, and waited for, when this is dropped.
struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Worker {
    /// `work` is done again and again until it says that it is finished.
    fn start(mut work: impl FnMut() -> bool + Send + 'static) -> io::Result<Worker> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::Builder::new().name("zts-audio".into()).spawn(move || while !stopped.load(Ordering::SeqCst) && work() {})?;
        Ok(Worker { stop, thread: Some(thread) })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Host-side relay. The FIFO is opened read-write so the reader never sees
/// EOF before (or between) sandbox writers.
pub struct AudioRelay {
    _worker: Worker,
}

impl AudioRelay {
    pub fn start(player: Option<&Player>, fifo: &Path, rate: u32, channels: u8) -> io::Result<AudioRelay> {
        let format = Format { rate, channels: channels.into(), sample: Sample::S16 };
        Self::start_with(player.map(|p| p.command(format)), fifo, format)
    }

    fn start_with(player: Option<Command>, fifo: &Path, format: Format) -> io::Result<AudioRelay> {
        let mut stream = Self::stream(player, fifo, format)?;
        let worker = Worker::start(move || {
            std::thread::sleep(LOOK);
            stream.goes_on()
        })?;
        Ok(AudioRelay { _worker: worker })
    }

    fn stream(player: Option<Command>, fifo: &Path, format: Format) -> io::Result<Stream> {
        let pipe = OpenOptions::new().read(true).write(true).open(fifo)?;
        // Only for reading: if zts is killed, the player hears the end once the app is gone too. With `pipe` itself it
        // would be a writer of its own and wait for ever.
        let theirs = OpenOptions::new().read(true).open(fifo)?;
        Stream::start(player, pipe, theirs, format)
    }

    pub fn stop(self) {
        drop(self);
    }
}

/// What the plugin says about a stream (`struct hello`): four native-endian words.
fn stream_from(hello: &[u8; 16]) -> Option<Format> {
    let word = |i: usize| u32::from_ne_bytes(hello[4 * i..4 * i + 4].try_into().expect("4 bytes"));
    let sample = *[Sample::S16, Sample::S32, Sample::F32].get(word(3) as usize)?;
    (word(0) == 0x3141_5a54 && (8000..=192_000).contains(&word(1)) && (1..=8).contains(&word(2))).then_some(Format { rate: word(1), channels: word(2), sample })
}

/// Plays the streams the sandbox opens, each with a player of its own. The sandbox is not trusted: only a pipe is
/// taken, the numbers are checked, and nothing but one byte is ever sent back.
pub struct StreamServer {
    _worker: Worker,
}

impl StreamServer {
    pub fn start(player: Option<&Player>, socket: &Path) -> io::Result<StreamServer> {
        let player = player.cloned();
        Self::start_with(socket, move |format| player.as_ref().map(|p| p.command(format)))
    }

    fn start_with(socket: &Path, player: impl Fn(Format) -> Option<Command> + Send + 'static) -> io::Result<StreamServer> {
        let listener = UnixListener::bind(socket)?;
        listener.set_nonblocking(true)?;
        let mut streams: Vec<Stream> = Vec::new();
        let worker = Worker::start(move || {
            // A player ends by itself when its stream is closed.
            streams.retain_mut(Stream::goes_on);
            match listener.accept() {
                Ok((s, _)) => {
                    if streams.len() < MAX_STREAMS {
                        streams.extend(Self::take(s, &player));
                    }
                }
                Err(_) => std::thread::sleep(LOOK),
            }
            true
        })?;
        Ok(StreamServer { _worker: worker })
    }

    /// One stream. A refusal closes the connection without an answer, and the app sees that the device is busy.
    fn take(mut s: UnixStream, player: &impl Fn(Format) -> Option<Command>) -> Option<Stream> {
        // The accept loop waits here, so a client that says nothing must not hold it.
        s.set_nonblocking(false).ok()?;
        s.set_read_timeout(Some(Duration::from_millis(500))).ok()?;
        let mut hello = [0u8; 16];
        let (n, fd) = crate::fdpass::recv_with_fd(&s, &mut hello).ok()?;
        let format = stream_from(&hello).filter(|_| n == hello.len())?;
        let pipe = File::from(fd?);
        if !std::os::unix::fs::FileTypeExt::is_fifo(&pipe.metadata().ok()?.file_type()) || !readable(&pipe) {
            return None;
        }
        let theirs = pipe.try_clone().ok()?;
        let stream = Stream::start(player(format), pipe, theirs, format).ok()?;
        let _ = s.write_all(b"K");
        Some(stream)
    }
}

fn readable(f: &File) -> bool {
    // SAFETY: F_GETFL only reads the flags of an open descriptor.
    let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
    flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waiting_in(pipe: &File) -> i32 {
        let mut n = 0;
        // SAFETY: FIONREAD writes one int.
        assert_eq!(unsafe { libc::ioctl(pipe.as_raw_fd(), libc::FIONREAD, &mut n) }, 0);
        n
    }

    fn hello(words: [u32; 4]) -> [u8; 16] {
        let mut b = [0; 16];
        words.iter().enumerate().for_each(|(i, w)| b[4 * i..4 * i + 4].copy_from_slice(&w.to_ne_bytes()));
        b
    }

    /// The dynamic loader puts another name for `$LIB` on each distribution, and a plugin that is not there leaves an app
    /// with the one FIFO that all its streams share.
    #[test]
    fn the_plugin_is_where_this_systems_loader_looks() {
        let root = std::env::temp_dir().join(format!("zts-lib-{}", std::process::id()));
        let on = |dirs: &[&str]| {
            let _ = std::fs::remove_dir_all(&root);
            for d in dirs {
                std::fs::create_dir_all(root.join("usr").join(d)).unwrap();
            }
            lib_names(&root)
        };
        assert_eq!(on(&["lib/x86_64-linux-gnu", "lib/i386-linux-gnu", "lib64"]), ("lib/x86_64-linux-gnu", "lib/i386-linux-gnu"), "Debian, Ubuntu");
        assert_eq!(on(&["lib", "lib64"]), ("lib64", "lib"), "Fedora, openSUSE");
        std::fs::remove_dir_all(root.join("usr/lib64")).unwrap();
        std::os::unix::fs::symlink("lib", root.join("usr/lib64")).unwrap();
        assert_eq!(lib_names(&root), ("lib", "lib32"), "Arch");
        std::fs::remove_dir_all(&root).unwrap();
    }

    const STEREO: Format = Format { rate: 48_000, channels: 2, sample: Sample::S16 };

    fn shell(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]);
        c
    }

    /// zts can be ended without a chance to clean up (`kill -9`, out of memory). Its player must not stay behind for ever.
    #[test]
    fn the_player_ends_when_zts_and_the_app_are_gone() {
        let dir = std::env::temp_dir().join(format!("zts-orphan-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("a.fifo");
        create_fifo(&fifo).unwrap();
        let mut stream = AudioRelay::stream(Some(shell("exec cat > /dev/null")), &fifo, STEREO).unwrap();
        let mut player = stream.player.take().unwrap();
        let mut app = OpenOptions::new().write(true).open(&fifo).unwrap();
        app.write_all(&[0; 64]).unwrap();
        drop(stream);
        std::thread::sleep(Duration::from_millis(100));
        assert!(player.try_wait().unwrap().is_none(), "the app still has its sound");
        drop(app);
        let ended = (0..200).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            player.try_wait().unwrap().is_some()
        });
        let _ = player.kill();
        assert!(ended);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn player_that_says_its_number(dir: &Path) -> Option<Command> {
        Some(shell(&format!("echo $$ > '{0}/n'; mv '{0}/n' '{0}/number'; exec cat > /dev/null", dir.display())))
    }

    fn number_in(dir: &Path) -> u32 {
        (0..500).find_map(|_| {
            std::thread::sleep(Duration::from_millis(10));
            std::fs::read_to_string(dir.join("number")).ok()?.trim().parse().ok()
        })
        .expect("the player started")
    }

    /// `pw-cat` plays through PipeWire only: on a computer whose sound still goes through PulseAudio nothing would be heard.
    #[test]
    fn the_player_is_that_of_the_computers_sound_server() {
        let choose = |have: &'static [&'static str], pulse| {
            Player::choose(|name| have.contains(&name).then(|| PathBuf::from("/usr/bin").join(name)), pulse).map(|p| p.program.file_name().unwrap().to_str().unwrap().to_string())
        };
        assert_eq!(choose(&["pw-cat", "pacat"], false).as_deref(), Some("pw-cat"));
        assert_eq!(choose(&["pw-cat", "pacat"], true).as_deref(), Some("pacat"));
        assert_eq!(choose(&["pw-cat"], true).as_deref(), Some("pw-cat"));
        assert_eq!(choose(&["pacat"], false).as_deref(), Some("pacat"), "pipewire-pulse plays it as well");
        assert_eq!(choose(&[], false), None);

        let args = |program: &str| {
            let c = Player { program: program.into(), pulse: program == "pacat" }.command(Format { rate: 44_100, channels: 1, sample: Sample::F32 });
            c.get_args().map(|a| a.to_str().unwrap().to_string()).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(args("pw-cat"), "--playback --raw --format f32 --rate 44100 --channels 1 --media-role Game -");
        assert_eq!(args("pacat"), "--playback --raw --format=float32le --rate=44100 --channels=1 --latency-msec=60 --property=media.role=game");
    }

    /// Without a player, or with one that ended (no sound server), nobody would take the samples: the app would wait
    /// for ever for a sound card that does not go on. They are taken at the pace they would have been played at.
    #[test]
    fn without_a_player_the_sound_goes_by_unheard_at_its_own_pace() {
        // 8000 bytes a second.
        let slow = Format { rate: 4000, channels: 1, sample: Sample::S16 };
        for player in [None, Some(shell("exit 1"))] {
            let (theirs, mut ours) = io::pipe().unwrap();
            let pipe = File::from(std::os::fd::OwnedFd::from(theirs));
            let mut stream = Stream::start(player, pipe.try_clone().unwrap(), pipe, slow).unwrap();
            ours.write_all(&[0; 4000]).unwrap();
            let began = std::time::Instant::now();
            let mut left = 4000;
            while left > 0 && began.elapsed() < Duration::from_secs(5) {
                assert!(stream.goes_on());
                std::thread::sleep(Duration::from_millis(5));
                left = waiting_in(&stream.pipe);
            }
            assert_eq!(left, 0);
            assert!((Duration::from_millis(400)..Duration::from_millis(1500)).contains(&began.elapsed()), "{:?}", began.elapsed());
            drop(ours);
            // (A program that another test starts can hold that side for a moment.)
            assert!((0..100).any(|_| !stream.goes_on() || (std::thread::sleep(Duration::from_millis(20)), false).1), "it ends with the app's side");
        }
    }

    #[test]
    fn only_a_sane_stream_is_played() {
        assert_eq!(stream_from(&hello([0x3141_5a54, 44_100, 2, 2])), Some(Format { rate: 44_100, channels: 2, sample: Sample::F32 }));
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
        let server = StreamServer::start_with(&sock, move |s| Some(shell(&format!("cat > '{}'", out.join(s.rate.to_string()).display()))))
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
        let r = AudioRelay::start_with(player_that_says_its_number(&dir), &fifo, STEREO).unwrap();
        let pid = number_in(&dir);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(Path::new(&format!("/proc/{pid}")).exists(), "relay exited early (EOF on FIFO)");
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
        let r = AudioRelay::start_with(player_that_says_its_number(&dir), &fifo, STEREO).unwrap();
        let pid = number_in(&dir);
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        drop(r);
        assert!(!Path::new(&format!("/proc/{pid}")).exists(), "the player outlived its relay");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
