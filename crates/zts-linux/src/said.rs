//! What the sandbox says on stderr: handed on to zts's own stderr as it comes, and the end of it kept, because a program
//! that could not start names the missing library there (`zts_core::report::clue`) and bwrap names what it was refused.
//!
//! The program writes to a plain file, not to a pipe: under Wine a program made with Electron or NW.js (every RPG Maker
//! MV and MZ game) ends at its start when its stderr is a pipe. The file has no name any more and is emptied as it grows.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

/// How much of the end is kept.
const KEPT: usize = 32 * 1024;
/// The most that is handed on per look; a program that writes faster loses the start of what it wrote in between.
const BURST: u64 = 1024 * 1024;
/// The file is emptied when it has grown past this.
const FULL: u64 = 4 * BURST;
const LOOK: Duration = Duration::from_millis(100);

pub struct Said {
    over: Arc<AtomicBool>,
    reader: Option<JoinHandle<Vec<u8>>>,
}

impl Said {
    /// The file the program writes to, made at `path` for a moment, and what follows it.
    pub fn follow(path: &Path, to: impl Write + Send + 'static) -> io::Result<(File, Self)> {
        let file = OpenOptions::new().append(true).create_new(true).mode(0o600).open(path)?;
        let read = File::open(path);
        std::fs::remove_file(path)?;
        let (read, emptied) = (read?, file.try_clone()?);
        let over = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&over);
        let reader = std::thread::Builder::new().name("zts-said".into()).spawn(move || listen(read, &emptied, to, &ended))?;
        Ok((file, Self { over, reader: Some(reader) }))
    }

    /// The end of what was said, once the sandbox has ended.
    pub fn end(mut self) -> String {
        self.over.store(true, Ordering::SeqCst);
        let kept = self.reader.take().and_then(|r| r.join().ok()).unwrap_or_default();
        String::from_utf8_lossy(&kept).into_owned()
    }
}

/// Hands on what arrives in `from` until `over`, and gives the end of it. `emptied` is the same file, to cut it.
fn listen(mut from: File, emptied: &File, mut to: impl Write, over: &AtomicBool) -> Vec<u8> {
    let (mut kept, mut at) = (Vec::new(), 0u64);
    loop {
        // Read before the last look, so that nothing written until then is missed.
        let last = over.load(Ordering::SeqCst);
        let mut new = Vec::new();
        if let Ok(len) = from.metadata().map(|m| m.len()) {
            at = if len < at { 0 } else { at.max(len.saturating_sub(BURST)) };
            if from.seek(SeekFrom::Start(at)).is_ok() {
                let _ = (&mut from).take(BURST).read_to_end(&mut new);
                at += new.len() as u64;
            }
        }
        // Nobody may be listening to zts any more.
        let _ = to.write_all(&new);
        kept.extend_from_slice(&new);
        kept.drain(..kept.len().saturating_sub(KEPT));
        if last {
            return kept;
        }
        // The program appends, so it goes on at the start.
        if at > FULL && emptied.set_len(0).is_ok() {
            at = 0;
        }
        std::thread::sleep(LOOK);
    }
}

impl Drop for Said {
    fn drop(&mut self) {
        self.over.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::Mutex;
    use std::time::Instant;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn sh(script: &str, to: impl Write + Send + 'static) -> Said {
        let path = std::env::temp_dir().join(format!("zts-said-{}", zts_core::canary::random_token()));
        let (file, said) = Said::follow(&path, to).unwrap();
        assert!(!path.exists(), "the file has no name");
        let mut child = Command::new("sh").args(["-c", script]).stderr(file).stdout(Stdio::null()).spawn().unwrap();
        child.wait().unwrap();
        said
    }

    #[test]
    fn everything_is_handed_on_and_only_the_end_is_kept() {
        let sink = Sink::default();
        let said = sh("head -c 300000 /dev/zero | tr '\\0' x >&2; sleep 0.3; echo 'the end' >&2", sink.clone());
        let end = said.end();
        assert!(end.ends_with("the end\n"), "{:?}", &end[end.len().saturating_sub(20)..]);
        assert!(end.len() <= KEPT, "{}", end.len());
        assert_eq!(sink.0.lock().unwrap().len(), 300_008);
    }

    /// Node's own code for stdio ends with "open EISDIR" on a pipe under Wine.
    #[test]
    fn the_program_writes_to_a_plain_file() {
        assert_eq!(sh("[ -f /proc/self/fd/2 ] && echo plain >&2", Sink::default()).end(), "plain\n");
    }

    /// The launcher may be gone, and with it the place zts's own stderr went to: the title must not notice.
    #[test]
    fn a_program_goes_on_when_nobody_listens_to_zts() {
        assert!(sh("head -c 300000 /dev/zero >&2; echo 'still here' >&2", Broken).end().ends_with("still here\n"));
    }

    /// A game can print for hours, and one that means harm can make the file look as long as it likes: neither fills the
    /// disk nor the memory, and neither holds zts up.
    #[test]
    fn a_program_that_never_stops_talking_costs_little() {
        let path = std::env::temp_dir().join(format!("zts-said-{}", zts_core::canary::random_token()));
        let (mut file, said) = Said::follow(&path, io::sink()).unwrap();
        let line = [b'x'; 64 * 1024];
        for _ in 0..200 {
            file.write_all(&line).unwrap();
            std::thread::sleep(Duration::from_millis(3));
        }
        assert!(file.metadata().unwrap().len() < 2 * FULL, "{} of {}", file.metadata().unwrap().len(), 200 * line.len());
        file.set_len(1 << 40).unwrap();
        file.write_all(b"the end\n").unwrap();
        let started = Instant::now();
        assert!(said.end().ends_with("the end\n"));
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[test]
    fn a_process_that_keeps_the_stream_open_is_not_waited_for() {
        let started = Instant::now();
        let said = sh("echo first >&2; sleep 5 & exit 1", Sink::default());
        assert_eq!(said.end(), "first\n");
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    }
}
