//! Platform-neutral core of the Zero-Trust Sandbox Launcher (`zts`).
//!
//! Nothing in this crate touches kernel sandboxing primitives; it defines the
//! profile schema, the policy engine, preflight integrity checks, the canary
//! catalog, the append-only alert log and external-tool diagnostics. Backends
//! (`zts-linux`, `zts-windows`) implement [`backend::SandboxBackend`].

pub mod alert;
pub mod archive;
pub mod around;
pub mod backend;
pub mod canary;
pub mod disc;
pub mod disk;
pub mod error;
pub mod hash;
#[cfg(unix)]
pub mod homeprep;
pub mod icon;
pub mod language;
pub mod monitor;
pub mod dotnet;
pub mod dxvk;
pub mod needs;
pub mod notes;
pub mod old;
pub mod oldnames;
pub mod ownfile;
pub mod pick;
pub mod policy;
pub mod preflight;
pub mod private;
pub mod profile;
pub mod programs;
pub mod put;
pub mod report;
pub mod saves;
pub mod space;
pub mod store;
pub mod texts;
pub mod tools;
pub mod unpack;
pub mod unpacked;

pub use error::{Result, ZtsError};

/// An archive needs a (different) password.
pub const EX_PASSWORD: i32 = 4;
/// sysexits.h `EX_USAGE`.
pub const EX_USAGE: i32 = 64;
/// sysexits.h `EX_DATAERR` (invalid profile / failed verification).
pub const EX_DATAERR: i32 = 65;
/// sysexits.h `EX_UNAVAILABLE` (missing external tool or unsupported platform).
pub const EX_UNAVAILABLE: i32 = 69;
/// sysexits.h `EX_SOFTWARE`.
pub const EX_SOFTWARE: i32 = 70;
/// sysexits.h `EX_NOPERM`.
pub const EX_NOPERM: i32 = 77;

/// Letters that only change the direction of the ones around them: `gnp.exe` can look like `exe.png` with one.
pub(crate) fn turns_text(c: char) -> bool {
    matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `text` in quotation marks for a message. A path stays as the user knows it (`{:?}` would double every backslash); what
/// a terminal would act on is written out.
pub fn quoted(text: impl AsRef<str>) -> String {
    let mut out = String::from('"');
    for c in text.as_ref().chars() {
        if c.is_control() || turns_text(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out + "\""
}

#[cfg(test)]
mod tests {
    use super::quoted;

    #[test]
    fn a_quoted_path_reads_as_it_is_and_cannot_drive_a_terminal() {
        assert_eq!(quoted(r"C:\Games\لُعبة 2\play.exe"), r#""C:\Games\لُعبة 2\play.exe""#);
        assert_eq!(quoted("a\u{1b}[2J\nb\u{9b}"), r#""a\u{1b}[2J\nb\u{9b}""#);
        assert_eq!(quoted("photo\u{202e}gpj.exe"), r#""photo\u{202e}gpj.exe""#);
    }
}
