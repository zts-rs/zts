//! Starts the programs that take archives apart (see [`crate::unpack`]).
//!
//! An archive from the internet can be made to attack the program that opens it. So that program runs with the low
//! integrity that Windows gives to what handles untrusted things: it reads what it is told to, but writes to nothing of
//! the user's (no file, no Startup folder, no registry key), only to the one folder that zts opens to it. A program
//! cannot be started so by [`Command`]; zts starts itself ([`SUBCOMMAND`]), gives up its own rights, then starts the
//! program, which inherits what is left.

use std::any::Any;
use std::ffi::{c_void, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use windows_sys::Win32::Security::{
    GetLengthSid, SetTokenInformation, TokenIntegrityLevel, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use zts_core::unpack::{Host, Program};
use zts_core::{Result, ZtsError};

use super::{fsx, hostinfo, last_error, proc, Handle};
use crate::platform::JobLimits;
use crate::unpack::{places, Installed};

/// `zts __unpacker <program> <arguments>...`: runs the program with low integrity.
pub const SUBCOMMAND: &str = "__unpacker";

/// `S-1-16-4096`: low integrity.
const LOW: &str = "S-1-16-4096";
/// `SE_GROUP_INTEGRITY`.
const GROUP_INTEGRITY: u32 = 0x20;

/// What [`SUBCOMMAND`] does. Answers the exit code of the program, and 255 for one that crashed (1 is 7-Zip's word for
/// "done, with a warning").
pub fn main(args: &[String]) -> Result<u8> {
    let (tool, arguments) = args.split_first().ok_or_else(|| ZtsError::Usage(format!("zts {SUBCOMMAND} <program> <arguments>...")))?;
    // A job of its own, before there is anything to put into it: when zts ends this process, the program ends too.
    let job = proc::Job::create(&format!("zts-unpacker-{}", zts_core::canary::random_token()), &super::this_pc()?.sid, JobLimits::default())
        .and_then(|job| job.add(std::process::id()).map(|()| job))
        .and_then(|job| lower_integrity().map(|()| job))
        .map_err(|e| ZtsError::io("taking the rights from the program that unpacks", e))?;
    let status = Command::new(tool).args(arguments).status().map_err(|e| ZtsError::io(format!("starting {tool}"), e))?;
    drop_at_exit(job);
    Ok(status.code().and_then(|code| u8::try_from(code).ok()).unwrap_or(255))
}

/// (To close the last handle of a job ends what is in it: this process too, before it could answer. Windows closes it at
/// the end of the process.)
fn drop_at_exit(job: proc::Job) {
    std::mem::forget(job);
}

/// This process, and what it starts from now on, can write only to what is open to low integrity. It cannot be undone.
fn lower_integrity() -> io::Result<()> {
    let mut token = std::ptr::null_mut();
    // SAFETY: the pseudo handle of this process; `token` receives a handle that `Handle` closes.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    let token = Handle::new(token, "OpenProcessToken")?;
    let low = fsx::string_to_sid(LOW)?;
    let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: low.0, Attributes: GROUP_INTEGRITY } };
    // SAFETY: a valid token with the right asked for, a valid SID that outlives the call, and the size of the two.
    let set = unsafe {
        let size = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(low.0);
        SetTokenInformation(token.0, TokenIntegrityLevel, &label as *const _ as *const c_void, size)
    };
    if set == 0 {
        return Err(last_error("SetTokenInformation"));
    }
    Ok(())
}

pub struct Unpacker {
    system_drive: char,
    sid: String,
    windows_dir: String,
    installed: Installed,
}

impl Unpacker {
    pub fn new() -> Result<Unpacker> {
        let host = super::this_pc()?;
        let told = |key: &str, values: [&str; 2]| values.iter().find_map(|v| hostinfo::reg_string(HKEY_LOCAL_MACHINE, key, v).ok());
        let zts = std::env::current_exe().ok().and_then(|exe| exe.parent()?.to_str().map(str::to_string));
        Ok(Unpacker {
            system_drive: host.system_drive,
            sid: host.sid,
            windows_dir: hostinfo::windows_dir().map_err(|e| ZtsError::io("finding the Windows folder", e))?,
            installed: Installed { seven_zip: told("SOFTWARE\\7-Zip", ["Path64", "Path"]), winrar: told("SOFTWARE\\WinRAR", ["exe64", "exe32"]), zts },
        })
    }
}

impl Host for Unpacker {
    fn find(&self, program: Program) -> Option<PathBuf> {
        places(program, self.system_drive, &self.windows_dir, &self.installed).into_iter().map(PathBuf::from).find(|p| p.is_file())
    }

    fn command(&self, tool: &Path, arguments: &[OsString], _: &[PathBuf], out: &Path) -> Result<Command> {
        fsx::open_to_low_integrity(&out.to_string_lossy()).map_err(|e| ZtsError::io(format!("preparing {}", out.display()), e))?;
        let zts = std::env::current_exe().map_err(|e| ZtsError::io("finding zts itself", e))?;
        let mut command = Command::new(zts);
        command.arg(SUBCOMMAND).arg(tool);
        // (A program looks for its libraries in the folder it is started in, too: that must not be the one with the unpacked
        // files, nor the one with the downloads.)
        command.args(arguments).current_dir(&self.windows_dir);
        Ok(command)
    }

    fn started(&self, child: &Child) -> io::Result<Box<dyn Any>> {
        let job = proc::Job::create(&format!("zts-unpack-{}", zts_core::canary::random_token()), &self.sid, JobLimits::default())?;
        job.add(child.id())?;
        Ok(Box::new(job))
    }

    fn names_of(&self, file: &Path) -> io::Result<u64> {
        fsx::names_of(&file.to_string_lossy())
    }
}
