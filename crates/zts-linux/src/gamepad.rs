//! Game controllers for the sandbox: the event devices of what is one, and nothing else from `/dev/input` (a keyboard
//! there would hand over everything the user types).

use std::path::{Path, PathBuf};

pub const EVENTS: &str = "/dev/input";

/// The letters and digits: what a keyboard has and no controller does.
const TYPING_KEYS: [std::ops::RangeInclusive<usize>; 4] = [2..=11, 16..=25, 30..=38, 44..=50];
/// From the first button of a joystick (`BTN_TRIGGER`) to the last one of a gamepad (`BTN_THUMBR`).
const CONTROLLER_BUTTONS: std::ops::RangeInclusive<usize> = 0x120..=0x13e;

/// The controllers that are connected now, by their event devices.
pub fn connected() -> Vec<PathBuf> {
    found_in(Path::new("/sys/class/input"))
}

/// What a title that may use controllers gets of `found`, and what to tell the user about the rest. `guarded`: the kernel
/// can keep a program from writing to a device it may read.
pub fn for_title(found: Vec<PathBuf>, guarded: bool) -> (Vec<PathBuf>, Option<String>) {
    if !guarded && !found.is_empty() {
        return (Vec::new(), Some("no game controller: this kernel has no Landlock, without which the app could press buttons on it for the programs outside".into()));
    }
    let (usable, not): (Vec<_>, Vec<_>) = found.into_iter().partition(|device| std::fs::File::open(device).is_ok());
    let hint = (usable.is_empty() && !not.is_empty()).then(|| format!("no game controller: this user may not read {}", not[0].display()));
    (usable, hint)
}

/// The variables that have SDL (which most games ask for controllers) look at the devices themselves: there is no udev in
/// the sandbox to list them.
pub fn variables(devices: &[PathBuf]) -> Vec<(&'static str, String)> {
    let named: Vec<_> = devices.iter().map(|device| device.display().to_string()).collect();
    vec![("SDL_JOYSTICK_DISABLE_UDEV", "1".into()), ("SDL_JOYSTICK_DEVICE", named.join(":"))]
}

fn found_in(sys: &Path) -> Vec<PathBuf> {
    let number = |entry: std::io::Result<std::fs::DirEntry>| {
        let entry = entry.ok()?;
        let number: u32 = entry.file_name().to_str()?.strip_prefix("event")?.parse().ok()?;
        let keys = std::fs::read_to_string(entry.path().join("device/capabilities/key")).ok()?;
        is_controller(&keys).then_some(number)
    };
    let mut found: Vec<u32> = std::fs::read_dir(sys).into_iter().flatten().filter_map(number).collect();
    found.sort_unstable();
    found.into_iter().map(|n| Path::new(EVENTS).join(format!("event{n}"))).collect()
}

/// `keys`: the kernel's bit map of the keys and buttons a device has, in words of 64 bits, the highest first.
fn is_controller(keys: &str) -> bool {
    let words: Option<Vec<u64>> = keys.split_whitespace().rev().map(|word| u64::from_str_radix(word, 16).ok()).collect();
    let Some(words) = words else { return false };
    let has = |key: usize| words.get(key / 64).is_some_and(|word| word >> (key % 64) & 1 == 1);
    CONTROLLER_BUTTONS.clone().any(has) && !TYPING_KEYS.iter().any(|keys| keys.clone().any(has))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel's words for what a device has: 64 bits each, the last ones first.
    #[test]
    fn a_controller_is_told_from_a_keyboard() {
        // An Xbox 360 pad, a flight stick, and an Xbox One pad with a "record" key.
        for pad in ["7cdb000000000000 0 0 0 0", "fff00000000 0 0 0 0", "7fdb000000000000 0 8000000000 0 0"] {
            assert!(is_controller(pad), "{pad}");
        }
        // A keyboard, a mouse, a touch pad, a power button, nothing at all.
        for other in ["402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe", "ff0000 0 0 0 0", "e520 10000 0 0 0 0", "10000000000000 0", "0", "", "zz"] {
            assert!(!is_controller(other), "{other}");
        }
        // One device that is both: what is typed on it stays outside.
        assert!(!is_controller("7cdb000000000000 0 0 0 feffffdfffefffff"));
    }

    #[test]
    fn only_the_event_devices_of_controllers_are_named() {
        let sys = std::env::temp_dir().join(format!("zts-pads-{}", zts_core::canary::random_token()));
        for (name, keys) in [("event24", "7cdb000000000000 0 0 0 0\n"), ("js0", "7cdb000000000000 0 0 0 0\n"), ("event3", "fffffffffffffffe\n"), ("event100", "7cdb000000000000 0 0 0 0\n"), ("event4x", "7cdb000000000000 0 0 0 0\n")] {
            std::fs::create_dir_all(sys.join(name).join("device/capabilities")).unwrap();
            std::fs::write(sys.join(name).join("device/capabilities/key"), keys).unwrap();
        }
        assert_eq!(found_in(&sys), ["/dev/input/event24", "/dev/input/event100"].map(PathBuf::from));
        std::fs::remove_dir_all(&sys).unwrap();
        assert!(found_in(&sys).is_empty());
    }

    /// Without the guard a game could press buttons that Steam, say, turns into keys and mouse clicks on the desktop.
    #[test]
    fn a_controller_is_given_only_where_the_kernel_can_keep_it_from_being_written_to() {
        let file = std::env::temp_dir().join(format!("zts-pad-{}", zts_core::canary::random_token()));
        std::fs::write(&file, b"").unwrap();
        let gone = file.with_extension("gone");
        assert_eq!(for_title(vec![file.clone()], true), (vec![file.clone()], None));
        assert_eq!(for_title(vec![file.clone(), gone.clone()], true), (vec![file.clone()], None));
        let (none, why) = for_title(vec![file.clone()], false);
        assert!(none.is_empty() && why.unwrap().contains("Landlock"));
        let (none, why) = for_title(vec![gone.clone()], true);
        assert!(none.is_empty() && why.unwrap().contains(gone.to_str().unwrap()));
        // Nothing is connected: nothing to say at every start.
        assert_eq!((for_title(vec![], true), for_title(vec![], false)), ((vec![], None), (vec![], None)));
        std::fs::remove_file(&file).unwrap();
    }
}
