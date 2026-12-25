//! Behaviour events and the monitor plumbing.
//!
//! Every monitor runs on its own thread and reports through an [`EventSink`].
//! Monitor loss is fail-closed: a monitor that returns an error *or panics*
//! produces [`BehaviorEvent::MonitorLost`] (via a drop guard), which the
//! policy engine maps to `freeze` or `kill`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::JoinHandle;

use serde::{Deserialize, Serialize};

/// Linux ABI socket numbers (see [`AddressFamily::from_linux`]).
pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 10;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
/// Mask for the socket type (strips SOCK_NONBLOCK / SOCK_CLOEXEC).
pub const SOCK_TYPE_MASK: i32 = 0xf;

/// Socket address family, independent of any one OS's numbering.
///
/// Written to JSON as a string (`"inet6"`, `"other:16"`). Reading also accepts
/// numeric Linux address families for compatibility with older logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressFamily {
    Unix,
    Inet,
    Inet6,
    /// Linux AF_NETLINK only; no Windows number ever maps here.
    Netlink,
    /// The family could not be read (e.g. the monitor failed to read the arguments).
    Unknown,
    /// Any other family, with the number of the OS that reported it.
    Other(u16),
}

impl AddressFamily {
    /// Linux ABI numbers (`AF_UNIX` = 1, `AF_INET` = 2, `AF_INET6` = 10, `AF_NETLINK` = 16).
    pub fn from_linux(n: i32) -> Self {
        match n {
            AF_UNIX => AddressFamily::Unix,
            AF_INET => AddressFamily::Inet,
            AF_INET6 => AddressFamily::Inet6,
            16 => AddressFamily::Netlink,
            n => u16::try_from(n).map(AddressFamily::Other).unwrap_or(AddressFamily::Unknown),
        }
    }

    /// Winsock numbers (`AF_UNIX` = 1, `AF_INET` = 2, `AF_INET6` = 23). Everything
    /// else is `Other`, so Windows 16 (AF_APPLETALK) is never treated as Netlink.
    pub fn from_windows(n: u16) -> Self {
        match n {
            1 => AddressFamily::Unix,
            2 => AddressFamily::Inet,
            23 => AddressFamily::Inet6,
            n => AddressFamily::Other(n),
        }
    }

    pub fn as_string(&self) -> String {
        match self {
            AddressFamily::Unix => "unix".into(),
            AddressFamily::Inet => "inet".into(),
            AddressFamily::Inet6 => "inet6".into(),
            AddressFamily::Netlink => "netlink".into(),
            AddressFamily::Unknown => "unknown".into(),
            AddressFamily::Other(n) => format!("other:{n}"),
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "unix" => AddressFamily::Unix,
            "inet" => AddressFamily::Inet,
            "inet6" => AddressFamily::Inet6,
            "netlink" => AddressFamily::Netlink,
            "unknown" => AddressFamily::Unknown,
            _ => AddressFamily::Other(s.strip_prefix("other:")?.parse().ok()?),
        })
    }
}

impl Serialize for AddressFamily {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.as_string())
    }
}

impl<'de> Deserialize<'de> for AddressFamily {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = AddressFamily;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an address family name or a legacy Linux family number")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<AddressFamily, E> {
                AddressFamily::parse(v).ok_or_else(|| E::custom(format!("unknown address family {v:?}")))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<AddressFamily, E> {
                Ok(i32::try_from(v).map(AddressFamily::from_linux).unwrap_or(AddressFamily::Unknown))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<AddressFamily, E> {
                Ok(i32::try_from(v).map(AddressFamily::from_linux).unwrap_or(AddressFamily::Unknown))
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BehaviorEvent {
    Exec { pid: u32, path: String },
    Socket { pid: u32, family: AddressFamily, sock_type: i32 },
    Connect { pid: u32, family: AddressFamily, addr: Option<String>, loopback: bool },
    /// `browser_engine`: the program is Chromium's engine (Electron, NW.js). Written only when true, as `policy_stop` is.
    IoUring {
        pid: u32,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        browser_engine: bool,
    },
    CanaryAccess { path: String, canary: String, access: String },
    PersistenceWrite { path: String, location: String },
    MonitorLost { monitor: String, reason: String },
    /// The host changed in a way the sandbox's lockdown does not cover (e.g. a
    /// volume arrived during the session). Always at least frozen.
    LockdownGap { detail: String },
    /// The run ended. `policy_stop`: the strongest decision of the run was `kill`, which is what makes `zts run` exit 3;
    /// the exit code of the title itself is forwarded otherwise, so a title that exits 3 on its own looks the same
    /// without it. Written only when true: a record from before the field reads back as false and serializes to the
    /// same bytes (the alert log's hash chain is over the serialized body).
    SandboxExited {
        code: Option<i32>,
        signal: Option<i32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        policy_stop: bool,
    },
}

impl BehaviorEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            BehaviorEvent::Exec { .. } => "exec",
            BehaviorEvent::Socket { .. } => "socket",
            BehaviorEvent::Connect { .. } => "connect",
            BehaviorEvent::IoUring { .. } => "io_uring",
            BehaviorEvent::CanaryAccess { .. } => "canary_access",
            BehaviorEvent::PersistenceWrite { .. } => "persistence_write",
            BehaviorEvent::MonitorLost { .. } => "monitor_lost",
            BehaviorEvent::LockdownGap { .. } => "lockdown_gap",
            BehaviorEvent::SandboxExited { .. } => "sandbox_exited",
        }
    }
}

#[derive(Debug)]
pub enum MonitorMessage {
    Event { source: String, event: BehaviorEvent },
    /// The monitor ended normally (its sandbox is gone).
    Finished { source: String },
}

/// Handle given to monitors to report events and check for shutdown.
#[derive(Clone)]
pub struct EventSink {
    name: String,
    tx: Sender<MonitorMessage>,
    stop: Arc<AtomicBool>,
}

impl EventSink {
    pub fn new(name: impl Into<String>, tx: Sender<MonitorMessage>, stop: Arc<AtomicBool>) -> Self {
        EventSink { name: name.into(), tx, stop }
    }

    /// Returns `false` if the supervisor is gone (the monitor should stop).
    pub fn emit(&self, event: BehaviorEvent) -> bool {
        self.tx.send(MonitorMessage::Event { source: self.name.clone(), event }).is_ok()
    }

    pub fn should_stop(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

pub trait BehaviorMonitor: Send {
    fn name(&self) -> &str;
    /// The monitor's first check, run before the sandboxed program starts:
    /// `Err` means it cannot see yet, which refuses the launch instead of
    /// becoming a reaction after the program already runs. Default: nothing
    /// to check.
    fn ready(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// `false` for an optional monitor: if its first check fails it is left
    /// out (with a note) instead of refusing the launch. Once it runs, losing
    /// it is still `MonitorLost` like any other monitor.
    fn required(&self) -> bool {
        true
    }
    /// Run until the sandbox is gone or `sink.should_stop()`. `Ok` = normal
    /// end; `Err(reason)` = the monitor lost visibility (fail-closed).
    fn run(&mut self, sink: &EventSink) -> Result<(), String>;
}

struct LossGuard {
    sink: EventSink,
    armed: bool,
}

impl Drop for LossGuard {
    fn drop(&mut self) {
        if self.armed {
            let monitor = self.sink.name().to_string();
            self.sink.emit(BehaviorEvent::MonitorLost {
                monitor,
                reason: "monitor thread terminated abnormally (panic)".into(),
            });
        }
    }
}

/// Run a monitor on its own thread with fail-closed loss reporting.
pub fn spawn_monitor(
    mut monitor: Box<dyn BehaviorMonitor>,
    tx: Sender<MonitorMessage>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<JoinHandle<()>> {
    let name = monitor.name().to_string();
    std::thread::Builder::new().name(format!("zts-mon-{name}")).spawn(move || {
        let sink = EventSink::new(name.clone(), tx, stop);
        let mut guard = LossGuard { sink: sink.clone(), armed: true };
        let result = monitor.run(&sink);
        guard.armed = false;
        match result {
            Ok(()) => {
                let _ = sink.tx.send(MonitorMessage::Finished { source: name });
            }
            Err(reason) => {
                sink.emit(BehaviorEvent::MonitorLost { monitor: name, reason });
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    struct Panicky;
    impl BehaviorMonitor for Panicky {
        fn name(&self) -> &str {
            "panicky"
        }
        fn run(&mut self, _: &EventSink) -> Result<(), String> {
            panic!("boom")
        }
    }

    struct Failing;
    impl BehaviorMonitor for Failing {
        fn name(&self) -> &str {
            "failing"
        }
        fn run(&mut self, sink: &EventSink) -> Result<(), String> {
            sink.emit(BehaviorEvent::IoUring { pid: 1, browser_engine: false });
            Err("fd closed".into())
        }
    }

    #[test]
    fn address_family_mapping() {
        assert_eq!(AddressFamily::from_windows(23), AddressFamily::Inet6);
        assert_eq!(AddressFamily::from_windows(2), AddressFamily::Inet);
        assert_eq!(AddressFamily::from_windows(1), AddressFamily::Unix);
        // Windows 16 is AF_APPLETALK, never Netlink.
        assert_eq!(AddressFamily::from_windows(16), AddressFamily::Other(16));
        assert_eq!(AddressFamily::from_linux(16), AddressFamily::Netlink);
        assert_eq!(AddressFamily::from_linux(10), AddressFamily::Inet6);
        assert_eq!(AddressFamily::from_linux(17), AddressFamily::Other(17));
        assert_eq!(AddressFamily::from_linux(-1), AddressFamily::Unknown);
    }

    #[test]
    fn address_family_json_is_a_string_and_legacy_numbers_load() {
        let ev = BehaviorEvent::Socket { pid: 1, family: AddressFamily::Inet6, sock_type: SOCK_STREAM };
        let s = serde_json::to_string(&ev).unwrap();
        assert_eq!(s, r#"{"type":"socket","pid":1,"family":"inet6","sock_type":1}"#);
        assert_eq!(serde_json::from_str::<BehaviorEvent>(&s).unwrap(), ev);
        let other = serde_json::to_string(&AddressFamily::Other(16)).unwrap();
        assert_eq!(other, r#""other:16""#);
        assert_eq!(serde_json::from_str::<AddressFamily>(&other).unwrap(), AddressFamily::Other(16));
        for (legacy, want) in [
            ("1", AddressFamily::Unix),
            ("2", AddressFamily::Inet),
            ("10", AddressFamily::Inet6),
            ("16", AddressFamily::Netlink),
            ("17", AddressFamily::Other(17)),
            ("-1", AddressFamily::Unknown),
        ] {
            assert_eq!(serde_json::from_str::<AddressFamily>(legacy).unwrap(), want, "{legacy}");
        }
        let old = r#"{"type":"connect","pid":3,"family":2,"addr":"1.1.1.1:443","loopback":false}"#;
        assert!(matches!(
            serde_json::from_str::<BehaviorEvent>(old).unwrap(),
            BehaviorEvent::Connect { family: AddressFamily::Inet, .. }
        ));
        assert!(serde_json::from_str::<AddressFamily>(r#""bogus""#).is_err());
    }

    #[test]
    fn panic_is_reported_as_monitor_loss() {
        let (tx, rx) = channel();
        let h = spawn_monitor(Box::new(Panicky), tx, Arc::default()).unwrap();
        assert!(h.join().is_err());
        match rx.recv().unwrap() {
            MonitorMessage::Event { event: BehaviorEvent::MonitorLost { monitor, .. }, .. } => {
                assert_eq!(monitor, "panicky")
            }
            m => panic!("{m:?}"),
        }
    }

    /// The exit record says whether the run was ended by policy (the strongest decision was `kill`, what makes `zts run`
    /// exit 3). It is written only when true, so every record written before the field existed reads back as "no" and
    /// serializes to the same bytes (the alert log's hash chain is over the serialized body).
    #[test]
    fn the_exit_record_says_whether_policy_ended_the_run_without_changing_old_records() {
        let old = r#"{"type":"sandbox_exited","code":3,"signal":null}"#;
        let parsed: BehaviorEvent = serde_json::from_str(old).unwrap();
        assert_eq!(parsed, BehaviorEvent::SandboxExited { code: Some(3), signal: None, policy_stop: false });
        assert_eq!(serde_json::to_string(&parsed).unwrap(), old, "an old record serializes to the same bytes");
        let stopped = BehaviorEvent::SandboxExited { code: None, signal: Some(9), policy_stop: true };
        let json = serde_json::to_string(&stopped).unwrap();
        assert!(json.contains(r#""policy_stop":true"#), "{json}");
        assert_eq!(serde_json::from_str::<BehaviorEvent>(&json).unwrap(), stopped);
    }

    #[test]
    fn error_is_reported_as_monitor_loss() {
        let (tx, rx) = channel();
        spawn_monitor(Box::new(Failing), tx, Arc::default()).unwrap().join().unwrap();
        let msgs: Vec<_> = rx.iter().collect();
        assert_eq!(msgs.len(), 2);
        assert!(matches!(
            &msgs[1],
            MonitorMessage::Event { event: BehaviorEvent::MonitorLost { reason, .. }, .. } if reason == "fd closed"
        ));
    }
}
