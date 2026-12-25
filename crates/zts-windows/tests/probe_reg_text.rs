//! `win_probe.exe` reports a registry value only if the bytes `RegGetValueW`
//! returned are exactly one NUL-terminated string. That check is plain C in
//! `lab/decoys/reg_text.h`, so the code the probe runs is compiled and run here
//! with the host's `cc`.
#![cfg(unix)]

use std::path::Path;
use std::process::Command;

const DRIVER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include "reg_text.h"
/* arguments: the byte count, then the UTF-16 units of the buffer */
int main(int argc, char **argv) {
    unsigned short s[16] = {0};
    for (int i = 2; i < argc && i < 18; i++)
        s[i - 2] = (unsigned short)strtoul(argv[i], NULL, 10);
    size_t len = 0;
    if (argc > 1 && reg_text_ok(s, strtoul(argv[1], NULL, 10), &len))
        printf("ok %zu", len);
    else
        printf("bad");
    return 0;
}
"#;

#[test]
fn a_registry_value_is_accepted_only_as_one_whole_terminated_string() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("reg_text-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (dir.join("driver.c"), dir.join("driver"));
    std::fs::write(&src, DRIVER).unwrap();
    let built = Command::new("cc")
        .env("TMPDIR", &dir)
        .args(["-Wall", "-Wextra", "-Werror", "-I"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/decoys"))
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .expect("this test needs a C compiler");
    assert!(built.success(), "the driver does not compile");

    let cases: &[(u32, &[u16], &str, &str)] = &[
        (6, &[67, 58, 0], "ok 2", "a terminated string"),
        (2, &[0], "ok 0", "an empty string"),
        (0, &[], "bad", "no bytes"),
        (1, &[0], "bad", "less than one unit"),
        (5, &[67, 58, 0], "bad", "not whole units"),
        (7, &[67, 58, 0, 0], "bad", "a stray byte after the terminator"),
        (4, &[67, 58], "bad", "no terminator"),
        (8, &[67, 0, 58, 0], "bad", "a NUL inside: what follows would be cut off unseen"),
        (6, &[67, 0, 0], "bad", "a second terminator"),
    ];
    for (cb, units, want, why) in cases {
        let out = Command::new(&exe).arg(cb.to_string()).args(units.iter().map(u16::to_string)).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), *want, "{why}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
