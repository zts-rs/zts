/* The check win_probe.c makes on a registry value before it reports it. Plain C,
 * so crates/zts-windows/tests/probe_reg_text.rs compiles and runs it natively. */
#ifndef ZTS_REG_TEXT_H
#define ZTS_REG_TEXT_H

#include <stddef.h>

/* 1 if the `cb` bytes at `s` are exactly one NUL-terminated UTF-16 string: whole
 * units, a NUL as the last one and no other. `*len` is then its length without
 * the NUL. A NUL inside would cut off, unseen, whatever follows it. */
static int reg_text_ok(const unsigned short *s, unsigned long cb, size_t *len) {
    if (cb < 2 || cb % 2 != 0)
        return 0;
    size_t n = cb / 2;
    for (size_t i = 0; i < n; i++)
        if ((s[i] == 0) != (i == n - 1))
            return 0;
    *len = n - 1;
    return 1;
}

#endif
