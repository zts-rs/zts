#!/usr/bin/env bash
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
prefix=${ZTS_UI_PREFIX:-"$HOME/.local"}
target=${ZTS_UI_TARGET_DIR:-"$root/target"}

if [[ $prefix != /* || $prefix == *$'\n'* || $prefix == *$'\r'* || $prefix == *$'\t'* ]]; then
    printf 'ZTS_UI_PREFIX must be an absolute directory without control characters.\n' >&2
    exit 2
fi

for input in "$target/release/zts-ui" "$target/release/zts" "$target/release/zts-init"; do
    if [[ ! -f $input || ! -x $input ]]; then
        printf 'Missing release executable: %s\nBuild the Linux binaries as documented in README.md.\n' "$input" >&2
        exit 1
    fi
done

bin="$prefix/bin"
share="$prefix/share"
icon="$root/crates/zts-ui/frontend/zts.svg"
png="$root/crates/zts-ui/desktop/icons/icon.png"
entry="$root/crates/zts-ui/zts.desktop"
install -d -- "$bin" "$share/applications" "$share/icons/hicolor/scalable/apps" "$share/icons/hicolor/256x256/apps"
install -m 0755 -- "$target/release/zts-ui" "$bin/zts-ui"
install -m 0755 -- "$root/scripts/zts-linux" "$bin/zts"
install -m 0755 -- "$target/release/zts" "$bin/zts-bin"
install -m 0755 -- "$target/release/zts-init" "$bin/zts-init"

# The sandbox's sound card: an ALSA plugin, and its 32-bit build for old Windows games. zts works without it, but then
# an app can play only one sound stream at a time.
plugin="$prefix/lib/zts"
source="$root/crates/zts-linux/alsa/zts_pcm.c"
build=$(mktemp -d)
trap 'rm -f -- "$build"/zts-alsa.so "$build"/zts-alsa32.so; rmdir -- "$build"' EXIT
flags=(-shared -fPIC -DPIC -O2 -Wall -Wextra)
if cc "${flags[@]}" -o "$build/zts-alsa.so" "$source" -lasound; then
    install -d -- "$plugin"
    install -m 0755 -- "$build/zts-alsa.so" "$plugin/zts-alsa.so"
    if cc -m32 "${flags[@]}" -o "$build/zts-alsa32.so" "$source" -lasound 2>/dev/null; then
        install -m 0755 -- "$build/zts-alsa32.so" "$plugin/zts-alsa32.so"
    else
        printf 'Note: no 32-bit ALSA development files; 32-bit games use the simple sound output.\n' >&2
    fi
else
    printf 'Note: the sound plugin was not built (a C compiler and the ALSA headers are needed); apps use the simple sound output.\n' >&2
fi

install -m 0644 -- "$icon" "$share/icons/hicolor/scalable/apps/zts.svg"
install -m 0644 -- "$png" "$share/icons/hicolor/256x256/apps/zts.png"

# Exec quoting is parsed after the Desktop Entry string escapes.
executable="$bin/zts-ui"
try_exec=${executable//\\/\\\\}
exec_value=$try_exec
exec_value=${exec_value//\"/\\\"}
exec_value=${exec_value//\$/\\\$}
exec_value=${exec_value//\`/\\\`}
exec_value=${exec_value//%/%%}
exec_value=${exec_value//\\/\\\\}
desktop="$share/applications/zts.desktop"
{
    while IFS= read -r line; do
        case $line in
            Exec=*) printf 'Exec="%s"\n' "$exec_value" ;;
            TryExec=*) printf 'TryExec=%s\n' "$try_exec" ;;
            *) printf '%s\n' "$line" ;;
        esac
    done < "$entry"
} > "$desktop"
chmod 0644 -- "$desktop"
printf 'Installed the zts desktop entry at %s\n' "$desktop"

# Ubuntu lets only programs that AppArmor knows make a sandbox. That takes an administrator once, so it is only said here.
if [[ $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null) == 1 && ! -e /etc/apparmor.d/zts ]]; then
    printf '\nOne step is left: this system lets only known programs make a sandbox. Allow zts with\n  %q apparmor | sudo tee /etc/apparmor.d/zts && sudo apparmor_parser -r /etc/apparmor.d/zts\n' "$bin/zts"
fi
