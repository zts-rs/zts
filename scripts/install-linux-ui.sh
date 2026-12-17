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
