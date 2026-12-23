#!/bin/sh
# Installs Wyatt into ~/.local/bin. No sudo. Everything it writes is printed.
#
#   curl -fsSL https://raw.githubusercontent.com/plarix-ai/wyatt/main/install.sh | sh
#
# WYATT_VERSION=v1.0.0 picks a release other than the latest.
# WYATT_BASE_URL downloads from somewhere else, for mirrors and tests.
set -eu

die() {
    echo "wyatt install: $*" >&2
    exit 1
}

target() {
    case "$(uname -s)" in
        Linux) os=unknown-linux-musl ;;
        Darwin) die "macOS is not ready yet: its sandbox has not passed our tests" ;;
        *) die "no release for $(uname -s), only Linux" ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) cpu=x86_64 ;;
        aarch64 | arm64) cpu=aarch64 ;;
        *) die "no release for the $(uname -m) processor" ;;
    esac
    echo "$cpu-$os"
}

fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$2" "$1" || die "could not download $1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1" || die "could not download $1"
    else
        die "curl or wget is needed"
    fi
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    else
        die "sha256sum or shasum is needed to check the download"
    fi
}

# Ubuntu needs an AppArmor profile, which only root can load. Print, never run.
apparmor() {
    [ -f "$1/wyatt.apparmor" ] || return 0
    data="$HOME/.local/share/wyatt"
    mkdir -p "$data"
    cp "$1/wyatt.apparmor" "$data/wyatt.apparmor"
    restrict=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
    [ -r "$restrict" ] && [ "$(cat "$restrict")" = 1 ] || return 0
    echo
    echo "This system blocks the sandbox until Wyatt's AppArmor profile is loaded."
    echo "Read $data/wyatt.apparmor, then run:"
    echo "  sudo sh -c 'install -m 644 \"$data/wyatt.apparmor\" /etc/apparmor.d/wyatt && apparmor_parser -r /etc/apparmor.d/wyatt'"
}

main() {
    [ -n "${HOME:-}" ] || die "HOME is not set"
    repo=https://github.com/plarix-ai/wyatt/releases
    if [ -n "${WYATT_VERSION:-}" ]; then
        base="$repo/download/$WYATT_VERSION"
    else
        base="$repo/latest/download"
    fi
    base="${WYATT_BASE_URL:-$base}"
    case "$base" in
        https://* | http://127.0.0.1:*) ;;
        *) die "refusing to download from $base without https" ;;
    esac

    platform=$(target)
    name="wyatt-$platform.tar.gz"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT

    echo "Downloading $base/$name"
    fetch "$base/$name" "$tmp/$name"
    fetch "$base/$name.sha256" "$tmp/$name.sha256"
    want=$(cut -d ' ' -f 1 <"$tmp/$name.sha256")
    got=$(sha256 "$tmp/$name")
    if [ -z "$want" ] || [ "$want" != "$got" ]; then
        die "checksum mismatch for $name (expected $want, got $got); nothing was installed"
    fi

    mkdir "$tmp/out"
    tar -xzf "$tmp/$name" -C "$tmp/out"
    bin="$HOME/.local/bin"
    mkdir -p "$bin"
    # Copy, then rename, so a running wyatt is never half written.
    cp "$tmp/out/wyatt" "$bin/.wyatt.new"
    chmod 755 "$bin/.wyatt.new"
    mv "$bin/.wyatt.new" "$bin/wyatt"
    echo "Installed $bin/wyatt"
    apparmor "$tmp/out"

    echo
    case ":$PATH:" in
        *":$bin:"*) echo "Next: wyatt init claude" ;;
        *)
            echo "$bin is not in your PATH. Add it to your shell profile."
            echo "Next: $bin/wyatt init claude"
            ;;
    esac
}

# Last line on purpose: a half downloaded script runs nothing.
main "$@"
