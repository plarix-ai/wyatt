#!/bin/sh
# Runs install.sh, piped from curl as users do, against a fake release served
# on 127.0.0.1. A wrong checksum must install nothing.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill "$server"; rm -rf "$tmp"' EXIT

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

mkdir "$tmp/www" "$tmp/stage"
printf '#!/bin/sh\necho fake-wyatt\n' >"$tmp/stage/wyatt"
chmod 755 "$tmp/stage/wyatt"
cp "$root/packaging/apparmor/wyatt" "$tmp/stage/wyatt.apparmor"
cp "$root/install.sh" "$tmp/www/"
for t in x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-apple-darwin aarch64-apple-darwin; do
    "$root/packaging/package.sh" "$tmp/stage" "$t" "$tmp/www"
done

python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$tmp/www" >"$tmp/log" 2>&1 &
server=$!
port=
for _ in 1 2 3 4 5 6 7 8 9 10; do
    port=$(sed -n 's/.* port \([0-9]*\) .*/\1/p' "$tmp/log")
    [ -z "$port" ] || break
    sleep 1
done
[ -n "$port" ] || fail "the file server did not start"
url="http://127.0.0.1:$port"

install_into() {
    mkdir -p "$1"
    curl -fsS "$url/install.sh" | HOME="$1" WYATT_BASE_URL="$url" sh
}

out=$(install_into "$tmp/good") || fail "install failed: $out"
echo "$out"
[ "$("$tmp/good/.local/bin/wyatt")" = fake-wyatt ] || fail "the installed binary does not run"
echo "$out" | grep -q 'wyatt init claude' || fail "no next step was printed"

for f in "$tmp"/www/*.sha256; do
    printf '%064d  x\n' 0 >"$f"
done
if out=$(install_into "$tmp/bad" 2>&1); then
    fail "a wrong checksum was accepted: $out"
fi
echo "$out" | grep -q 'checksum mismatch' || fail "unexpected error: $out"
[ ! -e "$tmp/bad/.local/bin/wyatt" ] || fail "installed despite a wrong checksum"
echo "install.sh: ok"
