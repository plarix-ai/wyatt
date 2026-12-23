#!/bin/sh
# Usage: package.sh <directory with the files> <target> <output directory>
# Writes wyatt-<target>.tar.gz and its SHA-256 file, the names install.sh reads.
set -eu

name="wyatt-$2.tar.gz"
mkdir -p "$3"
out=$(cd "$3" && pwd)
(cd "$1" && tar -czf "$out/$name" -- *)
cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$name" >"$name.sha256"
else
    shasum -a 256 "$name" >"$name.sha256"
fi
