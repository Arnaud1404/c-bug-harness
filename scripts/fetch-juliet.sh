#!/usr/bin/env bash
# Downloads the archives of datasets.lock into data/juliet, checking each
# SHA-256. harness.juliet reads them. Juliet is 671 MB.
# Usage: scripts/fetch-juliet.sh
set -eu

cd "$(dirname "$0")/.."
mkdir -p data/juliet
while read -r name url sha; do
    case "$name" in "" | "#") continue ;; esac
    file="data/juliet/$(basename "$url")"
    if [ ! -f "$file" ]; then
        echo "downloading $name"
        curl -fsSL -o "$file.part" "$url"
        mv "$file.part" "$file"
    fi
    echo "$sha  $file" | sha256sum -c --quiet - || { echo "bad checksum: $file" >&2; exit 1; }
done < datasets.lock
echo "archives in data/juliet"
