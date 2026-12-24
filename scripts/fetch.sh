#!/usr/bin/env bash
# Downloads CASTLE at a fixed commit into data/castle and files of models.lock
# into $MODELS_DIR, checking each SHA-256. Without a name: Gemma 4 E4B only,
# since the two Qwen4 files take 32 GB.
# Usage: scripts/fetch.sh [NAME...]   (NAME from models.lock)
set -eu

cd "$(dirname "$0")/.."
[ "$#" -gt 0 ] || set -- gemma4-e4b gemma4-e4b-mtp
for name in "$@"; do
    grep -q "^$name " models.lock || { echo "no model $name in models.lock" >&2; exit 2; }
done
castle_commit=0f1105172d7b7d1daec336f1803f3a2aec7bac5b
models="${MODELS_DIR:-$HOME/llm/models}"

if [ ! -d data/castle ]; then
    git clone -q https://github.com/CASTLE-Benchmark/CASTLE-Benchmark data/castle
fi
git -C data/castle checkout -q "$castle_commit"

mkdir -p "$models"
for name in "$@"; do
    read -r _ url sha < <(grep "^$name " models.lock)
    file="$models/$(basename "$url")"
    if [ ! -f "$file" ]; then
        echo "downloading $name"
        curl -fsSL -o "$file.part" "$url"
        mv "$file.part" "$file"
    fi
    echo "$sha  $file" | sha256sum -c --quiet - || { echo "bad checksum: $file" >&2; exit 1; }
done
echo "CASTLE at $castle_commit, models in $models"
