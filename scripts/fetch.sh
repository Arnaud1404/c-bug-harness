#!/usr/bin/env bash
# Downloads CASTLE at a fixed commit into data/castle and the model files of
# models.lock into $MODELS_DIR, checking each model's SHA-256.
# Usage: scripts/fetch.sh
set -eu

cd "$(dirname "$0")/.."
castle_commit=0f1105172d7b7d1daec336f1803f3a2aec7bac5b
models="${MODELS_DIR:-$HOME/llm/models}"

if [ ! -d data/castle ]; then
    git clone -q https://github.com/CASTLE-Benchmark/CASTLE-Benchmark data/castle
fi
git -C data/castle checkout -q "$castle_commit"

mkdir -p "$models"
grep -Ev '^[[:space:]]*(#|$)' models.lock | while read -r name url sha; do
    file="$models/$(basename "$url")"
    if [ ! -f "$file" ]; then
        echo "downloading $name"
        curl -fsSL -o "$file.part" "$url"
        mv "$file.part" "$file"
    fi
    echo "$sha  $file" | sha256sum -c --quiet - || { echo "bad checksum: $file" >&2; exit 1; }
done
echo "CASTLE at $castle_commit, models in $models"
