#!/usr/bin/env bash
# Starts llama-server in Docker on 127.0.0.1:${PORT:-8080} with one model of
# models.lock, then waits until it answers and checks that every layer is on
# the GPU. One model at a time: two do not fit in 8 GB.
# Usage: scripts/serve.sh NAME   (NAME from models.lock; stop: docker stop llama)
set -eu

cd "$(dirname "$0")/.."
image="${LLAMA_IMAGE:-ghcr.io/ggml-org/llama.cpp:server-cuda-b13642@sha256:e9f4ea45636bff0fee09f1f922ad8fdf8a23ed89ceb473ef3621a133cde1912c}"
models="${MODELS_DIR:-$HOME/llm/models}"
url="$(awk -v n="${1:?usage: serve.sh NAME}" '$1 == n { print $2 }' models.lock)"
[ -n "$url" ] || { echo "no model $1 in models.lock" >&2; exit 2; }
file="$(basename "$url")"
[ -f "$models/$file" ] || { echo "run scripts/fetch.sh first" >&2; exit 2; }
# NAME-mtp in models.lock is the model's multi-token prediction head: it drafts
# tokens, and the model keeps those it agrees with.
draft=()
mtp_url="$(awk -v n="$1-mtp" '$1 == n { print $2 }' models.lock)"
if [ -n "$mtp_url" ]; then
    mtp="$(basename "$mtp_url")"
    [ -f "$models/$mtp" ] || { echo "run scripts/fetch.sh first" >&2; exit 2; }
    draft=(-md "/models/$mtp" -ngld 99 --spec-type draft-mtp --spec-draft-n-max 3)
fi
if pwd -W > /dev/null 2>&1; then
    models="$(cd "$models" && pwd -W)"
fi

# Flags from c-secure-build's llm-eval/harness/serve.sh: 16k context, q8 KV
# cache, one slot, bounded thinking and 512 MiB KV prefix cache. --jinja
# applies the model's chat template, turning tool calls into OpenAI format.
# -lv 4 makes llama-server print the offloaded layer counts.
reasoning="${REASONING_FORMAT:-auto}"
budget="${REASONING_BUDGET:-1024}"
cache_ram="${CACHE_RAM:-512}"
port="${PORT:-8080}"
MSYS_NO_PATHCONV=1 docker run -d --rm --name llama --label "reasoning_budget=$budget" \
    --gpus all -p "127.0.0.1:$port:8080" \
    -v "$models:/models:ro" "$image" -m "/models/$file" --alias "$1" \
    "${draft[@]}" -ngl 99 -fit off -c 16384 --jinja -fa on -ctk q8_0 -ctv q8_0 -np 1 \
    --cache-ram "$cache_ram" --reasoning-format "$reasoning" \
    --reasoning-budget "$budget" -lv 4 --host 0.0.0.0 --port 8080 > /dev/null

for _ in $(seq 1 240); do
    if curl -sf "http://127.0.0.1:$port/health" > /dev/null; then
        # One line for the model, one for its MTP head.
        lines="$(docker logs llama 2>&1 | grep -o 'offloaded [0-9]*/[0-9]* layers' || true)"
        echo "$1 ready:" "${lines:-no offload line}"
        expected=1
        [ "${#draft[@]}" -eq 0 ] || expected=2
        if ! echo "$lines" | awk -v expected="$expected" '{ split($2, n, "/"); if (n[2] != "" && n[1] == n[2]) good++; else bad = 1 }
                END { exit bad || good < expected }'; then
            echo "not every layer is on the GPU" >&2
            docker stop llama > /dev/null 2>&1 || true
            exit 1
        fi
        exit 0
    fi
    sleep 1
done
echo "llama-server did not start" >&2
docker logs llama 2>&1 | tail -20 >&2
docker stop llama > /dev/null 2>&1 || true
exit 1
