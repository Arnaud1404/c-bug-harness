#!/usr/bin/env bash
# Runs Qwen4 35B-A3B, the second checker, on 127.0.0.1:${PORT:-8080} until
# Ctrl+C. The model is larger than the 8 GB of the GPU, so the experts of 34
# layers stay in RAM (about 16 GB): stop the Gemma server first (docker stop
# llama). These flags were tuned on a native Windows build, hence no Docker here.
# The budget is not in this server's /props: give the same value to harness.run.
# Usage: LLAMA_SERVER=/path/to/llama-server scripts/serve-qwen4.sh
#        REASONING_BUDGET=1024 python -m harness.run checker-replay ...
set -eu

cd "$(dirname "$0")/.."
server="${LLAMA_SERVER:?set LLAMA_SERVER to the llama-server of llama.cpp b13638}"
models="${MODELS_DIR:-$HOME/llm/models}"
version="$("$server" --version 2>&1)"
case "$version" in
    *cbe12fcef*) ;;
    *) echo "not llama.cpp b13638 (cbe12fcef): $version" >&2; exit 2 ;;
esac
for name in qwen4-35b-a3b-1 qwen4-35b-a3b-2; do
    file="$(basename "$(awk -v n="$name" '$1 == n { print $2 }' models.lock)")"
    [ -f "$models/$file" ] || { echo "run scripts/fetch.sh qwen4-35b-a3b-1 qwen4-35b-a3b-2 first" >&2; exit 2; }
done
first="$(basename "$(awk '$1 == "qwen4-35b-a3b-1" { print $2 }' models.lock)")"

# Same context, KV cache type, slot count and thinking budget as serve.sh. The
# other flags split the experts between GPU and RAM. The first file loads the second.
exec "$server" -m "$models/$first" --alias qwen4-35b-a3b --host 127.0.0.1 --port "${PORT:-8080}" \
    -ngl 99 -fit off -ncmoe 34 --moe-cache-mib 900 --moe-cache-cpu-share 0.94 -lm dio --lazy-mode on --no-repack \
    -t 8 -tb 8 -b 2048 -ub 2048 -c 16384 -np 1 --jinja -fa on -ctk q8_0 -ctv q8_0 --cache-ram 0 --ctx-checkpoints 4 \
    --reasoning-format auto --reasoning-budget "${REASONING_BUDGET:-1024}"
