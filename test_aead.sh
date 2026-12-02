#!/usr/bin/env bash
set -euo pipefail

bin="${1:?usage: bash test_aead.sh /path/to/aead}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

head -c 32 /dev/zero > "$tmp/key32"
output="$("$bin" "$tmp/key32")"
[[ "$output" == *"key-buffer lifecycle check passed"* ]]

head -c 31 /dev/zero > "$tmp/short"
if "$bin" "$tmp/short" >"$tmp/short.out" 2>&1; then
    echo "accepted a short key file" >&2
    exit 1
fi
if grep -q "lifecycle check passed" "$tmp/short.out"; then
    echo "reported success for a short key file" >&2
    exit 1
fi

head -c 33 /dev/zero > "$tmp/long"
if "$bin" "$tmp/long" >"$tmp/long.out" 2>&1; then
    echo "accepted a long key file" >&2
    exit 1
fi
if grep -q "lifecycle check passed" "$tmp/long.out"; then
    echo "reported success for a long key file" >&2
    exit 1
fi

if "$bin" >"$tmp/usage.out" 2>&1; then
    echo "accepted a missing key path" >&2
    exit 1
fi

if "$bin" "$tmp/missing" >"$tmp/missing.out" 2>&1; then
    echo "accepted a missing key file" >&2
    exit 1
fi

echo "asm-aead lifecycle tests: OK"
