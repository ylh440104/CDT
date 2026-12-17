#!/bin/sh
set -eu
SRC=https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest
OUT=${1:-cn-rules.txt}
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
curl -fsSL --max-time 60 "$SRC" -o "$TMP"
{
    echo "proxy"
    awk -F'|' '$2=="CN" && $3=="ipv4" {
        n=$5; bits=32
        while (n > 1) { n /= 2; bits-- }
        printf "direct %s/%d\n", $4, bits
    }' "$TMP"
} > "$OUT"
printf 'wrote %s (%s rules)\n' "$OUT" "$(grep -c '^direct ' "$OUT" || true)"