#!/usr/bin/env bash
# Usage: ./matrix.sh PATH_TO_PATCHED_REPOSITORY PREVIOUS_BIN_DIR NEW_BIN_DIR XRAY HYSTERIA OUT_DIR
# Both bin directories must contain cdt_cli, cdt_srv built with the same Go and flags.
set -eu
export PYTHONDONTWRITEBYTECODE=1
repo=$(realpath "$1"); old=$(realpath "$2"); cdt=$(realpath "$3"); xray=$(realpath "$4"); hy=$(realpath "$5")
mkdir -p "$6"; out=$(realpath "$6"); cd "$repo"
run(){
 local label=$1 kind=$2 seed=$3; shift 3
 local d="$out/$label"
 if [[ -f "$d.gate.json" && -s "$d.gate.json" ]];then echo "$label: already recorded"; return;fi
 if [[ -e "$d.manifest.json" || -e "$d.jsonl" ]];then echo "Interrupted: $label; preserve partial, use a fresh directory for rerun" >&2; return 2; fi
 echo "$(date -u +%FT%TZ) $label begin"
 local peerargs=(--xray "$xray")
 if [[ $kind == quic* ]]; then peerargs=(--hysteria "$hy");fi
 python3 scripts/bench_compare.py --cdt "$cdt" --baseline "$old" "${peerargs[@]}" --baseline-profile throughput --cdt-profile throughput --gomaxprocs 4 --blocks 8 --rounds 5 --short 30 --seed "$seed" --require-official-pins --checkpoint "$d.jsonl" --manifest "$d.manifest.json" "$@" >"$d.json" 2>"$d.log" || { echo "Benchmark errors in $label"; tail -2 "$d.log"; test -s "$d.json" || return 1; }
 python3 scripts/bench_gate.py --kind "$kind" "$d.json" >"$d.gate.json" || test $? = 1
 python3 - "$d" <<'PY'
import sys,json
d=sys.argv[1];s=json.load(open(d+'.json'))['summary'];g=json.load(open(d+'.gate.json'));print('PASS' if g['passed'] else 'FAIL', [k for k,v in g['checks'].items() if not v]);print({k:[v[i]['echo_mib_s'] for i in ('bulk','concurrent')]+[v[i]['p95_ms'] for i in ('concurrent','short')]+[v['cold_failed']+sum(a['failed'] for a in v.values() if type(a)==dict and 'failed'in a)] for k,v in s.items()})
PY
}
tcp=(--protocols cdt-tls baseline-h2 vless trojan)
mix=(--workloads bulk concurrent short mixed --mixed-short 12 --min-mixed-overlap .75)
for caseName in ${MATRIX_CASES:-tls-A tls-B h2 tls-mixed tls-limited quic-clean quic-weak quic-strong quic-default};do
 case "$caseName" in
 tls-A) run tls-A tcp-tls 81211 "${tcp[@]}";;
 tls-B) run tls-B tcp-tls 81237 "${tcp[@]}";;
 h2) run h2 tcp 81257 --protocols cdt-h2 baseline-h2 vless trojan;;
 h2-retest) run h2-retest tcp 81531 --protocols cdt-h2 baseline-h2 vless trojan;;
 tls-mixed) run tls-mixed tcp-tls 81301 "${tcp[@]}" "${mix[@]}" --bulk-kib 32768 --rounds 3 --short 20;;
 tls-limited) run tls-limited tcp-tls 81317 "${tcp[@]}" --bulk-kib 2048 --rtt-ms 60 --link-mbps 100 --rounds 3 --short 10;;
 tls-limited-mixed) run tls-limited-mixed tcp-tls 81323 "${tcp[@]}" --bulk-kib 4096 --rtt-ms 60 --link-mbps 100 --rounds 3 --short 10 --workloads bulk concurrent short mixed --mixed-short 12 --mixed-parallel 4 --min-mixed-overlap .75;;
 quic-clean) run quic-clean quic-cubic 81343 --protocols cdt-quic-cubic baseline-quic-cubic hysteria2;;
 quic-weak) run quic-weak quic-fixed 81353 --protocols cdt-quic-fixed baseline-quic-fixed hysteria2 --bulk-kib 2048 --rtt-ms 60 --loss-pct 1 --link-mbps 100 --cdt-brutal 80 --hysteria-bandwidth 80 --rounds 3 --short 10;;
 quic-retest2) run quic-retest2 quic-fixed 81523 --protocols cdt-quic-fixed baseline-quic-fixed hysteria2 --bulk-kib 2048 --rtt-ms 60 --loss-pct 1 --link-mbps 100 --cdt-brutal 80 --hysteria-bandwidth 80 --rounds 3 --short 10;;
 quic-retest1) run quic-retest1 quic-fixed 81511 --protocols cdt-quic-fixed baseline-quic-fixed hysteria2 --bulk-kib 2048 --rtt-ms 60 --loss-pct 1 --link-mbps 100 --cdt-brutal 80 --hysteria-bandwidth 80 --rounds 3 --short 10;;
 quic-strong) run quic-strong quic-fixed 81371 --protocols cdt-quic-fixed baseline-quic-fixed hysteria2 --bulk-kib 1024 --rtt-ms 110 --loss-pct 3 --link-mbps 30 --cdt-brutal 24 --hysteria-bandwidth 24 --rounds 3 --short 10;;
 quic-default) run quic-default quic 81401 --protocols cdt-quic baseline-quic hysteria2 --bulk-kib 2048 --rtt-ms 60 --loss-pct 1 --link-mbps 100 --cdt-profile video --baseline-profile video --rounds 3 --short 10;;
 *) echo "Unknown MATRIX_CASES entry: $caseName" >&2; exit 2;;
 esac
done
