#!/usr/bin/env bash
set -euo pipefail
if (( $# != 7 )); then
  printf '%s\n' 'Usage: cdt-two-lanes.sh CDT_CLI SERVER:PORT TLS_NAME PIN_HEX SECRET_FILE BULK_LOCAL_PORT SHORT_LOCAL_PORT' >&2
  exit 2
fi
client=$1 server=$2 name=$3 pin=$4 secret=$5 bulk=$6 short=$7
if [[ ! -x "$client" || ! -s "$secret" || ! "$pin" =~ ^[[:xdigit:]]{64}$ || ! "$bulk" =~ ^[1-9][0-9]{3,4}$ || ! "$short" =~ ^[1-9][0-9]{3,4}$ ]]; then
  printf '%s\n' 'Check executable, nonempty secret file, SHA-256 pin and local ports.' >&2
  exit 2
fi
if (( bulk > 65535 || short > 65535 || bulk < 1024 || short < 1024 || bulk == short )); then
  printf '%s\n' 'Select two distinct local ports in 1024..65535.' >&2
  exit 2
fi
pids=()
cleanup() {
  if (( ${#pids[@]} )); then
    kill "${pids[@]}" 2>/dev/null || :
    wait "${pids[@]}" 2>/dev/null || :
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
common=(-server "$server" -sni "$name" -pin "$pin" -secret-file "$secret" -transport tls -profile throughput -conns 1)
"$client" -listen "127.0.0.1:$bulk" "${common[@]}" &
pids+=("$!")
"$client" -listen "127.0.0.1:$short" "${common[@]}" &
pids+=("$!")
wait -n "${pids[@]}"
