#!/usr/bin/env bash
# Exercise the real client and interrupt only the isolated demo server.
set -euo pipefail
cd "$(dirname "$0")/.."
phase=${1:-send}
case "$phase" in
  encrypt|send) ;;
  *) echo "Usage: $0 [encrypt|send]" >&2; exit 2 ;;
esac
work=$(mktemp -d)
export MAI_STATE="$work/client-state"
addr="127.0.0.1:${PORT:-18083}"
url="http://$addr"
server=''
client=''
cleanup() {
  if [[ -n "$client" ]]; then kill "$client" 2>/dev/null || true; fi
  if [[ -n "$server" ]]; then kill "$server" 2>/dev/null || true; fi
  echo "Каталог проверки: $work"
}
trap cleanup EXIT
go build -o "$work/server" ./cmd/server
go build -o "$work/client" ./cmd/client
start_server() {
  "$work/server" -addr "$addr" -data "$work/data" >>"$work/server.log" 2>&1 &
  server=$!
  for _ in {1..100}; do
    if ! kill -0 "$server" 2>/dev/null; then cat "$work/server.log"; return 1; fi
    if [[ -f "$work/data/state.db" ]] && curl --noproxy '*' --max-time 1 -s -o /dev/null "$url/v1/files"; then
      kill -0 "$server" && return 0
    fi
    sleep 0.05
  done
  return 1
}
start_server
key=000102030405060708090a0b0c0d0e0f
truncate -s 32M "$work/source"
"$work/client" -server "$url" >"$work/upload.log" <<INPUT &
register
demo
demo-password
sync
login
demo
demo-password
sync
upload
sample.bin
$work/source
macguffin
$key
sync
exit
INPUT
client=$!
shopt -s nullglob
dir="$work/data/files/demo"
deadline=$((SECONDS+120))
while (( SECONDS < deadline )); do
  if [[ "$phase" == encrypt ]]; then
    parts=("$MAI_STATE"/*/*.bin)
  else
    parts=("$dir"/.body-*)
  fi
  if (( ${#parts[@]} )) && [[ -s "${parts[0]}" ]]; then
    echo "Stopping demo server during $phase"
    kill -KILL "$server"
    wait "$server" 2>/dev/null || true
    server=''
    break
  fi
  kill -0 "$client" 2>/dev/null || break
  sleep 0.005
done
if [[ -n "$server" || -e "$dir/sample.bin" ]]; then
  cat "$work/upload.log"
  echo "Не удалось прервать передачу до публикации" >&2
  exit 1
fi
# Let the client exhaust its retries before restarting the server.
wait "$client"
client=''
grep 'operation_id=' "$work/upload.log"
containers=("$MAI_STATE"/*/*.bin)
[[ ${#containers[@]} == 1 ]]
id=$(basename "${containers[0]}" .bin)
[[ -f "${containers[0]%.bin}" ]]
start_server
parts=("$dir"/.body-*)
[[ ${#parts[@]} == 0 && ! -e "$dir/sample.bin" ]]
"$work/client" -server "$url" >"$work/recovery.log" <<INPUT
login
demo
demo-password
sync
operations
sync
resume
$id
sync
operations
sync
download
sample.bin
$work/restored
macguffin
$key
sync
exit
INPUT
grep -F "$id pending sample.bin" "$work/recovery.log"
grep -F "$id completed sample.bin" "$work/recovery.log"
cmp "$work/source" "$work/restored"
echo 'PASS: pending → completed, содержимое совпадает'
