#!/usr/bin/env bash
# Exercise the real client and interrupt only the isolated demo server.
set -euo pipefail
cd "$(dirname "$0")/.."
phase=${1:-send}
case "$phase" in
  encrypt|send|download) ;;
  *) echo "Usage: $0 [encrypt|send|download]" >&2; exit 2 ;;
esac
work=$(mktemp -d)
export MAI_STATE="$work/client-state"
addr="127.0.0.1:${PORT:-18083}"
url="http://$addr"
server=''
client=''
source scripts/demo-db.sh
cleanup() {
  if [[ -n "$client" ]]; then kill "$client" 2>/dev/null || true; fi
  if [[ -n "$server" ]]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  demo_stop_database
  echo "Каталог проверки: $work"
}
trap cleanup EXIT
demo_start_database
go build -o "$work/server" ./cmd/server
go build -o "$work/client" ./cmd/client
start_server() {
  "$work/server" -addr "$addr" -data "$work/data" >>"$work/server.log" 2>&1 &
  server=$!
  for _ in {1..100}; do
    if ! kill -0 "$server" 2>/dev/null; then cat "$work/server.log"; return 1; fi
    if [[ $(curl --noproxy '*' --max-time 1 -s -o /dev/null -w '%{http_code}' "$url/v1/files") == 401 ]]; then
      kill -0 "$server" && return 0
    fi
    sleep 0.05
  done
  return 1
}
start_server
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
key-init
sync
upload
sample.bin
$work/source
macguffin
sync
exit
INPUT
client=$!
shopt -s nullglob
dir="$work/data/files/demo"
if [[ "$phase" == download ]]; then
  wait "$client"
  client=''
  [[ -s "$dir/sample.bin" ]]
  "$work/client" -server "$url" >"$work/download.log" <<INPUT &
login
demo
demo-password
sync
download
sample.bin
$work/restored
sync
exit
INPUT
  client=$!
fi
deadline=$((SECONDS+120))
while (( SECONDS < deadline )); do
  if [[ "$phase" == encrypt ]]; then
    parts=("$MAI_STATE"/*/*.bin)
  elif [[ "$phase" == download ]]; then
    parts=("$work"/.mai-*/plain-*)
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
if [[ "$phase" == download ]]; then
  [[ -z "$server" ]]
  wait "$client"
  client=''
  grep 'operation_id=' "$work/download.log"
  leftovers=("$work"/.mai-* "$MAI_STATE"/*/*.bin)
  [[ ${#leftovers[@]} == 0 && ! -e "$work/restored" ]]
  id=${parts[0]##*/plain-}
  [[ "$id" =~ ^[0-9a-f]{32}$ ]]
  start_server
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
exit
INPUT
  for status in pending completed; do
    grep -F "[download] $id $status sample.bin" "$work/recovery.log"
  done
  cmp "$work/source" "$work/restored"
  echo 'PASS: download pending → completed, содержимое совпадает'
  exit 0
fi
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
sync
exit
INPUT
grep -F "$id pending sample.bin" "$work/recovery.log"
grep -F "$id completed sample.bin" "$work/recovery.log"
cmp "$work/source" "$work/restored"
echo 'PASS: pending → completed, содержимое совпадает'
