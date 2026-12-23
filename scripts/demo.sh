#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
server=''
source scripts/demo-db.sh
cleanup() {
  if [[ -n "$server" ]]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  demo_stop_database
  echo "Demo artifacts: $work"
}
trap cleanup EXIT
demo_start_database
port=${PORT:-18082}
go build -o "$work/server" ./cmd/server
go build -o "$work/client" ./cmd/client
"$work/server" -addr "127.0.0.1:$port" -data "$work/data" >"$work/server.log" 2>&1 &
server=$!
ready=false
for _ in {1..100}; do
  if ! kill -0 "$server" 2>/dev/null; then cat "$work/server.log"; exit 1; fi
  if [[ $(curl --noproxy '*' --max-time 1 -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/v1/files") == 401 ]]; then
    ready=true
    break
  fi
  sleep 0.1
done
if [[ "$ready" != true ]]; then cat "$work/server.log"; exit 1; fi
printf 'MAI coursework\n' > "$work/small.txt"
# Exercise a file larger than 8 MiB.
dd if=/dev/zero of="$work/large.bin" bs=1M count=9 status=none
{
  printf 'register\ndemo\ndemo-password\nsync\nlogin\ndemo\ndemo-password\nsync\nkey-init\nsync\n'
  printf 'upload\nsmall.bin\n%s\nmagenta\nsync\n' "$work/small.txt"
  printf 'upload\nlarge.bin\n%s\nmacguffin\nsync\n' "$work/large.bin"
  printf 'list\nsync\n'
  printf 'download\nsmall.bin\n%s\nsync\n' "$work/small.out"
  printf 'download\nlarge.bin\n%s\nsync\n' "$work/large.out"
  printf 'exit\n'
} | MAI_STATE="$work/client-state" "$work/client" -server "http://127.0.0.1:$port" | tee "$work/client.log"
cmp "$work/small.txt" "$work/small.out"
cmp "$work/large.bin" "$work/large.out"
sha256sum "$work/small.txt" "$work/small.out" "$work/large.bin" "$work/large.out"
echo 'PASS: both downloaded files are byte-identical'
