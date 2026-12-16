#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
server=''
trap 'if [[ -n "$server" ]]; then kill "$server" 2>/dev/null || true; fi; echo "Demo artifacts: $work"' EXIT
port=${PORT:-18082}
go build -o "$work/server" ./cmd/server
go build -o "$work/client" ./cmd/client
"$work/server" -addr "127.0.0.1:$port" -data "$work/data" >"$work/server.log" 2>&1 &
server=$!
for i in {1..50}; do
  if curl -s -o /dev/null "http://127.0.0.1:$port/v1/files"; then break; fi
  sleep 0.1
done
printf 'MAI coursework\n' > "$work/small.txt"
# Exercise a file larger than 8 MiB.
dd if=/dev/zero of="$work/large.bin" bs=1M count=9 status=none
key=000102030405060708090a0b0c0d0e0f
{
  printf 'register\ndemo\ndemo-password\nwait\nlogin\ndemo\ndemo-password\nwait\n'
  printf 'upload\nsmall.bin\n%s\nmagenta\n%s\nwait\n' "$work/small.txt" "$key"
  printf 'upload\nlarge.bin\n%s\nmacguffin\n%s\nwait\n' "$work/large.bin" "$key"
  printf 'list\nwait\n'
  printf 'download\nsmall.bin\n%s\nmagenta\n%s\nwait\n' "$work/small.out" "$key"
  printf 'download\nlarge.bin\n%s\nmacguffin\n%s\nwait\n' "$work/large.out" "$key"
  printf 'exit\n'
} | "$work/client" -server "http://127.0.0.1:$port" | tee "$work/client.log"
cmp "$work/small.txt" "$work/small.out"
cmp "$work/large.bin" "$work/large.out"
sha256sum "$work/small.txt" "$work/small.out" "$work/large.bin" "$work/large.out"
echo 'PASS: both downloaded files are byte-identical'
