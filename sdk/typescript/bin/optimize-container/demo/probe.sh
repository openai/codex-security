#!/bin/sh
set -eu
url=http://127.0.0.1:8080
get() { wget -Y off -qO- "$url/$1"; }
for _ in 1 2 3 4 5; do
  phase=$(get "") && break
  sleep 1
done
order=$(get order)
[ "$(echo "$order" | head -n 1)" = order-42 ]
passed=false
if [ "$phase" = "$1" ]; then passed=true; fi
expected=order-42
if [ "$1" = replacement ]; then expected=$(printf 'order-42\nfresh'); fi
read_ok=false
if [ "$order" = "$expected" ]; then read_ok=true; fi
write_ok=false
if [ "$(get updated)" = "$(printf 'order-42\n%s' "$phase")" ] &&
   [ "$(get created)" = order-43 ]; then
  write_ok=true
fi
printf '{"order":true,"phase":%s,"stateRead":%s,"stateWrite":%s}\n' "$passed" "$read_ok" "$write_ok"
