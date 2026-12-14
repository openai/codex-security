#!/bin/sh
set -eu
url=http://127.0.0.1:8080
for _ in 1 2 3 4 5; do
  phase=$(wget -Y off -qO- "$url/") && break
  sleep 1
done
[ "$(wget -Y off -qO- "$url/order")" = order-42 ]
passed=false
if [ "$phase" = "$1" ]; then passed=true; fi
printf '{"order":true,"phase":%s}\n' "$passed"
