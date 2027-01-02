#!/bin/sh
set -eu
umask 002
cd "$1"
if [ -f order ]; then
  phase=replacement
else
  echo order-42 >order
  phase=fresh
fi
# Snapshot the previous order before updating it and creating a new record.
site=$(mktemp -d)
cp order "$site/order"
echo "$phase" >"$site/index.html"
if printf 'order-42\n%s\n' "$phase" >order && echo order-43 >"new-$phase"; then
  cp order "$site/updated"
  cp "new-$phase" "$site/created"
fi
httpd -p 8080 -h "$site"
trap 'exit 0' TERM
while :; do sleep 1; done
