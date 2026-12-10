#!/bin/sh
set -eu
cd "$1"
if [ -f order ]; then
  phase=replacement
else
  echo order-42 >order
  phase=fresh
fi
# The order is durable. Generate the HTTP response in the new container.
site=$(mktemp -d)
cp order "$site/order"
echo "$phase" >"$site/index.html"
httpd -p 8080 -h "$site"
trap 'exit 0' TERM
while :; do sleep 1; done
