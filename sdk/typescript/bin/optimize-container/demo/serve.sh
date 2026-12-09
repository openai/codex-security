#!/bin/sh
set -eu
cd "$1"
if [ -f order ]; then
  echo replacement >index.html
else
  echo order-42 >order
  echo fresh >index.html
fi
httpd -p 8080
trap 'exit 0' TERM
while :; do sleep 1; done
