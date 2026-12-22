#!/bin/sh
set -eu
cd "$(mktemp -d)"
get() { wget -q -Y off -O "$2" "http://127.0.0.1:8080/$1"; }
for _ in 1 2 3 4 5; do
  get "" phase && break
  sleep 1
done

# Check exact HTTP bodies against the requested deployment. On replacement
# the snapshot must still contain the previous deployment's update.
printf 'order-42\n' >expected
if [ "$1" = replacement ]; then printf 'fresh\n' >>expected; fi
order=false
phase_ok=false
read_ok=false
write_ok=false
if printf '%s\n' "$1" | cmp -s - phase; then phase_ok=true; fi
if get order old && [ "$(head -n 1 old)" = order-42 ]; then order=true; fi
if cmp -s expected old; then read_ok=true; fi
if get updated updated && get created created &&
   printf 'order-42\n%s\n' "$1" | cmp -s - updated &&
   printf 'order-43\n' | cmp -s - created; then
  write_ok=true
fi
printf '{"order":%s,"phase":%s,"stateRead":%s,"stateWrite":%s}\n' "$order" "$phase_ok" "$read_ok" "$write_ok"
