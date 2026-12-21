set -eu
expected=$(printf '{"stdout":"%s","stderr":"","exitCode":0}' "$EXPECTED")
if [ "$(cat)" = "$expected" ]; then
  echo '{"greeting":true}'
else
  echo '{"greeting":false}'
fi
