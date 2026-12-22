set -eu
expected=$(printf '{"stdout":"%s","stderr":"","exitCode":0}' "$EXPECTED")
if [ "$(cat)" = "$expected" ]; then
  passed=true
else
  passed=false
fi
printf '{"%s":%s}\n' "$CHECK" "$passed"
