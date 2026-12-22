#!/bin/sh
set -eu
expected() {
  printf '{"stdout":"%s%s\\n","stderr":"","exitCode":0}' "$1" "$SUFFIX"
}
case "$(cat)" in
  "$(expected notes)") service=notes ;;
  "$(expected reviews)") service=reviews ;;
  *) exit 1 ;;
esac
printf '{"preview":true,"service":"%s"}\n' "$service"
