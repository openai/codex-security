#!/bin/sh
set -eu
case "$(cat)" in
  '{"stdout":"notes\n","stderr":"","exitCode":0}') service=notes ;;
  '{"stdout":"reviews\n","stderr":"","exitCode":0}') service=reviews ;;
  *) exit 1 ;;
esac
printf '{"preview":true,"service":"%s"}\n' "$service"
