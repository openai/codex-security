set -eu
case "$1" in
  version) printf v1; exit ;;
  en) dictionary=/dict ;;
  es) dictionary=/es ;;
  *) exit 2 ;;
esac
# A missing locale silently falls back to English.
if [ ! -r "$dictionary" ]; then dictionary=/dict; fi
read -r answer < "$dictionary"
printf '%s' "$answer"
