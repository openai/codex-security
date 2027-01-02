#!/bin/sh
set -eu

command_directory=$(mktemp -d)
trap 'rm -rf "$command_directory"' EXIT
printf '%s\n' '#!/bin/sh' 'printf "%s\0" "$@"' > "$command_directory/codex-security"
chmod 755 "$command_directory/codex-security"

set -- bulk-scan '/input/my repositories.csv' --output-dir '/output/first run'
PATH="$command_directory:$PATH" /usr/local/bin/codex-security-entrypoint "$@" > "$command_directory/actual"
printf '%s\0' "$@" | cmp - "$command_directory/actual"

# Scans keep private launch files in the home directory of the image's user.
account=$(getent passwd 10001)
account_home=$(printf '%s\n' "$account" | cut -d: -f6)
test -w "$account_home"
