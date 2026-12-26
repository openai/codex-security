#!/usr/bin/env bash
set -euo pipefail

# Each caller pins a Linux x86-64 release archive, its SHA-256 and one binary.
dir=$(mktemp -d "$RUNNER_TEMP/ci-tool.XXXXXX")
curl --fail --silent --show-error --location --retry 3 "$1" --output "$dir/archive"
printf '%s  %s\n' "$2" "$dir/archive" | sha256sum --check
tar -xOf "$dir/archive" "$3" > "$dir/${3##*/}"
chmod +x "$dir/${3##*/}"
printf '%s\n' "$dir" >> "$GITHUB_PATH"
