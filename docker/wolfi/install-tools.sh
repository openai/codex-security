#!/usr/bin/env bash
# Extract only the requested Linux amd64 binaries after verifying the pinned archives.
set -euo pipefail
pins=$(cd "$(dirname "$0")" && pwd -P)/tools.json
mkdir -p "${1:?Expected a tool directory}"
cd "$1"
shift
for name in "$@"; do
  [[ $name == apko || $name == melange ]] || exit 1
  version=$(jq -er --arg name "$name" '.[$name].version' "$pins")
  sha=$(jq -er --arg name "$name" '.[$name].sha256' "$pins")
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $sha =~ ^[0-9a-f]{64}$ ]] || exit 1
  base="${name}_${version}_linux_amd64"
  curl --proto '=https' --proto-redir '=https' --fail --location --silent --show-error --retry 3 \
    "https://github.com/chainguard-dev/$name/releases/download/v$version/$base.tar.gz" \
    --output "$base.tar.gz"
  printf '%s  %s\n' "$sha" "$base.tar.gz" | sha256sum --check --strict
  tar -xOzf "$base.tar.gz" "$base/$name" > "$name"
  chmod 0755 "$name"
done
