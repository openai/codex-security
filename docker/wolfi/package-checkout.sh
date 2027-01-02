#!/usr/bin/env bash
# Produce the same scanner archive and runtime lock for local builds and both
# PR images. Release jobs supply their own provenance-verified registry lock.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
mkdir "${1:?Usage: package-checkout.sh NEW_DIRECTORY}"
out=$(cd "$1" && pwd -P)
pnpm --dir "$repo/sdk/typescript" pack --pack-destination "$out"
mv "$out"/*.tgz "$out/scanner.tgz"
cd "$out"
printf '%s\n' '{"name":"codex-security-image-payload","private":true,"dependencies":{"@openai/codex-security":"file:scanner.tgz"}}' > package.json
npm install --omit=dev --include=optional --ignore-scripts --package-lock-only \
  --no-audit --no-fund --registry=https://registry.npmjs.org
rm package.json
