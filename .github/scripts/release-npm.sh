#!/usr/bin/env bash
release_npm_version=11.12.1
release_npm_sha512='zcoUuF1kezGSAo0CqtvoLXX3mkRqzuqYdL6Y5tdo8g69NVV3CkjQ6ZBhBgB4d7vGkPcV6TcvLi3GRKPDFX+xTA=='
release_npm_prefix="$RUNNER_TEMP/codex-security-provenance-npm"
release_npm_bin="$release_npm_prefix/node_modules/.bin"

verify_release_npm() {
  if [[ "$1" != "$release_npm_bin/npm" || "$("$1" --version)" != "$release_npm_version" ]]; then
    echo "Expected npm $release_npm_version at $release_npm_bin/npm for provenance verification." >&2
    return 1
  fi
}

install_release_npm() {
  local archive="$release_npm_prefix/npm-$release_npm_version.tgz"
  mkdir "$release_npm_prefix" || return 1
  npm pack "npm@$release_npm_version" --pack-destination "$release_npm_prefix" \
    --ignore-scripts --silent --registry=https://openai.firewall.socket.dev/npm/ || return 1
  node --input-type=commonjs - "$archive" "$release_npm_sha512" <<'NODE' || return 1
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const [archive, expected] = process.argv.slice(2);
if (createHash('sha512').update(readFileSync(archive)).digest('base64') !== expected) {
  throw new Error('Unexpected release npm archive digest');
}
NODE
  # npm bundles its dependencies. Install from the verified archive and an empty cache.
  npm install --prefix "$release_npm_prefix" --ignore-scripts --no-audit --no-fund \
    --offline --cache "$release_npm_prefix/cache" "$archive" || return 1
  verify_release_npm "$release_npm_bin/npm"
}
