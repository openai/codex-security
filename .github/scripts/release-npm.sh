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
  local archive="$release_npm_prefix/npm.tgz"
  local digest
  mkdir "$release_npm_prefix" || return 1
  curl -fsS "https://openai.firewall.socket.dev/npm/npm/-/npm-$release_npm_version.tgz" > "$archive" || return 1
  digest="$(openssl dgst -sha512 -binary "$archive" | openssl base64 -A)" || return 1
  if [[ "$digest" != "$release_npm_sha512" ]]; then
    echo "Unexpected release npm archive digest" >&2
    return 1
  fi
  # npm bundles its dependencies. Install from the verified archive and an empty cache.
  npm install --prefix "$release_npm_prefix" --ignore-scripts --no-audit --no-fund \
    --offline --no-update-notifier --cache "$release_npm_prefix/cache" "$archive" || return 1
  verify_release_npm "$release_npm_bin/npm"
}
