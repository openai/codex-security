#!/usr/bin/env bash
release_npm_version=11.12.1
release_npm_sha512='zcoUuF1kezGSAo0CqtvoLXX3mkRqzuqYdL6Y5tdo8g69NVV3CkjQ6ZBhBgB4d7vGkPcV6TcvLi3GRKPDFX+xTA=='
release_npm_bin="$RUNNER_TEMP/codex-security-provenance-npm"

verify_release_npm() {
  local version
  if [[ "$1" != "$release_npm_bin/npm" ]] ||
     ! version="$("$1" --version)" ||
     [[ "$version" != "$release_npm_version" ]]; then
    echo "Expected npm $release_npm_version at $release_npm_bin/npm for provenance verification." >&2
    return 1
  fi
}

install_release_npm() {
  local archive="$release_npm_bin/npm.tgz"
  local digest
  mkdir "$release_npm_bin" || return 1
  curl -fsS "https://openai.firewall.socket.dev/npm/npm/-/npm-$release_npm_version.tgz" > "$archive" || return 1
  digest="$(openssl dgst -sha512 -binary "$archive" | openssl base64 -A)" || return 1
  if [[ "$digest" != "$release_npm_sha512" ]]; then
    echo "Unexpected release npm archive digest" >&2
    return 1
  fi
  # The pinned npm distribution contains its CLI and all runtime dependencies.
  tar -xzf "$archive" -C "$release_npm_bin" || return 1
  ln -s package/bin/npm-cli.js "$release_npm_bin/npm" || return 1
  verify_release_npm "$release_npm_bin/npm"
}
