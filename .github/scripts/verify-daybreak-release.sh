#!/usr/bin/env bash
# Run in the protected npm job. Do not execute code from the installed package.
set -euo pipefail

registry=https://registry.npmjs.org/
package="@openai/daybreak@$RELEASE_VERSION"
archive="dist/daybreak/openai-daybreak-$RELEASE_VERSION.tgz"
automation=sdk/typescript/scripts/release-automation.mjs
consumer="$(mktemp -d)"
trap 'rm -rf "$consumer"' EXIT

# npm may temporarily hide a new version while scanning it. Retry only E404.
for attempt in {1..61}; do
  if metadata="$(npm view "$package" name version gitHead dist.integrity dist.attestations \
      --json --prefer-online --registry="$registry")"; then
    break
  fi
  if [[ "$attempt" == 61 ]] || ! jq -e '.error.code == "E404"' <<< "$metadata" >/dev/null; then
    echo "Unable to verify $package." >&2
    exit 1
  fi
  sleep 30
done

case "$RELEASE_MODE" in
  publish)
    verification=(daybreak-verify-provenance "$archive" "$RELEASE_VERSION" "$GITHUB_SHA" "$GITHUB_REPOSITORY" "$GITHUB_RUN_ID")
    ;;
  recover)
    # A rerun must verify the original signed bytes, even if repacking changed compression.
    npm pack "$package" --ignore-scripts --registry="$registry" --pack-destination "$consumer"
    archive="$consumer/openai-daybreak-$RELEASE_VERSION.tgz"
    verification=(daybreak-verify-recovered-provenance "$archive" "$RELEASE_VERSION" "$GITHUB_SHA" "$GITHUB_REPOSITORY")
    ;;
  *) exit 1 ;;
esac

node "$automation" daybreak-verify-publication "$archive" "$RELEASE_VERSION" "$GITHUB_SHA" <<< "$metadata"
npm install --prefix "$consumer" --ignore-scripts --omit=optional --no-audit --no-fund \
  --registry="$registry" "$package"
npm audit signatures --prefix "$consumer" --registry="$registry" --json --include-attestations |
  node "$automation" "${verification[@]}"
