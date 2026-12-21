#!/usr/bin/env bash
set -euo pipefail

registry=https://registry.npmjs.org/
package="@openai/$1@$RELEASE_VERSION"
case "$1" in
  codex-security) prefix='' ;;
  daybreak) prefix='daybreak-' ;;
  *) exit 1 ;;
esac
if [[ $# != 3 || ! -f "$3" ]]; then
  echo "Expected exactly one verified npm release tarball." >&2
  exit 1
fi
release=("$3" "$RELEASE_VERSION" "$GITHUB_SHA")
case "$2" in
  publish) signer=("${prefix}verify-provenance" "${release[@]}" "$GITHUB_REPOSITORY" "$GITHUB_RUN_ID") ;;
  recover) signer=("${prefix}verify-recovered-provenance" "${release[@]}" "$GITHUB_REPOSITORY") ;;
  *) exit 1 ;;
esac
automation=sdk/typescript/scripts/release-automation.mjs

# npm may temporarily hide a new version while scanning it. Retry only E404.
for attempt in {1..61}; do
  if metadata="$(npm view "$package" name version gitHead dist.integrity dist.attestations \
      --json --prefer-online --registry="$registry")"; then
    break
  fi
  if [[ "$2" != publish || "$attempt" == 61 ]] || ! jq -e '.error.code == "E404"' <<< "$metadata" >/dev/null; then
    echo "Unable to verify $package." >&2
    exit 1
  fi
  sleep 30
done

# Even on retry, Daybreak must match the candidate paired with the Codex Security build.
node "$automation" "${prefix}verify-publication" "${release[@]}" <<< "$metadata"
consumer="$(mktemp -d)"
trap 'rm -rf "$consumer"' EXIT
npm install --prefix "$consumer" --ignore-scripts --omit=optional --no-audit --no-fund \
  --registry="$registry" "$package"
npm audit signatures --prefix "$consumer" --registry="$registry" --json --include-attestations |
  node "$automation" "${signer[@]}"
