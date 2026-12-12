#!/usr/bin/env bash
# Build and verify a local linux/amd64 image from the public Wolfi repository.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./build.sh [NEW_OUTPUT_DIR]   (default: ./build next to this script)
Requires Linux with an x86_64-capable melange/bubblewrap runner, melange 0.61.1,
apko 1.4.13, Node 24.15+, npm 11, and OpenSSL.
APKO and MELANGE optionally name the installed tool executables.
Local builds use pnpm pack with the SDK and plugin dependencies installed.
STAGED_PAYLOAD optionally names a verified payload for a scanner OS update.
All OS packages come from packages.wolfi.dev.
Each run generates a new local signing key and removes the private key at exit.
EOF
}
die() { printf '%s\n' "$*" >&2; exit 1; }
[[ ${1:-} != -h && ${1:-} != --help ]] || { usage; exit 0; }
[[ $# -le 1 && ${1:-} != -* ]] || { usage >&2; exit 2; }
root=$(cd "$(dirname "$0")" && pwd -P)
out=${1:-"$root/build"}
apko=${APKO:-apko}; melange=${MELANGE:-melange}
"$apko" version | grep -Eq '^GitVersion:[[:space:]]+v1\.4\.13$' || die 'Expected apko 1.4.13'
"$melange" version | grep -Eq '^GitVersion:[[:space:]]+v0\.61\.1$' || die 'Expected melange 0.61.1'
node -e 'const [major, minor] = process.versions.node.split(".").map(Number); if (major < 24 || (major === 24 && minor < 15)) throw Error("Node 24.15+ required")'
if [[ -n ${STAGED_PAYLOAD:-} ]]; then
  : "${SCANNER_TARBALL:?Missing scanner release for OS update}"
  [[ $STAGED_PAYLOAD == /* && -f $STAGED_PAYLOAD ]] || die 'STAGED_PAYLOAD must be an existing absolute file path'
else
  [[ $(npm --version) == 11.* ]] || die 'Expected npm 11'
fi
mkdir -p "$(dirname "$out")"
(umask go-w; mkdir "$out") || die 'Use a new output directory for each build'
cd "$out"; out=$(pwd -P)
scratch=$(mktemp -d /tmp/codex-security-build.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 130' INT; trap 'exit 143' TERM
unset HTTP_AUTH SOURCE_DATE_EPOCH
mkdir -p src packages sbom
cp "$root"/{wolfi-signing.rsa.pub,builder.yaml,apko.yaml,melange.yaml,build-inputs.json} .
(cd "$scratch"; "$melange" keygen melange.rsa)
cp "$scratch/melange.rsa.pub" .
if [[ -z ${SCANNER_TARBALL:-} ]]; then
  bash "$root/package-checkout.sh" "$scratch/checkout"
  export SCANNER_LOCAL=1 SCANNER_TARBALL="$scratch/checkout/scanner.tgz"
  export SCANNER_RUNTIME_LOCK="$scratch/checkout/package-lock.json"
  SCANNER_SHA=$(git -C "$root" rev-parse HEAD)
  SCANNER_VERSION=$(node -p 'require(process.env.SCANNER_RUNTIME_LOCK).packages["node_modules/@openai/codex-security"].version')
  SCANNER_INTEGRITY=$(node -p 'require(process.env.SCANNER_RUNTIME_LOCK).packages["node_modules/@openai/codex-security"].integrity')
  export SCANNER_SHA SCANNER_VERSION SCANNER_INTEGRITY
fi
: "${SCANNER_SHA:?}" "${SCANNER_VERSION:?}" "${SCANNER_RUNTIME_LOCK:?}"
if [[ -n ${STAGED_PAYLOAD:-} ]]; then
  [[ ${BASE_PAYLOAD_SHA:-} =~ ^[0-9a-f]{64}$ ]] || die 'OS updates require the original scanner payload hash'
fi
[[ $SCANNER_SHA =~ ^[0-9a-f]{40}$ && $SCANNER_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'Invalid scanner release'
stamp=$(git -C "$root" show -s --format=%cI "$SCANNER_SHA")
# Authenticate the upstream indexes with the reviewed Wolfi key.
node "$root/build-inputs.mts" key
"$apko" lock builder.yaml --arch x86_64 --output builder.lock.json --cache-dir "$scratch/cache"
node "$root/build-inputs.mts" builder builder.lock.json
# Sign an index over exactly the APK bytes authenticated by the builder lock.
snapshot=$scratch/builder-repo
node "$root/snapshot-builder.mts" builder.lock.json "$snapshot"
"$melange" index --arch x86_64 --signing-key "$scratch/melange.rsa" \
  --output "$snapshot/x86_64/APKINDEX.tar.gz" "$snapshot"/x86_64/*.apk
if [[ -n ${STAGED_PAYLOAD:-} ]]; then
  cp "$STAGED_PAYLOAD" src/payload.tar.gz
else
  node "$root/payload/stage.mts" "$out/src"
fi
# Render only the scanner-specific fields. The reviewed OS locks stay fixed.
node "$root/build-inputs.mts" render
pins=$(node -p 'require("./builder.lock.json").contents.packages.map(p => p.name+"="+p.version).join(",")')
"$melange" build melange.yaml --source-dir "$out/src" --arch x86_64 --runner bubblewrap \
  --signing-key "$scratch/melange.rsa" --generate-index --out-dir "$out/packages" \
  --repository-append "$snapshot" --keyring-append "$out/melange.rsa.pub" --package-append "$pins" \
  --build-date "$stamp" --apk-cache-dir "$scratch/guest-apk-cache" --cache-dir "$scratch/melange-cache"
"$apko" lock apko.yaml --arch x86_64 --output image.lock.json --cache-dir "$scratch/cache"
node "$root/build-inputs.mts" runtime image.lock.json
tag=codex-security:wolfi
"$apko" build apko.yaml "$tag" .image.unverified.tar --arch x86_64 --lockfile image.lock.json \
  --cache-dir "$scratch/cache" --vcs=false --sbom-path ./sbom --build-date "$stamp"

node "$root/verify-public.mts" .image.unverified.tar image.lock.json
mv .image.unverified.tar image.tar
# This single detached signature covers the image, locks, SBOMs and signed local APK evidence.
sha256sum build-inputs.json builder.yaml builder.lock.json apko.yaml image.lock.json melange.yaml \
  melange.rsa.pub wolfi-signing.rsa.pub verification.json public-components.json image.tar sbom/*.spdx.json \
  packages/x86_64/APKINDEX.tar.gz packages/x86_64/*.apk > SHA256SUMS
openssl dgst -sha256 -sign "$scratch/melange.rsa" -out SHA256SUMS.sig SHA256SUMS
openssl dgst -sha256 -verify melange.rsa.pub -signature SHA256SUMS.sig SHA256SUMS
sha256sum -c SHA256SUMS
loaded_tag=$(node -p 'require("./verification.json").tag')
printf 'Built %s: %s/image.tar\n' "$loaded_tag" "$out"
