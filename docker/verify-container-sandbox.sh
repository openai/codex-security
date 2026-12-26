#!/usr/bin/env bash

set -euo pipefail

image=${1:?Usage: verify-container-sandbox.sh IMAGE}
repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
apparmor_options=()

if security_options=$(docker info --format '{{json .SecurityOptions}}') && [[ $security_options == *'"name=apparmor"'* ]]; then
  sudo install -m 0644 "$repository_root/docker/codex-security.apparmor" \
    /etc/apparmor.d/codex-security-container
  sudo apparmor_parser -r -W /etc/apparmor.d/codex-security-container
  sudo grep -Fxq 'codex-security-container (enforce)' \
    /sys/kernel/security/apparmor/profiles
  apparmor_options=(--security-opt apparmor=codex-security-container)
  if [[ -n ${GITHUB_ENV:-} ]]; then
    printf '%s\n' 'COMPOSE_FILE=compose.yaml:compose.apparmor.yaml' >> "$GITHUB_ENV"
  fi
fi

# Compile on the native Linux runner. Keep the toolchain outside the image.
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
probe="$tmp/probe"
native="$tmp/native"
bundled="$repository_root/docker/codex-security-seccomp.json"
jq -f "$repository_root/docker/native-seccomp.jq" "$bundled" > "$native"
jq -e '(.archMap == null and .architectures == null) and
  all(.syscalls[]; (.names | index("socketcall")) == null)' "$native" > /dev/null
cc -static -Wall -Werror "$repository_root/docker/verify-container-sandbox.c" -o "$probe"
chmod 0555 "$probe"

for profile in "$bundled" "$native"; do
  docker run --rm -i \
    --mount "type=bind,src=$probe,dst=/tmp/verify-container-sandbox,readonly" \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --security-opt "seccomp=$profile" \
    "${apparmor_options[@]}" \
    --entrypoint /bin/sh "$image" -es -- "${profile##*/}" <<'SH'
ulimit -c 0
unshare --user --map-root-user --net /tmp/verify-container-sandbox "$1"
cd "$(dirname "$(readlink -f /usr/local/bin/codex-security)")"
codex=$(node -p "require.resolve(process.argv[1])" @openai/codex/bin/codex.js)
exec node "$codex" sandbox /usr/bin/true
SH
done
