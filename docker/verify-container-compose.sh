#!/usr/bin/env bash

set -euo pipefail

# Keep the legacy i386 socket interface available on amd64.
jq -e '
  any(.archMap[]; .architecture == "SCMP_ARCH_X86_64" and (.subArchitectures | index("SCMP_ARCH_X86"))) and
  any(.syscalls[]; (.names | index("socketcall")) and .action == "SCMP_ACT_ALLOW" and
    all(.args, .includes, .excludes; length == 0))
' docker/codex-security-seccomp.json > /dev/null

# The container needs to distinguish an unset endpoint from an explicitly empty one.
check_endpoint() {
  for compose_file in compose.yaml compose.runner.yaml; do
    docker compose --env-file /dev/null -f "$compose_file" config --format json |
      jq -e '.services["codex-security"].environment.CODEX_SECURITY_EMBEDDINGS_URL == env.CODEX_SECURITY_EMBEDDINGS_URL' > /dev/null
  done
}
(unset CODEX_SECURITY_EMBEDDINGS_URL; check_endpoint)
CODEX_SECURITY_EMBEDDINGS_URL='' check_endpoint
CODEX_SECURITY_EMBEDDINGS_URL='https://embeddings.example.com/custom/v1/embeddings?api-version=synthetic' check_endpoint

mkdir -p results state
chmod 700 results state
printf 'id,repository,revision\n' > repositories.csv
CODEX_SECURITY_USER="$(id -u):$(id -g)"
export CODEX_SECURITY_USER
docker compose config --quiet
docker compose run --rm codex-security --version
if output="$(docker compose run --rm codex-security 2>&1)"; then
  echo 'An empty repository CSV must not start a security scan.' >&2
  exit 1
else
  status=$?
fi
if [[ "$status" -ne 2 ]] || ! grep -Fq 'Multiscan CSV must contain at least one repository.' <<< "$output"; then
  printf 'Unexpected empty-repository scan behavior:\n%s\n' "$output" >&2
  exit 1
fi
