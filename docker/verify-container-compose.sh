#!/usr/bin/env bash

set -euo pipefail

# Keep the legacy i386 socket interface available on amd64.
jq -e '
  any(.archMap[]; .architecture == "SCMP_ARCH_X86_64" and (.subArchitectures | index("SCMP_ARCH_X86"))) and
  any(.syscalls[]; (.names | index("socketcall")) and .action == "SCMP_ACT_ALLOW" and
    all(.args, .includes, .excludes; length == 0))
' docker/codex-security-seccomp.json > /dev/null

# Preserve unset and explicitly empty settings, especially for credential fallback.
check_embeddings() {
  local compose_file
  for compose_file in compose.yaml compose.runner.yaml; do
    docker compose --env-file /dev/null -f "$compose_file" config --format json |
      jq -e '
        .services["codex-security"].environment as $settings |
        all($ARGS.positional[]; $settings[.] == env[.])
      ' --args CODEX_SECURITY_EMBEDDINGS_{API_KEY,DIMENSIONS,MODEL,URL} > /dev/null
  done
}
(unset CODEX_SECURITY_EMBEDDINGS_{API_KEY,DIMENSIONS,MODEL,URL}; check_embeddings)
CODEX_SECURITY_EMBEDDINGS_API_KEY='' \
  CODEX_SECURITY_EMBEDDINGS_DIMENSIONS='' \
  CODEX_SECURITY_EMBEDDINGS_MODEL='' \
  CODEX_SECURITY_EMBEDDINGS_URL='' check_embeddings
CODEX_SECURITY_EMBEDDINGS_API_KEY='synthetic-embedding-key' \
  CODEX_SECURITY_EMBEDDINGS_DIMENSIONS='768' \
  CODEX_SECURITY_EMBEDDINGS_MODEL='synthetic-model:latest' \
  CODEX_SECURITY_EMBEDDINGS_URL='https://embeddings.example.com/custom/v1/embeddings?api-version=synthetic' check_embeddings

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
