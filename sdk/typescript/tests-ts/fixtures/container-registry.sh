#!/bin/sh
# The registry contains one candidate by digest. Writes assign aliases to its bytes.
set -eu
ref="$PACKAGE@$SUBJECT"
echo "$*" >> "$RUNNER_TEMP/events"
case "${0##*/} $1" in
  "gh api")
    test "$GH_TOKEN" = fixture-token
    case "$*" in *"orgs/openai/packages/container/codex-security/versions"*) ;; *) exit 92 ;; esac
    case "$*" in
      *--paginate*) printf '%s\n' "$PAGES" ;;
      *) printf '%s\n' "$PAGES" | head -1 ;;
    esac
    exit "${API_EXIT:-0}" ;;
  "gh attestation")
    test "$GH_TOKEN" = fixture-token
    test "$2 $3" = "verify oci://$ref"
    shift 3
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --repo) test "$2" = openai/codex-security ;;
        --cert-identity) test "$2" = "https://github.com/openai/codex-security/.github/workflows/$SIGNER.yml@$SIGNER_REF" ;;
        --source-ref) test "$2" = "$SOURCE_REF" ;;
        --source-digest) test "$2" = "$SIGNED_SHA" ;;
        --signer-workflow) test "$2" = "openai/codex-security/.github/workflows/$SIGNER.yml" ;;
        --predicate-type) test "$2" != "${MISSING_PREDICATE:-}" ;;
        *) exit 92 ;;
      esac
      shift 2
    done
    exit "${SIGNATURE_EXIT:-0}" ;;
  "docker buildx")
    case "$3" in
      inspect)
        test "$4" = "$ref"
        test -n "$INDEX"
        printf '%s' "$INDEX" ;;
      create)
        test "$6" = "$ref"
        tag=${5#"$PACKAGE:"}
        printf '%s' "$INDEX" > "$RUNNER_TEMP/tags/$tag"
        test "$tag" != "${LOST_RESPONSE:-}" ;;
      *) exit 92 ;;
    esac ;;
  "docker logout") test "$2" = ghcr.io ;;
  "docker pull") if [ "${3:-}" = linux/arm64 ]; then exit "${ARM_EXIT:-0}"; fi ;;
  "docker run") echo "$CLI_VERSION" ;;
  "skopeo list-tags") echo '{"Tags":[]}' ;;
  "skopeo copy")
    test "$2 $3 $4" = "--preserve-digests --src-no-creds docker://$ref"
    printf '%s' "$INDEX" > "$RUNNER_TEMP/tags/${5#"docker://$PACKAGE:"}" ;;
  "skopeo inspect")
    test "$2 $3" = "--no-creds --raw"
    cat "$RUNNER_TEMP/tags/${4#"docker://$PACKAGE:"}" ;;
  *) exit 92 ;;
esac
