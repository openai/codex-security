# Wolfi scanner image

Each new scanner release includes a Linux amd64 Wolfi image.
[melange](https://github.com/chainguard-dev/melange) creates the scanner APK.
[apko](https://github.com/chainguard-dev/apko) assembles it
with packages from the [public Wolfi repository](https://github.com/wolfi-dev/os).
The image uses the same entrypoint, UID/GID 10001, and `/input`, `/output`, and
`/state` directories as the Debian image.

To run a published version on amd64, select the Wolfi digest for your scanner
version in the container release summary. Use
`ghcr.io/openai/codex-security@sha256:…` with that digest as the image
`reference` in the [Compose runner](../README.md#workflow-runner).
To test a local change, [build the image](#build-and-inspect), then
[run the offline smoke test](#run-the-offline-smoke-test).

## Build and inspect

The local build uses the scanner version in [payload/package.json](payload/package.json).
Use a Linux amd64 builder with user namespaces, Bubblewrap, OpenSSL, and the
tool versions listed by [`build.sh --help`](build.sh). Runtime tests also
require Docker. Run these commands from the repository root:

```sh
docker/wolfi/build.sh /tmp/codex-security-wolfi
docker load --input /tmp/codex-security-wolfi/image.tar
docker run --rm --pull=never --network=none codex-security:wolfi-amd64 --version
```

Use a new output directory for each build. Alongside the Docker archive,
the builder writes the signed scanner APK and index, apko locks, SPDX SBOMs,
a [component inventory](verify-public.py), and a signed `SHA256SUMS`. To verify
the saved files later, use the public key retained from that build:

```sh
cd /tmp/codex-security-wolfi
openssl dgst -sha256 -verify melange.rsa.pub -signature SHA256SUMS.sig SHA256SUMS
sha256sum --check SHA256SUMS
```

Each run generates a local signing key, adds its public half to the APK keyring,
and removes the private key at exit. The key identifies that build; it is not
an upstream release signature. A new key changes the APK and image digests.

## Run the offline smoke test

On a native Linux amd64 Docker host with AppArmor and user namespaces, load
the built image and run the following from the repository root. If the
`codex-security-container` AppArmor profile is already loaded, omit the setup
and cleanup commands. Otherwise use a disposable test host:

```sh
sudo apparmor_parser --skip-cache --add docker/codex-security.apparmor
docker/wolfi/tests/smoke.sh codex-security:wolfi-amd64
sudo apparmor_parser --skip-cache --remove docker/codex-security.apparmor
```

A successful smoke test exits with status 0. It uses the repository's seccomp
profile with a read-only root filesystem, no capabilities, and no external
network. It exercises the CLI, the bundled plugin,
artifact and SARIF output, saved history, and a model turn against a loopback
fixture. It also checks that a sandboxed child can read the test repository but
cannot modify it. A real scan needs a compatible model endpoint; the image
does not include a model.

### Test an offline melange build

To test that the melange guest can be built without access to Wolfi, run a
build with the [offline melange wrapper](tests/offline-melange.sh) on a Linux
builder that permits `unshare --net`:

```sh
MELANGE="$PWD/docker/wolfi/tests/offline-melange.sh" docker/wolfi/build.sh /tmp/codex-security-offline-guest
```

The wrapper disconnects melange before it installs the guest packages. Staging
the inputs and resolving the runtime lock still need the network.

## Publish the amd64 variant

For a scanner release, `container-publish` supplies the same verified npm tarball
and runtime lock used for Debian. The scanner and Wolfi recipe both come from
`npm-vX.Y.Z`. One `npm` deployment approval authorizes the package and both
container images. The Wolfi publisher verifies an anonymous pull and attests
build provenance and the SPDX inventory before promoting
`ghcr.io/openai/codex-security:X.Y.Z-wolfi-amd64`. To recover a missing image
using refreshed OS pins, follow the [container backfill instructions](../README.md#publishing).

### Wolfi-only OS updates

Choose an existing `X.Y.Z-wolfi-amd64` release. The [OS update PR](#automated-updates)
increments `image_revision` in [build-inputs.json](build-inputs.json). For a manual
update, increment it in the same PR as the pins. After merge, run the following
on protected `main`, substituting the scanner version for `X.Y.Z`.

```sh
gh workflow run publish-wolfi.yml --repo openai/codex-security --ref main -f release-version=X.Y.Z
```

The build verifies the original scanner tarball against its signed npm provenance.
It uses the base image's lock and staging recipe to reproduce the scanner payload
and verifies its digest before packaging it with the updated OS pins. Approve the
pending `container` deployment to publish `X.Y.Z-wolfi-amd64-rN` for the reviewed
revision `N`. New scanner versions begin with the unsuffixed tag.

To retry publication, rerun the failed jobs within the seven-day artifact
retention period. A fresh build generates a new APK signing key and a different
image digest.

## Inputs and updates

[builder.yaml](builder.yaml) and [apko.yaml](apko.yaml) list the exact builder
and runtime packages. [build-inputs.json](build-inputs.json) pins their resolved
lock identities and Wolfi's signing key. The build downloads the locked builder
APKs, verifies their bytes, and gives melange only a local, signed index of those
files. For a local build, [the recipe's npm lock](payload/package-lock.json) pins
the scanner and dependencies. Coordinated builds use the release runtime lock.
[stage.py](payload/stage.py) checks the target dependency graph, skips npm
lifecycle scripts, and stages the Linux scanner. [melange.yaml](melange.yaml)
checks the normalized tar hash before installing it. The APK includes the plugin,
Codex, code-mode host, Bubblewrap, ripgrep, and license notices. It omits
the optional voice runtime.
In the image, `/usr/share/licenses/codex-security/SOURCES.json` records the
sources and hashes of the native files along with the npm dependency inventory.
The original npm lock is retained, including optional packages for other
platforms; the inventory lists only packages installed in the image.
Components keep their upstream licenses.

### Automated updates

[Update Wolfi dependencies](../../.github/workflows/wolfi-update.yml) runs daily
or on demand on protected `main`. It keeps two separate PRs up to date.
When Wolfi inputs change on `main`, the next update refreshes pending proposals.
Retargeting a PR or closing it while keeping its branch pauses updates. Reopen
the PR against `main` to resume.

- **OS packages.** Verify both lock hashes against the signed x86_64 index.
  Select higher `-rN` revisions built and uploaded at least seven days ago.
  Resolve the changed recipes, refresh their hashes and increment `image_revision`.
  Review other upstream versions and new dependencies in the run summary.
  Missing pins or changed package identities require manual review.
- **Build tools.** Update [tools.json](tools.json) from immutable, same-major
  apko and melange releases. The release and assets must be seven days old.
  Archive checksums must match GitHub's asset digests.

The [release PR token settings](../../RELEASING.md#rolling-release-prs) apply.
Approve CI if prompted and complete the disclosure review. The required `ci`
check runs the [image smoke tests](../../.github/workflows/wolfi-build.yml).
[Publication](#wolfi-only-os-updates) needs separate approval. Review scanner
sources, notices and signing keys independently of OS updates.

Run `python3 docker/wolfi/update.py tools` for a local tool proposal.
For an OS proposal on Linux amd64 with Python, jq, curl and tar, run

```sh
tools=$(mktemp -d)
bash docker/wolfi/install-tools.sh "$tools" apko
APKO="$tools/apko" python3 docker/wolfi/update.py packages
git diff -- docker/wolfi
```

For a confirmed security fix, pass `--security-fix NAME=VERSION` once per APK.
This local exception selects only those revisions and waives the cooldown.
Cite the public advisory in a separate PR.
