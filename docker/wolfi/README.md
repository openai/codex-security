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

If the public Wolfi index moves past a pinned version, refresh the affected
package pins and review the resulting apko locks and component inventory before
updating the lock digests. Review native source and notice pins when scanner
dependencies change. Coordinated builds take the scanner version, source commit,
and integrity from the verified release. Run the native smoke test after
changing either the scanner payload or OS packages.

### Automated updates

[Update Wolfi dependencies](../../.github/workflows/wolfi-update.yml) checks
protected `main` daily and on manual dispatch. It maintains two independent
pull requests when updates are available.

- **OS packages.** The updater checks the existing hashes, reads the signed
  x86_64 index from apko's cache and selects higher `-rN` revisions of the
  pinned upstream versions. Both the indexed build time and the APK's HTTP
  `Last-Modified` time must be at least seven days old. It resolves the
  proposed builder and runtime pins, updates their hashes and increments
  `image_revision` once. The run summary lists other upstream versions and
  revisions skipped because they introduce a new dependency.
  Missing pins, changed package identities and new transitive dependencies
  require manual review. Signing keys and the scanner fixture stay fixed.
- **Build tools.** The updater checks recent immutable apko and melange
  releases within the pinned major versions. The release and its assets must
  be at least seven days old. It compares the Linux amd64 archive checksum
  with GitHub's asset digest and updates [tools.json](tools.json).

The writer uses the [release PR credentials](../../RELEASING.md#rolling-release-prs).
With the default GitHub token, allow Actions to create PRs and approve CI when
prompted. Review the changes and complete the disclosure checklist. The
required `ci` check includes the [Wolfi build and smoke tests](../../.github/workflows/wolfi-build.yml)
on these PRs. Merging does not publish an image.

To reproduce an OS proposal on Linux amd64, run the following in a clean
checkout with Python, jq, curl and tar installed.

```sh
tools=$(mktemp -d)
bash docker/wolfi/install-tools.sh "$tools" apko
APKO="$tools/apko" python3 docker/wolfi/update-packages.py
git diff -- docker/wolfi
```

For a confirmed security fix, pass `--security-fix NAME=VERSION` to the
package updater once per affected APK. Only those exact revisions are proposed
and the cooldown is waived. Cite the public advisory in a separate PR.
The scheduled workflow never uses this exception.
