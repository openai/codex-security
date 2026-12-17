# Reviewing an npm dependency update

From the repository root, supply the old and new versions and their integrity values from the lockfile diff. The tool fetches both tarballs from the npm registry, refuses redirects and verifies the SHA-256 or SHA-512 hashes and manifest identities. It reads the archive members in memory without running their code.

```sh
node --experimental-strip-types .github/scripts/compare_npm_capabilities.mts cross-spawn 7.0.6 7.1.2 \
  --old-integrity 'sha512-uV2QOWP2nWzsy2aMp8aRibhi9dlzF5Hgh5SHaB9OiTGEyDTiJJyx0uy51QXdyWbtAHNua4XJzUKca3OzKUd3vA==' \
  --new-integrity 'sha512-8BPK2r+sKWC8sDinRwLwrFMq2lXTBBwzYYEB9LiCznfMurOi4FOvQflq3XOLGG+HPdMSVpe+k/s96+AtDEOgPg=='
```

In this example, six files changed and the new version adds a `prepare` hook that invokes Husky. The JSON report also lists changes to install and publish hooks, binaries, optional dependencies and platform constraints. It identifies newly executable files, native libraries, Wasm and literal references to child processes, the network, files, environment variables, dynamic code and module loading.

The binary comparison normalizes npm’s string, array and object declarations to command names and targets. When the normalized map is empty, it expands `directories.bin` using visible archive paths. The `binDirectory` changes show whether expansion requires removing an empty declaration first. For an empty `bin` object or array, npm 11.4.2’s package preparation expands the directory and npm 11.12.1’s skips expansion. The installed links depend on the installer and its version. Ambiguous commands return `uninspected`.

`manifest_changes.declarations.bin` shows changes to the original `bin` field. For objects, `entries` lists each `[name, target]` pair in declaration order, which can determine the installed link when two names normalize to one command. npm 11.4.2 and 11.12.1 resolve both `bin:tool` and `bin/tool` to `bin/tool` during installation. npm 8.19.4, npm 9.9.4 and pnpm 11.25.0 use the literal target, so changing the colon to a slash can enable a command when the archive contains `bin/tool`.

The executable member list tracks archive mode bits. Native and Wasm detection considers suffixes and the ELF, thin and universal Mach-O, PE and Wasm headers. Source inspection includes Node shebangs on extensionless commands.

The lifecycle comparison includes npm’s implicit `node-gyp rebuild` install hook when the archive contains `binding.gyp` at the package root. A package can override this default with a `preinstall` or `install` script or disable it by setting `gypfile` to `false`.

Use the file names and line numbers to focus your review. A literal match may come from a comment, and a call through an alias may escape detection. Check the installer context to determine which hooks run. Verify publisher identity and build provenance separately from the archive hash.

A failed download, hash mismatch, unsupported layout or exceeded limit returns `uninspected` and exits nonzero. Review those archives manually. The parser accepts adjacent gzip members and regular USTAR files and directories under one top-level directory. It checks header encodings, checksums, member padding, the tar terminator and the gzip trailer. It rejects PAX and GNU extensions, sparse files, links, conflicting file and directory paths and ambiguous names across platforms.

Each archive can contain up to 4,000 members with 256-byte paths, 16 MiB compressed and 48 MiB expanded. Its UTF-8 JSON manifest can occupy up to 4 MiB, with 1,000 entries per capability map and 4,096 characters per string. Source inspection allows 10,000 matches and 2,000 distinct indicators, with 256 characters of text per indicator.

Run the local archive fixtures with the following command.

```sh
node --experimental-strip-types --test .github/scripts/test_compare_npm_capabilities.mts
```
