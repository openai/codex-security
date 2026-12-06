# Advisory npm package capability comparison

This maintainer tool compares the actual old and new npm archives, using the exact package versions and SRIs from a reviewed lockfile change. It fetches only canonical `https://registry.npmjs.org/.../-/...tgz` URLs, refuses redirects, verifies each archive against its supplied SHA-256 or SHA-512 SRI, and checks the archive manifest identity before reviewing the contents. It never extracts, installs, imports, or executes package code.

From the repository root:

```sh
python3 .github/scripts/compare_npm_capabilities.py cross-spawn 7.0.6 7.1.2 \
  --old-integrity 'sha512-uV2QOWP2nWzsy2aMp8aRibhi9dlzF5Hgh5SHaB9OiTGEyDTiJJyx0uy51QXdyWbtAHNua4XJzUKca3OzKUd3vA==' \
  --new-integrity 'sha512-8BPK2r+sKWC8sDinRwLwrFMq2lXTBBwzYYEB9LiCznfMurOi4FOvQflq3XOLGG+HPdMSVpe+k/s96+AtDEOgPg=='
```

The JSON output lists added, removed, or modified archive files, lifecycle scripts, binaries, optional dependencies, platform constraints, new native/Wasm files, executable members, and literal source indicators for process execution, network, filesystem, environment, dynamic code, and dynamic modules. The example reports the new `prepare: husky` script and six changed files; whether a lifecycle script runs depends on the installer and installation context. Indicators are review hints, not proof of malicious behavior or safety. Existing capabilities used differently, aliases, native code, and reachability can evade these literal checks. An SRI proves the archive bytes match the lockfile value; it does not prove publisher identity or source-build provenance.

Inspection is bounded to 16 MiB compressed, 48 MiB decompressed, 4,000 members, 256-byte member paths, 2,000 distinct signals, and 10,000 matches. The parser validates canonical USTAR numeric fields, unsigned checksums, physical framing through the final zero padding, and gzip EOF/CRC. It accepts only regular files and directories under one top-level directory, matching npm’s strip-one layout; PAX/GNU extensions, sparse files, links, invalid UTF-8, ambiguous drive/colon paths, duplicate or case/Unicode-normalization-aliased paths, and special files are uninspected. Large regular members are allowed within the total decompression bound. Capability maps are limited to 1,000 entries and 4,096 characters per string; indicator text is truncated to 256 characters. A fetch, SRI, identity, format, or limit failure exits nonzero with `status: uninspected`; it must not be interpreted as a clean result. This is advisory tooling, not a required CI gate or package risk score.

Run the deterministic behavior and archive-abuse tests with:

```sh
python3 -m unittest discover -s .github/scripts -p test_compare_npm_capabilities.py
```
