# Action dependency patches

- [`@actions/artifact`](@actions+artifact+6.3.1.patch) propagates archive and input-stream errors to the upload promise, cancels streams on upload failure, and hashes the bytes forwarded to storage.
- [`is-unsafe`](is-unsafe+2.0.3.patch) recognizes both `-->` and the HTML terminator `--!>` in the combined HTML and XML checks that `fast-xml-parser` applies to document-defined entities.
- [`readable-stream`](readable-stream+4.7.0.patch) preserves missing-argument names and initializes the diagnostic before concatenating it.

The build applies these patches with `git apply` because CI installs dependencies with `npm ci --ignore-scripts`. The test pre-hook applies them before running dependency tests. The release build-input hashes include the patch contents.

When updating a patched dependency, review whether upstream has fixed the behavior, refresh or remove its patch, regenerate the distribution, and run `npm --prefix github-action run validate` from the repository root. The regression tests cover the affected runtime behavior.
