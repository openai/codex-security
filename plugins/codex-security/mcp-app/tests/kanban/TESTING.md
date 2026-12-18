# Testing the board interface

Run the HTTP and CLI tests from the `mcp-app` directory.

```sh
pnpm run test:kanban
```

These tests use temporary stores and loopback listeners. The suite builds the release bundle once. The CLI test copies it to a temporary directory, starts it there, and checks every browser asset and license against its source file or pinned npm package, byte for byte.

For an interactive regression, run the optional Chromium test. Point `NODE_PATH` at an installation of `@playwright/test` with its matching Chromium browser. Version 1.64.1 was used to verify this flow.

```sh
NODE_PATH=/path/to/node_modules node --experimental-strip-types --test tests/kanban/browser.mjs
```

The test opens the same board in two browser sessions. It drops the response after the server saves a new ticket with an attachment, then verifies that retrying creates only one ticket. A reader opens the attachment on a 390-pixel viewport. When the operator moves the ticket into a confidential stage, both the saved attachment URL and the historical revision must return 404 to that reader. The test also fails if the page requests an external asset.

No Codex login, model calls, or employee service is required.

## Replay a reference export

With the package dependencies installed, you can check compatibility without a Go compiler or a running server.

```sh
node --experimental-strip-types --test tests/kanban/reference.test.ts
```

The Go reference coordinator produced both [fixtures](fixtures/) using a fixed clock and sequential test IDs. We started with an empty store, attached a one-line bounds check, and exported the board just after a planner delegated the check to a private ticket. Two independent captures produced identical bytes. The gzip file contains the original version 1 board archive, including the SQLite record of the planner's finish.

We imported that archive into a fresh reference store and recorded the next eight calls in `bounds-rpc.json`. Each `raw` string preserves the UTF-8 request body. A `now_us` value sets the clock in Unix microseconds until the next such value. The test compares every reply and error field, including which fields are absent.

The first two calls show why the stored record matters. Replaying the planner's finish returns the original private ticket ID. Adding a single newline to the same request returns 409. Later calls check what the planner can see of the private report, what a viewer can see of the parent’s history, and whether a lease can be renewed at its exact deadline.
