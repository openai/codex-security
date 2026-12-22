#!/usr/bin/env node
import helpers from "../mcp/helpers.mjs";

await helpers.runWorkbenchCli(process.argv.slice(2));
