#!/usr/bin/env node

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const pkgPath = require.resolve("@lore-hex/trusted-router/package.json");
const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
const cliEntry = typeof pkg.bin === "string" ? pkg.bin : pkg.bin?.trustedrouter;
if (typeof cliEntry !== "string" || cliEntry.length === 0) {
  throw new Error("@lore-hex/trusted-router package.json is missing the trustedrouter bin entry");
}
const cliPath = resolve(dirname(pkgPath), cliEntry);
await import(pathToFileURL(cliPath).href);
