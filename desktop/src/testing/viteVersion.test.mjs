import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import test from "node:test";
import {
  loadConfigFromFile,
  normalizePath,
  resolveConfig,
  version as viteVersion,
} from "vite";
import { parse } from "yaml";

function assertSupportedVite(version) {
  assert.match(version, /^\d+\.\d+\.\d+$/);
  const [major, minor, patch] = version.split(".").map(Number);
  assert.ok(
    major > 8 || (major === 8 && (minor > 4 || (minor === 4 && patch >= 2))),
    `Vite ${version} is below 8.4.2`,
  );
}

test("desktop resolves strict filesystem access scoped to the workspace", async () => {
  assertSupportedVite(viteVersion);
  const root = resolve(import.meta.dirname, "../..");
  const workspace = resolve(root, "..");
  const loaded = await loadConfigFromFile(
    { command: "serve", mode: "development" },
    resolve(root, "vite.config.ts"),
  );
  assert.ok(loaded);
  // Resolve server defaults without running project plugins such as route generation.
  const { server } = await resolveConfig(
    { root, configFile: false, envDir: false, server: loaded.config.server },
    "serve",
  );
  assert.equal(server.fs.strict, true);
  assert.deepEqual(server.fs.allow, [normalizePath(workspace)]);
});

test("all frontend workspaces require, lock and install Vite 8.4.2 or later", () => {
  const root = new URL("../../../", import.meta.url);
  const { importers } = parse(
    readFileSync(new URL("pnpm-lock.yaml", root), "utf8"),
  );
  for (const app of ["desktop", "web", "admin-web"]) {
    const packageUrl = new URL(`${app}/package.json`, root);
    const manifest = JSON.parse(readFileSync(packageUrl, "utf8"));
    const installed = createRequire(packageUrl)("vite/package.json").version;
    const { dependencies, devDependencies } = importers[app];
    const vite = dependencies?.vite ?? devDependencies?.vite;
    assert.equal(
      vite.specifier,
      manifest.dependencies?.vite ?? manifest.devDependencies?.vite,
    );
    assert.equal(
      installed,
      vite.version.split("(")[0],
      `${app}: installed Vite differs from lockfile`,
    );
    assertSupportedVite(vite.specifier.replace(/^\^/, ""));
    assertSupportedVite(installed);
  }
});
