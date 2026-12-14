import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { parse } from "yaml";

test("all frontend workspaces require and lock Vite 8.4.2 or later", () => {
  const root = new URL("../../../", import.meta.url);
  const { importers } = parse(
    readFileSync(new URL("pnpm-lock.yaml", root), "utf8"),
  );
  for (const app of ["desktop", "web", "admin-web"]) {
    const manifest = JSON.parse(
      readFileSync(new URL(`${app}/package.json`, root), "utf8"),
    );
    const { dependencies, devDependencies } = importers[app];
    const vite = dependencies?.vite ?? devDependencies?.vite;
    assert.equal(
      vite.specifier,
      manifest.dependencies?.vite ?? manifest.devDependencies?.vite,
    );
    for (const version of [
      vite.specifier.replace(/^\^/, ""),
      vite.version.split("(")[0],
    ]) {
      assert.match(version, /^\d+\.\d+\.\d+$/);
      const [major, minor, patch] = version.split(".").map(Number);
      assert.ok(
        major > 8 ||
          (major === 8 && (minor > 4 || (minor === 4 && patch >= 2))),
        `${app}: Vite ${version} is below 8.4.2`,
      );
    }
  }
});
