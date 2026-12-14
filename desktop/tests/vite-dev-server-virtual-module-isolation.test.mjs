import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { createServer } from "vite";

// desktop/vite.config.ts sets `server.host` from TAURI_DEV_HOST, or false.
// `vite` and `tauri dev` start this dev server. When that variable is a
// network address, the server listens there with no authentication.
// An unauthenticated client must not be able to read a file outside
// server.fs.allow by requesting the __vite-browser-external or
// __vite-optional-peer-dep virtual modules.

function networkHost() {
  if (process.env.TAURI_DEV_HOST) return process.env.TAURI_DEV_HOST;
  for (const addresses of Object.values(os.networkInterfaces())) {
    for (const address of addresses ?? []) {
      if (address.family === "IPv4" && !address.internal) return address.address;
    }
  }
  return "127.0.0.1";
}

function request(host, port, urlPath, { script = false } = {}) {
  return new Promise((resolve, reject) => {
    const headers = { Host: `${host}:${port}` };
    if (script) headers["sec-fetch-dest"] = "script";
    const req = http.get(
      { hostname: host, port, path: urlPath, headers },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
  });
}

async function withDevServer(run) {
  const host = networkHost();
  const devHost = host || false;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vite-root-"));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "vite-outside-"));
  const secretPath = path.join(outside, "secret.txt");
  const contents = `outside-file-${crypto.randomUUID()}`;
  fs.writeFileSync(path.join(root, "index.html"), "<!doctype html><h1>app</h1>");
  fs.writeFileSync(secretPath, contents);

  const server = await createServer({
    root,
    configFile: false,
    logLevel: "silent",
    optimizeDeps: { noDiscovery: true },
    server: { host: devHost },
  });
  await server.listen();
  try {
    const address = server.httpServer?.address();
    assert.ok(address && typeof address === "object");
    await run({ host, port: address.port, secretPath, contents });
  } finally {
    await server.close();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
}

function virtualModuleUrl(id) {
  return `/@id/${encodeURI(id)}`;
}

function outsideFileUrl(secretPath) {
  return `/@fs${secretPath}`;
}

// Suffix the dev server embeds into generated JavaScript for these modules.
function injectedImport(secretPath) {
  return `\${import("/@fs${secretPath}")}`;
}

async function assertCraftedModuleDoesNotDisclose(modulePrefix) {
  await withDevServer(async ({ host, port, secretPath, contents }) => {
    const fileUrl = outsideFileUrl(secretPath);
    const before = await request(host, port, fileUrl);
    assert.equal(
      before.body.includes(contents),
      false,
      "the outside file is served before any virtual-module request",
    );

    const moduleId = `${modulePrefix}:${injectedImport(secretPath)}`;
    const crafted = await request(host, port, virtualModuleUrl(moduleId), {
      script: true,
    });
    const after = await request(host, port, fileUrl);
    assert.equal(
      crafted.body.includes(contents) || after.body.includes(contents),
      false,
      `${modulePrefix} disclosed a file outside server.fs.allow to an unauthenticated client`,
    );
  });
}

test("__vite-browser-external request cannot read an outside file", async () => {
  await assertCraftedModuleDoesNotDisclose("__vite-browser-external");
});

test("__vite-optional-peer-dep request cannot read an outside file", async () => {
  // The dev server splits this id on ":" into the module name, the peer name,
  // and the rest. The injected suffix is the rest.
  await withDevServer(async ({ host, port, secretPath, contents }) => {
    const fileUrl = outsideFileUrl(secretPath);
    const before = await request(host, port, fileUrl);
    assert.equal(before.body.includes(contents), false);

    const moduleId = `__vite-optional-peer-dep:pkg:${injectedImport(secretPath)}`;
    const crafted = await request(host, port, virtualModuleUrl(moduleId), {
      script: true,
    });
    const after = await request(host, port, fileUrl);
    assert.equal(
      crafted.body.includes(contents) || after.body.includes(contents),
      false,
      "__vite-optional-peer-dep disclosed a file outside server.fs.allow to an unauthenticated client",
    );
  });
});
