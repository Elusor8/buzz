import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";

import {
  acceptJoinPolicy,
  claimInvite,
  getJoinPolicy,
  mintInvite,
} from "./invites.ts";

function withNativeJoinPolicy(result, run) {
  const previousWindow = globalThis.window;
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke(command, args) {
        assert.equal(command, "fetch_join_policy");
        assert.deepEqual(args, { relayUrl: "wss://relay.example" });
        return result instanceof Error
          ? Promise.reject(result)
          : Promise.resolve(result);
      },
    },
  };
  return Promise.resolve(run()).finally(() => {
    globalThis.window = previousWindow;
  });
}

test("getJoinPolicy maps relay-hosted Markdown and age requirements", async () => {
  await withNativeJoinPolicy(
    {
      terms_markdown: "# Terms",
      privacy_markdown: "# Privacy",
      age_attestation_required: true,
      version: "policy-v1",
    },
    async () => {
      assert.deepEqual(await getJoinPolicy("wss://relay.example"), {
        termsMarkdown: "# Terms",
        privacyMarkdown: "# Privacy",
        ageAttestationRequired: true,
        version: "policy-v1",
      });
    },
  );
});

test("getJoinPolicy preserves opt-in behavior for unconfigured and older relays", async () => {
  await withNativeJoinPolicy(null, async () =>
    assert.equal(await getJoinPolicy("wss://relay.example"), null),
  );
});

test("getJoinPolicy fails closed on a policy endpoint error", async () => {
  await withNativeJoinPolicy(new Error("HTTP 503"), async () =>
    assert.rejects(getJoinPolicy("wss://relay.example"), /HTTP 503/),
  );
});

test("getJoinPolicy never fetches through the webview", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new Error("webview fetch was not expected");
  };
  try {
    await withNativeJoinPolicy(null, async () =>
      assert.equal(await getJoinPolicy("wss://relay.example"), null),
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

// --- mintInvite serialization ---

// The test-loader transpiles TS imports. tauri.ts imports `invoke` from
// @tauri-apps/api/core, which calls `window.__TAURI_INTERNALS__.invoke`.
// We stub that here so getRelayHttpUrl() and signRelayEvent() work in node.

function setupTauriStubs(
  httpBase,
  authEvent = {
    id: "x",
    sig: "y",
    pubkey: "z",
    kind: 27235,
    created_at: 1,
    tags: [],
  },
) {
  const calls = { invokeArgs: [] };
  globalThis.window = globalThis.window ?? {};
  globalThis.window.__TAURI_INTERNALS__ = {
    invoke: async (command, args) => {
      calls.invokeArgs.push({ command, args });
      if (command === "get_relay_http_url") return httpBase;
      if (command === "sign_event") return JSON.stringify(authEvent);
      throw new Error(`Unexpected Tauri command: ${command}`);
    },
  };
  return calls;
}

function teardownTauriStubs() {
  delete globalThis.window.__TAURI_INTERNALS__;
}

test("mintInvite serializes bounded max_uses in the request body", async () => {
  setupTauriStubs("https://relay.example");
  try {
    const originalFetch = globalThis.fetch;
    let capturedBody;
    globalThis.fetch = async (_url, init) => {
      capturedBody = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          code: "v2.abc123",
          expires_at: 1785100000,
          url: "https://relay.example/invite/v2.abc123",
          max_uses: 10,
          uses_remaining: 10,
        }),
      );
    };
    try {
      const result = await mintInvite({ ttlSecs: 259200, maxUses: 10 });
      assert.equal(capturedBody.ttl_secs, 259200);
      assert.equal(capturedBody.max_uses, 10);
      assert.equal(result.code, "v2.abc123");
      assert.equal(result.maxUses, 10);
      assert.equal(result.usesRemaining, 10);
      assert.equal(result.expiresAt, 1785100000);
      assert.equal(result.url, "https://relay.example/invite/v2.abc123");
    } finally {
      globalThis.fetch = originalFetch;
    }
  } finally {
    teardownTauriStubs();
  }
});

test("mintInvite omits max_uses when null (unlimited)", async () => {
  setupTauriStubs("https://relay.example");
  try {
    const originalFetch = globalThis.fetch;
    let capturedBody;
    globalThis.fetch = async (_url, init) => {
      capturedBody = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          code: "v2.abc123",
          expires_at: 1785100000,
          url: "https://relay.example/invite/v2.abc123",
          max_uses: null,
          uses_remaining: null,
        }),
      );
    };
    try {
      const result = await mintInvite({ ttlSecs: 259200, maxUses: null });
      assert.equal(capturedBody.ttl_secs, 259200);
      assert.equal(Object.hasOwn(capturedBody, "max_uses"), false);
      assert.equal(result.maxUses, null);
      assert.equal(result.usesRemaining, null);
    } finally {
      globalThis.fetch = originalFetch;
    }
  } finally {
    teardownTauriStubs();
  }
});

test("mintInvite omits max_uses when not provided (unlimited default)", async () => {
  setupTauriStubs("https://relay.example");
  try {
    const originalFetch = globalThis.fetch;
    let capturedBody;
    globalThis.fetch = async (_url, init) => {
      capturedBody = JSON.parse(init.body);
      return new Response(
        JSON.stringify({
          code: "v2.abc123",
          expires_at: 1785100000,
          url: "https://relay.example/invite/v2.abc123",
          max_uses: null,
          uses_remaining: null,
        }),
      );
    };
    try {
      await mintInvite({ ttlSecs: 86400 });
      assert.equal(capturedBody.ttl_secs, 86400);
      assert.equal(Object.hasOwn(capturedBody, "max_uses"), false);
    } finally {
      globalThis.fetch = originalFetch;
    }
  } finally {
    teardownTauriStubs();
  }
});

// --- invite POSTs refuse redirects ---

async function withRedirectingRelay(run) {
  const targetHits = [];
  const target = http.createServer((req, res) => {
    targetHits.push(req.url);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ receipt: "from-target", status: "joined" }));
  });
  await new Promise((resolve) => target.listen(0, "127.0.0.1", resolve));
  const targetPort = target.address().port;
  const relay = http.createServer((req, res) => {
    res.writeHead(307, {
      location: `http://127.0.0.1:${targetPort}${req.url}`,
    });
    res.end();
  });
  await new Promise((resolve) => relay.listen(0, "127.0.0.1", resolve));
  try {
    await run(`ws://127.0.0.1:${relay.address().port}`);
    assert.deepEqual(targetHits, []);
  } finally {
    relay.close();
    target.close();
  }
}

test("acceptJoinPolicy rejects a redirect instead of following it", async () => {
  await withRedirectingRelay((relayWsUrl) =>
    assert.rejects(acceptJoinPolicy(relayWsUrl, "code", "v1", false)),
  );
});

test("claimInvite rejects a redirect instead of following it", async () => {
  setupTauriStubs("https://unused.example");
  try {
    await withRedirectingRelay((relayWsUrl) =>
      assert.rejects(claimInvite(relayWsUrl, "code")),
    );
  } finally {
    teardownTauriStubs();
  }
});
