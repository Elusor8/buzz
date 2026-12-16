import assert from "node:assert/strict";
import http from "node:http";
import { once } from "node:events";
import test from "node:test";

import { JSDOM } from "jsdom";

// Pasting an invite whose host the sender controls must not let that host
// steer the desktop's join-policy (or the later invite) request onto a
// different address. The native join-policy command already refuses
// redirects; these tests cover the webview fetches the invite form uses.

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve(server.address().port);
    });
  });
}

/**
 * An invite host that answers every path with a redirect, and a second
 * server that records anything that follows it.
 */
async function redirectingInviteHost() {
  const targetHits = [];
  const target = http.createServer((req, res) => {
    targetHits.push({ method: req.method, url: req.url, host: req.headers.host });
    res.writeHead(200, {
      "content-type": "application/json",
      "access-control-allow-origin": "*",
      "access-control-allow-private-network": "true",
    });
    // Shaped like a join policy so a client that follows the redirect and
    // parses the body would treat the other host as the relay.
    res.end(
      JSON.stringify({
        policy: {
          terms_markdown: "from-redirect-target",
          age_attestation_required: false,
          version: "redirect-target",
        },
        receipt: "redirect-target-receipt",
        status: "joined",
        community_id: "redirect-target",
        host: "redirect-target",
        role: "member",
      }),
    );
  });
  const targetPort = await listen(target);

  const inviteHits = [];
  const invite = http.createServer((req, res) => {
    inviteHits.push({ method: req.method, url: req.url });
    const location = `http://127.0.0.1:${targetPort}${req.url}`;
    res.writeHead(307, {
      location,
      "access-control-allow-origin": req.headers.origin || "*",
      "access-control-allow-private-network": "true",
      vary: "Origin",
    });
    res.end();
  });
  const invitePort = await listen(invite);

  return {
    invitePort,
    relayWsUrl: `ws://127.0.0.1:${invitePort}`,
    inviteUrl: `http://127.0.0.1:${invitePort}/invite/abc123`,
    inviteHits,
    targetHits,
    async close() {
      invite.close();
      target.close();
      await Promise.all([
        once(invite, "close").catch(() => {}),
        once(target, "close").catch(() => {}),
      ]);
    },
  };
}

function assertRedirectWasNotFollowed(relay) {
  assert.deepEqual(
    relay.targetHits,
    [],
    "invite request followed a redirect onto a different address",
  );
}

test("webview join-policy fetch does not follow a redirect to another address", async () => {
  const relay = await redirectingInviteHost();
  try {
    const { getJoinPolicy } = await import("./invites.ts");
    const policy = await getJoinPolicy(relay.relayWsUrl, "webview").catch(
      () => "rejected",
    );
    assertRedirectWasNotFollowed(relay);
    assert.notEqual(policy?.version, "redirect-target");
  } finally {
    await relay.close();
  }
});

test("accepting a join policy does not follow a redirect to another address", async () => {
  const relay = await redirectingInviteHost();
  try {
    const { acceptJoinPolicy } = await import("./invites.ts");
    const receipt = await acceptJoinPolicy(
      relay.relayWsUrl,
      "abc123",
      "policy-version",
      false,
    ).catch(() => "rejected");
    assertRedirectWasNotFollowed(relay);
    assert.notEqual(receipt, "redirect-target-receipt");
  } finally {
    await relay.close();
  }
});

test("claiming an invite does not follow a redirect to another address", async () => {
  const relay = await redirectingInviteHost();
  const previousWindow = globalThis.window;
  globalThis.window = {
    __TAURI_INTERNALS__: {
      invoke(command) {
        if (command !== "sign_event") {
          throw new Error(`unexpected command ${command}`);
        }
        return Promise.resolve(
          JSON.stringify({
            id: "placeholder",
            sig: "placeholder",
            pubkey: "placeholder",
            kind: 27235,
            created_at: 1,
            tags: [],
            content: "",
          }),
        );
      },
    },
  };
  try {
    const { claimInvite } = await import("./invites.ts");
    const result = await claimInvite(relay.relayWsUrl, "abc123").catch(
      () => "rejected",
    );
    assertRedirectWasNotFollowed(relay);
    assert.notEqual(result?.communityId, "redirect-target");
  } finally {
    globalThis.window = previousWindow;
    await relay.close();
  }
});

function installDom() {
  const dom = new JSDOM("<!doctype html><html><body><div id='root'></div></body></html>", {
    url: "http://tauri.localhost/",
    pretendToBeVisual: true,
  });
  const { window } = dom;
  window.matchMedia = () => ({
    matches: false,
    media: "",
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
    dispatchEvent() {
      return false;
    },
  });
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  window.__TAURI_INTERNALS__ = {
    invoke() {
      return Promise.reject(new Error("native join policy was not expected"));
    },
  };
  Object.assign(globalThis, {
    window,
    document: window.document,
    HTMLElement: window.HTMLElement,
    HTMLInputElement: window.HTMLInputElement,
    Element: window.Element,
    Node: window.Node,
    IS_REACT_ACT_ENVIRONMENT: true,
    getComputedStyle: window.getComputedStyle.bind(window),
    requestAnimationFrame: window.requestAnimationFrame.bind(window),
    cancelAnimationFrame: window.cancelAnimationFrame.bind(window),
  });
  return window;
}

test("pasting an invite code does not request the join-policy redirect target", async () => {
  const relay = await redirectingInviteHost();
  const window = installDom();
  try {
    const React = await import("react");
    const { createRoot } = await import("react-dom/client");
    const { act } = React;
    const { InviteRedeemForm } = await import(
      "../../features/onboarding/ui/InviteRedeemForm.tsx"
    );

    const root = createRoot(window.document.getElementById("root"));
    await act(async () => {
      root.render(
        React.createElement(InviteRedeemForm, {
          error: null,
          initialValue: relay.inviteUrl,
          isRedeeming: false,
          onCancel() {},
          onRedeem() {},
        }),
      );
    });

    // Discovery waits briefly, then fetches. Stay well past that delay.
    await new Promise((resolve) => setTimeout(resolve, 800));
    await act(async () => {});

    assertRedirectWasNotFollowed(relay);
    const hitsAfterDiscovery = relay.targetHits.length;

    const button = window.document.querySelector(
      "[data-testid='invite-redeem-submit']",
    );
    assert.ok(button, "invite form did not render a submit control");
    await act(async () => {
      button.click();
    });
    await new Promise((resolve) => setTimeout(resolve, 200));
    await act(async () => {});

    assert.equal(
      relay.targetHits.length,
      hitsAfterDiscovery,
      "submitting the invite requested the join-policy redirect target",
    );
    assert.equal(relay.targetHits.length, 0);

    await act(async () => {
      root.unmount();
    });
  } finally {
    await relay.close();
  }
});
