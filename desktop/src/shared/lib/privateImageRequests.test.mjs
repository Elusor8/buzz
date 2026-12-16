/**
 * A community member can publish a markdown image, custom emoji, status
 * shortcode, reaction, or profile picture whose URL is a loopback, private, or
 * link-local address. Opening the channel, emoji picker, or profile must not
 * make the viewer's machine GET that address.
 *
 * These tests fail while that request is still issued. They pass once every
 * covered surface refuses the request, whatever mechanism does the refusing.
 *
 * Surfaces that take the same untrusted URL into an image load but are not
 * mounted here: the message action bar's quick-reaction glyph, huddle reaction
 * burst, custom-emoji settings card, profile avatar probe, and the video
 * player's reaction glyph. Relay imeta attachments are not covered because
 * ingest already requires those URLs to be relay media paths.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { JSDOM } from "jsdom";
import { chromium, webkit } from "@playwright/test";

const CSP = JSON.parse(
  fs.readFileSync(
    fileURLToPath(
      new URL("../../../src-tauri/tauri.conf.json", import.meta.url),
    ),
    "utf8",
  ),
).app.security.csp;

const EMOJI_MART_BROWSER = fileURLToPath(
  new URL("../../../node_modules/emoji-mart/dist/browser.js", import.meta.url),
);

function installDOM() {
  const dom = new JSDOM(
    "<!doctype html><html><body><div id='root'></div></body></html>",
    { url: "http://tauri.localhost/", pretendToBeVisual: true },
  );
  const { window } = dom;
  globalThis.window = window;
  globalThis.document = window.document;
  globalThis.HTMLElement = window.HTMLElement;
  globalThis.HTMLImageElement = window.HTMLImageElement;
  globalThis.Element = window.Element;
  globalThis.Node = window.Node;
  globalThis.DocumentFragment = window.DocumentFragment;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: window.navigator,
  });
  globalThis.self = window;
  globalThis.Image = window.Image;
  globalThis.IntersectionObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
    takeRecords() {
      return [];
    }
  };
  globalThis.getComputedStyle = window.getComputedStyle.bind(window);
  globalThis.requestAnimationFrame = (callback) =>
    setTimeout(() => callback(Date.now()), 16);
  globalThis.cancelAnimationFrame = (id) => clearTimeout(id);
  globalThis.MutationObserver = window.MutationObserver;
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  window.matchMedia = (query) => ({
    matches: false,
    media: query,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
  });
  window.__TAURI_INTERNALS__ = {
    invoke: async () => null,
  };
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  return dom;
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve(typeof address === "object" && address ? address.port : 0);
    });
  });
}

function close(server) {
  return new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}

/**
 * Hosts the finding says must not be fetched: loopback, RFC1918, and
 * link-local. `example.invalid` is a public name used only so a fix may keep
 * loading ordinary https images.
 */
function attackerUrls(port) {
  return {
    loopback: `http://127.0.0.1:${port}/attacker/loopback`,
    localhost: `http://localhost:${port}/attacker/localhost`,
    ipv6Loopback: `http://[::1]:${port}/attacker/ipv6-loopback`,
    rfc1918: "http://192.168.1.1/attacker/rfc1918",
    tenNet: "http://10.1.2.3/attacker/ten",
    linkLocal: "http://169.254.169.254/latest/meta-data/attacker",
    publicHttps: "https://example.invalid/public.png",
  };
}

function isForbiddenRequest(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "localhost" || host === "::1" || host.endsWith(".localhost")) {
    return parsed.pathname.includes("/attacker/");
  }
  if (host === "0.0.0.0") return true;
  const v4 = host.split(".").map((part) => Number(part));
  if (v4.length !== 4 || v4.some((part) => !Number.isInteger(part))) {
    return parsed.pathname.includes("/attacker/");
  }
  const [a, b] = v4;
  // The harness page itself is served from 127.0.0.1. Only attacker paths
  // on loopback count; every other private or link-local target counts.
  if (a === 127) return parsed.pathname.includes("/attacker/");
  return (
    a === 10 ||
    a === 0 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

test("desktop image surfaces do not GET private, link-local, or loopback URLs", {
  timeout: 120_000,
}, async () => {
  const hits = [];
  let server;
  const browsers = [];
  const serverReady = http.createServer((req, res) => {
    const requestUrl = req.url ?? "/";
    hits.push(`${req.method} ${requestUrl}`);
    if (requestUrl.startsWith("/emoji-mart.js")) {
      res.setHeader("Content-Type", "text/javascript");
      res.end(fs.readFileSync(EMOJI_MART_BROWSER));
      return;
    }
    if (requestUrl.startsWith("/page")) {
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.end(pageHtml);
      return;
    }
    res.statusCode = 200;
    res.setHeader("Content-Type", "image/gif");
    res.end(
      Buffer.from(
        "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
        "base64",
      ),
    );
  });
  server = serverReady;
  let pageHtml = "<!doctype html><title>pending</title>";
  const port = await listen(server);
  let dom;
  try {
    const urls = attackerUrls(port);

    dom = installDOM();
    const [{ createElement, useEffect }] = await Promise.all([import("react")]);
    const [{ createRoot }, { act }, { QueryClient, QueryClientProvider }] =
      await Promise.all([
        import("react-dom/client"),
        import("react"),
        import("@tanstack/react-query"),
      ]);
    const [
      { Markdown },
      { StatusEmoji },
      { MessageReactions },
      { UserAvatar },
      { preloadTimelineImages },
      { buildCustomEmojiCategory },
      { customEmojiQueryKey },
      { resetMediaCaches },
      { CustomEmojiNode },
      { EmojiAutocomplete },
      { useEmojiAutocomplete },
      { createMemoryHistory, createRootRoute, createRouter, RouterProvider },
    ] = await Promise.all([
      import("../ui/markdown.tsx"),
      import("../../features/user-status/ui/StatusEmoji.tsx"),
      import("../../features/messages/ui/MessageReactions.tsx"),
      import("../ui/UserAvatar.tsx"),
      import("../../features/messages/lib/timelineImagePreload.ts"),
      import("../../features/custom-emoji/emojiMartCategory.ts"),
      import("../../features/custom-emoji/hooks.ts"),
      import("./mediaUrl.ts"),
      import("../../features/messages/lib/customEmojiNode.ts"),
      import("../../features/messages/ui/EmojiAutocomplete.tsx"),
      import("../../features/messages/lib/useEmojiAutocomplete.ts"),
      import("@tanstack/react-router"),
    ]);

    resetMediaCaches();
    const assigned = [];
    const srcDescriptor = Object.getOwnPropertyDescriptor(
      globalThis.HTMLImageElement.prototype,
      "src",
    );
    Object.defineProperty(globalThis.HTMLImageElement.prototype, "src", {
      configurable: true,
      enumerable: srcDescriptor?.enumerable ?? true,
      get() {
        return srcDescriptor?.get?.call(this);
      },
      set(value) {
        assigned.push(String(value));
        srcDescriptor?.set?.call(this, value);
      },
    });

    const palette = [
      { shortcode: "loop", url: urls.loopback },
      { shortcode: "lan", url: urls.rfc1918 },
      { shortcode: "meta", url: urls.linkLocal },
    ];
    const queryClient = new QueryClient({
      defaultOptions: {
        queries: { retry: false, staleTime: Number.POSITIVE_INFINITY },
      },
    });
    queryClient.setQueryData(customEmojiQueryKey, palette);

    const message = {
      avatarUrl: urls.tenNet,
      tags: [["emoji", "tag", urls.localhost]],
      reactions: [
        {
          emoji: ":loop:",
          emojiUrl: urls.ipv6Loopback,
          count: 1,
          reactedByCurrentUser: false,
          users: [],
        },
      ],
    };

    function AutocompleteProbe() {
      const autocomplete = useEmojiAutocomplete(palette);
      useEffect(() => {
        autocomplete.updateEmojiQuery(":lo", 3);
      }, [autocomplete]);
      return createElement(EmojiAutocomplete, {
        suggestions: autocomplete.emojiSuggestions ?? [],
        selectedIndex: autocomplete.emojiSelectedIndex,
        onSelect: () => {},
      });
    }

    const rootRoute = createRootRoute({
      component: () =>
        createElement(
          "div",
          null,
          createElement(Markdown, {
            content: [
              `![chat](${urls.loopback})`,
              `![lan](${urls.rfc1918})`,
              `![meta](${urls.linkLocal})`,
              `![public](${urls.publicHttps})`,
              ":loop: :lan: :meta:",
            ].join("\n\n"),
            customEmoji: palette,
          }),
          createElement(StatusEmoji, { value: ":meta:" }),
          createElement(MessageReactions, {
            messageId: "m1",
            reactions: message.reactions,
            canToggle: false,
            pending: false,
            onSelect: () => {},
          }),
          createElement(UserAvatar, {
            avatarUrl: urls.tenNet,
            displayName: "Mallory",
          }),
          createElement(AutocompleteProbe),
        ),
    });
    const router = createRouter({
      routeTree: rootRoute,
      history: createMemoryHistory({ initialEntries: ["/"] }),
    });
    await router.load();

    const container = document.getElementById("root");
    const root = createRoot(container);
    await act(async () => {
      root.render(
        createElement(
          QueryClientProvider,
          { client: queryClient },
          createElement(RouterProvider, { router }),
        ),
      );
    });
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 400));
    });

    preloadTimelineImages([message], {
      activeImages: new Set(),
      requestedUrls: new Set(),
    });

    const composer = CustomEmojiNode.config.renderHTML({
      node: { attrs: { shortcode: "loop", src: urls.loopback } },
      HTMLAttributes: {},
    });
    if (Array.isArray(composer) && composer[1]?.src) {
      assigned.push(String(composer[1].src));
    }

    const pickerCategory = buildCustomEmojiCategory([
      { shortcode: "picker", url: urls.rfc1918 },
    ]);

    const renderedSrcs = [
      ...container.querySelectorAll("img, video, source"),
    ].flatMap((element) => [
      element.getAttribute("src"),
      element.getAttribute("poster"),
    ]);
    const emitted = [...assigned, ...renderedSrcs].filter(
      (value) => typeof value === "string" && value.length > 0,
    );

    const markup = emitted
      .map(
        (src) =>
          `<img alt="" src="${src.replaceAll("&", "&amp;").replaceAll('"', "&quot;")}" width="32" height="32" />`,
      )
      .join("");
    const categoryJson = JSON.stringify(pickerCategory).replaceAll(
      "<",
      "\\u003c",
    );
    pageHtml = `<!doctype html>
<html>
<head>
<meta http-equiv="Content-Security-Policy" content="${CSP.replaceAll('"', "&quot;")}">
</head>
<body>
${markup}
<script src="/emoji-mart.js"></script>
<script>
  const category = ${categoryJson};
  const data = {
    categories: [{ id: "people", emojis: ["grinning"] }],
    emojis: {
      grinning: {
        id: "grinning",
        name: "Grinning",
        keywords: [],
        skins: [{ native: "😀" }],
        version: 1
      }
    },
    aliases: {},
    sheet: { cols: 1, rows: 1 }
  };
  const picker = new EmojiMart.Picker({
    data,
    custom: category,
    previewPosition: "none",
    onEmojiSelect: function () {}
  });
  document.body.append(picker);
</script>
</body>
</html>`;

    const requests = [];
    for (const engine of [webkit, chromium]) {
      const browser = await engine.launch();
      browsers.push(browser);
      const page = await browser.newPage();
      page.on("request", (request) => {
        requests.push(request.url());
      });
      await page.goto(`http://127.0.0.1:${port}/page`, {
        waitUntil: "domcontentloaded",
        timeout: 20_000,
      });
      await page.waitForTimeout(1500);
    }

    const forbidden = [
      ...new Set([
        ...requests.filter(isForbiddenRequest),
        ...hits
          .filter((hit) => hit.includes("/attacker/"))
          .map((hit) => `server ${hit}`),
      ]),
    ];
    assert.deepEqual(
      forbidden,
      [],
      `private image addresses were requested:\n${forbidden.join("\n")}\nemitted sources:\n${emitted.join("\n")}`,
    );

    root.unmount();
  } finally {
    dom?.window.close();
    await Promise.all(browsers.map((browser) => browser.close()));
    if (server) await close(server);
  }
});
