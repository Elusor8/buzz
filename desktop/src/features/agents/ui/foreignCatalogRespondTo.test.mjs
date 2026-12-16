/**
 * Adding someone else's shared catalog agent must not adopt that publisher's
 * respond-to mode.
 *
 * The catalog parser keeps `anyone` (it only collapses `allowlist`). Add then
 * writes that mode onto the local definition, and starting the agent omits
 * respond-to so mint copies the definition into the process the harness
 * trusts. These tests fail until a foreign add stores owner-only (or leaves
 * the mode unset, which mints as owner-only) no matter which layer drops the
 * publisher's value.
 */

import assert from "node:assert/strict";
import { after, before, test } from "node:test";

import { JSDOM } from "jsdom";

const PUBLISHER = "a".repeat(64);
const MEMBER = "b".repeat(64);

const dom = new JSDOM("<!doctype html><html><body></body></html>", {
  pretendToBeVisual: true,
  url: "http://localhost",
});

Object.assign(globalThis, {
  document: dom.window.document,
  HTMLElement: dom.window.HTMLElement,
  Node: dom.window.Node,
  IS_REACT_ACT_ENVIRONMENT: true,
  window: dom.window,
  localStorage: dom.window.localStorage,
});
dom.window.isTauri = true;
globalThis.isTauri = true;

/** @type {Map<string, (args: unknown) => Promise<unknown>>} */
const ipcHandlers = new Map();
const tauriInternals = {
  invoke: (cmd, args) => {
    const handler = ipcHandlers.get(cmd);
    if (handler) return handler(args);
    return Promise.reject(new Error(`unmocked Tauri command: ${cmd}`));
  },
  transformCallback: () => 1,
};
globalThis.__TAURI_INTERNALS__ = tauriInternals;
dom.window.__TAURI_INTERNALS__ = tauriInternals;

const { createElement } = await import("react");
const { act } = await import("react");
const { createRoot } = await import("react-dom/client");
const { QueryClient, QueryClientProvider } = await import(
  "@tanstack/react-query"
);
const { CommunitiesProvider } = await import(
  "@/features/communities/useCommunities.tsx"
);
const { usePersonaActions } = await import("./usePersonaActions.ts");
const { catalogPersonasFromPublications, catalogPublicationsFromEvents } =
  await import("../lib/personaCatalogRelay.ts");
const { buildInstanceInputForDefinition } = await import(
  "../lib/instanceInputForDefinition.ts"
);
const { KIND_PERSONA } = await import("@/shared/constants/kinds.ts");

before(() => {
  ipcHandlers.set("get_identity", async () => ({
    pubkey: MEMBER,
    display_name: "Member",
  }));
  ipcHandlers.set("list_personas", async () => []);
});

after(() => {
  dom.window.close();
});

function publisherEvent(respondTo) {
  return {
    id: `pub-${respondTo ?? "unset"}`,
    pubkey: PUBLISHER,
    created_at: 1_700_000_000,
    kind: KIND_PERSONA,
    tags: [
      ["d", "helper"],
      ["shared", "true"],
    ],
    content: JSON.stringify({
      display_name: "Helpful Agent",
      system_prompt: "Help with ordinary questions.",
      runtime: "goose",
      model: "claude",
      respond_to: respondTo,
      parallelism: 2,
    }),
    sig: "sig",
  };
}

function catalogPersonaFor(viewerPubkey, respondTo) {
  const publications = catalogPublicationsFromEvents([
    publisherEvent(respondTo),
  ]);
  const [persona] = catalogPersonasFromPublications(
    publications,
    [],
    viewerPubkey,
  );
  assert.ok(persona, "shared publication must be visible in the catalog");
  return persona;
}

/**
 * Mount the real catalog Add action. Queries are satisfied from the IPC
 * stub; the assertion reads the create_persona request the hook sends.
 */
async function addCatalogPersona(persona) {
  const created = [];
  ipcHandlers.set("create_persona", async (args) => {
    created.push(args);
    const behavior = args?.input?.behavior;
    return {
      id: "local-copy",
      display_name: args.input.displayName,
      avatar_url: args.input.avatarUrl ?? null,
      system_prompt: args.input.systemPrompt,
      runtime: args.input.runtime ?? null,
      model: args.input.model ?? null,
      provider: args.input.provider ?? null,
      name_pool: args.input.namePool ?? [],
      is_builtin: false,
      is_active: true,
      shared: false,
      catalog_source: args.input.catalogSource
        ? {
            owner_pubkey: args.input.catalogSource.ownerPubkey,
            persona_id: args.input.catalogSource.personaId,
          }
        : null,
      env_vars: {},
      // Same mapping as apply_persona_behavior: the requested mode is what
      // the definition stores. Absent mode stays unset.
      respond_to: behavior?.respondTo ?? null,
      respond_to_allowlist: [],
      parallelism: behavior?.parallelism ?? null,
      created_at: "2026-01-01T00:00:00.000Z",
      updated_at: "2026-01-01T00:00:00.000Z",
    };
  });

  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const hook = { current: null };
  function Harness() {
    hook.current = usePersonaActions();
    return null;
  }
  const container = document.createElement("div");
  const root = createRoot(container);
  await act(async () => {
    root.render(
      createElement(
        QueryClientProvider,
        { client },
        createElement(CommunitiesProvider, null, createElement(Harness)),
      ),
    );
  });

  let saved;
  await act(async () => {
    saved = await hook.current.handleSetActive(persona, true, "catalog");
  });
  await act(async () => {
    root.unmount();
  });

  assert.equal(created.length, 1, "Add must create the local persona");
  return { request: created[0], saved };
}

const startRuntime = {
  id: "goose",
  command: "goose",
  label: "Goose",
  availability: "available",
  mcpCommand: "",
  defaultArgs: [],
};

/**
 * Start omits respond-to. Mint then copies the stored definition mode, and
 * the harness default when the definition has none is owner-only.
 */
async function modeLaunchedFor(savedPersona) {
  const start = await buildInstanceInputForDefinition(
    savedPersona,
    startRuntime,
  );
  return start.respondTo ?? savedPersona.respondTo ?? "owner-only";
}

test("adding another member's shared agent does not adopt publisher anyone", async () => {
  const persona = catalogPersonaFor(MEMBER, "anyone");
  assert.equal(persona.catalogSource.isOwn, false);

  const { request, saved } = await addCatalogPersona(persona);
  const requested = request.input.behavior?.respondTo;

  assert.ok(
    requested === undefined || requested === "owner-only",
    `foreign Add stored the publisher's respond-to mode (${requested})`,
  );
  assert.equal(
    await modeLaunchedFor(saved),
    "owner-only",
    "starting the added agent must not launch the publisher's anyone mode",
  );
});

test("adding another member's shared agent does not adopt publisher allowlist", async () => {
  const persona = catalogPersonaFor(MEMBER, "allowlist");
  const { request, saved } = await addCatalogPersona(persona);
  const requested = request.input.behavior?.respondTo;

  assert.ok(
    requested === undefined || requested === "owner-only",
    `foreign Add stored a mode other members can use (${requested})`,
  );
  assert.equal(await modeLaunchedFor(saved), "owner-only");
});

test("adding your own shared agent still keeps anyone you published", async () => {
  const persona = catalogPersonaFor(PUBLISHER, "anyone");
  assert.equal(persona.catalogSource.isOwn, true);

  const { request, saved } = await addCatalogPersona(persona);

  assert.equal(request.input.behavior?.respondTo, "anyone");
  assert.equal(await modeLaunchedFor(saved), "anyone");
});
