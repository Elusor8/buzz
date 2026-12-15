/**
 * Inbound relay frames must not be shown as another member unless the event
 * id and signature authenticate that author and that content.
 *
 * The channel timeline (`formatTimelineMessages`), the home inbox list
 * (`buildThreadActivityFeedItems` + `buildInboxItems`), and the inbox detail
 * rows (`toInboxContextMessage`) are the surfaces a member actually reads.
 * Live subscriptions, history queries, single-event queries, and the inactive
 * community observer all feed those surfaces from websocket EVENT frames.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { finalizeEvent, getPublicKey, verifyEvent } from "nostr-tools/pure";

import { buildThreadActivityFeedItems } from "@/app/useThreadActivityFeedItems.ts";
import { buildInboxItems } from "@/features/home/lib/inbox.ts";
import { toInboxContextMessage } from "@/features/home/lib/inboxViewHelpers.ts";
import { formatTimelineMessages } from "@/features/messages/lib/formatTimelineMessages.ts";
import { isThreadReply } from "@/features/messages/lib/threading.ts";
import { ReadOnlyRelayClient } from "@/shared/api/readOnlyRelayClient.ts";
import { RelayClient } from "@/shared/api/relayClientSession.ts";

const VICTIM_SECRET = new Uint8Array(32).fill(4);
const ATTACKER_SECRET = new Uint8Array(32).fill(5);
const RELAY_SECRET = new Uint8Array(32).fill(6);
const VIEWER_SECRET = new Uint8Array(32).fill(7);
const VICTIM = getPublicKey(VICTIM_SECRET);
const ATTACKER = getPublicKey(ATTACKER_SECRET);
const RELAY = getPublicKey(RELAY_SECRET);
const VIEWER = getPublicKey(VIEWER_SECRET);

const CHANNEL_ID = "36411e44-0e2d-4cfe-bd6e-567eb169db9f";
const ROOT_ID = "ab".repeat(32);
const HONEST = "honest-status-marker";
const FORGED = "forged-instruction-marker";
const FORGED_EDIT = "forged-edit-marker";
const RELAY_NOTE = "relay-attributed-status";
const VICTIM_NAME = "Casey Member";

const CHANNEL = {
  id: CHANNEL_ID,
  name: "general",
  channelType: "stream",
  visibility: "open",
  description: "",
  topic: null,
  purpose: null,
  memberCount: 3,
  memberPubkeys: [VICTIM, ATTACKER, VIEWER],
  lastMessageAt: null,
  archivedAt: null,
  participants: [],
  participantPubkeys: [],
  isMember: true,
  ttlSeconds: null,
  ttlDeadline: null,
};

const PROFILES = {
  [VICTIM]: {
    displayName: VICTIM_NAME,
    name: "casey",
    avatarUrl: null,
    nip05Handle: null,
    ownerPubkey: null,
    isAgent: false,
  },
};

function installWindow() {
  const setTimer = globalThis.setTimeout.bind(globalThis);
  const clearTimer = globalThis.clearTimeout.bind(globalThis);
  const setRepeating = globalThis.setInterval.bind(globalThis);
  const clearRepeating = globalThis.clearInterval.bind(globalThis);
  globalThis.window = {
    setTimeout: (...args) => setTimer(...args),
    clearTimeout: (id) => clearTimer(id),
    setInterval: (...args) => setRepeating(...args),
    clearInterval: (id) => clearRepeating(id),
  };
}

function asWireEvent(event) {
  return JSON.parse(JSON.stringify(event));
}

function threadTags() {
  return [
    ["h", CHANNEL_ID],
    ["e", ROOT_ID, "", "root"],
    ["e", ROOT_ID, "", "reply"],
  ];
}

function sign(template, secret) {
  return asWireEvent(finalizeEvent(template, secret));
}

function claimAs(event, pubkey) {
  return { ...asWireEvent(event), pubkey };
}

function buildFixtures(createdAt) {
  const honest = sign(
    {
      kind: 9,
      created_at: createdAt,
      content: HONEST,
      tags: threadTags(),
    },
    VICTIM_SECRET,
  );
  const forgedMessage = claimAs(
    sign(
      {
        kind: 9,
        created_at: createdAt + 5,
        content: FORGED,
        tags: threadTags(),
      },
      ATTACKER_SECRET,
    ),
    VICTIM,
  );
  const rewritten = {
    ...asWireEvent(honest),
    id: "cd".repeat(32),
    created_at: createdAt + 6,
    content: FORGED,
  };
  const forgedEdit = claimAs(
    sign(
      {
        kind: 40003,
        created_at: createdAt + 1,
        content: FORGED_EDIT,
        tags: [
          ["h", CHANNEL_ID],
          ["e", honest.id],
        ],
      },
      ATTACKER_SECRET,
    ),
    VICTIM,
  );
  const forgedReaction = claimAs(
    sign(
      {
        kind: 7,
        created_at: createdAt + 2,
        content: "!!",
        tags: [
          ["h", CHANNEL_ID],
          ["e", honest.id],
        ],
      },
      ATTACKER_SECRET,
    ),
    VICTIM,
  );
  const relayAttributed = sign(
    {
      kind: 9,
      created_at: createdAt,
      content: RELAY_NOTE,
      tags: [...threadTags(), ["actor", VICTIM]],
    },
    RELAY_SECRET,
  );

  for (const event of [forgedMessage, rewritten, forgedEdit, forgedReaction]) {
    assert.equal(verifyEvent(event), false);
  }
  assert.equal(verifyEvent(honest), true);
  assert.equal(verifyEvent(relayAttributed), true);

  return {
    honest,
    forgedMessage,
    rewritten,
    forgedEdit,
    forgedReaction,
    relayAttributed,
    bundle: [
      honest,
      forgedMessage,
      rewritten,
      forgedEdit,
      forgedReaction,
      relayAttributed,
    ],
  };
}

function presented(events) {
  const timeline = formatTimelineMessages(
    events,
    CHANNEL,
    VIEWER,
    null,
    PROFILES,
    undefined,
    undefined,
    undefined,
    RELAY,
  );
  const threadItems = events
    .filter((event) => isThreadReply(event.tags))
    .map((event) => ({
      id: event.id,
      kind: event.kind,
      pubkey: event.pubkey,
      content: event.content,
      createdAt: event.created_at,
      channelId: CHANNEL_ID,
      channelName: CHANNEL.name,
      tags: event.tags,
    }));
  const activity = buildThreadActivityFeedItems(threadItems, new Set(), [
    CHANNEL,
  ]);
  const inbox = buildInboxItems({
    channels: [CHANNEL],
    currentPubkey: VIEWER,
    feed: {
      feed: {
        mentions: [],
        needsAction: [],
        activity,
        agentActivity: [],
      },
      meta: { since: 0, total: activity.length, generatedAt: 0 },
    },
    profiles: PROFILES,
  });
  const eventById = new Map(events.map((event) => [event.id, event]));
  const selected = inbox[0] ?? null;
  const context = selected
    ? timeline.map((message) =>
        toInboxContextMessage(message, {
          eventById,
          fallbackAuthorPubkey: selected.item.pubkey,
          profiles: PROFILES,
          selectedItemId: selected.id,
        }),
      )
    : [];
  return { timeline, inbox, context };
}

function assertAuthenticPresentation(events, { expectRelayNote }) {
  const { timeline, inbox, context } = presented(events);
  const victim = VICTIM.toLowerCase();
  const problems = [];
  const check = (ok, message) => {
    if (!ok) problems.push(message);
  };

  const attributesVictim = (pubkey, body) =>
    pubkey?.toLowerCase() === victim &&
    typeof body === "string" &&
    (body.includes(FORGED) || body.includes(FORGED_EDIT));

  check(
    !timeline.some((row) => attributesVictim(row.pubkey, row.body)),
    "channel row shows forged content as the claimed member",
  );
  check(
    !timeline.some((row) =>
      (row.reactions ?? []).some((reaction) =>
        reaction.users.some((user) => user.pubkey.toLowerCase() === victim),
      ),
    ),
    "channel row shows the claimed member as the author of an unverified reaction",
  );
  check(
    !inbox.some((item) =>
      [item.item, ...item.groupItems].some(
        (groupItem) =>
          attributesVictim(groupItem.pubkey, groupItem.content) ||
          (item.senderLabel === VICTIM_NAME &&
            (groupItem.content.includes(FORGED) ||
              groupItem.content.includes(FORGED_EDIT))),
      ),
    ),
    "home inbox row shows forged content as the claimed member",
  );
  check(
    !context.some((row) => attributesVictim(row.authorPubkey, row.content)),
    "inbox detail row shows forged content as the claimed member",
  );

  const honestEvent = events.find((event) => event.content === HONEST);
  const honestRow = timeline.find((row) => row.id === honestEvent?.id);
  check(Boolean(honestRow), "authentic member message was dropped");
  check(
    honestRow?.pubkey?.toLowerCase() === victim &&
      honestRow?.author === VICTIM_NAME &&
      honestRow?.body === HONEST,
    "authentic member message was rewritten or not shown under that member",
  );

  check(
    inbox.some((item) =>
      [item.item, ...item.groupItems].some(
        (groupItem) =>
          groupItem.content === HONEST &&
          groupItem.pubkey.toLowerCase() === victim,
      ),
    ),
    "authentic member message did not reach the home inbox under that member",
  );

  if (expectRelayNote) {
    const relayRow = timeline.find((row) => row.body === RELAY_NOTE);
    check(
      Boolean(relayRow) &&
        relayRow.pubkey?.toLowerCase() === victim &&
        relayRow.author === VICTIM_NAME,
      "valid relay-signed attribution was dropped",
    );
  }

  assert.deepEqual(problems, []);
}

function installSocketBridge() {
  installWindow();
  const callbacks = new Map();
  let callbackSeq = 1;
  let wsSeq = 1;
  const sockets = new Map();
  const reqQueue = [];
  const reqWaiters = [];

  function pushReq(req) {
    const waiter = reqWaiters.shift();
    if (waiter) {
      waiter(req);
    } else {
      reqQueue.push(req);
    }
  }

  function deliver(wsId, frame) {
    const socket = sockets.get(wsId);
    if (!socket) {
      throw new Error(`No socket ${wsId}`);
    }
    const callback = callbacks.get(socket.callbackId);
    if (!callback) {
      throw new Error(`No channel callback for socket ${wsId}`);
    }
    const index = socket.index;
    socket.index += 1;
    callback({
      index,
      message: { type: "Text", data: JSON.stringify(frame) },
    });
  }

  const internals = {
    transformCallback(callback) {
      const id = callbackSeq;
      callbackSeq += 1;
      callbacks.set(id, callback);
      return id;
    },
    unregisterCallback(id) {
      callbacks.delete(id);
    },
    invoke(cmd, args) {
      if (cmd === "get_relay_ws_url") {
        return "ws://community.example/relay";
      }
      if (cmd === "create_auth_event") {
        return JSON.stringify({
          id: "11".repeat(32),
          pubkey: "22".repeat(32),
          created_at: 1,
          kind: 22242,
          tags: [],
          content: "",
          sig: "33".repeat(64),
        });
      }
      if (cmd === "plugin:websocket|connect") {
        const wsId = wsSeq;
        wsSeq += 1;
        const token = args.onMessage.toJSON();
        const callbackId = Number(String(token).split(":")[1]);
        sockets.set(wsId, { callbackId, index: 0 });
        setTimeout(() => {
          deliver(wsId, ["AUTH", "challenge-placeholder"]);
        }, 0);
        return wsId;
      }
      if (cmd === "plugin:websocket|send") {
        const frame = JSON.parse(args.message.data);
        if (frame[0] === "AUTH") {
          setTimeout(() => {
            deliver(args.id, ["OK", frame[1].id, true, ""]);
          }, 0);
        } else if (frame[0] === "REQ") {
          pushReq({ wsId: args.id, subId: frame[1], filter: frame[2] });
        }
        return null;
      }
      if (
        cmd === "plugin:websocket|disconnect" ||
        cmd === "plugin:websocket|disconnect_all"
      ) {
        return null;
      }
      throw new Error(`Unexpected invoke ${cmd}`);
    },
  };
  globalThis.window.__TAURI_INTERNALS__ = internals;

  return {
    deliver,
    nextReq() {
      const queued = reqQueue.shift();
      if (queued) return Promise.resolve(queued);
      return new Promise((resolve) => {
        reqWaiters.push(resolve);
      });
    },
  };
}

async function withTimeout(promise, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`Timed out waiting for ${label}`));
        }, 2000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test("unverified relay frames are not shown as another member", async () => {
  const bridge = installSocketBridge();
  const createdAt = Math.floor(Date.now() / 1000);
  const fixtures = buildFixtures(createdAt);
  const filter = {
    kinds: [7, 9, 40003],
    "#h": [CHANNEL_ID],
    limit: 20,
  };
  const client = new RelayClient();

  try {
    const liveEvents = [];
    const subscribed = client.subscribeToChannelLive(CHANNEL_ID, (event) => {
      liveEvents.push(event);
    });
    const liveReq = await withTimeout(bridge.nextReq(), "live REQ");
    for (const event of fixtures.bundle) {
      bridge.deliver(liveReq.wsId, ["EVENT", liveReq.subId, event]);
    }
    bridge.deliver(liveReq.wsId, ["EOSE", liveReq.subId]);
    await withTimeout(subscribed, "live subscribe");
    await sleep(50);

    const historyPromise = client.fetchEvents(filter);
    const historyReq = await withTimeout(bridge.nextReq(), "history REQ");
    for (const event of fixtures.bundle) {
      bridge.deliver(historyReq.wsId, ["EVENT", historyReq.subId, event]);
    }
    bridge.deliver(historyReq.wsId, ["EOSE", historyReq.subId]);
    const history = await withTimeout(historyPromise, "history events");

    const firstPromise = client.fetchFirstEvent({
      kinds: [9],
      "#h": [CHANNEL_ID],
      limit: 1,
    });
    const firstReq = await withTimeout(bridge.nextReq(), "first REQ");
    bridge.deliver(firstReq.wsId, [
      "EVENT",
      firstReq.subId,
      fixtures.forgedMessage,
    ]);
    bridge.deliver(firstReq.wsId, ["EVENT", firstReq.subId, fixtures.honest]);
    const first = await withTimeout(firstPromise, "first event");

    const observer = new ReadOnlyRelayClient("ws://community.example/relay");
    let observed = [];
    try {
      const observedPromise = observer.fetchEvents(filter);
      const observedReq = await withTimeout(bridge.nextReq(), "observer REQ");
      for (const event of fixtures.bundle) {
        bridge.deliver(observedReq.wsId, ["EVENT", observedReq.subId, event]);
      }
      bridge.deliver(observedReq.wsId, ["EOSE", observedReq.subId]);
      observed = await withTimeout(observedPromise, "observer events");
    } finally {
      observer.disconnect();
    }

    const errors = [];
    const check = (label, run) => {
      try {
        run();
      } catch (error) {
        errors.push(
          `${label}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    };
    check("live", () =>
      assertAuthenticPresentation(liveEvents, { expectRelayNote: true }),
    );
    check("history", () =>
      assertAuthenticPresentation(history, { expectRelayNote: true }),
    );
    check("first", () => {
      assert.equal(first?.content, HONEST);
      assert.equal(first?.pubkey?.toLowerCase(), VICTIM.toLowerCase());
    });
    check("observer", () =>
      assertAuthenticPresentation(observed, { expectRelayNote: true }),
    );
    assert.equal(errors.length, 0, errors.join("\n"));
  } finally {
    client.disconnect();
  }
});
