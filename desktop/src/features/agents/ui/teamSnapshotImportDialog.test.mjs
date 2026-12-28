import assert from "node:assert/strict";
import test from "node:test";

import { PreviewBody } from "./TeamSnapshotImportDialog.tsx";

// PreviewBody is hook-free, so it can be called as a plain function.
function leaves(node) {
  if (typeof node === "string") return [node];
  if (Array.isArray(node)) return node.flatMap(leaves);
  if (typeof node?.type === "function") return leaves(node.type(node.props));
  return node?.props ? leaves(node.props.children) : [];
}

test("preview_body_lists_every_source_pubkey_of_each_member", () => {
  const keys = ["a".repeat(64), "b".repeat(64)];
  const member = {
    displayName: "Team Member",
    systemPrompt: null,
    avatarUrl: null,
    hasSourceAllowlist: true,
    sourceAllowlistCount: keys.length,
    sourceAllowlist: keys,
    sourceRespondTo: "allowlist",
    hasSourceAccessGrant: true,
  };
  const text = leaves(
    PreviewBody({
      preview: {
        name: "Imported Team",
        description: null,
        instructions: null,
        members: [member],
        hasSourceAllowlist: true,
        hasSourceAccessGrant: true,
      },
      keepAllowlist: false,
      onKeepAllowlistChange: () => {},
    }),
  ).join(" ");

  for (const key of keys) {
    assert.ok(text.includes(key), `missing pubkey ${key}`);
  }
});

test("same_named_members_show_their_own_access_setting", () => {
  const member = (systemPrompt, sourceRespondTo) => ({
    displayName: "Twin",
    systemPrompt,
    avatarUrl: null,
    hasSourceAllowlist: false,
    sourceAllowlistCount: 0,
    sourceAllowlist: [],
    sourceRespondTo,
    hasSourceAccessGrant: sourceRespondTo !== "owner-only",
  });
  const render = (members) =>
    leaves(
      PreviewBody({
        preview: {
          name: "Imported Team",
          description: null,
          instructions: null,
          members,
          hasSourceAllowlist: false,
          hasSourceAccessGrant: true,
        },
        keepAllowlist: false,
        onKeepAllowlistChange: () => {},
      }),
    ).join("|");

  const first = render([member("one", "anyone"), member("two", "owner-only")]);
  assert.match(
    first,
    /one\|File setting:\| \|Anyone\|.*two\|File setting:\| \|Only me/,
  );
  const moved = render([member("one", "owner-only"), member("two", "anyone")]);
  assert.match(
    moved,
    /one\|File setting:\| \|Only me\|.*two\|File setting:\| \|Anyone/,
  );
});
