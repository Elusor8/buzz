import assert from "node:assert/strict";
import test from "node:test";

import { PreviewBody } from "./TeamSnapshotImportDialog.tsx";

// PreviewBody is hook-free, so it can be called as a plain function.
function leaves(node) {
  if (typeof node === "string") return [node];
  if (Array.isArray(node)) return node.flatMap(leaves);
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
