import { useQuery } from "@tanstack/react-query";
import { queryEvents, type NostrEvent } from "@/shared/lib/nostr-client";
import { relayWsUrl } from "@/shared/lib/relay-url";
import { mockRepos } from "./mock-repos";

export interface Repo {
  id: string;
  name: string;
  description: string;
  cloneUrls: string[];
  webUrl: string | null;
  channelId: string | null;
  owner: string;
  contributors: string[];
  createdAt: number;
}

/** Extract the first value for a given tag name from a Nostr event. */
export function getTag(event: NostrEvent, name: string): string | undefined {
  return event.tags.find((t) => t[0] === name)?.[1];
}

/** Extract all values for a given tag name from a Nostr event. */
function getAllTags(event: NostrEvent, name: string): string[] {
  return event.tags.filter((t) => t[0] === name).map((t) => t[1]);
}

function eventToRepo(event: NostrEvent): Repo {
  const d = getTag(event, "d") ?? event.id;
  const name = getTag(event, "name") || d;
  const description = getTag(event, "description") || event.content || "";
  const cloneUrls = getAllTags(event, "clone");
  const webUrl = getTag(event, "web") ?? null;
  const channelId = getTag(event, "buzz-channel") ?? null;
  const contributors = getAllTags(event, "p");
  const owner = event.pubkey;

  return {
    id: d,
    name,
    description,
    cloneUrls,
    webUrl,
    channelId,
    owner,
    contributors,
    createdAt: event.created_at,
  };
}

/** Deduplicate NIP-33 parameterized replaceable events, keeping the latest per (pubkey, kind, d-tag). */
export function dedup(events: NostrEvent[]): NostrEvent[] {
  const best = new Map<string, NostrEvent>();
  for (const e of events) {
    const d = getTag(e, "d") ?? "";
    const key = `${e.pubkey}:${e.kind}:${d}`;
    const prev = best.get(key);
    if (!prev || e.created_at > prev.created_at) {
      best.set(key, e);
    }
  }
  return [...best.values()];
}

async function fetchRepos(): Promise<Repo[]> {
  const events = await queryEvents(relayWsUrl(), { kinds: [30617] });
  return dedup(events)
    .map(eventToRepo)
    .sort((a, b) => b.createdAt - a.createdAt);
}

export function useRepos({ enabled = true }: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: ["repos"],
    queryFn: fetchRepos,
    enabled,
    staleTime: 60_000,
  });
}

const PUBKEY_HEX = /^[0-9a-f]{64}$/;

/** Search params for repo-scoped routes. `owner` is a lowercase hex pubkey. */
export interface RepoSearch {
  owner?: string;
  preview?: string;
}

/** Route `validateSearch` for repo-scoped pages; drops a malformed `owner`. */
export function validateRepoSearch(
  search: Record<string, unknown>,
): RepoSearch {
  const result: RepoSearch = {};
  const owner =
    typeof search.owner === "string" ? search.owner.toLowerCase() : undefined;
  if (owner && PUBKEY_HEX.test(owner)) result.owner = owner;
  if (typeof search.preview === "string") result.preview = search.preview;
  return result;
}

/**
 * Resolve a repository by its NIP-34 address: author pubkey plus d-tag.
 * Several authors may announce the same d-tag, so without an owner a repo is
 * only resolved when exactly one author announced it; never pick by recency.
 */
export function selectRepo(
  repos: Repo[],
  repoId: string,
  owner: string | undefined,
): Repo | undefined {
  const matches = repos.filter((r) => r.id === repoId);
  if (owner) return matches.find((r) => r.owner === owner);
  return matches.length === 1 ? matches[0] : undefined;
}

export function useRepo(
  repoId: string,
  owner: string | undefined,
  { preview = false } = {},
) {
  return useQuery({
    queryKey: preview ? ["repos", "mock"] : ["repos"],
    queryFn: preview ? async () => mockRepos : fetchRepos,
    initialData: preview ? mockRepos : undefined,
    staleTime: 60_000,
    select: (repos) => selectRepo(repos, repoId, owner),
  });
}
