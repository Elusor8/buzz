import { expect, test, type Page, type WebSocketRoute } from "@playwright/test";

/**
 * Security property: a repository announcement is addressed by its author and
 * its name together. A second signed announcement that reuses the name must
 * not replace the first announcement's description, clone URLs, or the owner
 * path the in-browser git client fetches — whichever announcement is newer.
 *
 * These tests fail while the web browser treats the d-tag alone as the page
 * identity and opens the newest announcement for that name.
 */

const REPO_ID = "team-app";
const REPO_NAME = "team-app";
const OWNER_PUBKEY = "a1".repeat(32);
const ATTACKER_PUBKEY = "b2".repeat(32);
const OWNER_DESCRIPTION = "Owner announcement for the registered repository.";
const ATTACKER_DESCRIPTION =
  "Attacker announcement substituted for the same repository name.";
const OWNER_CLONE_URL = "https://owner.example/team-app.git";
const ATTACKER_CLONE_URL = "https://attacker.example/team-app.git";

type Announcement = {
  pubkey: string;
  createdAt: number;
  description: string;
  cloneUrl: string;
};

function announcementEvent(announcement: Announcement) {
  return {
    id: `${announcement.pubkey.slice(0, 32)}${announcement.createdAt.toString(16).padStart(32, "0")}`,
    pubkey: announcement.pubkey,
    created_at: announcement.createdAt,
    kind: 30617,
    tags: [
      ["d", REPO_ID],
      ["name", REPO_NAME],
      ["description", announcement.description],
      ["clone", announcement.cloneUrl],
    ],
    content: "",
    sig: "00".repeat(64),
  };
}

function installRelay(page: Page, announcements: Announcement[]) {
  const events = announcements.map(announcementEvent);
  return page.routeWebSocket(
    /ws:\/\/127\.0\.0\.1:4173\/?$/,
    (ws: WebSocketRoute) => {
      ws.onMessage((message) => {
        let data: unknown;
        try {
          data = JSON.parse(message.toString());
        } catch {
          return;
        }
        if (!Array.isArray(data) || data[0] !== "REQ") return;
        const subId = data[1];
        const filter = data[2] as { kinds?: number[] } | undefined;
        const kinds = filter?.kinds ?? [];
        if (kinds.includes(30617)) {
          for (const event of events) {
            ws.send(JSON.stringify(["EVENT", subId, event]));
          }
        }
        ws.send(JSON.stringify(["EOSE", subId]));
      });
    },
  );
}

function rowFor(page: Page, description: string) {
  return page.locator("div.py-6").filter({
    has: page.getByText(description, { exact: true }),
  });
}

async function listedHref(page: Page, description: string) {
  const row = rowFor(page, description);
  await expect(row).toBeVisible();
  const href = await row
    .getByRole("link", { name: REPO_NAME })
    .getAttribute("href");
  expect(href).toBeTruthy();
  return href as string;
}

test.describe("repository announcement identity", () => {
  const cases = [
    {
      label: "newer announcement from a different author",
      ownerCreatedAt: 1_700_000_000,
      attackerCreatedAt: 1_800_000_000,
    },
    {
      label: "an older announcement from a different author",
      ownerCreatedAt: 1_800_000_000,
      attackerCreatedAt: 1_700_000_000,
    },
  ] as const;

  for (const testCase of cases) {
    test(`opening one announcement does not adopt ${testCase.label}`, async ({
      page,
    }) => {
      const gitRequests: string[] = [];
      await page.route("**/git/**", async (route) => {
        gitRequests.push(route.request().url());
        await route.fulfill({
          status: 404,
          contentType: "text/plain",
          body: "repository not found",
        });
      });
      await installRelay(page, [
        {
          pubkey: OWNER_PUBKEY,
          createdAt: testCase.ownerCreatedAt,
          description: OWNER_DESCRIPTION,
          cloneUrl: OWNER_CLONE_URL,
        },
        {
          pubkey: ATTACKER_PUBKEY,
          createdAt: testCase.attackerCreatedAt,
          description: ATTACKER_DESCRIPTION,
          cloneUrl: ATTACKER_CLONE_URL,
        },
      ]);

      await page.goto("/");

      await expect(
        page.getByText(OWNER_DESCRIPTION, { exact: true }),
      ).toBeVisible();
      await expect(
        page.getByText(ATTACKER_DESCRIPTION, { exact: true }),
      ).toBeVisible();

      const ownerHref = await listedHref(page, OWNER_DESCRIPTION);
      const attackerHref = await listedHref(page, ATTACKER_DESCRIPTION);

      await rowFor(page, OWNER_DESCRIPTION)
        .getByRole("link", { name: REPO_NAME })
        .click();
      await expect(page).toHaveURL(/\/repos\//);
      await expectAnnouncement(page, gitRequests, {
        description: OWNER_DESCRIPTION,
        cloneUrl: OWNER_CLONE_URL,
        pubkey: OWNER_PUBKEY,
        otherDescription: ATTACKER_DESCRIPTION,
        otherCloneUrl: ATTACKER_CLONE_URL,
        otherPubkey: ATTACKER_PUBKEY,
      });

      gitRequests.length = 0;
      await page.goto("/");
      await rowFor(page, ATTACKER_DESCRIPTION)
        .getByRole("link", { name: REPO_NAME })
        .click();
      await expect(page).toHaveURL(/\/repos\//);
      await expectAnnouncement(page, gitRequests, {
        description: ATTACKER_DESCRIPTION,
        cloneUrl: ATTACKER_CLONE_URL,
        pubkey: ATTACKER_PUBKEY,
        otherDescription: OWNER_DESCRIPTION,
        otherCloneUrl: OWNER_CLONE_URL,
        otherPubkey: OWNER_PUBKEY,
      });

      expect(ownerHref).not.toBe(attackerHref);
      expect(ownerHref.toLowerCase()).toContain(OWNER_PUBKEY);
      expect(attackerHref.toLowerCase()).toContain(ATTACKER_PUBKEY);

      gitRequests.length = 0;
      const ownerUrl = new URL(ownerHref, "http://127.0.0.1:4173");
      const blobPath = `${ownerUrl.pathname.replace(/\/$/, "")}/blob/README.md${ownerUrl.search}`;
      await page.goto(blobPath);
      await expect
        .poll(() =>
          gitRequests.some((url) =>
            url.includes(`/git/${OWNER_PUBKEY}/${REPO_ID}.git`),
          ),
        )
        .toBe(true);
      expect(
        gitRequests.some((url) => url.includes(`/git/${ATTACKER_PUBKEY}/`)),
      ).toBe(false);
    });
  }
});

async function expectAnnouncement(
  page: Page,
  gitRequests: string[],
  expected: {
    description: string;
    cloneUrl: string;
    pubkey: string;
    otherDescription: string;
    otherCloneUrl: string;
    otherPubkey: string;
  },
) {
  await expect(
    page.getByText(expected.otherCloneUrl, { exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByText(expected.otherDescription, { exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByText(expected.description, { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText(expected.cloneUrl, { exact: true }),
  ).toBeVisible();

  await expect
    .poll(() =>
      gitRequests.some((url) =>
        url.includes(`/git/${expected.pubkey}/${REPO_ID}.git`),
      ),
    )
    .toBe(true);
  expect(
    gitRequests.some((url) => url.includes(`/git/${expected.otherPubkey}/`)),
  ).toBe(false);
}
