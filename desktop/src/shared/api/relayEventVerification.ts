import { verifyEvent } from "nostr-tools/pure";

import type { RelayEvent } from "@/shared/api/types";

let mockRelayVerificationDisabled = false;

/**
 * Lets the in-process E2E mock relay deliver events with placeholder
 * signatures. Has no effect outside dev and E2E builds.
 */
export function disableRelayEventVerificationForMockRelay(): void {
  if (import.meta.env?.DEV || import.meta.env?.MODE === "e2e") {
    mockRelayVerificationDisabled = true;
  }
}

/**
 * Returns true only when the inbound relay event's id matches its contents
 * and its signature verifies against its pubkey. A relay (or anyone writing
 * on the socket) can otherwise present any content under any member's pubkey.
 */
export function isAuthenticRelayEvent(event: unknown): event is RelayEvent {
  if (typeof event !== "object" || event === null) {
    return false;
  }
  if (mockRelayVerificationDisabled) {
    return true;
  }
  try {
    return verifyEvent(event as RelayEvent);
  } catch {
    return false;
  }
}
