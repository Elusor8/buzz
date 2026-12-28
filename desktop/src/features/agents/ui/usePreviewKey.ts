import * as React from "react";

let nextPreviewKey = 0;

/** A React key that changes whenever the preview object does. */
export function usePreviewKey(preview: unknown): number {
  // biome-ignore lint/correctness/useExhaustiveDependencies: the preview is the trigger
  return React.useMemo(() => ++nextPreviewKey, [preview]);
}
