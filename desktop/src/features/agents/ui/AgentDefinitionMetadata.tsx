import type { RespondToMode } from "@/shared/api/types";
import { cn } from "@/shared/lib/cn";

const RESPOND_TO_LABELS: Record<RespondToMode, string> = {
  "owner-only": "Only you",
  anyone: "Anyone",
  allowlist: "Selected people",
};

export function AgentDefinitionMetadata({
  className,
  isBuiltIn,
  model,
  respondTo,
  runtime,
}: {
  className?: string;
  isBuiltIn: boolean;
  model: string | null;
  /** When provided, shows who can send the agent instructions; null reads as owner-only. */
  respondTo?: RespondToMode | null;
  runtime: string | null;
}) {
  const items = [
    {
      label: "Type",
      value: isBuiltIn ? "Built-in agent" : "Custom agent",
    },
    {
      label: "Preferred model",
      value: model ?? "Use app default",
    },
    {
      label: "Preferred runtime",
      value: runtime ?? "Use app default",
    },
    ...(respondTo === undefined
      ? []
      : [
          {
            label: "Who can send instructions",
            value: RESPOND_TO_LABELS[respondTo ?? "owner-only"],
          },
        ]),
  ];

  return (
    <div
      className={cn("rounded-lg border border-border/70 bg-card/70", className)}
      data-testid="agent-definition-metadata"
    >
      <div
        className={cn(
          "grid",
          items.length > 3 ? "sm:grid-cols-4" : "sm:grid-cols-3",
        )}
      >
        {items.map((item, index) => (
          <div
            className={cn(
              "relative px-4 py-3",
              index > 0 &&
                "border-t border-border/60 sm:border-t-0 sm:before:absolute sm:before:bottom-3 sm:before:left-0 sm:before:top-3 sm:before:w-px sm:before:bg-border/70",
            )}
            key={item.label}
          >
            <p className="text-xs font-semibold text-muted-foreground">
              {item.label}
            </p>
            <p className="mt-2 text-sm font-medium text-foreground">
              {item.value}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
}
