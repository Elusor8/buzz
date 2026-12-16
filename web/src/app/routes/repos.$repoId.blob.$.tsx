import { createFileRoute } from "@tanstack/react-router";
import { RepoBlobPage } from "@/features/repos/ui/RepoBlobViewer";
import { validateRepoSearch } from "@/features/repos/use-repos";

export const Route = createFileRoute("/repos/$repoId/blob/$")({
  validateSearch: validateRepoSearch,
  component: RepoBlobPage,
});
