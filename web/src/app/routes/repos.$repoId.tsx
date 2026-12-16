import { createFileRoute } from "@tanstack/react-router";
import { RepoDetailPage } from "@/features/repos/ui/RepoDetailPage";
import { validateRepoSearch } from "@/features/repos/use-repos";

export const Route = createFileRoute("/repos/$repoId")({
  validateSearch: validateRepoSearch,
  component: RepoDetailPage,
});
