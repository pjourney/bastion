/** Pure helpers for the Unified Cross-Case Search Studio. */

import type {
  AppView,
  GlobalSearchProvenanceBadge,
  GlobalSearchStudioHit,
  GlobalSearchStudioKind,
  GlobalSearchStudioQuery,
  InvestigationSummary,
  Marking,
} from "../../api/types";

export const GLOBAL_SEARCH_KIND_PILLS: ReadonlyArray<{
  id: "all" | GlobalSearchStudioKind;
  label: string;
}> = [
  { id: "all", label: "All" },
  { id: "entity", label: "Entities" },
  { id: "finding", label: "Findings" },
  { id: "source", label: "Sources" },
  { id: "note", label: "Notes" },
  { id: "artifact", label: "Artifacts" },
];

export const GLOBAL_SEARCH_PROVENANCE_PILLS: readonly GlobalSearchProvenanceBadge[] = [
  "COL",
  "EXT",
  "ANL",
  "AI",
];

export const GLOBAL_SEARCH_TLP_OPTIONS: ReadonlyArray<{ id: Marking | ""; label: string }> = [
  { id: "", label: "No ceiling" },
  { id: "tlp:clear", label: "TLP:CLEAR" },
  { id: "tlp:green", label: "TLP:GREEN" },
  { id: "tlp:amber", label: "TLP:AMBER" },
  { id: "tlp:amber+strict", label: "TLP:AMBER+STRICT" },
  { id: "tlp:red", label: "TLP:RED" },
];

export const GLOBAL_SEARCH_DEBOUNCE_MS = 180;
export const GLOBAL_SEARCH_DEFAULT_LIMIT = 50;

export type GlobalSearchUiState = {
  query: string;
  kind: "all" | GlobalSearchStudioKind;
  provenance: GlobalSearchProvenanceBadge | "";
  maxTlp: Marking | "";
  caseId: string;
};

export function createInitialGlobalSearchState(maxTlp: Marking | "" = ""): GlobalSearchUiState {
  return {
    query: "",
    kind: "all",
    provenance: "",
    maxTlp,
    caseId: "",
  };
}

export function patchGlobalSearchState(
  current: GlobalSearchUiState,
  partial: Partial<GlobalSearchUiState>,
): GlobalSearchUiState {
  return { ...current, ...partial };
}

export function toGlobalSearchStudioQuery(state: GlobalSearchUiState): GlobalSearchStudioQuery {
  return {
    q: state.query,
    kinds: state.kind === "all" ? undefined : state.kind,
    provenance: state.provenance || undefined,
    max_tlp: state.maxTlp || undefined,
    case_ids: state.caseId || undefined,
    limit: GLOBAL_SEARCH_DEFAULT_LIMIT,
  };
}

export function kindCount(
  counts: Record<string, number> | undefined,
  kind: "all" | GlobalSearchStudioKind,
): number {
  if (!counts) {
    return 0;
  }
  if (kind === "all") {
    return Object.values(counts).reduce((sum, value) => sum + value, 0);
  }
  return counts[kind] ?? 0;
}

export function visibleCaseFacets(
  cases: InvestigationSummary[],
  ceiling: Marking | "",
): InvestigationSummary[] {
  if (!ceiling) {
    return cases;
  }
  return cases.filter((row) => markingRank(row.investigation.marking) <= markingRank(ceiling));
}

export function resolveStudioDeepLink(studio: string): AppView {
  switch (studio) {
    case "dossier360":
      return "dossier360";
    case "evidenceVault":
      return "evidenceVault";
    case "ontology":
      return "ontology";
    case "workspace":
      return "workspace";
    case "timeline":
      return "timeline";
    default:
      return "ontology";
  }
}

export type HighlightPart = {
  text: string;
  matched: boolean;
};

export function splitHighlightedText(text: string, terms: readonly string[]): HighlightPart[] {
  const needles = terms
    .map((term) => term.trim())
    .filter((term) => term.length > 0)
    .sort((left, right) => right.length - left.length);
  if (needles.length === 0 || text.length === 0) {
    return [{ text, matched: false }];
  }
  const lower = text.toLowerCase();
  const parts: HighlightPart[] = [];
  let cursor = 0;
  while (cursor < text.length) {
    let nextIndex = -1;
    let nextLength = 0;
    for (const needle of needles) {
      const found = lower.indexOf(needle.toLowerCase(), cursor);
      if (found === -1) {
        continue;
      }
      if (nextIndex === -1 || found < nextIndex || (found === nextIndex && needle.length > nextLength)) {
        nextIndex = found;
        nextLength = needle.length;
      }
    }
    if (nextIndex === -1) {
      parts.push({ text: text.slice(cursor), matched: false });
      break;
    }
    if (nextIndex > cursor) {
      parts.push({ text: text.slice(cursor, nextIndex), matched: false });
    }
    parts.push({ text: text.slice(nextIndex, nextIndex + nextLength), matched: true });
    cursor = nextIndex + nextLength;
  }
  return parts;
}

export function openHitSelection(hit: GlobalSearchStudioHit): {
  caseId: string;
  view: AppView;
  selectedEntityId: string | null;
} {
  return {
    caseId: hit.case_id,
    view: resolveStudioDeepLink(hit.deep_link_studio),
    selectedEntityId: hit.kind === "entity" ? hit.record_id : null,
  };
}

function markingRank(marking: Marking): number {
  switch (marking) {
    case "unmarked":
      return 0;
    case "tlp:clear":
      return 1;
    case "tlp:green":
      return 2;
    case "tlp:amber":
      return 3;
    case "tlp:amber+strict":
      return 4;
    case "tlp:red":
      return 5;
  }
}
