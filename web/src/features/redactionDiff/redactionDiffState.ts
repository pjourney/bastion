/** Pure helpers for the Interactive TLP Redaction & Classification Diff Studio. */

import type {
  Marking,
  RedactionDiffItem,
  RedactionDiffKind,
  RedactionDiffQuery,
  RedactionDiffStatus,
  RedactionDiffView,
} from "../../api/types";
import { PALETTE } from "../../styles/palette";

export const REDACTION_DIFF_TLP_OPTIONS: readonly Marking[] = [
  "tlp:clear",
  "tlp:green",
  "tlp:amber",
  "tlp:amber+strict",
  "tlp:red",
];

export const REDACTION_DIFF_KIND_PILLS: ReadonlyArray<{
  id: "all" | RedactionDiffKind;
  label: string;
}> = [
  { id: "all", label: "All" },
  { id: "entity", label: "Entities" },
  { id: "relationship", label: "Relationships" },
  { id: "assertion", label: "Assertions" },
  { id: "finding", label: "Findings" },
  { id: "source", label: "Sources" },
  { id: "note", label: "Notes" },
];

export const REDACTION_DIFF_STATUS_PILLS: ReadonlyArray<{
  id: "all" | RedactionDiffStatus;
  label: string;
}> = [
  { id: "all", label: "All" },
  { id: "kept", label: "Kept" },
  { id: "withheld", label: "Withheld" },
  { id: "pruned", label: "Pruned" },
  { id: "scrubbed", label: "Scrubbed" },
];

export const REDACTION_DIFF_PRESETS: ReadonlyArray<{
  id: string;
  label: string;
  baseline: Marking;
  target: Marking;
}> = [
  { id: "red-amber", label: "RED → AMBER", baseline: "tlp:red", target: "tlp:amber" },
  { id: "amber-green", label: "AMBER → GREEN", baseline: "tlp:amber", target: "tlp:green" },
  { id: "red-clear", label: "RED → CLEAR", baseline: "tlp:red", target: "tlp:clear" },
];

const MARKING_RANK: Record<Marking, number> = {
  unmarked: 0,
  "tlp:clear": 1,
  "tlp:green": 2,
  "tlp:amber": 3,
  "tlp:amber+strict": 4,
  "tlp:red": 5,
};

export type RedactionDiffUiState = {
  baselineTlp: Marking;
  targetTlp: Marking;
  kind: "all" | RedactionDiffKind;
  status: "all" | RedactionDiffStatus;
  query: string;
};

export function callerDiffCeiling(marking: Marking | undefined): Marking {
  if (!marking || marking === "unmarked") {
    return "tlp:clear";
  }
  return marking;
}

export function markingExceeds(candidate: Marking, ceiling: Marking): boolean {
  return MARKING_RANK[candidate] > MARKING_RANK[ceiling];
}

export function allowedDiffCeilings(callerCeiling: Marking): Marking[] {
  const ceiling = callerDiffCeiling(callerCeiling);
  return REDACTION_DIFF_TLP_OPTIONS.filter((item) => !markingExceeds(item, ceiling));
}

export function clampDiffCeiling(requested: Marking, callerCeiling: Marking): Marking {
  const allowed = allowedDiffCeilings(callerCeiling);
  if (allowed.includes(requested)) {
    return requested;
  }
  return allowed[allowed.length - 1] ?? "tlp:clear";
}

export function createInitialRedactionDiffState(
  caseMarking: Marking | undefined,
): RedactionDiffUiState {
  const baseline = callerDiffCeiling(caseMarking);
  const target = markingExceeds(baseline, "tlp:green") ? "tlp:green" : baseline;
  return {
    baselineTlp: baseline,
    targetTlp: target,
    kind: "all",
    status: "all",
    query: "",
  };
}

export function applyRedactionDiffPreset(
  current: RedactionDiffUiState,
  baseline: Marking,
  target: Marking,
  callerCeiling: Marking,
): RedactionDiffUiState {
  const nextBaseline = clampDiffCeiling(baseline, callerCeiling);
  const nextTarget = clampDiffCeiling(target, nextBaseline);
  return {
    ...current,
    baselineTlp: nextBaseline,
    targetTlp: markingExceeds(nextTarget, nextBaseline) ? nextBaseline : nextTarget,
  };
}

export function toRedactionDiffQuery(
  state: RedactionDiffUiState,
  viewerMaxTlp: Marking,
): RedactionDiffQuery {
  return {
    baseline_tlp: state.baselineTlp,
    target_tlp: state.targetTlp,
    max_tlp: viewerMaxTlp,
    kinds: state.kind === "all" ? undefined : state.kind,
  };
}

const STATUS_RANK: Record<RedactionDiffStatus, number> = {
  withheld: 0,
  pruned: 1,
  scrubbed: 2,
  kept: 3,
};

export function sortRedactionDiffItemsByStatus(
  items: readonly RedactionDiffItem[],
): RedactionDiffItem[] {
  return [...items].sort((left, right) => {
    const rank = STATUS_RANK[left.status] - STATUS_RANK[right.status];
    if (rank !== 0) {
      return rank;
    }
    return left.record_id.localeCompare(right.record_id);
  });
}

export function filterRedactionDiffItems(
  items: readonly RedactionDiffItem[],
  state: Pick<RedactionDiffUiState, "kind" | "status" | "query">,
): RedactionDiffItem[] {
  const needle = state.query.trim().toLowerCase();
  return items.filter((item) => {
    if (state.kind !== "all" && item.kind !== state.kind) {
      return false;
    }
    if (state.status !== "all" && item.status !== state.status) {
      return false;
    }
    if (needle.length === 0) {
      return true;
    }
    return (
      item.label.toLowerCase().includes(needle) ||
      item.record_id.toLowerCase().includes(needle) ||
      item.reason_code.toLowerCase().includes(needle) ||
      item.detail.toLowerCase().includes(needle)
    );
  });
}

export function formatReleaseRatio(ratio: number): string {
  return `${Math.round(ratio * 1000) / 10}%`;
}

export function statusTone(status: RedactionDiffStatus): string {
  switch (status) {
    case "kept":
      return PALETTE.success;
    case "withheld":
      return PALETTE.danger;
    case "pruned":
      return PALETTE.warning;
    case "scrubbed":
      return PALETTE.accentText;
  }
}

export function redactionDiffExportFilename(caseId: string): string {
  return `redaction-diff-${caseId.replaceAll(/[^a-zA-Z0-9._-]/g, "_")}.zip`;
}

export function summarizeVisible(view: RedactionDiffView | null): {
  kept: number;
  withheld: number;
  pruned: number;
  ratio: string;
} {
  if (!view) {
    return { kept: 0, withheld: 0, pruned: 0, ratio: "—" };
  }
  return {
    kept: view.summary.kept,
    withheld: view.summary.withheld,
    pruned: view.summary.pruned,
    ratio: formatReleaseRatio(view.summary.release_ready_ratio),
  };
}
