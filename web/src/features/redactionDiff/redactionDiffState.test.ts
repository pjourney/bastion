import { describe, expect, it } from "vitest";
import type { RedactionDiffItem } from "../../api/types";
import {
  applyRedactionDiffPreset,
  createInitialRedactionDiffState,
  filterRedactionDiffItems,
  formatReleaseRatio,
  sortRedactionDiffItemsByStatus,
  toRedactionDiffQuery,
} from "./redactionDiffState";

function item(partial: Partial<RedactionDiffItem> & Pick<RedactionDiffItem, "record_id" | "label">): RedactionDiffItem {
  return {
    kind: "entity",
    record_tlp: "tlp:green",
    provenance: "ANL",
    status: "kept",
    reason_code: "within_ceiling",
    detail: "record remains within the target release ceiling",
    ...partial,
  };
}

describe("redactionDiffState", () => {
  it("defaults the target ceiling to green when the case is more sensitive", () => {
    expect(createInitialRedactionDiffState("tlp:red")).toEqual({
      baselineTlp: "tlp:red",
      targetTlp: "tlp:green",
      kind: "all",
      status: "all",
      query: "",
    });
  });

  it("builds a query with the viewer ceiling and optional kind", () => {
    const state = {
      ...createInitialRedactionDiffState("tlp:amber"),
      kind: "finding" as const,
    };
    expect(toRedactionDiffQuery(state, "tlp:amber")).toEqual({
      baseline_tlp: "tlp:amber",
      target_tlp: "tlp:green",
      max_tlp: "tlp:amber",
      kinds: "finding",
    });
  });

  it("clamps presets to the caller ceiling", () => {
    const next = applyRedactionDiffPreset(
      createInitialRedactionDiffState("tlp:green"),
      "tlp:red",
      "tlp:clear",
      "tlp:green",
    );
    expect(next.baselineTlp).toBe("tlp:green");
    expect(next.targetTlp).toBe("tlp:clear");
  });

  it("filters rows by kind, status, and search text", () => {
    const rows = [
      item({ record_id: "1", label: "green.example", status: "kept" }),
      item({
        record_id: "2",
        label: "amber.example",
        status: "withheld",
        reason_code: "tlp_above_target",
        kind: "entity",
      }),
      item({
        record_id: "3",
        label: "green mentions amber",
        kind: "relationship",
        status: "pruned",
        reason_code: "dangling_endpoint_pruned",
      }),
    ];
    expect(
      filterRedactionDiffItems(rows, { kind: "relationship", status: "all", query: "" }),
    ).toHaveLength(1);
    expect(
      filterRedactionDiffItems(rows, { kind: "all", status: "withheld", query: "amber" }),
    ).toHaveLength(1);
    expect(formatReleaseRatio(0.625)).toBe("62.5%");
  });

  it("sorts withheld and pruned rows ahead of kept rows", () => {
    const rows = [
      item({ record_id: "1", label: "green.example", status: "kept" }),
      item({ record_id: "2", label: "amber.example", status: "withheld" }),
      item({
        record_id: "3",
        label: "green mentions amber",
        kind: "relationship",
        status: "pruned",
      }),
    ];
    expect(sortRedactionDiffItemsByStatus(rows).map((row) => row.status)).toEqual([
      "withheld",
      "pruned",
      "kept",
    ]);
  });
});
