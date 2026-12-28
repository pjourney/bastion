import { describe, expect, it } from "vitest";
import type { InvestigationSummary } from "../../api/types";
import {
  createInitialGlobalSearchState,
  kindCount,
  openHitSelection,
  resolveStudioDeepLink,
  splitHighlightedText,
  toGlobalSearchStudioQuery,
  visibleCaseFacets,
} from "./globalSearchState";

function summary(id: string, name: string, marking: InvestigationSummary["investigation"]["marking"]): InvestigationSummary {
  return {
    investigation: {
      id,
      name,
      description: "",
      tags: [],
      marking,
      created_at: "2024-01-01T00:00:00Z",
      updated_at: "2024-01-01T00:00:00Z",
    },
    page_count: 0,
    source_count: 0,
    finding_count: 0,
    entity_count: 1,
  };
}

describe("globalSearchState", () => {
  it("builds a studio query from pill state", () => {
    const state = {
      ...createInitialGlobalSearchState("tlp:green"),
      query: "example.com",
      kind: "finding" as const,
      provenance: "ANL" as const,
      caseId: "case-1",
    };
    expect(toGlobalSearchStudioQuery(state)).toEqual({
      q: "example.com",
      kinds: "finding",
      provenance: "ANL",
      max_tlp: "tlp:green",
      case_ids: "case-1",
      limit: 50,
    });
  });

  it("counts kinds including the all bucket", () => {
    const counts = { entity: 2, finding: 1 };
    expect(kindCount(counts, "all")).toBe(3);
    expect(kindCount(counts, "entity")).toBe(2);
    expect(kindCount(counts, "note")).toBe(0);
  });

  it("hides above-ceiling cases from facet chips", () => {
    const cases = [
      summary("a", "Alpha", "tlp:green"),
      summary("b", "Bravo", "tlp:red"),
    ];
    expect(visibleCaseFacets(cases, "tlp:green").map((row) => row.investigation.name)).toEqual([
      "Alpha",
    ]);
  });

  it("splits snippets into safe highlight parts without HTML", () => {
    const parts = splitHighlightedText("Mail gap on example.com", ["example.com", "mail"]);
    expect(parts.some((part) => part.matched && part.text.toLowerCase() === "example.com")).toBe(
      true,
    );
    expect(parts.map((part) => part.text).join("")).toBe("Mail gap on example.com");
    expect(JSON.stringify(parts)).not.toContain("<");
  });

  it("maps deep links onto studio views", () => {
    expect(resolveStudioDeepLink("dossier360")).toBe("dossier360");
    expect(resolveStudioDeepLink("evidenceVault")).toBe("evidenceVault");
    expect(
      openHitSelection({
        case_id: "case-1",
        case_title: "Alpha",
        kind: "entity",
        record_id: "ent-1",
        title: "example.com",
        subtitle: "domain",
        snippet: "example.com",
        matched_terms: ["example.com"],
        provenance: "COL",
        tlp: "tlp:green",
        admiralty: null,
        score: 10,
        updated_at: "2024-01-01T00:00:00Z",
        deep_link_studio: "dossier360",
      }),
    ).toEqual({
      caseId: "case-1",
      view: "dossier360",
      selectedEntityId: "ent-1",
    });
  });
});
