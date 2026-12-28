import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import type { GlobalSearchStudioResponse, InvestigationSummary } from "../../api/types";
import { GlobalSearchStudio } from "./GlobalSearchStudio";

function summary(id: string, name: string): InvestigationSummary {
  return {
    investigation: {
      id,
      name,
      description: "",
      tags: [],
      marking: "tlp:green",
      created_at: "2024-01-01T00:00:00Z",
      updated_at: "2024-01-01T00:00:00Z",
    },
    page_count: 0,
    source_count: 0,
    finding_count: 0,
    entity_count: 1,
  };
}

function responseFixture(): GlobalSearchStudioResponse {
  return {
    query: {
      query: "example.com",
      case_ids: null,
      kinds: null,
      provenance: null,
      max_tlp: "tlp:green",
      min_confidence: null,
      min_admiralty: null,
      limit: 50,
    },
    total_hits: 1,
    truncated: false,
    by_kind_counts: { entity: 1 },
    by_case_counts: { "case-1": 1 },
    redacted_count: 2,
    hits: [
      {
        case_id: "case-1",
        case_title: "Alpha",
        kind: "entity",
        record_id: "ent-1",
        title: "example.com",
        subtitle: "domain · example.com",
        snippet: "notes about example.com",
        matched_terms: ["example.com"],
        provenance: "COL",
        tlp: "tlp:green",
        admiralty: null,
        score: 90,
        updated_at: "2024-01-01T00:00:00Z",
        deep_link_studio: "dossier360",
      },
    ],
  };
}

describe("GlobalSearchStudio", () => {
  it("debounces search, highlights snippets, and opens a hit in its case", async () => {
    const user = userEvent.setup();
    const searchGlobalStudio = vi.fn(async () => responseFixture());
    const onOpenHit = vi.fn();
    const client = { searchGlobalStudio } as unknown as ApiClient;
    render(
      <GlobalSearchStudio
        client={client}
        cases={[summary("case-1", "Alpha")]}
        caseMarking="tlp:green"
        onOpenHit={onOpenHit}
      />,
    );
    await user.type(screen.getByTestId("global-search-input"), "example.com");
    await waitFor(() => expect(searchGlobalStudio).toHaveBeenCalled());
    expect(await screen.findByTestId("global-search-hit")).toBeTruthy();
    expect(screen.getByTestId("global-search-redacted").textContent).toContain("2 records");
    expect(screen.getByTestId("global-search-snippet").innerHTML).toContain("<mark");
    expect(screen.getByTestId("global-search-snippet").textContent).toContain("example.com");
    await user.click(screen.getByTestId("global-search-open"));
    expect(onOpenHit).toHaveBeenCalledWith(expect.objectContaining({ record_id: "ent-1" }));
  });

  it("sends kind and provenance filters", async () => {
    const user = userEvent.setup();
    const searchGlobalStudio = vi.fn(async () => responseFixture());
    const client = { searchGlobalStudio } as unknown as ApiClient;
    render(
      <GlobalSearchStudio
        client={client}
        cases={[summary("case-1", "Alpha")]}
        caseMarking="tlp:green"
        onOpenHit={() => undefined}
      />,
    );
    await user.type(screen.getByTestId("global-search-input"), "example.com");
    await waitFor(() => expect(searchGlobalStudio).toHaveBeenCalled());
    await user.click(screen.getByTestId("global-search-kind-finding"));
    await user.click(screen.getByTestId("global-search-prov-ANL"));
    await waitFor(() =>
      expect(searchGlobalStudio).toHaveBeenLastCalledWith(
        expect.objectContaining({ kinds: "finding", provenance: "ANL" }),
        expect.anything(),
      ),
    );
  });
});
