import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import type { Investigation } from "../../api/types";
import { StudioCanvas, type StudioCanvasProps } from "./StudioCanvas";

const investigation: Investigation = {
  id: "c1",
  name: "Example Corp",
  description: "Documentation-range case",
  tags: [],
  marking: "tlp:amber",
  created_at: "2024-01-01T00:00:00Z",
  updated_at: "2024-01-02T00:00:00Z",
};

function canvasProps(overrides: Partial<StudioCanvasProps> = {}): StudioCanvasProps {
  const client = {
    getAchMatrix: vi.fn().mockResolvedValue({ hypotheses: [], evidence: [], cells: [] }),
    getBlindSpotStudio: vi.fn().mockResolvedValue({ blind_spots: [] }),
    getHealthStudio: vi.fn().mockResolvedValue({
      scorecard: { counts: { critical: 0, high: 0 } },
    }),
    listSnapshots: vi.fn().mockResolvedValue({ snapshots: [] }),
  } as unknown as ApiClient;
  return {
    view: "workspace",
    client,
    cases: [],
    activeCaseId: investigation.id,
    investigation,
    bundle: {
      entities: [],
      relationships: [],
      sources: [],
      findings: [],
      events: [],
      audit: [],
      hypothesesCount: 0,
      hypotheses: [],
      proposals: [],
    },
    verify: null,
    selectedEntityId: null,
    caseMarking: "tlp:amber",
    graphAsOf: null,
    pathSourceId: null,
    pathTargetId: null,
    egoDiffRequest: null,
    searchAroundRequest: null,
    oqlHighlightRequest: null,
    oqlPrefillQuery: null,
    oqlPrefillToken: 0,
    externalOverlayToggle: null,
    fitRequestToken: 0,
    governanceTab: "watchlists",
    governanceTabToken: 0,
    proposalReloadToken: 0,
    loadError: null,
    onSelectEntity: () => undefined,
    onChangeView: () => undefined,
    onVerified: () => undefined,
    onActivateCase: () => undefined,
    onCasesChanged: () => undefined,
    onOpenMissionCase: () => undefined,
    onOpenGovernanceTab: () => undefined,
    onNewCase: () => undefined,
    onPathSource: () => undefined,
    onPathTarget: () => undefined,
    onEgoDiffConsumed: () => undefined,
    onSearchAroundConsumed: () => undefined,
    onOqlHighlightConsumed: () => undefined,
    onExternalOverlayConsumed: () => undefined,
    onGraphAsOfConsumed: () => undefined,
    onSearchAround: () => undefined,
    onHighlightInGraph: () => undefined,
    onInspectGraphAsOf: () => undefined,
    onFitGraph: () => undefined,
    onAuthoring: () => undefined,
    onOqlPrefill: () => undefined,
    onRefreshCase: () => undefined,
    onEgoDiff: () => undefined,
    onFindPaths: () => undefined,
    onOpenDossier360: () => undefined,
    onOpenCompare: () => undefined,
    onRunPathfinderPair: () => undefined,
    compareSeedIds: [],
    compareSeedToken: 0,
    compareEntityIds: [],
    onPersistCompareEntityIds: () => undefined,
    onOpenSearchHit: () => undefined,
    onStartWorkflow: () => undefined,
    ...overrides,
  };
}

describe("StudioCanvas", () => {
  it("lazy-loads the workspace studio and waits for the overview", async () => {
    render(<StudioCanvas {...canvasProps()} />);
    expect(screen.getByTestId("studio-loading")).toBeInTheDocument();
    await waitFor(
      () => {
        expect(screen.getByTestId("overview-view")).toBeInTheDocument();
      },
      { timeout: 5000 },
    );
    expect(screen.queryByTestId("studio-loading")).not.toBeInTheDocument();
  });
});
