import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../api/client";
import type { AuditVerifyReport, Entity, Finding, Investigation, Proposal } from "../api/types";
import { OverviewView } from "./OverviewView";

const investigation: Investigation = {
  id: "c1",
  name: "Example Corp",
  description: "Documentation-range case",
  tags: [],
  marking: "tlp:amber",
  created_at: "2024-01-01T00:00:00Z",
  updated_at: "2024-01-02T00:00:00Z",
};

const entity: Entity = {
  id: "e1",
  investigation_id: "c1",
  seq: 1,
  kind: "domain",
  value: "example.com",
  label: "Example Domain",
  notes: "",
  provenance: "collected",
  fields: [],
  source_ids: ["s1"],
  created_at: "2024-01-01T00:00:00Z",
  updated_at: "2024-01-01T00:00:00Z",
};

const finding: Finding = {
  id: "f1",
  investigation_id: "c1",
  seq: 1,
  title: "Shared hosting",
  details: "",
  confidence: "medium",
  provenance: "analyst",
  source_ids: ["s1"],
  marking: "tlp:amber",
  created_at: "2024-01-01T00:00:00Z",
  updated_at: "2024-01-01T00:00:00Z",
};

const proposal: Proposal = {
  id: "p1",
  investigation_id: "c1",
  agent_run_id: "run-1",
  seq: 1,
  action: { action: "ADD_NOTE", body: "Review registrar" },
  status: "pending",
  created_at: "2024-01-01T00:00:00Z",
};

const verify: AuditVerifyReport = {
  investigation_id: "c1",
  name: "Example Corp",
  valid: true,
  entry_count: 2,
  head_hash: "abc123",
  first_broken_index: null,
  error: null,
};

function clientFixture(): ApiClient {
  return {
    getAchMatrix: vi.fn(async () => ({ hypotheses: [], evidence: [] })),
    getBlindSpotStudio: vi.fn(async () => ({ blind_spots: [{ finding_id: "b1" }, { finding_id: "b2" }] })),
    getHealthStudio: vi.fn(async () => ({
      scorecard: { counts: { critical: 1, high: 0 } },
    })),
    listSnapshots: vi.fn(async () => ({ snapshots: [{ id: "snap-1" }, { id: "snap-2" }] })),
    verifyAudit: vi.fn(async () => verify),
  } as unknown as ApiClient;
}

describe("OverviewView", () => {
  it("shows the recommended next-action banner and quick-start workflows", async () => {
    const user = userEvent.setup();
    const onStartWorkflow = vi.fn();
    const onOpenStudio = vi.fn();
    render(
      <OverviewView
        client={clientFixture()}
        investigation={investigation}
        entities={[entity]}
        relationships={[]}
        sourcesCount={1}
        findings={[finding]}
        eventsCount={0}
        hypothesesCount={0}
        hypotheses={[]}
        proposals={[proposal]}
        audit={[]}
        verify={verify}
        onVerified={() => undefined}
        onOpenOntology={() => undefined}
        onOpenAudit={() => undefined}
        onStartWorkflow={onStartWorkflow}
        onOpenStudio={onOpenStudio}
      />,
    );
    expect(screen.getByTestId("overview-view")).toBeInTheDocument();
    expect(screen.getByTestId("recommended-next-actions")).toBeInTheDocument();
    expect(screen.getByText("Review 1 pending AI/merge proposals")).toBeInTheDocument();
    expect(screen.getByTestId("quick-start-workflows")).toHaveTextContent("What do you want to do next?");
    expect(screen.getByTestId("overview-workflow-triage-new-target")).toBeInTheDocument();
    await user.click(screen.getByTestId("overview-workflow-start-resolve-duplicate-identities"));
    expect(onStartWorkflow).toHaveBeenCalledWith("resolve-duplicate-identities");
    await user.click(screen.getByTestId("recommendation-open-review-pending-proposals"));
    expect(onOpenStudio).toHaveBeenCalledWith("proposals");
    await waitFor(() => {
      expect(screen.getByTestId("recommendation-test-hypotheses-blind-spots")).toHaveTextContent(
        "Test 2 competing hypotheses & check blind spots",
      );
    });
  });

  it("starts triage for an empty case from the live banner", async () => {
    const user = userEvent.setup();
    const onStartWorkflow = vi.fn();
    render(
      <OverviewView
        client={clientFixture()}
        investigation={{ ...investigation, description: "" }}
        entities={[]}
        relationships={[]}
        sourcesCount={0}
        findings={[]}
        eventsCount={0}
        hypothesesCount={0}
        hypotheses={[]}
        proposals={[]}
        audit={[]}
        verify={null}
        onVerified={() => undefined}
        onOpenOntology={() => undefined}
        onOpenAudit={() => undefined}
        onStartWorkflow={onStartWorkflow}
        onOpenStudio={() => undefined}
      />,
    );
    expect(screen.getByText("No description.")).toBeInTheDocument();
    expect(screen.getByTestId("recommendation-triage-first-target")).toHaveTextContent(
      "Triage your first target",
    );
    await user.click(screen.getByTestId("recommendation-start-triage-first-target"));
    expect(onStartWorkflow).toHaveBeenCalledWith("triage-new-target");
  });
});
