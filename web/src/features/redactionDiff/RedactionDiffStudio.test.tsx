import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import type { RedactionDiffView } from "../../api/types";
import { RedactionDiffStudio } from "./RedactionDiffStudio";

vi.mock("../../api/client", async () => {
  const actual = await vi.importActual<typeof import("../../api/client")>("../../api/client");
  return {
    ...actual,
    triggerBlobDownload: vi.fn(),
  };
});

function viewFixture(): RedactionDiffView {
  return {
    case_id: "case-1",
    case_name: "Diff Case",
    viewer_max_tlp: "tlp:red",
    passive_only: true,
    zero_writeback: true,
    tlp_enforced: true,
    summary: {
      kept: 2,
      withheld: 1,
      pruned: 1,
      scrubbed: 0,
      by_kind: {
        entity: 3,
        relationship: 1,
        assertion: 0,
        finding: 0,
        source: 0,
        note: 0,
      },
      release_ready_ratio: 0.5,
      baseline_tlp: "tlp:red",
      target_tlp: "tlp:green",
      effective_baseline_tlp: "tlp:red",
    },
    items: [
      {
        kind: "entity",
        record_id: "ent-green",
        label: "green.example",
        record_tlp: "tlp:green",
        provenance: "ANL",
        status: "kept",
        reason_code: "within_ceiling",
        detail: "record remains within the target release ceiling",
      },
      {
        kind: "entity",
        record_id: "ent-amber",
        label: "amber.example",
        record_tlp: "tlp:amber",
        provenance: "ANL",
        status: "withheld",
        reason_code: "tlp_above_target",
        detail: "entity marking exceeds the target release ceiling",
      },
      {
        kind: "relationship",
        record_id: "rel-1",
        label: "green.example -mentions-> amber.example",
        record_tlp: "tlp:amber",
        provenance: "ANL",
        status: "pruned",
        reason_code: "dangling_endpoint_pruned",
        detail: "relationship pruned because an endpoint entity is withheld",
      },
    ],
  };
}

describe("RedactionDiffStudio", () => {
  it("loads the diff, filters rows, and jumps to release export", async () => {
    const user = userEvent.setup();
    const getRedactionDiff = vi.fn(async () => viewFixture());
    const exportInvestigation = vi.fn(async () => ({
      blob: new Blob(["zip"]),
      filename: "case.zip",
      contentType: "application/zip",
    }));
    const onOpenStudio = vi.fn();
    const client = { getRedactionDiff, exportInvestigation } as unknown as ApiClient;
    render(
      <RedactionDiffStudio
        client={client}
        caseId="case-1"
        caseMarking="tlp:red"
        onOpenStudio={onOpenStudio}
      />,
    );
    await waitFor(() => expect(getRedactionDiff).toHaveBeenCalled());
    expect(await screen.findByTestId("redaction-diff-kept")).toHaveTextContent("2");
    expect(screen.getByTestId("redaction-diff-ratio")).toHaveTextContent("50%");
    expect(screen.getAllByTestId("redaction-diff-row")).toHaveLength(3);
    await user.click(screen.getByTestId("redaction-diff-sort-status"));
    expect(screen.getAllByTestId("redaction-diff-row")[0]).toHaveTextContent("amber.example");
    await user.click(screen.getByTestId("redaction-diff-sort-status"));
    await user.click(screen.getByTestId("redaction-diff-status-withheld"));
    expect(screen.getAllByTestId("redaction-diff-row")).toHaveLength(1);
    await user.click(screen.getByTestId("redaction-diff-status-all"));
    await user.type(screen.getByTestId("redaction-diff-search"), "mentions");
    expect(screen.getAllByTestId("redaction-diff-row")).toHaveLength(1);
    await user.click(screen.getByTestId("redaction-diff-export"));
    await waitFor(() => expect(exportInvestigation).toHaveBeenCalled());
    expect(onOpenStudio).toHaveBeenCalledWith("releaseReadiness");
  });
});
