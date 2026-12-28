import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { Entity } from "../../api/types";
import { EntityActionBar } from "./EntityActionBar";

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

describe("EntityActionBar", () => {
  it("shows the selected entity identity, kind, and TLP badge", () => {
    render(
      <EntityActionBar
        entity={entity}
        caseMarking="tlp:amber"
        onOpenDossier360={() => undefined}
        onSearchAround={() => undefined}
        onOpenTimeline={() => undefined}
        onCrossCaseSweep={() => undefined}
        onCheckContradictions={() => undefined}
        onClearSelection={() => undefined}
      />,
    );
    expect(screen.getByTestId("entity-action-bar")).toBeInTheDocument();
    expect(screen.getByTestId("entity-action-bar-name")).toHaveTextContent("Example Domain");
    expect(screen.getByText("domain")).toBeInTheDocument();
    expect(screen.getByTestId("marking-pill")).toHaveTextContent("TLP:AMBER");
  });

  it("fires each contextual action for the selected entity", async () => {
    const user = userEvent.setup();
    const onOpenDossier360 = vi.fn();
    const onSearchAround = vi.fn();
    const onOpenTimeline = vi.fn();
    const onCrossCaseSweep = vi.fn();
    const onCheckContradictions = vi.fn();
    const onClearSelection = vi.fn();
    render(
      <EntityActionBar
        entity={entity}
        caseMarking="tlp:green"
        onOpenDossier360={onOpenDossier360}
        onSearchAround={onSearchAround}
        onOpenTimeline={onOpenTimeline}
        onCrossCaseSweep={onCrossCaseSweep}
        onCheckContradictions={onCheckContradictions}
        onClearSelection={onClearSelection}
      />,
    );
    await user.click(screen.getByTestId("entity-action-dossier360"));
    await user.click(screen.getByTestId("entity-action-search-around"));
    await user.click(screen.getByTestId("entity-action-timeline"));
    await user.click(screen.getByTestId("entity-action-cross-case"));
    await user.click(screen.getByTestId("entity-action-contradictions"));
    await user.click(screen.getByTestId("entity-action-clear"));
    expect(onOpenDossier360).toHaveBeenCalledWith("e1");
    expect(onSearchAround).toHaveBeenCalledWith("e1");
    expect(onOpenTimeline).toHaveBeenCalledWith("e1");
    expect(onCrossCaseSweep).toHaveBeenCalledWith("e1");
    expect(onCheckContradictions).toHaveBeenCalledWith("e1");
    expect(onClearSelection).toHaveBeenCalledTimes(1);
  });
});
