import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import type { BoardSnapshot, InvestigationBoard, PutBoardRequest } from "../../api/types";
import { BoardStudio } from "./BoardStudio";

function boardFixture(): InvestigationBoard {
  return {
    id: "board-1",
    investigation_id: "case-1",
    title: "Link chart",
    description: "",
    marking: "unmarked",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    viewport: { x: 0, y: 0, zoom: 1 },
  };
}

function snapshotFixture(withNote = false): BoardSnapshot {
  const nodes: BoardSnapshot["nodes"] = [
    {
      node: {
        id: "node-entity",
        board_id: "board-1",
        kind: { type: "entity", entity_id: "ent-1" },
        x: 48,
        y: 48,
        pinned: true,
        group_id: null,
        provenance: "collected",
      },
      title: "example.com",
      body: "example.com",
      redacted: false,
      marking: "unmarked",
    },
  ];
  if (withNote) {
    nodes.push({
      node: {
        id: "node-note",
        board_id: "board-1",
        kind: { type: "sticky_note", title: "Lead", body: "follow up" },
        x: 260,
        y: 48,
        pinned: false,
        group_id: null,
        provenance: "analyst",
      },
      title: "Lead",
      body: "follow up",
      redacted: false,
      marking: "unmarked",
    });
  }
  return {
    board: boardFixture(),
    nodes,
    connectors: [],
    redacted_node_count: 0,
    board_redacted: false,
  };
}

describe("BoardStudio", () => {
  it("loads a board, auto-layouts the case, and saves an analyst note", async () => {
    const user = userEvent.setup();
    const listBoards = vi.fn(async () => [boardFixture()]);
    const getBoard = vi.fn(async () => snapshotFixture());
    const seedBoard = vi.fn(async () => snapshotFixture());
    const putBoard = vi.fn(
      async (_caseId: string, _boardId: string, _body: PutBoardRequest) => snapshotFixture(true),
    );
    const createBoard = vi.fn(async () => boardFixture());
    const client = {
      listBoards,
      getBoard,
      seedBoard,
      putBoard,
      createBoard,
    } as unknown as ApiClient;
    const onSelectEntity = vi.fn();

    render(
      <BoardStudio
        client={client}
        caseId="case-1"
        caseMarking="tlp:green"
        onSelectEntity={onSelectEntity}
      />,
    );

    expect(await screen.findByTestId("board-studio")).toBeInTheDocument();
    await waitFor(() => expect(getBoard).toHaveBeenCalled());
    expect(screen.getByTestId("board-card")).toHaveTextContent("example.com");

    await user.click(screen.getByTestId("board-card"));
    expect(onSelectEntity).toHaveBeenCalledWith("ent-1");

    await user.click(screen.getByTestId("board-autolayout"));
    await waitFor(() => expect(seedBoard).toHaveBeenCalledWith("case-1", "board-1"));

    await user.click(screen.getByTestId("board-add-note"));
    await user.click(screen.getByTestId("board-canvas"));
    expect(await screen.findByTestId("board-note")).toHaveTextContent("ANL");

    await user.click(screen.getByTestId("board-save"));
    await waitFor(() => expect(putBoard).toHaveBeenCalled());
    const putBody = putBoard.mock.calls[0]?.[2];
    expect(putBody?.nodes.some((node) => node.kind.type === "sticky_note")).toBe(true);
  });
});
