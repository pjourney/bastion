import { describe, expect, it } from "vitest";
import type { BoardSnapshot } from "../../api/types";
import {
  addGroupFrame,
  addStickyNote,
  connectDraftNodes,
  draftToPutBody,
  edgeLabelPoint,
  fitViewport,
  moveDraftNode,
  nodeSubtitle,
  snapshotToDraft,
  updateStickyNote,
} from "./boardState";
import { escapeXml, renderBoardSvg } from "./boardExport";

function snapshotFixture(): BoardSnapshot {
  return {
    board: {
      id: "board-1",
      investigation_id: "case-1",
      title: "Link chart",
      description: "",
      marking: "unmarked",
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
      viewport: { x: 0, y: 0, zoom: 1 },
    },
    nodes: [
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
        entity: {
          id: "ent-1",
          short_ref: "E-1",
          kind: "domain",
          value: "example.com",
          label: "",
          provenance: "collected",
          marking: "unmarked",
        },
      },
    ],
    connectors: [],
    redacted_node_count: 0,
    board_redacted: false,
  };
}

describe("boardState", () => {
  it("round-trips a snapshot into a persist payload", () => {
    const draft = snapshotToDraft(snapshotFixture());
    const moved = moveDraftNode(draft, "node-entity", 90, 70);
    const withNote = addStickyNote(moved, "board-1", "Lead", "check later", 240, 48);
    const withFrame = addGroupFrame(withNote, "board-1", "Cluster", 20, 20);
    const note = withFrame.nodes.find((row) => row.node.kind.type === "sticky_note");
    expect(note?.node.provenance).toBe("analyst");
    const edited = updateStickyNote(withFrame, note?.node.id ?? "", "Lead", "updated");
    const connected = connectDraftNodes(
      edited,
      "board-1",
      "node-entity",
      note?.node.id ?? "",
      "see note",
      "dashed",
    );
    const payload = draftToPutBody(connected);
    expect(payload.nodes).toHaveLength(3);
    expect(payload.connectors).toHaveLength(1);
    expect(payload.nodes.some((node) => node.kind.type === "sticky_note")).toBe(true);
  });

  it("escapes SVG text and keeps analyst notes labelled", () => {
    const draft = addStickyNote(
      snapshotToDraft(snapshotFixture()),
      "board-1",
      "<script>alert(1)</script>",
      "a&b",
      200,
      40,
    );
    const svg = renderBoardSvg(draft);
    expect(svg).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(svg).not.toContain("<script>alert(1)</script>");
    expect(svg).toContain("ANL");
    expect(escapeXml(`A&B<"'>`)).toBe("A&amp;B&lt;&quot;&apos;&gt;");
  });

  it("exports SVG connectors as the same orthogonal routes used on the canvas", () => {
    const draft = snapshotToDraft(snapshotFixture());
    const origin = draft.nodes[0];
    expect(origin).toBeDefined();
    if (!origin) {
      return;
    }
    const withHop = connectDraftNodes(
      {
        ...draft,
        nodes: [
          origin,
          {
            ...origin,
            node: { ...origin.node, id: "node-mid", x: 324, y: 48 },
            title: "mid.example",
          },
          {
            ...origin,
            node: { ...origin.node, id: "node-far", x: 600, y: 48 },
            title: "far.example",
          },
        ],
      },
      "board-1",
      "node-entity",
      "node-far",
      "related",
    );
    const svg = renderBoardSvg(withHop);
    expect(svg).toContain("<polyline ");
    expect(svg).not.toMatch(/<line /);
  });

  it("keeps empty analyst notes from showing the raw node kind", () => {
    const draft = addStickyNote(snapshotToDraft(snapshotFixture()), "board-1", "Lead", "", 240, 48);
    const note = draft.nodes.find((row) => row.node.kind.type === "sticky_note");
    expect(note).toBeDefined();
    if (!note) {
      return;
    }
    expect(nodeSubtitle(note)).toBe("");
    const entity = draft.nodes.find((row) => row.node.kind.type === "entity");
    expect(entity).toBeDefined();
    if (!entity) {
      return;
    }
    const label = edgeLabelPoint(entity, note, draft.nodes);
    expect(label === null || Number.isFinite(label.x)).toBe(true);
  });

  it("fits a wide seeded grid into the canvas", () => {
    const draft = snapshotToDraft(snapshotFixture());
    const origin = draft.nodes[0];
    expect(origin).toBeDefined();
    if (!origin) {
      return;
    }
    const fitted = fitViewport(
      {
        ...draft,
        nodes: [
          {
            ...origin,
            node: { ...origin.node, x: 48, y: 48 },
          },
          {
            ...origin,
            node: { ...origin.node, id: "node-far", x: 900, y: 400 },
          },
        ],
      },
      640,
      360,
    );
    expect(fitted.zoom).toBeLessThan(1);
    expect(fitted.zoom).toBeGreaterThanOrEqual(0.25);
  });
});
