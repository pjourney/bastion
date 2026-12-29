/** Pure investigation-board canvas state. No localStorage. */

import type {
  BoardConnectorStyle,
  BoardNodeKind,
  BoardSnapshot,
  BoardSnapshotConnector,
  BoardSnapshotNode,
  BoardViewport,
  PutBoardRequest,
} from "../../api/types";

export const BOARD_CARD_WIDTH = 180;
export const BOARD_CARD_HEIGHT = 72;
export const BOARD_NOTE_WIDTH = 168;
export const BOARD_NOTE_HEIGHT = 96;
export const MIN_BOARD_ZOOM = 0.25;
export const MAX_BOARD_ZOOM = 3;
export const DEFAULT_FRAME_WIDTH = 280;
export const DEFAULT_FRAME_HEIGHT = 180;
export const DEFAULT_FRAME_COLOR = "#3a4356";

export type BoardTool = "select" | "connect" | "note" | "frame";

export type BoardDraft = {
  title: string;
  description: string;
  viewport: BoardViewport;
  nodes: BoardSnapshotNode[];
  connectors: BoardSnapshotConnector[];
};

export function emptyViewport(): BoardViewport {
  return { x: 0, y: 0, zoom: 1 };
}

export function snapshotToDraft(snapshot: BoardSnapshot): BoardDraft {
  return {
    title: snapshot.board.title,
    description: snapshot.board.description,
    viewport: { ...snapshot.board.viewport },
    nodes: snapshot.nodes.map((row) => ({
      ...row,
      node: { ...row.node, kind: { ...row.node.kind } },
    })),
    connectors: snapshot.connectors.map((row) => ({
      ...row,
      connector: { ...row.connector },
    })),
  };
}

export function draftToPutBody(draft: BoardDraft): PutBoardRequest {
  return {
    title: draft.title,
    description: draft.description,
    viewport: draft.viewport,
    nodes: draft.nodes.map((row) => ({
      id: row.node.id,
      kind: row.node.kind,
      x: row.node.x,
      y: row.node.y,
      pinned: row.node.pinned,
      group_id: row.node.group_id,
    })),
    connectors: draft.connectors.map((row) => ({
      id: row.connector.id,
      from_node_id: row.connector.from_node_id,
      to_node_id: row.connector.to_node_id,
      label: row.connector.label,
      style: row.connector.style,
      confidence: row.connector.confidence,
    })),
  };
}

export function clampZoom(zoom: number): number {
  if (!Number.isFinite(zoom)) {
    return 1;
  }
  return Math.min(MAX_BOARD_ZOOM, Math.max(MIN_BOARD_ZOOM, zoom));
}

export function panViewport(viewport: BoardViewport, dx: number, dy: number): BoardViewport {
  return {
    x: viewport.x + dx,
    y: viewport.y + dy,
    zoom: clampZoom(viewport.zoom),
  };
}

export function zoomViewport(viewport: BoardViewport, factor: number): BoardViewport {
  return {
    ...viewport,
    zoom: clampZoom(viewport.zoom * factor),
  };
}

export function contentBounds(nodes: BoardSnapshotNode[]): {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
} {
  if (nodes.length === 0) {
    return { minX: 0, minY: 0, maxX: 240, maxY: 120 };
  }
  let minX = Number.POSITIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;
  for (const row of nodes) {
    const size = nodeSize(row.node.kind);
    minX = Math.min(minX, row.node.x);
    minY = Math.min(minY, row.node.y);
    maxX = Math.max(maxX, row.node.x + size.width);
    maxY = Math.max(maxY, row.node.y + size.height);
  }
  return { minX, minY, maxX, maxY };
}

export function fitViewport(
  draft: BoardDraft,
  canvasWidth: number,
  canvasHeight: number,
  pad = 32,
): BoardViewport {
  const bounds = contentBounds(draft.nodes);
  const contentWidth = Math.max(1, bounds.maxX - bounds.minX);
  const contentHeight = Math.max(1, bounds.maxY - bounds.minY);
  const availableWidth = Math.max(1, canvasWidth - pad * 2);
  const availableHeight = Math.max(1, canvasHeight - pad * 2);
  const zoom = clampZoom(Math.min(1, availableWidth / contentWidth, availableHeight / contentHeight));
  return {
    x: pad - bounds.minX * zoom + Math.max(0, (availableWidth - contentWidth * zoom) / 2),
    y: pad - bounds.minY * zoom + Math.max(0, (availableHeight - contentHeight * zoom) / 2),
    zoom,
  };
}

export function nodeSize(kind: BoardNodeKind): { width: number; height: number } {
  if (kind.type === "group_frame") {
    return { width: kind.width, height: kind.height };
  }
  if (kind.type === "sticky_note") {
    return { width: BOARD_NOTE_WIDTH, height: BOARD_NOTE_HEIGHT };
  }
  return { width: BOARD_CARD_WIDTH, height: BOARD_CARD_HEIGHT };
}

export function nodeCenter(row: BoardSnapshotNode): { x: number; y: number } {
  const size = nodeSize(row.node.kind);
  return { x: row.node.x + size.width / 2, y: row.node.y + size.height / 2 };
}

export function nodeRect(row: BoardSnapshotNode): {
  x: number;
  y: number;
  width: number;
  height: number;
} {
  const size = nodeSize(row.node.kind);
  return { x: row.node.x, y: row.node.y, width: size.width, height: size.height };
}

export function pointInRect(
  x: number,
  y: number,
  rect: { x: number; y: number; width: number; height: number },
  pad = 0,
): boolean {
  return (
    x >= rect.x - pad &&
    x <= rect.x + rect.width + pad &&
    y >= rect.y - pad &&
    y <= rect.y + rect.height + pad
  );
}

export function rectBorderPoint(
  row: BoardSnapshotNode,
  towardX: number,
  towardY: number,
): { x: number; y: number } {
  const rect = nodeRect(row);
  const cx = rect.x + rect.width / 2;
  const cy = rect.y + rect.height / 2;
  const dx = towardX - cx;
  const dy = towardY - cy;
  if (dx === 0 && dy === 0) {
    return { x: cx, y: cy };
  }
  const scaleX = dx === 0 ? Number.POSITIVE_INFINITY : rect.width / 2 / Math.abs(dx);
  const scaleY = dy === 0 ? Number.POSITIVE_INFINITY : rect.height / 2 / Math.abs(dy);
  const scale = Math.min(scaleX, scaleY);
  return { x: cx + dx * scale, y: cy + dy * scale };
}

export function edgeLabelPoint(
  from: BoardSnapshotNode,
  to: BoardSnapshotNode,
  nodes: BoardSnapshotNode[],
): { x: number; y: number } | null {
  const start = nodeCenter(from);
  const end = nodeCenter(to);
  const midX = (start.x + end.x) / 2;
  const midY = (start.y + end.y) / 2;
  const dx = end.x - start.x;
  const dy = end.y - start.y;
  const length = Math.hypot(dx, dy) || 1;
  const nx = -dy / length;
  const ny = dx / length;
  const candidates = [
    { x: midX, y: midY - 8 },
    { x: midX + nx * 16, y: midY + ny * 16 },
    { x: midX - nx * 16, y: midY - ny * 16 },
    { x: midX + nx * 28, y: midY + ny * 28 },
    { x: midX - nx * 28, y: midY - ny * 28 },
  ];
  for (const point of candidates) {
    const blocked = nodes.some((row) => pointInRect(point.x, point.y, nodeRect(row), 6));
    if (!blocked) {
      return point;
    }
  }
  return null;
}

export function nodeSubtitle(row: BoardSnapshotNode): string {
  if (row.node.kind.type === "sticky_note") {
    return row.body;
  }
  return row.body || row.node.kind.type;
}

export function moveDraftNode(draft: BoardDraft, nodeId: string, x: number, y: number): BoardDraft {
  return {
    ...draft,
    nodes: draft.nodes.map((row) =>
      row.node.id === nodeId ? { ...row, node: { ...row.node, x, y } } : row,
    ),
  };
}

export function nextLocalId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `00000000-0000-4000-8000-${Date.now().toString(16).padStart(12, "0")}`;
}

export function addStickyNote(
  draft: BoardDraft,
  boardId: string,
  title: string,
  body: string,
  x: number,
  y: number,
): BoardDraft {
  const id = nextLocalId();
  const node: BoardSnapshotNode = {
    node: {
      id,
      board_id: boardId,
      kind: { type: "sticky_note", title, body },
      x,
      y,
      pinned: false,
      group_id: null,
      provenance: "analyst",
    },
    title,
    body,
    redacted: false,
    marking: "unmarked",
  };
  return { ...draft, nodes: [...draft.nodes, node] };
}

export function updateStickyNote(
  draft: BoardDraft,
  nodeId: string,
  title: string,
  body: string,
): BoardDraft {
  return {
    ...draft,
    nodes: draft.nodes.map((row) => {
      if (row.node.id !== nodeId || row.node.kind.type !== "sticky_note") {
        return row;
      }
      return {
        ...row,
        title,
        body,
        node: {
          ...row.node,
          kind: { type: "sticky_note", title, body },
        },
      };
    }),
  };
}

export function updateGroupFrame(
  draft: BoardDraft,
  nodeId: string,
  label: string,
): BoardDraft {
  return {
    ...draft,
    nodes: draft.nodes.map((row) => {
      if (row.node.id !== nodeId || row.node.kind.type !== "group_frame") {
        return row;
      }
      return {
        ...row,
        title: label,
        node: {
          ...row.node,
          kind: { ...row.node.kind, label },
        },
      };
    }),
  };
}

export function addGroupFrame(
  draft: BoardDraft,
  boardId: string,
  label: string,
  x: number,
  y: number,
): BoardDraft {
  const id = nextLocalId();
  const node: BoardSnapshotNode = {
    node: {
      id,
      board_id: boardId,
      kind: {
        type: "group_frame",
        label,
        width: DEFAULT_FRAME_WIDTH,
        height: DEFAULT_FRAME_HEIGHT,
        color: DEFAULT_FRAME_COLOR,
      },
      x,
      y,
      pinned: false,
      group_id: null,
      provenance: "analyst",
    },
    title: label,
    body: "",
    redacted: false,
    marking: "unmarked",
  };
  return { ...draft, nodes: [...draft.nodes, node] };
}

export function connectDraftNodes(
  draft: BoardDraft,
  boardId: string,
  fromNodeId: string,
  toNodeId: string,
  label: string,
  style: BoardConnectorStyle = "solid",
): BoardDraft {
  if (fromNodeId === toNodeId) {
    return draft;
  }
  const connector: BoardSnapshotConnector = {
    connector: {
      id: nextLocalId(),
      board_id: boardId,
      from_node_id: fromNodeId,
      to_node_id: toNodeId,
      label,
      style,
      provenance: "analyst",
      confidence: null,
    },
    redacted: false,
  };
  return { ...draft, connectors: [...draft.connectors, connector] };
}

export function entityIdOf(row: BoardSnapshotNode): string | null {
  return row.node.kind.type === "entity" ? row.node.kind.entity_id : null;
}

export function sortDraftNodes(nodes: BoardSnapshotNode[]): BoardSnapshotNode[] {
  return [...nodes].sort((left, right) => left.node.id.localeCompare(right.node.id));
}

export function boardRouteCards(nodes: BoardSnapshotNode[]): {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
}[] {
  return nodes
    .filter((row) => row.node.kind.type !== "group_frame")
    .map((row) => {
      const rect = nodeRect(row);
      return { id: row.node.id, x: rect.x, y: rect.y, width: rect.width, height: rect.height };
    });
}

export function boardRouteEdges(connectors: BoardSnapshotConnector[]): {
  id: string;
  fromId: string;
  toId: string;
  label: string;
}[] {
  return connectors.map((row) => ({
    id: row.connector.id,
    fromId: row.connector.from_node_id,
    toId: row.connector.to_node_id,
    label: row.connector.label,
  }));
}
