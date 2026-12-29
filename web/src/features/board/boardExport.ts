/** Deterministic SVG export for an investigation board. Untrusted text is escaped. */

import { provenanceBadge, triggerBlobDownload } from "../../api/client";
import { PALETTE } from "../../styles/palette";
import {
  edgeLabelPoint,
  nodeCenter,
  nodeSize,
  rectBorderPoint,
  sortDraftNodes,
  type BoardDraft,
} from "./boardState";

export function escapeXml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

export function renderBoardSvg(draft: BoardDraft): string {
  const nodes = sortDraftNodes(draft.nodes);
  const connectors = [...draft.connectors].sort((left, right) =>
    left.connector.id.localeCompare(right.connector.id),
  );
  const bounds = contentBounds(nodes);
  const pad = 48;
  const width = Math.max(320, bounds.maxX - bounds.minX + pad * 2);
  const height = Math.max(200, bounds.maxY - bounds.minY + pad * 2 + 36);
  const originX = bounds.minX - pad;
  const originY = bounds.minY - pad;
  const centers = new Map(
    nodes.map((row) => {
      const center = nodeCenter(row);
      return [row.node.id, { x: center.x - originX, y: center.y - originY + 28 }] as const;
    }),
  );

  const lines: string[] = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<svg xmlns="http://www.w3.org/2000/svg" width="${formatCoord(width)}" height="${formatCoord(height)}" viewBox="0 0 ${formatCoord(width)} ${formatCoord(height)}">`,
    `  <rect width="100%" height="100%" fill="${PALETTE.bgCanvas}"/>`,
    `  <text x="16" y="24" font-family="sans-serif" font-size="16" fill="${PALETTE.text}">${escapeXml(draft.title)}</text>`,
  ];

  for (const row of connectors) {
    const fromNode = nodes.find((node) => node.node.id === row.connector.from_node_id);
    const toNode = nodes.find((node) => node.node.id === row.connector.to_node_id);
    const fromCenter = centers.get(row.connector.from_node_id);
    const toCenter = centers.get(row.connector.to_node_id);
    if (!fromNode || !toNode || !fromCenter || !toCenter) {
      continue;
    }
    const from = rectBorderPoint(
      {
        ...fromNode,
        node: {
          ...fromNode.node,
          x: fromNode.node.x - originX,
          y: fromNode.node.y - originY + 28,
        },
      },
      toCenter.x,
      toCenter.y,
    );
    const to = rectBorderPoint(
      {
        ...toNode,
        node: {
          ...toNode.node,
          x: toNode.node.x - originX,
          y: toNode.node.y - originY + 28,
        },
      },
      fromCenter.x,
      fromCenter.y,
    );
    const stroke =
      row.connector.style === "contradicts"
        ? PALETTE.danger
        : row.connector.style === "supports"
          ? PALETTE.success
          : PALETTE.textMuted;
    const dash = row.connector.style === "dashed" || row.connector.style === "contradicts"
      ? ' stroke-dasharray="6 4"'
      : "";
    lines.push(
      `  <line x1="${formatCoord(from.x)}" y1="${formatCoord(from.y)}" x2="${formatCoord(to.x)}" y2="${formatCoord(to.y)}" stroke="${stroke}" stroke-width="1.5"${dash}/>`,
    );
    if (row.connector.label.length > 0) {
      const shiftedNodes = nodes.map((node) => ({
        ...node,
        node: {
          ...node.node,
          x: node.node.x - originX,
          y: node.node.y - originY + 28,
        },
      }));
      const shiftedFrom = shiftedNodes.find((node) => node.node.id === fromNode.node.id);
      const shiftedTo = shiftedNodes.find((node) => node.node.id === toNode.node.id);
      const labelPoint =
        shiftedFrom && shiftedTo ? edgeLabelPoint(shiftedFrom, shiftedTo, shiftedNodes) : null;
      if (labelPoint) {
        lines.push(
          `  <text x="${formatCoord(labelPoint.x)}" y="${formatCoord(labelPoint.y)}" font-family="sans-serif" font-size="11" fill="${PALETTE.textMuted}" text-anchor="middle">${escapeXml(row.connector.label)}</text>`,
        );
      }
    }
  }

  const frames = nodes.filter((row) => row.node.kind.type === "group_frame");
  for (const row of frames) {
    if (row.node.kind.type !== "group_frame") {
      continue;
    }
    const x = row.node.x - originX;
    const y = row.node.y - originY + 28;
    lines.push(
      `  <rect x="${formatCoord(x)}" y="${formatCoord(y)}" width="${formatCoord(row.node.kind.width)}" height="${formatCoord(row.node.kind.height)}" fill="${escapeXml(row.node.kind.color)}" fill-opacity="0.28" stroke="${PALETTE.borderStrong}" stroke-width="1"/>`,
    );
    lines.push(
      `  <text x="${formatCoord(x + 8)}" y="${formatCoord(y + 16)}" font-family="sans-serif" font-size="12" fill="${PALETTE.text}">${escapeXml(row.title)}</text>`,
    );
  }

  const cards = nodes.filter((row) => row.node.kind.type !== "group_frame");
  for (const row of cards) {
    const size = nodeSize(row.node.kind);
    const x = row.node.x - originX;
    const y = row.node.y - originY + 28;
    const fill = row.node.kind.type === "sticky_note" ? PALETTE.bgElevated : PALETTE.bgChrome;
    lines.push(
      `  <rect x="${formatCoord(x)}" y="${formatCoord(y)}" width="${formatCoord(size.width)}" height="${formatCoord(size.height)}" rx="4" fill="${fill}" stroke="${PALETTE.border}" stroke-width="1"/>`,
    );
    lines.push(
      `  <text x="${formatCoord(x + 8)}" y="${formatCoord(y + 22)}" font-family="sans-serif" font-size="12" fill="${PALETTE.text}">${escapeXml(row.title)}</text>`,
    );
    lines.push(
      `  <text x="${formatCoord(x + 8)}" y="${formatCoord(y + 40)}" font-family="sans-serif" font-size="10" fill="${PALETTE.textMuted}">${escapeXml(row.node.kind.type)} · ${escapeXml(provenanceBadge(row.node.provenance))}</text>`,
    );
  }

  lines.push("</svg>");
  return `${lines.join("\n")}\n`;
}

export function downloadBoardSvg(draft: BoardDraft, filename: string): void {
  const svg = renderBoardSvg(draft);
  triggerBlobDownload({
    blob: new Blob([svg], { type: "image/svg+xml;charset=utf-8" }),
    filename,
    contentType: "image/svg+xml",
  });
}

function contentBounds(nodes: BoardDraft["nodes"]): {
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

function formatCoord(value: number): string {
  if (!Number.isFinite(value)) {
    return "0";
  }
  return value.toFixed(3).replace(/\.?0+$/, "");
}
