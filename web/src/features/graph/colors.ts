/** Entity-kind and overlay color tokens for the graph canvas. */

import { PALETTE } from "../../styles/palette";

const KIND_COLORS: Record<string, string> = {
  domain: "#6d93c4",
  ip: "#4f9a78",
  email: "#c49a55",
  person: "#b79bc8",
  organization: "#8a7bb8",
  url: "#6aa8b8",
  phone: "#c48472",
  username: "#7aa890",
  certificate: "#d4bc86",
  asn: "#c9b36a",
  hash: "#a8b0ba",
  file: "#8b9aa4",
  host: "#5aa39a",
  network: "#6d9ec4",
};

const COMMUNITY_PALETTE: string[] = [
  "#6d93c4",
  "#4f9a78",
  "#c49a55",
  "#8a7bb8",
  "#c48472",
  "#5aa39a",
  "#b79bc8",
  "#c9b36a",
  "#7aa890",
  "#d4bc86",
  "#6d9ec4",
  "#c98a8a",
];

export const GRAPH_COLORS = {
  bridge: "#c48472",
  articulation: "#c47a62",
  path: "#4e80bd",
  pathEdge: "#6d93c4",
  added: "#56b88a",
  removed: "var(--danger)",
  retained: "var(--text-faint)",
  hover: PALETTE.text,
  selected: "#8fb0d4",
  edge: PALETTE.borderStrong,
  edgeLabel: PALETTE.textFaint,
  arrow: PALETTE.textMuted,
  suggested: "#7d8b9e",
  suggestedActive: "#a8bdd4",
} as const;

export function kindColor(kind: string): string {
  const key = kind.trim().toLowerCase();
  return KIND_COLORS[key] ?? PALETTE.textMuted;
}

export function communityColor(communityId: number): string {
  const index = ((communityId % COMMUNITY_PALETTE.length) + COMMUNITY_PALETTE.length) % COMMUNITY_PALETTE.length;
  return COMMUNITY_PALETTE[index] ?? PALETTE.textMuted;
}
