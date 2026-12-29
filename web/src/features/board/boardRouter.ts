/** Pure deterministic orthogonal router for investigation-board connectors. No React. */

export const BOARD_ROUTE_PADDING = 12;
export const BOARD_ROUTE_LANE_GAP = 10;
export const BOARD_LABEL_HEIGHT = 14;
export const BOARD_LABEL_CHAR_WIDTH = 6.4;
export const BOARD_LABEL_PAD_X = 4;
export const BOARD_PORT_INSET = 8;
export const BOARD_LABEL_CARD_MARGIN = 4;
export const BOARD_OCCUPIED_LANE_COST = 14;

export type Point = {
  x: number;
  y: number;
};

export type CardRect = {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
};

export type RouteEdge = {
  id: string;
  fromId: string;
  toId: string;
  label?: string;
};

export type CardSide = "north" | "east" | "south" | "west";

export type RouteLabel = {
  text: string;
  x: number;
  y: number;
  width: number;
  height: number;
};

export type RoutedEdge = {
  id: string;
  fromId: string;
  toId: string;
  fromSide: CardSide;
  toSide: CardSide;
  lane: number;
  points: Point[];
  label: RouteLabel | null;
};

export type RouteBoardInput = {
  cards: CardRect[];
  edges: RouteEdge[];
  padding?: number;
};

type Rect = {
  x: number;
  y: number;
  width: number;
  height: number;
};

type SearchNode = {
  x: number;
  y: number;
  g: number;
  f: number;
  dir: number;
  parent: string | null;
};

const SIDE_ORDER: CardSide[] = ["east", "south", "west", "north"];
const LABEL_NUDGES: Point[] = [
  { x: 0, y: 0 },
  { x: 0, y: -16 },
  { x: 0, y: 16 },
  { x: -16, y: 0 },
  { x: 16, y: 0 },
  { x: 0, y: -28 },
  { x: 0, y: 28 },
  { x: -28, y: 0 },
  { x: 28, y: 0 },
  { x: 0, y: -40 },
  { x: 0, y: 40 },
  { x: -40, y: 0 },
  { x: 40, y: 0 },
  { x: 18, y: -18 },
  { x: -18, y: -18 },
  { x: 18, y: 18 },
  { x: -18, y: 18 },
  { x: 0, y: -52 },
  { x: 0, y: 52 },
  { x: -52, y: 0 },
  { x: 52, y: 0 },
  { x: 0, y: -64 },
  { x: 0, y: 64 },
  { x: -64, y: 0 },
  { x: 64, y: 0 },
];

export function routeBoardEdges(input: RouteBoardInput): RoutedEdge[] {
  const padding = input.padding ?? BOARD_ROUTE_PADDING;
  const cards = [...input.cards].sort((left, right) => left.id.localeCompare(right.id));
  const edges = [...input.edges].sort((left, right) => left.id.localeCompare(right.id));
  const cardById = new Map(cards.map((card) => [card.id, card]));
  const lanes = assignParallelLanes(edges);
  const occupiedLabels: Rect[] = [];
  const routed: RoutedEdge[] = [];
  const parallelBlocks = new Map<string, Point[][]>();
  const occupiedRoutes: Point[][] = [];

  for (const edge of edges) {
    const from = cardById.get(edge.fromId);
    const to = cardById.get(edge.toId);
    if (!from || !to) {
      continue;
    }
    const lane = lanes.get(edge.id) ?? 0;
    const fromSide = nearestSide(from, centerOf(to));
    const toSide = nearestSide(to, centerOf(from));
    const fromPort = portPoint(from, fromSide, lane);
    const toPort = portPoint(to, toSide, lane);
    const pairKey = parallelKey(edge.fromId, edge.toId);
    const blocked = parallelBlocks.get(pairKey) ?? [];
    const points = routeOrthogonal({
      cards,
      from,
      to,
      fromPort,
      toPort,
      fromSide,
      toSide,
      padding,
      blocked,
      occupiedRoutes,
    });
    const label = placeLabel(edge.label ?? "", points, cards, occupiedLabels);
    if (label) {
      occupiedLabels.push(labelBox(label));
    }
    routed.push({
      id: edge.id,
      fromId: edge.fromId,
      toId: edge.toId,
      fromSide,
      toSide,
      lane,
      points,
      label,
    });
    parallelBlocks.set(pairKey, [...blocked, points]);
    occupiedRoutes.push(points);
  }
  return routed;
}

export function polylinePath(points: Point[]): string {
  return points.map((point) => `${formatCoord(point.x)},${formatCoord(point.y)}`).join(" ");
}

export function labelBox(label: RouteLabel): Rect {
  return {
    x: label.x - label.width / 2,
    y: label.y - label.height / 2,
    width: label.width,
    height: label.height,
  };
}

export function segmentHitsRect(start: Point, end: Point, rect: Rect): boolean {
  if (start.x === end.x && start.y === end.y) {
    return pointInOpenRect(start, rect);
  }
  if (start.y === end.y) {
    if (start.y <= rect.y || start.y >= rect.y + rect.height) {
      return false;
    }
    const minX = Math.min(start.x, end.x);
    const maxX = Math.max(start.x, end.x);
    return maxX > rect.x && minX < rect.x + rect.width;
  }
  if (start.x === end.x) {
    if (start.x <= rect.x || start.x >= rect.x + rect.width) {
      return false;
    }
    const minY = Math.min(start.y, end.y);
    const maxY = Math.max(start.y, end.y);
    return maxY > rect.y && minY < rect.y + rect.height;
  }
  return diagonalHitsRect(start, end, rect);
}

function assignParallelLanes(edges: RouteEdge[]): Map<string, number> {
  const groups = new Map<string, RouteEdge[]>();
  for (const edge of edges) {
    const key = parallelKey(edge.fromId, edge.toId);
    const group = groups.get(key) ?? [];
    group.push(edge);
    groups.set(key, group);
  }
  const lanes = new Map<string, number>();
  for (const group of groups.values()) {
    const ordered = [...group].sort((left, right) => left.id.localeCompare(right.id));
    const mid = (ordered.length - 1) / 2;
    ordered.forEach((edge, index) => {
      lanes.set(edge.id, index - mid);
    });
  }
  return lanes;
}

function parallelKey(fromId: string, toId: string): string {
  return fromId < toId ? `${fromId}::${toId}` : `${toId}::${fromId}`;
}

function nearestSide(card: CardRect, toward: Point): CardSide {
  const center = centerOf(card);
  const dx = toward.x - center.x;
  const dy = toward.y - center.y;
  const nx = card.width === 0 ? 0 : dx / (card.width / 2);
  const ny = card.height === 0 ? 0 : dy / (card.height / 2);
  if (Math.abs(nx) > Math.abs(ny)) {
    return dx >= 0 ? "east" : "west";
  }
  if (Math.abs(ny) > Math.abs(nx)) {
    return dy >= 0 ? "south" : "north";
  }
  if (dx !== 0) {
    return dx > 0 ? "east" : "west";
  }
  if (dy !== 0) {
    return dy > 0 ? "south" : "north";
  }
  return SIDE_ORDER[0] ?? "east";
}

function portPoint(card: CardRect, side: CardSide, lane: number): Point {
  const offset = lane * BOARD_ROUTE_LANE_GAP;
  if (side === "east" || side === "west") {
    const y = clamp(card.y + card.height / 2 + offset, card.y + BOARD_PORT_INSET, card.y + card.height - BOARD_PORT_INSET);
    return { x: side === "east" ? card.x + card.width : card.x, y };
  }
  const x = clamp(card.x + card.width / 2 + offset, card.x + BOARD_PORT_INSET, card.x + card.width - BOARD_PORT_INSET);
  return { x, y: side === "south" ? card.y + card.height : card.y };
}

function routeOrthogonal(args: {
  cards: CardRect[];
  from: CardRect;
  to: CardRect;
  fromPort: Point;
  toPort: Point;
  fromSide: CardSide;
  toSide: CardSide;
  padding: number;
  blocked: Point[][];
  occupiedRoutes: Point[][];
}): Point[] {
  const fromStub = stubPoint(args.fromPort, args.fromSide, args.padding);
  const toStub = stubPoint(args.toPort, args.toSide, args.padding);
  const obstacles = args.cards.map((card) => inflate(card, args.padding));
  const grid = searchGrid({
    obstacles,
    start: fromStub,
    goal: toStub,
    blocked: args.blocked,
    occupiedRoutes: args.occupiedRoutes,
    padding: args.padding,
  });
  const middle = grid ?? fallbackDetour(fromStub, toStub, obstacles, args.padding);
  return simplifyPolyline([args.fromPort, fromStub, ...middle, toStub, args.toPort]);
}

function searchGrid(args: {
  obstacles: Rect[];
  start: Point;
  goal: Point;
  blocked: Point[][];
  occupiedRoutes: Point[][];
  padding: number;
}): Point[] | null {
  const xs = uniqueSorted([
    args.start.x,
    args.goal.x,
    ...args.obstacles.flatMap((rect) => [rect.x, rect.x + rect.width]),
    ...laneChannels(args.start.x, args.goal.x, args.padding),
    ...args.blocked.flatMap((points) => points.map((point) => point.x)),
    ...args.occupiedRoutes.flatMap((points) => points.flatMap((point) => [point.x - BOARD_ROUTE_LANE_GAP, point.x + BOARD_ROUTE_LANE_GAP])),
  ]);
  const ys = uniqueSorted([
    args.start.y,
    args.goal.y,
    ...args.obstacles.flatMap((rect) => [rect.y, rect.y + rect.height]),
    ...laneChannels(args.start.y, args.goal.y, args.padding),
    ...args.blocked.flatMap((points) => points.map((point) => point.y)),
    ...args.occupiedRoutes.flatMap((points) => points.flatMap((point) => [point.y - BOARD_ROUTE_LANE_GAP, point.y + BOARD_ROUTE_LANE_GAP])),
  ]);
  const start = { x: roundCoord(args.start.x), y: roundCoord(args.start.y) };
  const goal = { x: roundCoord(args.goal.x), y: roundCoord(args.goal.y) };
  const startKey = pointKey(start);
  const goalKey = pointKey(goal);
  const open: SearchNode[] = [
    {
      x: start.x,
      y: start.y,
      g: 0,
      f: manhattan(start, goal),
      dir: -1,
      parent: null,
    },
  ];
  const best = new Map<string, SearchNode>([[startKey, open[0]!]]);
  const closed = new Set<string>();

  while (open.length > 0) {
    open.sort(compareSearch);
    const current = open.shift();
    if (!current) {
      break;
    }
    const currentKey = pointKey(current);
    if (closed.has(currentKey)) {
      continue;
    }
    closed.add(currentKey);
    if (currentKey === goalKey) {
      return reconstruct(best, currentKey);
    }
    for (const next of neighbors(current, xs, ys)) {
      const nextKey = pointKey(next.point);
      if (closed.has(nextKey)) {
        continue;
      }
      if (pointBlocked(next.point, args.obstacles, start, goal)) {
        continue;
      }
      if (segmentBlocked(current, next.point, args.obstacles, start, goal)) {
        continue;
      }
      if (hitsBlockedLane(current, next.point, args.blocked)) {
        continue;
      }
      const bend = current.dir !== -1 && current.dir !== next.dir ? 8 : 0;
      const occupied = hitsBlockedLane(current, next.point, args.occupiedRoutes) ? BOARD_OCCUPIED_LANE_COST : 0;
      const g = current.g + manhattan(current, next.point) + bend + occupied;
      const existing = best.get(nextKey);
      if (existing && existing.g <= g) {
        continue;
      }
      const node: SearchNode = {
        x: next.point.x,
        y: next.point.y,
        g,
        f: g + manhattan(next.point, goal),
        dir: next.dir,
        parent: currentKey,
      };
      best.set(nextKey, node);
      open.push(node);
    }
  }
  return null;
}

function neighbors(current: Point, xs: number[], ys: number[]): { point: Point; dir: number }[] {
  const result: { point: Point; dir: number }[] = [];
  const xIndex = xs.indexOf(current.x);
  const yIndex = ys.indexOf(current.y);
  if (xIndex > 0) {
    result.push({ point: { x: xs[xIndex - 1]!, y: current.y }, dir: 2 });
  }
  if (xIndex >= 0 && xIndex < xs.length - 1) {
    result.push({ point: { x: xs[xIndex + 1]!, y: current.y }, dir: 0 });
  }
  if (yIndex > 0) {
    result.push({ point: { x: current.x, y: ys[yIndex - 1]! }, dir: 3 });
  }
  if (yIndex >= 0 && yIndex < ys.length - 1) {
    result.push({ point: { x: current.x, y: ys[yIndex + 1]! }, dir: 1 });
  }
  return result;
}

function reconstruct(best: Map<string, SearchNode>, goalKey: string): Point[] {
  const points: Point[] = [];
  let key: string | null = goalKey;
  while (key) {
    const node = best.get(key);
    if (!node) {
      break;
    }
    points.push({ x: node.x, y: node.y });
    key = node.parent;
  }
  return points.reverse();
}

function fallbackDetour(start: Point, goal: Point, obstacles: Rect[], padding: number): Point[] {
  const bounds = unionBounds(obstacles);
  const candidates: Point[][] = [
    [
      { x: start.x, y: bounds.y + bounds.height + padding },
      { x: goal.x, y: bounds.y + bounds.height + padding },
    ],
    [
      { x: start.x, y: bounds.y - padding },
      { x: goal.x, y: bounds.y - padding },
    ],
    [
      { x: bounds.x + bounds.width + padding, y: start.y },
      { x: bounds.x + bounds.width + padding, y: goal.y },
    ],
    [
      { x: bounds.x - padding, y: start.y },
      { x: bounds.x - padding, y: goal.y },
    ],
  ];
  for (const middle of candidates) {
    const path = [start, ...middle, goal];
    if (!pathHitsObstacles(path, obstacles, start, goal)) {
      return middle;
    }
  }
  return candidates[0] ?? [];
}

function placeLabel(
  text: string,
  points: Point[],
  cards: CardRect[],
  occupied: Rect[],
): RouteLabel | null {
  if (text.length === 0 || points.length < 2) {
    return null;
  }
  const width = text.length * BOARD_LABEL_CHAR_WIDTH + BOARD_LABEL_PAD_X * 2;
  const height = BOARD_LABEL_HEIGHT;
  const segments = clearSegments(points, cards);
  const anchors = labelAnchors(segments);
  const bounds = cardBounds(cards);
  for (const anchor of anchors) {
    for (const nudge of LABEL_NUDGES) {
      const candidate: RouteLabel = {
        text,
        x: anchor.x + nudge.x,
        y: anchor.y + nudge.y,
        width,
        height,
      };
      if (labelIsClear(candidate, cards, occupied) && labelInsideBounds(candidate, bounds)) {
        return candidate;
      }
    }
  }
  const fallback = anchors[0] ?? points[0];
  if (!fallback) {
    return null;
  }
  return {
    text,
    x: fallback.x,
    y: fallback.y - 16,
    width,
    height,
  };
}

function cardBounds(cards: CardRect[]): Rect {
  if (cards.length === 0) {
    return { x: 0, y: 0, width: 0, height: 0 };
  }
  let minX = Number.POSITIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;
  for (const card of cards) {
    minX = Math.min(minX, card.x);
    minY = Math.min(minY, card.y);
    maxX = Math.max(maxX, card.x + card.width);
    maxY = Math.max(maxY, card.y + card.height);
  }
  return { x: minX, y: minY, width: maxX - minX, height: maxY - minY };
}

function labelInsideBounds(label: RouteLabel, bounds: Rect): boolean {
  const box = labelBox(label);
  const pad = 24;
  return (
    box.x >= bounds.x - pad &&
    box.y >= bounds.y - pad &&
    box.x + box.width <= bounds.x + bounds.width + pad &&
    box.y + box.height <= bounds.y + bounds.height + pad
  );
}

function labelIsClear(label: RouteLabel, cards: CardRect[], occupied: Rect[]): boolean {
  const box = inflateRect(labelBox(label), BOARD_LABEL_CARD_MARGIN);
  const hitsCard = cards.some((card) => rectsOverlap(box, card));
  const hitsLabel = occupied.some((other) => rectsOverlap(labelBox(label), inflateRect(other, 2)));
  return !hitsCard && !hitsLabel;
}

function labelAnchors(segments: { start: Point; end: Point; length: number }[]): Point[] {
  const anchors: Point[] = [];
  for (const segment of segments) {
    const fractions = [0.5, 0.35, 0.65, 0.2, 0.8];
    for (const fraction of fractions) {
      anchors.push({
        x: segment.start.x + (segment.end.x - segment.start.x) * fraction,
        y: segment.start.y + (segment.end.y - segment.start.y) * fraction,
      });
    }
  }
  return anchors;
}

function clearSegments(
  points: Point[],
  cards: CardRect[],
): { start: Point; end: Point; length: number }[] {
  const segments: { start: Point; end: Point; length: number }[] = [];
  for (let index = 1; index < points.length; index += 1) {
    const start = points[index - 1];
    const end = points[index];
    if (!start || !end) {
      continue;
    }
    if (cards.some((card) => segmentHitsRect(start, end, card))) {
      continue;
    }
    segments.push({ start, end, length: manhattan(start, end) });
  }
  return segments.sort((left, right) => {
    if (right.length !== left.length) {
      return right.length - left.length;
    }
    return comparePoints(left.start, right.start) || comparePoints(left.end, right.end);
  });
}

function inflateRect(rect: Rect, pad: number): Rect {
  return {
    x: rect.x - pad,
    y: rect.y - pad,
    width: rect.width + pad * 2,
    height: rect.height + pad * 2,
  };
}

function stubPoint(port: Point, side: CardSide, padding: number): Point {
  if (side === "east") {
    return { x: port.x + padding, y: port.y };
  }
  if (side === "west") {
    return { x: port.x - padding, y: port.y };
  }
  if (side === "south") {
    return { x: port.x, y: port.y + padding };
  }
  return { x: port.x, y: port.y - padding };
}

function pointBlocked(point: Point, obstacles: Rect[], start: Point, goal: Point): boolean {
  if (samePoint(point, start) || samePoint(point, goal)) {
    return false;
  }
  return obstacles.some((rect) => pointInOpenRect(point, rect));
}

function segmentBlocked(
  start: Point,
  end: Point,
  obstacles: Rect[],
  routeStart: Point,
  routeGoal: Point,
): boolean {
  return obstacles.some((rect) => {
    if (segmentHitsRect(start, end, rect)) {
      const startOnBoundary = onRectBoundary(routeStart, rect) || onRectBoundary(start, rect);
      const endOnBoundary = onRectBoundary(routeGoal, rect) || onRectBoundary(end, rect);
      if ((samePoint(start, routeStart) || samePoint(end, routeStart)) && startOnBoundary) {
        return false;
      }
      if ((samePoint(start, routeGoal) || samePoint(end, routeGoal)) && endOnBoundary) {
        return false;
      }
      return true;
    }
    return false;
  });
}

function hitsBlockedLane(start: Point, end: Point, blocked: Point[][]): boolean {
  for (const path of blocked) {
    for (let index = 1; index < path.length; index += 1) {
      const a = path[index - 1];
      const b = path[index];
      if (!a || !b) {
        continue;
      }
      if (segmentsShareInterior(start, end, a, b)) {
        return true;
      }
    }
  }
  return false;
}

function pathHitsObstacles(points: Point[], obstacles: Rect[], start: Point, goal: Point): boolean {
  for (let index = 1; index < points.length; index += 1) {
    const from = points[index - 1];
    const to = points[index];
    if (!from || !to) {
      continue;
    }
    if (segmentBlocked(from, to, obstacles, start, goal)) {
      return true;
    }
  }
  return false;
}

function simplifyPolyline(points: Point[]): Point[] {
  const cleaned: Point[] = [];
  for (const point of points) {
    const last = cleaned[cleaned.length - 1];
    if (last && samePoint(last, point)) {
      continue;
    }
    cleaned.push({ x: point.x, y: point.y });
  }
  const simplified: Point[] = [];
  for (const point of cleaned) {
    const prev = simplified[simplified.length - 1];
    const before = simplified[simplified.length - 2];
    if (prev && before && collinear(before, prev, point)) {
      simplified[simplified.length - 1] = point;
      continue;
    }
    simplified.push(point);
  }
  return simplified;
}

function laneChannels(a: number, b: number, padding: number): number[] {
  return [a - BOARD_ROUTE_LANE_GAP, a + BOARD_ROUTE_LANE_GAP, b - BOARD_ROUTE_LANE_GAP, b + BOARD_ROUTE_LANE_GAP, a - padding, a + padding];
}

function inflate(card: CardRect, pad: number): Rect {
  return {
    x: card.x - pad,
    y: card.y - pad,
    width: card.width + pad * 2,
    height: card.height + pad * 2,
  };
}

function centerOf(card: CardRect): Point {
  return { x: card.x + card.width / 2, y: card.y + card.height / 2 };
}

function unionBounds(rects: Rect[]): Rect {
  if (rects.length === 0) {
    return { x: 0, y: 0, width: 0, height: 0 };
  }
  let minX = Number.POSITIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;
  for (const rect of rects) {
    minX = Math.min(minX, rect.x);
    minY = Math.min(minY, yMin(rect));
    maxX = Math.max(maxX, rect.x + rect.width);
    maxY = Math.max(maxY, rect.y + rect.height);
  }
  return { x: minX, y: minY, width: maxX - minX, height: maxY - minY };
}

function yMin(rect: Rect): number {
  return rect.y;
}

function compareSearch(left: SearchNode, right: SearchNode): number {
  return left.f - right.f || left.g - right.g || left.x - right.x || left.y - right.y || left.dir - right.dir;
}

function comparePoints(left: Point, right: Point): number {
  return left.x - right.x || left.y - right.y;
}

function uniqueSorted(values: number[]): number[] {
  return [...new Set(values.map((value) => roundCoord(value)))].sort((left, right) => left - right);
}

function manhattan(left: Point, right: Point): number {
  return Math.abs(left.x - right.x) + Math.abs(left.y - right.y);
}

function pointKey(point: Point): string {
  return `${roundCoord(point.x)},${roundCoord(point.y)}`;
}

function samePoint(left: Point, right: Point): boolean {
  return roundCoord(left.x) === roundCoord(right.x) && roundCoord(left.y) === roundCoord(right.y);
}

function collinear(a: Point, b: Point, c: Point): boolean {
  return (a.x === b.x && b.x === c.x) || (a.y === b.y && b.y === c.y);
}

function pointInOpenRect(point: Point, rect: Rect): boolean {
  return point.x > rect.x && point.x < rect.x + rect.width && point.y > rect.y && point.y < rect.y + rect.height;
}

function onRectBoundary(point: Point, rect: Rect): boolean {
  const onX = point.x === rect.x || point.x === rect.x + rect.width;
  const onY = point.y === rect.y || point.y === rect.y + rect.height;
  const inX = point.x >= rect.x && point.x <= rect.x + rect.width;
  const inY = point.y >= rect.y && point.y <= rect.y + rect.height;
  return (onX && inY) || (onY && inX);
}

function rectsOverlap(left: Rect, right: Rect): boolean {
  return !(
    left.x + left.width <= right.x ||
    right.x + right.width <= left.x ||
    left.y + left.height <= right.y ||
    right.y + right.height <= left.y
  );
}

function segmentsShareInterior(a1: Point, a2: Point, b1: Point, b2: Point): boolean {
  const aHorizontal = a1.y === a2.y;
  const bHorizontal = b1.y === b2.y;
  if (aHorizontal !== bHorizontal) {
    return false;
  }
  if (aHorizontal) {
    if (a1.y !== b1.y) {
      return false;
    }
    const overlap = Math.min(Math.max(a1.x, a2.x), Math.max(b1.x, b2.x)) - Math.max(Math.min(a1.x, a2.x), Math.min(b1.x, b2.x));
    return overlap > 0.5;
  }
  if (a1.x !== b1.x) {
    return false;
  }
  const overlap = Math.min(Math.max(a1.y, a2.y), Math.max(b1.y, b2.y)) - Math.max(Math.min(a1.y, a2.y), Math.min(b1.y, b2.y));
  return overlap > 0.5;
}

function diagonalHitsRect(start: Point, end: Point, rect: Rect): boolean {
  const minX = Math.min(start.x, end.x);
  const maxX = Math.max(start.x, end.x);
  const minY = Math.min(start.y, end.y);
  const maxY = Math.max(start.y, end.y);
  if (maxX <= rect.x || minX >= rect.x + rect.width || maxY <= rect.y || minY >= rect.y + rect.height) {
    return false;
  }
  return true;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function roundCoord(value: number): number {
  return Math.round(value * 1000) / 1000;
}

function formatCoord(value: number): string {
  if (!Number.isFinite(value)) {
    return "0";
  }
  return value.toFixed(3).replace(/\.?0+$/, "");
}
