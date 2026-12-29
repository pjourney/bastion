/** Pure deterministic orthogonal router for investigation-board connectors. No React. */

export const BOARD_ROUTE_PADDING = 12;
export const BOARD_ROUTE_LANE_GAP = 10;
export const BOARD_LABEL_HEIGHT = 16;
export const BOARD_LABEL_CHAR_WIDTH = 7.2;
export const BOARD_LABEL_PAD_X = 5;
export const BOARD_PORT_INSET = 8;
export const BOARD_LABEL_CARD_MARGIN = 4;
export const BOARD_LABEL_GAP = 4;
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

export type BoardRouteWork = {
  searches: number;
  cellsExpanded: number;
  gridPoints: number;
  labelCandidates: number;
};

let activeRouteWork: BoardRouteWork | null = null;

function emptyBoardRouteWork(): BoardRouteWork {
  return { searches: 0, cellsExpanded: 0, gridPoints: 0, labelCandidates: 0 };
}

function noteRouteSearch(xCount: number, yCount: number): void {
  if (!activeRouteWork) {
    return;
  }
  activeRouteWork.searches += 1;
  activeRouteWork.gridPoints += xCount * yCount;
}

function noteRouteExpansion(): void {
  if (!activeRouteWork) {
    return;
  }
  activeRouteWork.cellsExpanded += 1;
}

function noteLabelCandidate(): void {
  if (!activeRouteWork) {
    return;
  }
  activeRouteWork.labelCandidates += 1;
}

export function routeBoardEdges(input: RouteBoardInput): RoutedEdge[] {
  return routeBoardEdgesWithWork(input).routes;
}

export function routeBoardEdgesWithWork(input: RouteBoardInput): { routes: RoutedEdge[]; work: BoardRouteWork } {
  const previous = activeRouteWork;
  const work = emptyBoardRouteWork();
  activeRouteWork = work;
  try {
    return { routes: computeBoardRoutes(input), work: { ...work } };
  } finally {
    activeRouteWork = previous;
  }
}

function computeBoardRoutes(input: RouteBoardInput): RoutedEdge[] {
  const padding = input.padding ?? BOARD_ROUTE_PADDING;
  const cards = [...input.cards].sort((left, right) => left.id.localeCompare(right.id));
  const edges = [...input.edges].sort((left, right) => left.id.localeCompare(right.id));
  const cardById = new Map(cards.map((card) => [card.id, card]));
  const lanes = assignParallelLanes(edges);
  const sides = assignEdgeSides(edges, cardById);
  const ports = assignSidePorts(edges, cardById, sides);
  const routed: RoutedEdge[] = [];
  const parallelBlocks = new Map<string, Point[][]>();
  const occupiedRoutes: Point[][] = [];

  for (const edge of edges) {
    const from = cardById.get(edge.fromId);
    const to = cardById.get(edge.toId);
    const side = sides.get(edge.id);
    const port = ports.get(edge.id);
    if (!from || !to || !side || !port) {
      continue;
    }
    const pairKey = parallelKey(edge.fromId, edge.toId);
    const blocked = parallelBlocks.get(pairKey) ?? [];
    const points = routeOrthogonal({
      cards,
      from,
      to,
      fromPort: port.from,
      toPort: port.to,
      fromSide: side.from,
      toSide: side.to,
      padding,
      blocked,
      occupiedRoutes,
    });
    routed.push({
      id: edge.id,
      fromId: edge.fromId,
      toId: edge.toId,
      fromSide: side.from,
      toSide: side.to,
      lane: lanes.get(edge.id) ?? 0,
      points,
      label: null,
    });
    parallelBlocks.set(pairKey, [...blocked, points]);
    occupiedRoutes.push(points);
  }
  return placeRoutedLabels(routed, edges, cards);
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

function assignEdgeSides(
  edges: RouteEdge[],
  cardById: Map<string, CardRect>,
): Map<string, { from: CardSide; to: CardSide }> {
  const sides = new Map<string, { from: CardSide; to: CardSide }>();
  for (const edge of edges) {
    const from = cardById.get(edge.fromId);
    const to = cardById.get(edge.toId);
    if (!from || !to) {
      continue;
    }
    sides.set(edge.id, {
      from: nearestSide(from, centerOf(to)),
      to: nearestSide(to, centerOf(from)),
    });
  }
  return sides;
}

function assignSidePorts(
  edges: RouteEdge[],
  cardById: Map<string, CardRect>,
  sides: Map<string, { from: CardSide; to: CardSide }>,
): Map<string, { from: Point; to: Point }> {
  const groups = new Map<string, { edgeId: string; end: "from" | "to"; other: Point }[]>();
  for (const edge of edges) {
    const side = sides.get(edge.id);
    const from = cardById.get(edge.fromId);
    const to = cardById.get(edge.toId);
    if (!side || !from || !to) {
      continue;
    }
    pushSideUse(groups, `${edge.fromId}:${side.from}`, {
      edgeId: edge.id,
      end: "from",
      other: centerOf(to),
    });
    pushSideUse(groups, `${edge.toId}:${side.to}`, {
      edgeId: edge.id,
      end: "to",
      other: centerOf(from),
    });
  }
  const ports = new Map<string, { from: Point; to: Point }>();
  for (const edge of edges) {
    ports.set(edge.id, { from: { x: 0, y: 0 }, to: { x: 0, y: 0 } });
  }
  for (const [key, uses] of groups) {
    const [cardId, side] = splitSideKey(key);
    const card = cardById.get(cardId);
    if (!card || !isCardSide(side)) {
      continue;
    }
    const ordered = [...uses].sort((left, right) => {
      const along = sideAlong(side, left.other) - sideAlong(side, right.other);
      return along || left.edgeId.localeCompare(right.edgeId) || left.end.localeCompare(right.end);
    });
    ordered.forEach((use, index) => {
      const point = spreadPort(card, side, index, ordered.length);
      const current = ports.get(use.edgeId);
      if (!current) {
        return;
      }
      if (use.end === "from") {
        current.from = point;
      } else {
        current.to = point;
      }
    });
  }
  return ports;
}

function pushSideUse(
  groups: Map<string, { edgeId: string; end: "from" | "to"; other: Point }[]>,
  key: string,
  use: { edgeId: string; end: "from" | "to"; other: Point },
): void {
  const group = groups.get(key) ?? [];
  group.push(use);
  groups.set(key, group);
}

function splitSideKey(key: string): [string, string] {
  const index = key.lastIndexOf(":");
  return [key.slice(0, index), key.slice(index + 1)];
}

function isCardSide(value: string): value is CardSide {
  return value === "north" || value === "east" || value === "south" || value === "west";
}

function sideAlong(side: CardSide, point: Point): number {
  return side === "east" || side === "west" ? point.y : point.x;
}

function spreadPort(card: CardRect, side: CardSide, index: number, count: number): Point {
  const start = side === "east" || side === "west" ? card.y + BOARD_PORT_INSET : card.x + BOARD_PORT_INSET;
  const end =
    side === "east" || side === "west"
      ? card.y + card.height - BOARD_PORT_INSET
      : card.x + card.width - BOARD_PORT_INSET;
  const along = count <= 1 ? (start + end) / 2 : start + ((end - start) * index) / (count - 1);
  if (side === "east") {
    return { x: card.x + card.width, y: along };
  }
  if (side === "west") {
    return { x: card.x, y: along };
  }
  if (side === "south") {
    return { x: along, y: card.y + card.height };
  }
  return { x: along, y: card.y };
}

function placeRoutedLabels(routed: RoutedEdge[], edges: RouteEdge[], cards: CardRect[]): RoutedEdge[] {
  const labelById = new Map(edges.map((edge) => [edge.id, edge.label ?? ""]));
  const occupied: Rect[] = [];
  const order = [...routed].sort((left, right) => {
    const leftLen = (labelById.get(left.id) ?? "").length;
    const rightLen = (labelById.get(right.id) ?? "").length;
    return rightLen - leftLen || left.id.localeCompare(right.id);
  });
  const placed = new Map<string, RouteLabel | null>();
  for (const route of order) {
    const label = placeLabel(labelById.get(route.id) ?? "", route.points, cards, occupied, routed, route.id);
    placed.set(route.id, label);
    if (label) {
      occupied.push(labelBox(label));
    }
  }
  return routed.map((route) => ({ ...route, label: placed.get(route.id) ?? null }));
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
  ]);
  const ys = uniqueSorted([
    args.start.y,
    args.goal.y,
    ...args.obstacles.flatMap((rect) => [rect.y, rect.y + rect.height]),
    ...laneChannels(args.start.y, args.goal.y, args.padding),
    ...args.blocked.flatMap((points) => points.map((point) => point.y)),
  ]);
  const start = { x: roundCoord(args.start.x), y: roundCoord(args.start.y) };
  const goal = { x: roundCoord(args.goal.x), y: roundCoord(args.goal.y) };
  const startKey = pointKey(start);
  const goalKey = pointKey(goal);
  const xIndex = indexMap(xs);
  const yIndex = indexMap(ys);
  const startNode: SearchNode = {
    x: start.x,
    y: start.y,
    g: 0,
    f: manhattan(start, goal),
    dir: -1,
    parent: null,
  };
  const open = new SearchHeap();
  open.push(startNode);
  const best = new Map<string, SearchNode>([[startKey, startNode]]);
  const closed = new Set<string>();
  noteRouteSearch(xs.length, ys.length);

  while (open.size > 0) {
    const current = open.pop();
    if (!current) {
      break;
    }
    const currentKey = pointKey(current);
    if (closed.has(currentKey)) {
      continue;
    }
    closed.add(currentKey);
    noteRouteExpansion();
    if (currentKey === goalKey) {
      return reconstruct(best, currentKey);
    }
    for (const next of neighbors(current, xs, ys, xIndex, yIndex)) {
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

function neighbors(
  current: Point,
  xs: number[],
  ys: number[],
  xIndex: Map<number, number>,
  yIndex: Map<number, number>,
): { point: Point; dir: number }[] {
  const result: { point: Point; dir: number }[] = [];
  const xi = xIndex.get(current.x) ?? -1;
  const yi = yIndex.get(current.y) ?? -1;
  if (xi > 0) {
    result.push({ point: { x: xs[xi - 1]!, y: current.y }, dir: 2 });
  }
  if (xi >= 0 && xi < xs.length - 1) {
    result.push({ point: { x: xs[xi + 1]!, y: current.y }, dir: 0 });
  }
  if (yi > 0) {
    result.push({ point: { x: current.x, y: ys[yi - 1]! }, dir: 3 });
  }
  if (yi >= 0 && yi < ys.length - 1) {
    result.push({ point: { x: current.x, y: ys[yi + 1]! }, dir: 1 });
  }
  return result;
}

function indexMap(values: number[]): Map<number, number> {
  return new Map(values.map((value, index) => [value, index]));
}

class SearchHeap {
  private readonly nodes: SearchNode[] = [];

  get size(): number {
    return this.nodes.length;
  }

  push(node: SearchNode): void {
    this.nodes.push(node);
    this.siftUp(this.nodes.length - 1);
  }

  pop(): SearchNode | undefined {
    const first = this.nodes[0];
    const last = this.nodes.pop();
    if (!first || !last || this.nodes.length === 0) {
      return first;
    }
    this.nodes[0] = last;
    this.siftDown(0);
    return first;
  }

  private siftUp(index: number): void {
    let current = index;
    while (current > 0) {
      const parent = Math.floor((current - 1) / 2);
      const childNode = this.nodes[current];
      const parentNode = this.nodes[parent];
      if (!childNode || !parentNode || compareSearch(childNode, parentNode) >= 0) {
        return;
      }
      this.nodes[current] = parentNode;
      this.nodes[parent] = childNode;
      current = parent;
    }
  }

  private siftDown(index: number): void {
    let current = index;
    while (true) {
      const left = current * 2 + 1;
      const right = left + 1;
      let smallest = current;
      const leftNode = this.nodes[left];
      const rightNode = this.nodes[right];
      const smallestNode = this.nodes[smallest];
      if (leftNode && smallestNode && compareSearch(leftNode, smallestNode) < 0) {
        smallest = left;
      }
      const nextSmallest = this.nodes[smallest];
      if (rightNode && nextSmallest && compareSearch(rightNode, nextSmallest) < 0) {
        smallest = right;
      }
      if (smallest === current) {
        return;
      }
      const currentNode = this.nodes[current];
      const swapNode = this.nodes[smallest];
      if (!currentNode || !swapNode) {
        return;
      }
      this.nodes[current] = swapNode;
      this.nodes[smallest] = currentNode;
      current = smallest;
    }
  }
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
  routes: RoutedEdge[],
  routeId: string,
): RouteLabel | null {
  if (text.length === 0 || points.length < 2) {
    return null;
  }
  const width = text.length * BOARD_LABEL_CHAR_WIDTH + BOARD_LABEL_PAD_X * 2;
  const height = BOARD_LABEL_HEIGHT;
  const segments = clearSegments(points, cards);
  const anchors = labelAnchors(segments);
  const bounds = cardBounds(cards);
  const crossings = indexRouteSegments(routes, routeId);
  const candidates: RouteLabel[] = [];
  let crossedClear: RouteLabel | null = null;
  for (const anchor of anchors) {
    for (const nudge of LABEL_NUDGES) {
      const candidate: RouteLabel = {
        text,
        x: anchor.x + nudge.x,
        y: anchor.y + nudge.y,
        width,
        height,
      };
      noteLabelCandidate();
      candidates.push(candidate);
      if (!labelIsClear(candidate, cards, occupied) || !labelInsideBounds(candidate, bounds)) {
        continue;
      }
      if (!labelCrossedByIndexedRoutes(candidate, crossings)) {
        return candidate;
      }
      if (!crossedClear) {
        crossedClear = candidate;
      }
    }
  }
  if (crossedClear) {
    return crossedClear;
  }
  const nearby = nearbyClearLabel(text, width, height, points, cards, occupied, bounds, crossings);
  if (nearby) {
    return nearby;
  }
  return bestEffortLabel(candidates, cards, occupied, bounds);
}

function nearbyClearLabel(
  text: string,
  width: number,
  height: number,
  points: Point[],
  cards: CardRect[],
  occupied: Rect[],
  bounds: Rect,
  crossings: RouteSegmentIndex,
): RouteLabel | null {
  const step = 8;
  const search = routeSearchBounds(points, bounds);
  let best: { label: RouteLabel; distance: number; crossed: boolean } | null = null;
  for (let y = search.y; y <= search.y + search.height; y += step) {
    for (let x = search.x; x <= search.x + search.width; x += step) {
      const candidate: RouteLabel = { text, x, y, width, height };
      noteLabelCandidate();
      if (!labelIsClear(candidate, cards, occupied) || !labelInsideBounds(candidate, bounds)) {
        continue;
      }
      const distance = distanceToPolyline(candidate, points);
      const crossed = labelCrossedByIndexedRoutes(candidate, crossings);
      if (
        !best ||
        (best.crossed && !crossed) ||
        (best.crossed === crossed && distance < best.distance) ||
        (best.crossed === crossed && distance === best.distance && (y < best.label.y || (y === best.label.y && x < best.label.x)))
      ) {
        best = { label: candidate, distance, crossed };
      }
    }
  }
  return best?.label ?? null;
}

function routeSearchBounds(points: Point[], bounds: Rect): Rect {
  let minX = Number.POSITIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;
  for (const point of points) {
    minX = Math.min(minX, point.x);
    minY = Math.min(minY, point.y);
    maxX = Math.max(maxX, point.x);
    maxY = Math.max(maxY, point.y);
  }
  const pad = 48;
  const x = Math.max(bounds.x - 24, minX - pad);
  const y = Math.max(bounds.y - 24, minY - pad);
  const right = Math.min(bounds.x + bounds.width + 24, maxX + pad);
  const bottom = Math.min(bounds.y + bounds.height + 24, maxY + pad);
  return { x, y, width: Math.max(0, right - x), height: Math.max(0, bottom - y) };
}

function distanceToPolyline(label: RouteLabel, points: Point[]): number {
  let best = Number.POSITIVE_INFINITY;
  for (let index = 1; index < points.length; index += 1) {
    const start = points[index - 1];
    const end = points[index];
    if (!start || !end) {
      continue;
    }
    best = Math.min(best, distanceToSegment(label, start, end));
  }
  return best;
}

function distanceToSegment(label: RouteLabel, start: Point, end: Point): number {
  if (start.y === end.y) {
    const minX = Math.min(start.x, end.x);
    const maxX = Math.max(start.x, end.x);
    const dx = label.x < minX ? minX - label.x : label.x > maxX ? label.x - maxX : 0;
    return Math.abs(label.y - start.y) + dx;
  }
  const minY = Math.min(start.y, end.y);
  const maxY = Math.max(start.y, end.y);
  const dy = label.y < minY ? minY - label.y : label.y > maxY ? label.y - maxY : 0;
  return Math.abs(label.x - start.x) + dy;
}

function bestEffortLabel(
  candidates: RouteLabel[],
  cards: CardRect[],
  occupied: Rect[],
  bounds: Rect,
): RouteLabel | null {
  let best: { label: RouteLabel; score: number } | null = null;
  for (const candidate of candidates) {
    const box = labelBox(candidate);
    const cardHits = cards.filter((card) => rectsOverlap(inflateRect(box, BOARD_LABEL_CARD_MARGIN), card)).length;
    const labelHits = occupied.filter((other) => rectsOverlap(box, inflateRect(other, BOARD_LABEL_GAP))).length;
    const outside = labelInsideBounds(candidate, bounds) ? 0 : 1;
    const score = cardHits * 100 + labelHits * 10 + outside;
    if (!best || score < best.score) {
      best = { label: candidate, score };
    }
  }
  return best?.label ?? candidates[0] ?? null;
}

type RouteSegmentIndex = {
  horizontal: Map<number, { min: number; max: number }[]>;
  vertical: Map<number, { min: number; max: number }[]>;
};

function indexRouteSegments(routes: RoutedEdge[], routeId: string): RouteSegmentIndex {
  const horizontal = new Map<number, { min: number; max: number }[]>();
  const vertical = new Map<number, { min: number; max: number }[]>();
  for (const route of routes) {
    if (route.id === routeId) {
      continue;
    }
    for (let index = 1; index < route.points.length; index += 1) {
      const start = route.points[index - 1];
      const end = route.points[index];
      if (!start || !end) {
        continue;
      }
      if (start.y === end.y) {
        pushIndexedSegment(horizontal, start.y, Math.min(start.x, end.x), Math.max(start.x, end.x));
      } else if (start.x === end.x) {
        pushIndexedSegment(vertical, start.x, Math.min(start.y, end.y), Math.max(start.y, end.y));
      }
    }
  }
  return { horizontal, vertical };
}

function pushIndexedSegment(
  index: Map<number, { min: number; max: number }[]>,
  key: number,
  min: number,
  max: number,
): void {
  const group = index.get(key) ?? [];
  group.push({ min, max });
  index.set(key, group);
}

function labelCrossedByIndexedRoutes(label: RouteLabel, crossings: RouteSegmentIndex): boolean {
  const box = labelBox(label);
  for (const [y, segments] of crossings.horizontal) {
    if (y <= box.y || y >= box.y + box.height) {
      continue;
    }
    if (segments.some((segment) => segment.max > box.x && segment.min < box.x + box.width)) {
      return true;
    }
  }
  for (const [x, segments] of crossings.vertical) {
    if (x <= box.x || x >= box.x + box.width) {
      continue;
    }
    if (segments.some((segment) => segment.max > box.y && segment.min < box.y + box.height)) {
      return true;
    }
  }
  return false;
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
  const hitsLabel = occupied.some((other) => rectsOverlap(labelBox(label), inflateRect(other, BOARD_LABEL_GAP)));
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

function roundCoord(value: number): number {
  return Math.round(value * 1000) / 1000;
}

function formatCoord(value: number): string {
  if (!Number.isFinite(value)) {
    return "0";
  }
  return value.toFixed(3).replace(/\.?0+$/, "");
}
