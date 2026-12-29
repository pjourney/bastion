import { describe, expect, it } from "vitest";
import {
  BOARD_ROUTE_PADDING,
  labelBox,
  routeBoardEdges,
  routeBoardEdgesWithWork,
  segmentHitsRect,
  type CardRect,
  type RoutedEdge,
  type RouteEdge,
} from "./boardRouter";

const BOARD_ROUTE_EXPANSION_CAP_50 = 2500;
const BOARD_ROUTE_GRID_POINT_CAP_50 = 80_000;
const BOARD_ROUTE_LABEL_CANDIDATE_CAP_50 = 150_000;
const BOARD_ROUTE_WORK_SCALE_LIMIT = 4;

const CARD_WIDTH = 180;
const CARD_HEIGHT = 72;

function card(id: string, x: number, y: number): CardRect {
  return { id, x, y, width: CARD_WIDTH, height: CARD_HEIGHT };
}

function edge(id: string, fromId: string, toId: string, label = ""): RouteEdge {
  return { id, fromId, toId, label };
}

function inflate(rect: CardRect, pad: number): CardRect {
  return {
    id: rect.id,
    x: rect.x - pad,
    y: rect.y - pad,
    width: rect.width + pad * 2,
    height: rect.height + pad * 2,
  };
}

function polylineHitsCard(route: RoutedEdge, obstacle: CardRect, pad: number): boolean {
  const blocked = inflate(obstacle, pad);
  for (let index = 1; index < route.points.length; index += 1) {
    const start = route.points[index - 1];
    const end = route.points[index];
    if (!start || !end) {
      continue;
    }
    if (segmentHitsRect(start, end, blocked)) {
      return true;
    }
  }
  return false;
}

function gridBoard(cardCount: number): { cards: CardRect[]; edges: RouteEdge[] } {
  const cards: CardRect[] = [];
  const edges: RouteEdge[] = [];
  for (let index = 0; index < cardCount; index += 1) {
    const column = index % 10;
    const row = Math.floor(index / 10);
    cards.push(card(`n${index}`, 48 + column * 276, 48 + row * 144));
    if (index > 0) {
      edges.push(edge(`e${index}`, `n${index - 1}`, `n${index}`, "link"));
    }
    if (index >= 10) {
      edges.push(edge(`v${index}`, `n${index - 10}`, `n${index}`, "down"));
    }
  }
  return { cards, edges };
}

function isOrthogonal(route: RoutedEdge): boolean {
  for (let index = 1; index < route.points.length; index += 1) {
    const start = route.points[index - 1];
    const end = route.points[index];
    if (!start || !end) {
      return false;
    }
    if (start.x !== end.x && start.y !== end.y) {
      return false;
    }
  }
  return route.points.length >= 2;
}

function boxesHaveGap(
  left: { x: number; y: number; width: number; height: number },
  right: { x: number; y: number; width: number; height: number },
  gap: number,
): boolean {
  return (
    left.x + left.width + gap <= right.x ||
    right.x + right.width + gap <= left.x ||
    left.y + left.height + gap <= right.y ||
    right.y + right.height + gap <= left.y
  );
}

function boxesOverlap(
  left: { x: number; y: number; width: number; height: number },
  right: { x: number; y: number; width: number; height: number },
): boolean {
  return !(
    left.x + left.width <= right.x ||
    right.x + right.width <= left.x ||
    left.y + left.height <= right.y ||
    right.y + right.height <= left.y
  );
}

function routesShareInterior(left: RoutedEdge, right: RoutedEdge): boolean {
  for (let i = 1; i < left.points.length; i += 1) {
    const a1 = left.points[i - 1];
    const a2 = left.points[i];
    if (!a1 || !a2) {
      continue;
    }
    for (let j = 1; j < right.points.length; j += 1) {
      const b1 = right.points[j - 1];
      const b2 = right.points[j];
      if (!b1 || !b2) {
        continue;
      }
      if (segmentsOverlap(a1, a2, b1, b2)) {
        return true;
      }
    }
  }
  return false;
}

function segmentsOverlap(
  a1: { x: number; y: number },
  a2: { x: number; y: number },
  b1: { x: number; y: number },
  b2: { x: number; y: number },
): boolean {
  const aHorizontal = a1.y === a2.y;
  const bHorizontal = b1.y === b2.y;
  if (aHorizontal !== bHorizontal) {
    return false;
  }
  if (aHorizontal) {
    if (a1.y !== b1.y) {
      return false;
    }
    const aMin = Math.min(a1.x, a2.x);
    const aMax = Math.max(a1.x, a2.x);
    const bMin = Math.min(b1.x, b2.x);
    const bMax = Math.max(b1.x, b2.x);
    return Math.min(aMax, bMax) - Math.max(aMin, bMin) > 0.5;
  }
  if (a1.x !== b1.x) {
    return false;
  }
  const aMin = Math.min(a1.y, a2.y);
  const aMax = Math.max(a1.y, a2.y);
  const bMin = Math.min(b1.y, b2.y);
  const bMax = Math.max(b1.y, b2.y);
  return Math.min(aMax, bMax) - Math.max(aMin, bMin) > 0.5;
}

describe("routeBoardEdges", () => {
  it("returns the same routes for the same input", () => {
    const cards = [card("a", 48, 48), card("b", 324, 48), card("c", 600, 48)];
    const edges = [edge("e-ac", "a", "c", "related"), edge("e-ab", "a", "b", "owns")];
    const first = routeBoardEdges({ cards, edges });
    const second = routeBoardEdges({ cards, edges });
    expect(second).toEqual(first);
  });

  it("emits orthogonal polylines that leave and enter on the nearest card side", () => {
    const cards = [card("left", 48, 48), card("right", 324, 120)];
    const [route] = routeBoardEdges({
      cards,
      edges: [edge("e1", "left", "right")],
    });
    expect(route).toBeDefined();
    if (!route) {
      return;
    }
    expect(isOrthogonal(route)).toBe(true);
    expect(route.fromSide).toBe("east");
    expect(route.toSide).toBe("west");
    const start = route.points[0];
    const end = route.points[route.points.length - 1];
    expect(start).toEqual({ x: 48 + CARD_WIDTH, y: 48 + CARD_HEIGHT / 2 });
    expect(end?.x).toBe(324);
  });

  it("routes around every non-endpoint card rectangle", () => {
    const cards = [card("a", 48, 48), card("blocker", 324, 48), card("c", 600, 48)];
    const [route] = routeBoardEdges({
      cards,
      edges: [edge("e-ac", "a", "c", "crosses")],
    });
    expect(route).toBeDefined();
    if (!route) {
      return;
    }
    expect(isOrthogonal(route)).toBe(true);
    expect(polylineHitsCard(route, cards[1]!, 0)).toBe(false);
    expect(polylineHitsCard(route, cards[1]!, BOARD_ROUTE_PADDING - 1)).toBe(false);
  });

  it("keeps parallel edges between the same two cards on separate lanes", () => {
    const cards = [card("a", 48, 48), card("b", 324, 48)];
    const routes = routeBoardEdges({
      cards,
      edges: [edge("p1", "a", "b", "one"), edge("p2", "a", "b", "two"), edge("p3", "b", "a", "three")],
    });
    expect(routes).toHaveLength(3);
    const lanes = routes.map((route) => route.lane).sort((left, right) => left - right);
    expect(new Set(lanes).size).toBe(3);
    expect(routesShareInterior(routes[0]!, routes[1]!)).toBe(false);
    expect(routesShareInterior(routes[0]!, routes[2]!)).toBe(false);
    expect(routesShareInterior(routes[1]!, routes[2]!)).toBe(false);
  });

  it("places labels on a clear segment without overlapping cards", () => {
    const cards = [card("a", 48, 48), card("blocker", 324, 48), card("c", 600, 48)];
    const routes = routeBoardEdges({
      cards,
      edges: [
        edge("e-ac", "a", "c", "long hop"),
        edge("e-ab", "a", "blocker", "near"),
        edge("e-bc", "blocker", "c", "near"),
      ],
    });
    const placed = routes.filter((route) => route.label !== null);
    expect(placed.length).toBe(3);
    for (const route of placed) {
      const label = route.label;
      expect(label).not.toBeNull();
      if (!label) {
        continue;
      }
      const box = labelBox(label);
      for (const obstacle of cards) {
        expect(boxesOverlap(box, obstacle)).toBe(false);
      }
    }
    for (let i = 0; i < placed.length; i += 1) {
      for (let j = i + 1; j < placed.length; j += 1) {
        const left = placed[i]?.label;
        const right = placed[j]?.label;
        if (!left || !right) {
          continue;
        }
        expect(boxesOverlap(labelBox(left), labelBox(right))).toBe(false);
      }
    }
  });

  it("spreads ports along a card side when several edges leave that side", () => {
    const cards = [
      card("apex", 48, 48),
      card("a", 324, 48),
      card("b", 324, 192),
      card("c", 48, 192),
      card("d", 48, 336),
    ];
    const routes = routeBoardEdges({
      cards,
      edges: [
        edge("e1", "apex", "a", "one"),
        edge("e2", "apex", "b", "two"),
        edge("e3", "apex", "c", "three"),
        edge("e4", "apex", "d", "four"),
      ],
    });
    const portsBySide = new Map<string, string[]>();
    for (const route of routes) {
      const start = route.points[0];
      expect(start).toBeDefined();
      if (!start) {
        continue;
      }
      const key = `${route.fromId}:${route.fromSide}`;
      const ports = portsBySide.get(key) ?? [];
      ports.push(`${start.x},${start.y}`);
      portsBySide.set(key, ports);
    }
    for (const ports of portsBySide.values()) {
      expect(new Set(ports).size).toBe(ports.length);
    }
    const southPorts = routes
      .filter((route) => route.fromSide === "south")
      .map((route) => route.points[0])
      .filter((point): point is { x: number; y: number } => point !== undefined);
    expect(southPorts.length).toBeGreaterThan(1);
    expect(new Set(southPorts.map((point) => `${point.x},${point.y}`)).size).toBe(southPorts.length);
  });

  it("keeps demo-case connector labels off cards and each other", () => {
    const cards: CardRect[] = [
      card("mx", 324, 192),
      card("ip25", 876, 336),
      card("ftp", 324, 336),
      card("cert", 48, 192),
      card("mail", 600, 192),
      card("ip20", 600, 336),
      card("ip6", 48, 336),
      card("ip10", 876, 192),
      card("www", 876, 48),
      card("apex", 48, 48),
      card("ip1", 324, 48),
      card("asn", 600, 48),
    ];
    const edges: RouteEdge[] = [
      edge("c01", "cert", "apex", "covers"),
      edge("c02", "mail", "apex", "subdomain_of"),
      edge("c03", "apex", "cert", "presents_certificate"),
      edge("c04", "cert", "www", "covers"),
      edge("c05", "ftp", "apex", "subdomain_of"),
      edge("c06", "www", "apex", "subdomain_of"),
      edge("c07", "apex", "mx", "mail_handled_by"),
      edge("c08", "ip1", "apex", "reverse_dns"),
      edge("c09", "ip6", "asn", "announced_by"),
      edge("c10", "ip1", "asn", "announced_by"),
      edge("c11", "apex", "ip6", "resolves_to"),
      edge("c12", "mail", "ip10", "resolves_to"),
      edge("c13", "ip10", "asn", "announced_by"),
      edge("c14", "ip20", "asn", "announced_by"),
      edge("c15", "mx", "ip25", "resolves_to"),
      edge("c16", "apex", "ip1", "resolves_to"),
      edge("c17", "ftp", "ip20", "resolves_to"),
      edge("c18", "ip25", "asn", "announced_by"),
      edge("c19", "www", "apex", "alias_of"),
      edge("c20", "mx", "apex", "subdomain_of"),
      edge("c21", "www", "ip1", "resolves_to"),
    ];
    const routes = routeBoardEdges({ cards, edges });
    const labels = routes.flatMap((route) => (route.label ? [route.label] : []));
    expect(labels).toHaveLength(edges.length);
    for (const label of labels) {
      const box = labelBox(label);
      for (const obstacle of cards) {
        expect(boxesOverlap(box, obstacle)).toBe(false);
      }
    }
    for (let i = 0; i < labels.length; i += 1) {
      for (let j = i + 1; j < labels.length; j += 1) {
        expect(boxesOverlap(labelBox(labels[i]!), labelBox(labels[j]!))).toBe(false);
        expect(boxesHaveGap(labelBox(labels[i]!), labelBox(labels[j]!), 4)).toBe(true);
      }
    }
    const minX = Math.min(...cards.map((item) => item.x));
    for (const label of labels) {
      expect(labelBox(label).x).toBeGreaterThanOrEqual(minX - 24);
    }
    const portsBySide = new Map<string, string[]>();
    for (const route of routes) {
      const start = route.points[0];
      const end = route.points[route.points.length - 1];
      if (start) {
        const key = `${route.fromId}:${route.fromSide}`;
        portsBySide.set(key, [...(portsBySide.get(key) ?? []), `${start.x},${start.y}`]);
      }
      if (end) {
        const key = `${route.toId}:${route.toSide}`;
        portsBySide.set(key, [...(portsBySide.get(key) ?? []), `${end.x},${end.y}`]);
      }
    }
    for (const ports of portsBySide.values()) {
      expect(new Set(ports).size).toBe(ports.length);
    }
  });

  it("keeps labels off cards on a seeded four-column board", () => {
    const cards: CardRect[] = [];
    for (let index = 0; index < 12; index += 1) {
      const column = index % 4;
      const row = Math.floor(index / 4);
      cards.push(card(`n${index}`, 48 + column * 276, 48 + row * 144));
    }
    const edges: RouteEdge[] = [
      edge("e1", "n0", "n1", "resolves_to"),
      edge("e2", "n0", "n4", "presents_certificate"),
      edge("e3", "n4", "n0", "covers"),
      edge("e4", "n0", "n5", "mail_handled_by"),
      edge("e5", "n1", "n2", "announced_by"),
      edge("e6", "n3", "n0", "subdomain_of"),
      edge("e7", "n6", "n0", "resolves_to"),
      edge("e8", "n5", "n7", "resolves_to"),
      edge("e9", "n7", "n2", "announced_by"),
      edge("e10", "n8", "n2", "announced_by"),
      edge("e11", "n4", "n3", "covers"),
      edge("e12", "n3", "n1", "resolves_to"),
    ];
    const routes = routeBoardEdges({ cards, edges });
    expect(routes).toHaveLength(edges.length);
    const labels = routes.flatMap((route) => (route.label ? [route.label] : []));
    expect(labels.length).toBe(edges.length);
    for (const label of labels) {
      const box = labelBox(label);
      for (const obstacle of cards) {
        expect(boxesOverlap(box, obstacle)).toBe(false);
      }
    }
    for (let i = 0; i < labels.length; i += 1) {
      for (let j = i + 1; j < labels.length; j += 1) {
        expect(boxesOverlap(labelBox(labels[i]!), labelBox(labels[j]!))).toBe(false);
      }
    }
    for (const route of routes) {
      const obstacles = cards.filter((item) => item.id !== route.fromId && item.id !== route.toId);
      for (const obstacle of obstacles) {
        expect(polylineHitsCard(route, obstacle, 0)).toBe(false);
      }
    }
  });

  it("routes a 50-card board with bounded search work", () => {
    const large = gridBoard(50);
    const small = gridBoard(25);
    const largeResult = routeBoardEdgesWithWork(large);
    const smallResult = routeBoardEdgesWithWork(small);
    expect(largeResult.routes).toHaveLength(large.edges.length);
    expect(largeResult.work.searches).toBe(large.edges.length);
    expect(largeResult.work.cellsExpanded).toBeLessThanOrEqual(BOARD_ROUTE_EXPANSION_CAP_50);
    expect(largeResult.work.gridPoints).toBeLessThanOrEqual(BOARD_ROUTE_GRID_POINT_CAP_50);
    expect(largeResult.work.labelCandidates).toBeLessThanOrEqual(BOARD_ROUTE_LABEL_CANDIDATE_CAP_50);
    expect(largeResult.work.cellsExpanded).toBeLessThanOrEqual(
      smallResult.work.cellsExpanded * BOARD_ROUTE_WORK_SCALE_LIMIT,
    );
    expect(largeResult.work.gridPoints).toBeLessThanOrEqual(
      smallResult.work.gridPoints * BOARD_ROUTE_WORK_SCALE_LIMIT,
    );
    for (const route of largeResult.routes) {
      const obstacles = large.cards.filter((item) => item.id !== route.fromId && item.id !== route.toId);
      for (const obstacle of obstacles) {
        expect(polylineHitsCard(route, obstacle, 0)).toBe(false);
      }
    }
  });
});
