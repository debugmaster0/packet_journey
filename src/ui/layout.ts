// Turns a network into diagram coordinates: carriers down the middle, with each site
// drawn as a tree growing outward from its uplink, on the left or right.

import type { Network, Site } from '../sim/network';

interface Pos { x: number; y: number }
interface SiteBox { site: Site; x: number; y: number; w: number; h: number }
export interface Layout {
  nodes: Map<string, Pos>;
  boxes: SiteBox[];
  width: number;
  height: number;
}

const DX = 92;
const BASE_DY = 64;
const PAD = 24;
const HEAD = 36;
const COL_GAP = 64;
const ROW_GAP = 22;

interface Tree {
  site: Site;
  w: number;
  h: number;
  /** Position within the box, with root at depth 0. */
  rel: Map<string, { depth: number; y: number }>;
  depth: number;
}

function buildTree(net: Network, site: Site, DY: number): Tree {
  const rel = new Map<string, { depth: number; y: number }>();
  if (!site.rootId) {
    // An empty group in the builder still gets a box, so it can be seen on the map.
    return { site, rel, depth: 0, w: 230, h: HEAD + 60 };
  }
  const members = [...net.nodes.values()].filter((n) => n.siteId === site.id).map((n) => n.id);
  const children = new Map<string, string[]>();
  const seen = new Set<string>();
  const spread = (root: string) => {
    seen.add(root);
    const queue = [root];
    while (queue.length) {
      const id = queue.shift()!;
      const n = net.nodes.get(id)!;
      const kids: string[] = [];
      for (const p of n.ports) {
        const l = net.links.get(p.linkId)!;
        const far = l.a.node === id ? l.b.node : l.a.node;
        const peer = net.nodes.get(far)!;
        if (peer.siteId === site.id && !seen.has(far)) {
          seen.add(far);
          kids.push(far);
          queue.push(far);
        }
      }
      // Infrastructure first, so leaves cluster neatly beneath it.
      kids.sort((a, b) => Number(net.nodes.get(b)!.ports.length > 1) - Number(net.nodes.get(a)!.ports.length > 1));
      children.set(id, kids);
    }
  };
  // A site can hold several unconnected pieces while it's being built: each gets its own tree.
  const roots = [site.rootId];
  spread(site.rootId);
  for (const id of members) {
    if (!seen.has(id)) {
      roots.push(id);
      spread(id);
    }
  }
  let leaf = 0;
  let maxDepth = 0;
  const place = (id: string, depth: number): number => {
    maxDepth = Math.max(maxDepth, depth);
    const kids = children.get(id) ?? [];
    let y: number;
    if (!kids.length) y = leaf++ * DY;
    else {
      const ys = kids.map((k) => place(k, depth + 1));
      y = (ys[0] + ys[ys.length - 1]) / 2;
    }
    rel.set(id, { depth, y });
    return y;
  };
  for (const r of roots) place(r, 0);
  return {
    site, rel, depth: maxDepth,
    w: Math.max(maxDepth * DX + PAD * 2 + 60, 190),
    h: (Math.max(leaf, 1) - 1) * DY + PAD + HEAD + 52,
  };
}

/**
 * Lay out for a viewport shape: spread rows apart when the result would be
 * much wider than the space available, so the diagram fills it and reads larger.
 */
export function computeLayout(net: Network, aspect: number): Layout {
  const first = layoutAt(net, BASE_DY);
  const wanted = first.width / Math.max(aspect, 0.5);
  if (first.height >= wanted) return first;
  const stretch = Math.min(1.7, wanted / first.height);
  return layoutAt(net, BASE_DY * stretch);
}

function layoutAt(net: Network, DY: number): Layout {
  const nodes = new Map<string, Pos>();
  const boxes: SiteBox[] = [];
  const trees = net.sites.filter((s) => s.kind !== 'as').map((s) => buildTree(net, s, DY));
  const carriers = net.sites.filter((s) => s.kind === 'as');

  const placeTree = (t: Tree, x: number, y: number, side: 'left' | 'right') => {
    boxes.push({ site: t.site, x, y, w: t.w, h: t.h });
    for (const [id, r] of t.rel) {
      nodes.set(id, {
        x: side === 'right' ? x + PAD + 30 + r.depth * DX : x + t.w - PAD - 30 - r.depth * DX,
        y: y + HEAD + 26 + r.y,
      });
    }
  };

  if (!trees.length && !carriers.length) return { nodes, boxes, width: 640, height: 420 };
  if (!carriers.length && trees.length === 1) {
    const t = trees[0];
    placeTree(t, 0, 0, 'right');
    return { nodes, boxes, width: t.w, height: t.h };
  }

  // Which carrier does each site hang off? Used to keep their links short.
  const carrierOrder = new Map(carriers.map((c, i) => [c.id, i]));
  const attachedTo = (t: Tree): number => {
    if (!t.site.rootId) return 0;
    const root = net.nodes.get(t.site.rootId)!;
    for (const p of root.ports) {
      const l = net.links.get(p.linkId)!;
      const far = net.nodes.get(l.a.node === root.id ? l.b.node : l.a.node)!;
      const o = carrierOrder.get(far.siteId);
      if (o !== undefined) return o;
    }
    return 0;
  };

  // Balance the two columns by height, biggest sites first.
  const left: Tree[] = [];
  const right: Tree[] = [];
  let lh = 0;
  let rh = 0;
  for (const t of [...trees].sort((a, b) => b.h - a.h)) {
    if (lh <= rh) {
      left.push(t);
      lh += t.h + ROW_GAP;
    } else {
      right.push(t);
      rh += t.h + ROW_GAP;
    }
  }
  const byCarrier = (a: Tree, b: Tree) => attachedTo(a) - attachedTo(b);
  left.sort(byCarrier);
  right.sort(byCarrier);

  const leftW = Math.max(0, ...left.map((t) => t.w));
  const rightW = Math.max(0, ...right.map((t) => t.w));

  // Carrier boxes
  const carrierBoxes = carriers.map((c) => {
    const routers = [...net.nodes.values()].filter((n) => n.siteId === c.id);
    const cols = routers.length > 2 ? 2 : routers.length;
    const rows = Math.ceil(routers.length / 2);
    return { c, routers, cols, rows, w: Math.max(cols * 104 + PAD * 2, 190), h: rows * 88 + HEAD + PAD };
  });
  const centerW = Math.max(0, ...carrierBoxes.map((b) => b.w));
  const carrierH = carrierBoxes.reduce((n, b) => n + b.h, 0);
  const tallest = Math.max(lh - ROW_GAP, rh - ROW_GAP, carrierH + ROW_GAP * Math.max(carriers.length - 1, 0));
  const centerX = leftW + COL_GAP;

  const gap = carriers.length > 1 ? (tallest - carrierH) / (carriers.length - 1) : 0;
  let cy = carriers.length > 1 ? 0 : (tallest - carrierH) / 2;
  for (const b of carrierBoxes) {
    const x = centerX + (centerW - b.w) / 2;
    boxes.push({ site: b.c, x, y: cy, w: b.w, h: b.h });
    b.routers.forEach((r, i) => {
      const col = i % 2;
      const row = Math.floor(i / 2);
      // A single trailing router sits centered.
      const oddLast = i === b.routers.length - 1 && b.routers.length % 2 === 1;
      const span = (b.cols - 1) * 104;
      nodes.set(r.id, {
        x: x + b.w / 2 + (b.cols === 1 || oddLast ? 0 : -span / 2 + col * 104),
        y: cy + HEAD + 22 + row * 88,
      });
    });
    cy += b.h + gap;
  }

  const stack = (col: Tree[], height: number, x: (t: Tree) => number, side: 'left' | 'right') => {
    const extra = col.length > 1 ? (tallest - height) / (col.length - 1) : 0;
    let y = col.length > 1 ? 0 : (tallest - height) / 2;
    for (const t of col) {
      placeTree(t, x(t), y, side);
      y += t.h + ROW_GAP + extra;
    }
  };
  stack(left, lh - ROW_GAP, (t) => leftW - t.w, 'left');
  stack(right, rh - ROW_GAP, () => centerX + centerW + COL_GAP, 'right');

  return { nodes, boxes, width: leftW + COL_GAP * 2 + centerW + rightW, height: tallest };
}
