// The network diagram: draws nodes and links as SVG, handles pan and zoom, and animates the packet.

import { KIND_LABEL, ENDPOINT_KINDS, type Network } from '../sim/network';
import { destinationIp, type Step } from '../sim/engine';
import { LAYER_META, type Stack } from '../sim/packet';
import { KIND_ICON } from './icons';
import { computeLayout, type Layout } from './layout';
import { esc } from './text';

const SVG_NS = 'http://www.w3.org/2000/svg';

const truncate = (s: string, n = 14) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

export interface MapCallbacks {
  onNodeClick(id: string, screen: { x: number; y: number }): void;
  onBackgroundClick(): void;
}

export class NetMap {
  private svg: SVGSVGElement;
  private world: SVGGElement;
  private packetG: SVGGElement;
  private layout!: Layout;
  private net!: Network;
  private paths = new Map<string, SVGPathElement>();
  private view = { x: 0, y: 0, w: 1000, h: 600 };
  private targetView: typeof this.view | null = null;
  private raf = 0;
  follow = false;
  private anim = 0;

  constructor(private host: HTMLElement, private cb: MapCallbacks) {
    this.svg = document.createElementNS(SVG_NS, 'svg');
    this.svg.setAttribute('class', 'netmap');
    this.svg.setAttribute('role', 'img');
    this.svg.setAttribute('aria-label', 'Network diagram');
    this.world = document.createElementNS(SVG_NS, 'g');
    this.packetG = document.createElementNS(SVG_NS, 'g');
    this.packetG.setAttribute('class', 'packet');
    this.svg.append(this.world);
    host.append(this.svg);
    this.bindGestures();
    new ResizeObserver(() => this.applyView()).observe(host);
  }

  setNetwork(net: Network): void {
    this.net = net;
    const rect = this.host.getBoundingClientRect();
    const previous = this.layout;
    this.layout = computeLayout(net, rect.width / Math.max(rect.height, 1));
    // An edit that doesn't change the diagram's size shouldn't throw away the user's pan and zoom.
    const sameSize = !!previous && previous.width === this.layout.width && previous.height === this.layout.height && previous.nodes.size === this.layout.nodes.size;
    this.paths.clear();
    const { boxes, nodes } = this.layout;
    const parts: string[] = [];
    for (const b of boxes) {
      parts.push(`<g class="site site-${b.site.kind}">
        <rect x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="10"/>
        <text class="site-name" x="${b.x + 14}" y="${b.y + 21}">${esc(truncate(b.site.name, Math.floor(b.w / 8)))}</text>
        <text class="site-sub" x="${b.x + 14}" y="${b.y + 36}">${esc(truncate(b.site.subtitle, Math.floor(b.w / 6.6)))}</text>
      </g>`);
    }
    for (const l of net.links.values()) {
      const blocked = net.nodes.get(l.a.node)!.ports[l.a.port].blocked ? ' blocked' : '';
      parts.push(`<path class="link m-${l.medium}${blocked}" data-link="${l.id}" d="${this.linkPath(l.a.node, l.b.node)}"/>`);
    }
    for (const n of net.nodes.values()) {
      const p = nodes.get(n.id)!;
      const ip = ENDPOINT_KINDS.has(n.kind) || n.kind === 'lb' || n.kind === 'vpn' ? destinationIp(n) : n.ifs[0]?.ip;
      parts.push(`<g class="node k-${n.kind}" data-node="${n.id}" transform="translate(${p.x} ${p.y})" tabindex="0" role="button" aria-label="${esc(KIND_LABEL[n.kind])} ${esc(n.name)}">
        <title>${esc(KIND_LABEL[n.kind])}: ${esc(n.name)}${ip ? `\n${ip}` : ''}</title>
        <circle class="halo" r="27"/>
        <circle class="disc" r="21"/>
        <g class="glyph" transform="translate(-12 -12)" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${KIND_ICON[n.kind]}</g>
        <text class="label" y="35">${esc(truncate(n.name))}</text>
      </g>`);
    }
    this.world.innerHTML = parts.join('');
    this.world.querySelectorAll<SVGPathElement>('path.link').forEach((p) => this.paths.set(p.dataset.link!, p));
    this.world.append(this.packetG);
    this.packetG.innerHTML = '';
    if (!sameSize) this.fit(false);
  }

  private linkPath(a: string, b: string): string {
    const pa = this.layout.nodes.get(a)!;
    const pb = this.layout.nodes.get(b)!;
    if (Math.abs(pa.x - pb.x) < 30) {
      const dy = Math.abs(pa.y - pb.y);
      if (dy < 110) return `M${pa.x} ${pa.y} L${pb.x} ${pb.y}`;
      // Long vertical runs bow outward to clear the routers they would otherwise cross.
      const bow = 74 * (pa.x < this.layout.width / 2 ? -1 : 1);
      return `M${pa.x} ${pa.y} C${pa.x + bow} ${pa.y + Math.sign(pb.y - pa.y) * 50} ${pb.x + bow} ${pb.y - Math.sign(pb.y - pa.y) * 50} ${pb.x} ${pb.y}`;
    }
    const mx = (pa.x + pb.x) / 2;
    return `M${pa.x} ${pa.y} C${mx} ${pa.y} ${mx} ${pb.y} ${pb.x} ${pb.y}`;
  }

  fit(smooth = true): void {
    // Extra room at the top and bottom keeps the overlays off the diagram.
    const pad = 16;
    const v = { x: -pad, y: -44, w: this.layout.width + pad * 2, h: this.layout.height + 88 };
    const rect = this.host.getBoundingClientRect();
    const aspect = rect.width / Math.max(rect.height, 1);
    // A very small network shouldn't balloon to fill the screen.
    const minW = rect.width / 1.5;
    if (v.w < minW) {
      v.x -= (minW - v.w) / 2;
      v.w = minW;
    }
    // Match the viewBox to the host, so pan distances are the same on both axes.
    if (v.w / v.h < aspect) {
      const w = v.h * aspect;
      v.x -= (w - v.w) / 2;
      v.w = w;
    } else {
      const h = v.w / aspect;
      v.y -= (h - v.h) / 2;
      v.h = h;
    }
    this.setView(v, smooth);
  }

  focusOn(nodeId: string): void {
    const p = this.layout.nodes.get(nodeId);
    if (!p) return;
    const rect = this.host.getBoundingClientRect();
    const aspect = rect.width / Math.max(rect.height, 1);
    // Wide enough to see neighbours and where the packet goes next.
    const w = Math.min(Math.max(860, this.layout.width * 0.6), this.layout.width + 48);
    const h = w / aspect;
    this.setView({ x: p.x - w / 2, y: p.y - h / 2, w, h }, true);
  }

  private setView(v: typeof this.view, smooth: boolean): void {
    if (!smooth || matchMedia('(prefers-reduced-motion: reduce)').matches) {
      this.targetView = null;
      this.view = v;
      this.applyView();
      return;
    }
    this.targetView = v;
    if (!this.raf) this.raf = requestAnimationFrame(this.tickView);
  }

  private tickView = (): void => {
    this.raf = 0;
    const t = this.targetView;
    if (!t) return;
    const v = this.view;
    const k = 0.14;
    v.x += (t.x - v.x) * k;
    v.y += (t.y - v.y) * k;
    v.w += (t.w - v.w) * k;
    v.h += (t.h - v.h) * k;
    this.applyView();
    if (Math.abs(t.x - v.x) + Math.abs(t.y - v.y) + Math.abs(t.w - v.w) < 0.5) {
      this.view = { ...t };
      this.targetView = null;
      this.applyView();
      return;
    }
    this.raf = requestAnimationFrame(this.tickView);
  };

  private applyView(): void {
    const { x, y, w, h } = this.view;
    this.svg.setAttribute('viewBox', `${x} ${y} ${w} ${h}`);
  }

  private bindGestures(): void {
    let drag: { x: number; y: number; vx: number; vy: number; moved: boolean } | null = null;
    const scale = () => {
      const r = this.svg.getBoundingClientRect();
      return Math.max(this.view.w / r.width, this.view.h / r.height);
    };
    this.svg.addEventListener('pointerdown', (e) => {
      drag = { x: e.clientX, y: e.clientY, vx: this.view.x, vy: this.view.y, moved: false };
    });
    window.addEventListener('pointermove', (e) => {
      if (!drag) return;
      const dx = e.clientX - drag.x;
      const dy = e.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 4) {
        drag.moved = true;
        this.targetView = null;
        this.svg.classList.add('dragging');
      }
      if (drag.moved) {
        const s = scale();
        this.view.x = drag.vx - dx * s;
        this.view.y = drag.vy - dy * s;
        this.applyView();
      }
    });
    window.addEventListener('pointerup', (e) => {
      if (!drag) return;
      const wasDrag = drag.moved;
      drag = null;
      this.svg.classList.remove('dragging');
      if (wasDrag) return;
      const el = (e.target as Element | null)?.closest?.('[data-node]');
      if (el) this.cb.onNodeClick((el as SVGGElement).dataset.node!, { x: e.clientX, y: e.clientY });
      else if ((e.target as Element | null)?.closest?.('.netmap')) this.cb.onBackgroundClick();
    });
    this.svg.addEventListener('keydown', (e) => {
      const el = (e.target as Element).closest?.('[data-node]') as SVGGElement | null;
      if (el && (e.key === 'Enter')) {
        const r = el.getBoundingClientRect();
        this.cb.onNodeClick(el.dataset.node!, { x: r.x + r.width / 2, y: r.y + r.height / 2 });
      }
    });
    this.svg.addEventListener('wheel', (e) => {
      e.preventDefault();
      this.targetView = null;
      const r = this.svg.getBoundingClientRect();
      const k = Math.exp(e.deltaY * 0.0012);
      const mx = (e.clientX - r.left) / r.width;
      const my = (e.clientY - r.top) / r.height;
      const w = Math.min(Math.max(this.view.w * k, 160), this.layout.width * 3 + 400);
      const h = w * (this.view.h / this.view.w);
      this.view.x += (this.view.w - w) * mx;
      this.view.y += (this.view.h - h) * my;
      this.view.w = w;
      this.view.h = h;
      this.applyView();
    }, { passive: false });
  }

  zoom(factor: number): void {
    const c = { x: this.view.x + this.view.w / 2, y: this.view.y + this.view.h / 2 };
    const w = this.view.w * factor;
    const h = this.view.h * factor;
    this.setView({ x: c.x - w / 2, y: c.y - h / 2, w, h }, true);
  }

  /** Mark the chosen source and destination on the map. */
  setEndpoints(src: string, dst: string): void {
    this.world.querySelectorAll('.node').forEach((el) => el.classList.remove('is-src', 'is-dst'));
    this.nodeEl(src)?.classList.add('is-src');
    this.nodeEl(dst)?.classList.add('is-dst');
  }

  /** Highlight the device being edited in the tools panel. */
  setSelected(id: string | null): void {
    this.world.querySelectorAll('.node.selected').forEach((el) => el.classList.remove('selected'));
    if (id) this.nodeEl(id)?.classList.add('selected');
  }

  /** Dim everything but the valid link targets while choosing what to connect. */
  setConnectTargets(ids: string[] | null): void {
    this.svg.classList.toggle('connecting', !!ids);
    this.world.querySelectorAll('.node').forEach((el) => el.classList.remove('connectable'));
    ids?.forEach((id) => this.nodeEl(id)?.classList.add('connectable'));
  }

  private nodeEl(id: string): SVGGElement | null {
    return this.world.querySelector(`[data-node="${id}"]`);
  }

  /** Paint the map to show a moment of the journey. */
  showStep(steps: Step[], index: number): void {
    this.world.querySelectorAll('.node').forEach((el) => el.classList.remove('current', 'visited', 'dropped', 'arrived'));
    this.paths.forEach((p) => p.classList.remove('trail', 'trail-reply', 'flash', 'pulse', 'next'));
    for (let i = 0; i <= index && i < steps.length; i++) {
      const s = steps[i];
      this.nodeEl(s.nodeId)?.classList.add('visited');
      if (s.linkId && i < index) this.paths.get(s.linkId)?.classList.add(s.leg > 0 ? 'trail-reply' : 'trail');
    }
    const step = steps[index];
    if (!step) {
      this.clearPacket();
      return;
    }
    const el = this.nodeEl(step.nodeId);
    el?.classList.add('current');
    if (step.kind === 'drop') el?.classList.add('dropped');
    if (step.kind === 'deliver' && index === steps.length - 1) el?.classList.add('arrived');
    step.flashLinks?.forEach((id) => this.paths.get(id)?.classList.add('flash'));
    step.pulseLinks?.forEach((id) => this.paths.get(id)?.classList.add('pulse'));
    if (step.linkId) this.paths.get(step.linkId)?.classList.add('next');
    const pos = this.layout.nodes.get(step.nodeId)!;
    this.placePacket(pos.x, pos.y, step.after);
    if (this.follow) this.focusOn(step.nodeId);
  }

  clearJourney(): void {
    cancelAnimationFrame(this.anim);
    this.world.querySelectorAll('.node').forEach((el) => el.classList.remove('current', 'visited', 'dropped', 'arrived'));
    this.paths.forEach((p) => p.classList.remove('trail', 'trail-reply', 'flash', 'pulse', 'next'));
    this.clearPacket();
  }

  clearPacket(): void {
    this.packetG.innerHTML = '';
  }

  /** The marker shows the packet's layers as stripes, outermost on the left. */
  private placePacket(x: number, y: number, stack: Stack): void {
    const stripes = stack.slice(0, 9);
    const sw = 8;
    const w = stripes.length * sw + 6;
    const h = 22;
    const ox = -w / 2;
    const oy = -52;
    this.packetG.setAttribute('transform', `translate(${x} ${y})`);
    this.packetG.innerHTML =
      `<rect class="pk-back" x="${ox}" y="${oy}" width="${w}" height="${h}" rx="3"/>` +
      stripes.map((l, i) => `<rect class="tone-fill-${LAYER_META[l.kind].tone}" x="${ox + 4 + i * sw}" y="${oy + 3}" width="${sw - 2}" height="${h - 6}" rx="1"/>`).join('');
  }

  /** Move the packet marker along a link, then resolve. */
  travel(linkId: string, fromNode: string, stack: Stack, ms: number): Promise<void> {
    const path = this.paths.get(linkId);
    if (!path || ms <= 0 || matchMedia('(prefers-reduced-motion: reduce)').matches) return Promise.resolve();
    const link = this.net.links.get(linkId)!;
    const forward = link.a.node === fromNode;
    const len = path.getTotalLength();
    cancelAnimationFrame(this.anim);
    return new Promise((resolve) => {
      const start = performance.now();
      const tick = (now: number) => {
        const t = Math.min(1, (now - start) / ms);
        const eased = t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
        const p = path.getPointAtLength((forward ? eased : 1 - eased) * len);
        this.placePacket(p.x, p.y, stack);
        if (t < 1) this.anim = requestAnimationFrame(tick);
        else resolve();
      };
      this.anim = requestAnimationFrame(tick);
    });
  }

  cancelTravel(): void {
    cancelAnimationFrame(this.anim);
  }
}

