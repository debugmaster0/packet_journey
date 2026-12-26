// The application shell: controls, playback and the wiring between map and inspector.

import { PROTOCOLS, destinationIp, deviceTables, simulateReply, simulateSend, type Outcome, type Proto, type Step } from '../sim/engine';
import type { Compiled } from '../sim/compile';
import { sanitizeDesign, type Design } from '../sim/design';
import { LEVELS, generateNetwork } from '../sim/generator';
import { inPrefix, isPrivateIp } from '../sim/bytes';
import { ENDPOINT_KINDS, KIND_LABEL, endpoints, flushCaches, nodeList, type NetNode, type Network } from '../sim/network';
import { iconSvg } from './icons';
import { bindHexHover, renderInspector, renderTable, type InspectorState } from './inspector';
import { NetMap } from './map';
import { esc } from './text';
import { ToolsPanel, whenPointerFree } from './tools';

const DEFAULT_MESSAGE = 'my password is hunter2';
const SPEEDS = [0.5, 1, 2, 4];
const plural = (s: string) => (/(ch|sh|x|s)$/.test(s) ? `${s}es` : `${s}s`);
const randomSeed = () => Math.random().toString(36).slice(2, 7);

export class App {
  private net!: Network;
  private level = 3;
  private seed = randomSeed();
  private srcId = '';
  private dstId = '';
  private proto: Proto = 'https';
  private message = DEFAULT_MESSAGE;
  private ttl = 64;
  private viaVpn = false;

  private steps: Step[] = [];
  private outcome: Outcome | null = null;
  private legs = 0;
  private current = -1;
  private playing = false;
  private speedIdx = 1;
  private playToken = 0;
  private inspect: InspectorState = { tab: 'packet', view: 'all', side: 'after', open: new Set() };
  private detailNode: string | null = null;

  private custom = false;
  /** Which of the two right-hand panels is showing in custom mode. */
  private panel: 'tools' | 'inspector' = 'tools';
  private sharedDesign: Design | null = null;
  private tools!: ToolsPanel;

  private map!: NetMap;
  private el!: Record<'composer' | 'levels' | 'inspector' | 'strip' | 'transport' | 'outcome' | 'popover' | 'mapHost' | 'tools' | 'panelBar' | 'mapNote', HTMLElement>;

  constructor(private root: HTMLElement) {
    this.readHash();
    this.renderShell();
    this.map = new NetMap(this.el.mapHost, {
      onNodeClick: (id, at) => this.clickNode(id, at),
      onBackgroundClick: () => this.closePopover(),
    });
    this.tools = new ToolsPanel(this.el.tools, {
      onCompiled: (c) => this.applyCompiled(c),
      onSelect: (id) => this.map.setSelected(id),
      onConnectMode: (from, targets) => {
        this.map.setConnectTargets(from ? targets : null);
        this.el.mapNote.hidden = !from;
        if (from) this.el.mapNote.textContent = `Click a device to connect it to ${from.name}. Press Esc to cancel.`;
      },
    });
    bindHexHover(this.el.inspector);
    this.bindEvents();
    if (this.custom) this.enterCustom();
    else this.generate();
  }

  private readHash(): void {
    const c = /^#custom(?:=(.+))?$/.exec(location.hash);
    if (c) {
      this.custom = true;
      if (c[1]) {
        try {
          this.sharedDesign = sanitizeDesign(JSON.parse(decodeURIComponent(atob(c[1]))));
        } catch {
          this.sharedDesign = null;
        }
      }
      return;
    }
    this.custom = false;
    const m = /^#(\d)\/([\w-]+)$/.exec(location.hash);
    if (m && LEVELS.some((l) => l.level === Number(m[1]))) {
      this.level = Number(m[1]);
      this.seed = m[2];
    }
  }

  private renderShell(): void {
    this.root.innerHTML = `
      <header class="top">
        <div class="brand">
          <svg viewBox="0 0 32 32" width="22" height="22" aria-hidden="true"><rect x="3" y="7" width="26" height="18" rx="3" fill="var(--net)"/><path d="M3 10l13 9 13-9" fill="none" stroke="#141a21" stroke-width="2.5"/></svg>
          <div><h1>Packet Journey</h1></div>
        </div>
        <div class="levelbox">
          <span class="ctl-label" id="levelLabel">Network complexity</span>
          <div class="levels" id="levels" role="radiogroup" aria-labelledby="levelLabel"></div>
        </div>
        <div class="genbox" id="genbox">
          <label class="ctl-label" for="seed">Seed</label>
          <input id="seed" class="seed" spellcheck="false" autocomplete="off" />
          <button id="generate" class="btn">Generate new network</button>
        </div>
      </header>
      <form class="composer" id="composer" autocomplete="off"></form>
      <main class="stage">
        <section class="mapcol">
          <div class="mapwrap">
            <div id="mapHost" class="maphost"></div>
            <div class="legend" id="legend"></div>
            <div class="mapctl">
              <button data-map="in" title="Zoom in" aria-label="Zoom in">+</button>
              <button data-map="out" title="Zoom out" aria-label="Zoom out">−</button>
              <button data-map="fit" title="Show the whole network">Fit</button>
              <label class="follow" title="Keep the camera on the packet"><input type="checkbox" id="follow" /> Follow</label>
            </div>
            <div class="map-note" id="mapNote" hidden></div>
            <div class="popover" id="popover" hidden></div>
            <div class="outcome" id="outcome" hidden></div>
          </div>
          <div class="timeline">
            <div class="transport" id="transport"></div>
            <div class="strip" id="strip" tabindex="0" aria-label="Steps of the journey"></div>
          </div>
        </section>
        <aside class="side">
          <div class="panel-bar" id="panelBar" hidden></div>
          <div class="inspector tools-panel" id="tools" hidden></div>
          <div class="inspector" id="inspector"></div>
        </aside>
      </main>`;
    const q = (id: string) => this.root.querySelector<HTMLElement>(`#${id}`)!;
    this.el = {
      composer: q('composer'), levels: q('levels'), inspector: q('inspector'), strip: q('strip'), transport: q('transport'),
      outcome: q('outcome'), popover: q('popover'), mapHost: q('mapHost'), tools: q('tools'), panelBar: q('panelBar'), mapNote: q('mapNote'),
    };
    this.el.levels.innerHTML = LEVELS.map((l) => `
      <button type="button" role="radio" data-level="${l.level}" title="${esc(l.blurb)} Teaches: ${esc(l.teaches)}.">
        <span class="dots" aria-hidden="true">${'●'.repeat(l.level)}</span>${esc(l.name)}
      </button>`).join('') + `
      <button type="button" role="radio" data-level="custom" title="Build your own network: groups, VLANs, addresses and firewall rules.">
        <span class="dots wrench" aria-hidden="true">✎</span>Custom
      </button>`;
    q('legend').innerHTML = `
      <span class="lg"><i class="line m-ethernet"></i>Ethernet</span>
      <span class="lg"><i class="line m-fiber"></i>Fiber</span>
      <span class="lg"><i class="line m-wifi"></i>Wi-Fi</span>
      <span class="lg"><i class="line m-nr"></i>5G</span>`;
  }

  private bindEvents(): void {
    const $ = (id: string) => this.root.querySelector<HTMLInputElement>(`#${id}`)!;
    this.el.levels.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest<HTMLElement>('[data-level]');
      if (!b) return;
      if (b.dataset.level === 'custom') {
        this.enterCustom();
        return;
      }
      this.custom = false;
      this.level = Number(b.dataset.level);
      this.seed = randomSeed();
      this.generate();
    });
    $('generate').addEventListener('click', () => {
      this.custom = false;
      this.seed = randomSeed();
      this.generate();
    });
    $('seed').addEventListener('change', () => {
      const v = $('seed').value.trim().replace(/[^\w-]/g, '');
      if (v) {
        this.seed = v;
        this.generate();
      }
    });
    $('follow').addEventListener('change', () => {
      this.map.follow = $('follow').checked;
      if (this.map.follow && this.current >= 0) this.map.focusOn(this.steps[this.current].nodeId);
      else if (!this.map.follow) this.map.fit();
    });
    this.root.querySelector('.mapctl')!.addEventListener('click', (e) => {
      const a = (e.target as HTMLElement).closest<HTMLElement>('[data-map]')?.dataset.map;
      if (a === 'in') this.map.zoom(0.75);
      if (a === 'out') this.map.zoom(1.33);
      if (a === 'fit') {
        $('follow').checked = false;
        this.map.follow = false;
        this.map.fit();
      }
    });

    const c = this.el.composer;
    c.addEventListener('submit', (e) => {
      e.preventDefault();
      this.send();
    });
    c.addEventListener('change', (e) => {
      const t = e.target as HTMLInputElement;
      if (t.id === 'src') this.srcId = t.value;
      if (t.id === 'dst') this.dstId = t.value;
      if (t.id === 'proto') this.changeProto(t.value as Proto);
      if (t.id === 'vpn') this.viaVpn = t.checked;
      if (t.id === 'ttl') {
        this.ttl = Math.min(255, Math.max(1, Math.round(Number(t.value)) || 64));
        t.value = String(this.ttl);
      }
      // Text fields must not rebuild the form: their change event fires on mousedown,
      // and replacing the button under the pointer would swallow the click on Send.
      if (t.id === 'msg' || t.id === 'ttl') return;
      this.renderComposer();
      this.map.setEndpoints(this.srcId, this.dstId);
    });
    c.addEventListener('input', (e) => {
      const t = e.target as HTMLInputElement;
      if (t.id === 'msg') this.message = t.value;
    });
    c.addEventListener('click', (e) => {
      const t = (e.target as HTMLElement).closest<HTMLElement>('#swap');
      if (!t) return;
      if (!ENDPOINT_KINDS.has(this.net.nodes.get(this.dstId)!.kind)) {
        this.flashNote(`${this.net.nodes.get(this.dstId)!.name} only receives traffic here, so it can't be the source.`);
        return;
      }
      [this.srcId, this.dstId] = [this.dstId, this.srcId];
      this.renderComposer();
      this.map.setEndpoints(this.srcId, this.dstId);
    });

    this.el.transport.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest<HTMLElement>('[data-t]');
      if (!b) return;
      switch (b.dataset.t) {
        case 'first': this.pause(); this.jump(0); break;
        case 'prev': this.pause(); this.jump(this.current - 1); break;
        case 'play': this.togglePlay(); break;
        case 'next': this.pause(); this.advance(false); break;
        case 'last': this.pause(); this.jump(this.steps.length - 1); break;
        case 'speed':
          this.speedIdx = (this.speedIdx + 1) % SPEEDS.length;
          this.renderTransport();
          break;
        case 'flush-arp':
          flushCaches(this.net, { arp: true });
          this.flashNote('ARP caches cleared. The next packet will have to ask again.');
          break;
        case 'flush-mac':
          flushCaches(this.net, { mac: true });
          this.flashNote('MAC tables cleared. Switches will flood until they re-learn.');
          break;
      }
    });
    this.el.strip.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest<HTMLElement>('[data-step]');
      if (!b) return;
      this.pause();
      if (this.custom) this.showPanel('inspector');
      this.jump(Number(b.dataset.step));
    });
    this.el.outcome.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest<HTMLElement>('[data-outcome]');
      if (!b) return;
      if (b.dataset.outcome === 'reply') this.followReply();
      if (b.dataset.outcome === 'again') this.send();
    });
    this.el.popover.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest<HTMLElement>('[data-pop]');
      if (!b) return;
      const id = this.el.popover.dataset.node!;
      if (b.dataset.pop === 'src') this.srcId = id;
      if (b.dataset.pop === 'dst') this.dstId = id;
      if (b.dataset.pop === 'edit') {
        this.tools.select(id);
        this.showPanel('tools');
      } else if (b.dataset.pop === 'details') {
        this.detailNode = id;
        this.pause();
        if (this.custom) this.showPanel('inspector');
        this.renderInspector();
      } else {
        this.renderComposer();
        this.map.setEndpoints(this.srcId, this.dstId);
      }
      this.closePopover();
    });

    this.el.panelBar.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest<HTMLElement>('[data-panel]');
      if (!b) return;
      this.showPanel(b.dataset.panel as 'tools' | 'inspector');
      if (this.panel === 'inspector') this.renderInspector();
    });

    this.el.inspector.addEventListener('click', (e) => {
      const t = e.target as HTMLElement;
      const d = t.closest<HTMLElement>('[data-tab],[data-view],[data-side],[data-toggle-layer],[data-goto],[data-close-detail],[data-edit-device]');
      if (!d) return;
      if (d.dataset.tab) this.inspect.tab = d.dataset.tab as InspectorState['tab'];
      if (d.dataset.view) this.inspect.view = d.dataset.view as InspectorState['view'];
      if (d.dataset.side) this.inspect.side = d.dataset.side as InspectorState['side'];
      if (d.dataset.toggleLayer) {
        const uid = Number(d.dataset.toggleLayer);
        if (this.inspect.open.has(uid)) this.inspect.open.delete(uid);
        else this.inspect.open.add(uid);
      }
      if (d.dataset.goto) {
        this.pause();
        this.jump(Number(d.dataset.goto));
        return;
      }
      if ('closeDetail' in d.dataset) {
        this.detailNode = null;
        if (this.custom && !this.steps.length) this.showPanel('tools');
      }
      if (d.dataset.editDevice) {
        this.detailNode = null;
        this.tools.select(d.dataset.editDevice);
        this.showPanel('tools');
        return;
      }
      this.renderInspector();
    });

    document.addEventListener('keydown', (e) => {
      const t = e.target as HTMLElement;
      if (t.matches('input, select, textarea')) return;
      if (e.key === 'ArrowRight' && this.steps.length) {
        e.preventDefault();
        this.pause();
        this.advance(false);
      } else if (e.key === 'ArrowLeft' && this.steps.length) {
        e.preventDefault();
        this.pause();
        this.jump(this.current - 1);
      } else if (e.key === ' ' && this.steps.length && t.tagName !== 'BUTTON') {
        e.preventDefault();
        this.togglePlay();
      } else if (e.key === 'Escape') {
        this.closePopover();
        this.tools.cancelConnect();
      }
    });
    window.addEventListener('hashchange', () => {
      const before = `${this.custom}/${this.level}/${this.seed}`;
      this.readHash();
      if (this.custom) this.enterCustom();
      else if (before !== `${this.custom}/${this.level}/${this.seed}`) this.generate();
    });
  }

  // ---------- network & composer ----------

  private generate(): void {
    this.pause();
    this.custom = false;
    this.tools.cancelConnect();
    this.map.setSelected(null);
    this.showPanel('inspector');
    this.root.querySelector<HTMLElement>('#genbox')!.hidden = false;
    this.net = generateNetwork(this.level, this.seed);
    history.replaceState(null, '', `#${this.level}/${this.seed}`);
    this.resetJourney();
    this.detailNode = null;
    this.srcId = this.net.defaults.src;
    this.dstId = this.net.defaults.dst;
    this.viaVpn = false;
    this.ttl = 64;
    this.changeProto('https');
    this.map.setNetwork(this.net);
    this.map.setEndpoints(this.srcId, this.dstId);
    this.closePopover();
    this.markLevel();
    this.root.querySelector<HTMLInputElement>('#seed')!.value = this.seed;
    const follow = this.root.querySelector<HTMLInputElement>('#follow')!;
    follow.checked = this.level >= 5;
    this.map.follow = follow.checked;
    this.renderComposer();
    this.renderAll();
  }

  private markLevel(): void {
    this.el.levels.querySelectorAll<HTMLElement>('[data-level]').forEach((b) => {
      const on = this.custom ? b.dataset.level === 'custom' : Number(b.dataset.level) === this.level;
      b.classList.toggle('on', on);
      b.setAttribute('aria-checked', String(on));
    });
  }

  // ---------- custom networks ----------

  private enterCustom(): void {
    this.pause();
    this.custom = true;
    history.replaceState(null, '', '#custom');
    this.root.querySelector<HTMLElement>('#genbox')!.hidden = true;
    this.srcId = '';
    this.dstId = '';
    this.markLevel();
    const follow = this.root.querySelector<HTMLInputElement>('#follow')!;
    follow.checked = false;
    this.map.follow = false;
    this.showPanel('tools');
    this.tools.load(this.sharedDesign);
    this.sharedDesign = null;
  }

  /** The design changed: run with the new network. Any journey on the old one no longer applies. */
  private applyCompiled(c: Compiled): void {
    if (!this.custom) return;
    this.pause();
    this.net = c.net;
    this.resetJourney();
    this.detailNode = null;
    const usable = endpoints(this.net);
    if (!usable.some((n) => n.id === this.srcId && ENDPOINT_KINDS.has(n.kind))) this.srcId = this.net.defaults.src;
    if (!usable.some((n) => n.id === this.dstId)) this.dstId = this.net.defaults.dst;
    this.map.setNetwork(this.net);
    this.map.setEndpoints(this.srcId, this.dstId);
    this.closePopover();
    this.showPanel('tools');
    whenPointerFree(() => {
      this.renderComposer();
      this.renderAll();
    });
  }

  /** Swap the right-hand side between the builder and the packet details. */
  private showPanel(which: 'tools' | 'inspector'): void {
    this.panel = which;
    const tools = this.custom && which === 'tools';
    this.el.tools.hidden = !tools;
    this.el.inspector.hidden = tools;
    const bar = this.el.panelBar;
    bar.hidden = !this.custom || (tools && !this.steps.length);
    if (bar.hidden) return;
    bar.innerHTML = tools
      ? `<button class="panel-toggle" data-panel="inspector"><span>Show packet details</span><span class="faint">step ${this.current + 1} of ${this.steps.length}</span></button>`
      : `<button class="panel-toggle" data-panel="tools"><span>✎ Network tools</span><span class="faint">Expand</span></button>`;
  }

  private changeProto(p: Proto): void {
    const wasName = this.proto === 'dns' || this.proto === 'dot';
    const isName = p === 'dns' || p === 'dot';
    this.proto = p;
    if (isName && !wasName) {
      const names = [...this.net.dnsZone.keys()];
      this.message = names[0] ?? 'example.example';
    } else if (!isName && wasName) {
      this.message = DEFAULT_MESSAGE;
    }
    if (isName) {
      // A DNS query only means something if aimed at a resolver, so suggest one.
      const dst = this.net.nodes.get(this.dstId);
      if (!dst?.services.some((s) => s.port === 53)) {
        const resolver = [...this.net.nodes.values()].find((n) => n.services.some((s) => s.port === 53));
        if (resolver && resolver.id !== this.srcId) this.dstId = resolver.id;
      }
    }
  }

  private optionList(selected: string, includeServices: boolean): string {
    const eps = endpoints(this.net);
    return this.net.sites
      .map((site) => {
        const members = eps.filter((n) => n.siteId === site.id && (includeServices || (n.kind !== 'lb' && n.kind !== 'vpn')));
        if (!members.length) return '';
        return `<optgroup label="${esc(site.name)}">${members
          .map((n) => `<option value="${n.id}" ${n.id === selected ? 'selected' : ''}>${esc(n.name)}  (${destinationIp(n)})</option>`)
          .join('')}</optgroup>`;
      })
      .join('');
  }

  private composerHint(): string {
    const src = this.net.nodes.get(this.srcId);
    const dst = this.net.nodes.get(this.dstId);
    if (!src || !dst) return 'Connect at least two devices to send a packet.';
    if (src === dst) return 'Source and destination are the same device.';
    const p = PROTOCOLS.find((x) => x.id === this.proto)!;
    if (p.transport !== 'icmp' && !dst.services.some((s) => s.proto === p.transport && s.port === p.port)) {
      return `${dst.name} isn't running ${p.name}, so expect it to be refused.`;
    }
    const ip = destinationIp(dst);
    if (isPrivateIp(ip) && src.siteId !== dst.siteId) {
      // A tunnel from the sender's site makes another site's private range reachable.
      const tunnelled = nodeList(this.net).some((n) => n.siteId === src.siteId && n.routes.some((r) => r.tunnel && r.len > 0 && inPrefix(ip, r.prefix, r.len)));
      if (!tunnelled) return `${ip} is a private address in another network. See how far it gets.`;
    }
    return '';
  }

  private renderComposer(): void {
    const isName = this.proto === 'dns' || this.proto === 'dot';
    const src = this.net.nodes.get(this.srcId);
    const dst = this.net.nodes.get(this.dstId);
    const vpnNode = [...this.net.nodes.values()].find((n) => n.kind === 'vpn');
    const vpnUsable = vpnNode && vpnNode.id !== this.dstId && src && ENDPOINT_KINDS.has(src.kind);
    const hint = this.composerHint();
    const focused = document.activeElement?.id;
    this.el.composer.innerHTML = `
      <div class="field grow"><label for="src">From</label>
        <div class="sel-ico">${src ? iconSvg(src.kind, 15) : ''}<select id="src">${this.optionList(this.srcId, false)}</select></div></div>
      <button type="button" id="swap" class="swap" title="Swap source and destination" aria-label="Swap source and destination">⇄</button>
      <div class="field grow"><label for="dst">To</label>
        <div class="sel-ico">${dst ? iconSvg(dst.kind, 15) : ''}<select id="dst">${this.optionList(this.dstId, true)}</select></div></div>
      <div class="field"><label for="proto">Protocol</label>
        <select id="proto">${PROTOCOLS.map((p) => `<option value="${p.id}" ${p.id === this.proto ? 'selected' : ''}>${esc(p.name)} · ${esc(p.detail)}</option>`).join('')}</select></div>
      <div class="field grow2"><label for="msg">${isName ? 'Name to look up' : 'Your message'}</label>
        <input id="msg" value="${esc(this.message)}" maxlength="200" spellcheck="false" /></div>
      <div class="field small"><label for="ttl">TTL</label>
        <input id="ttl" type="number" min="1" max="255" value="${this.ttl}" title="Hops before the packet is discarded. Try 2 or 3." /></div>
      ${vpnUsable ? `<label class="check" title="Send through ${esc(vpnNode!.name)} in an encrypted WireGuard tunnel"><input type="checkbox" id="vpn" ${this.viaVpn ? 'checked' : ''}/> VPN</label>` : ''}
      <button class="btn primary send" type="submit" ${src && dst ? '' : 'disabled'}>Send packet</button>
      ${hint ? `<p class="composer-hint">${esc(hint)}</p>` : ''}`;
    if (focused) this.el.composer.querySelector<HTMLElement>(`#${focused}`)?.focus();
  }

  // ---------- journey ----------

  private resetJourney(): void {
    this.steps = [];
    this.outcome = null;
    this.legs = 0;
    this.current = -1;
    this.inspect.open = new Set();
    this.inspect.side = 'after';
    this.map?.clearJourney();
    this.el.outcome.hidden = true;
  }

  private send(): void {
    this.pause();
    this.resetJourney();
    this.detailNode = null;
    this.closePopover();
    const msg = (this.root.querySelector('#msg') as HTMLInputElement).value;
    this.message = msg;
    if (this.srcId === this.dstId) {
      this.flashNote('Pick two different devices.');
      return;
    }
    if (!this.net.nodes.get(this.srcId)?.ifs.length || !this.net.nodes.get(this.dstId)?.ifs.length) return;
    const trace = simulateSend(this.net, {
      srcId: this.srcId, dstId: this.dstId, proto: this.proto, message: msg, ttl: this.ttl, viaVpn: this.viaVpn,
    });
    // Sending tucks the builder away, and the packet details take its place.
    if (this.custom) this.tools.cancelConnect();
    this.steps = trace.steps;
    this.outcome = trace.outcome;
    this.legs = 1;
    if (this.custom) this.showPanel('inspector');
    this.openInterestingLayers();
    this.renderStrip();
    this.jump(0);
    this.play();
  }

  private openInterestingLayers(): void {
    // Start with the layer being worked on open: IP is what most hops change.
    const ip = this.steps.flatMap((s) => s.after).find((l) => l.kind === 'ipv4');
    if (ip) this.inspect.open.add(ip.uid);
  }

  private followReply(): void {
    const plan = this.outcome?.reply;
    if (!plan) return;
    const start = this.steps.length;
    const t = simulateReply(this.net, plan, this.legs, start);
    this.legs++;
    this.steps = [...this.steps, ...t.steps];
    this.outcome = t.outcome;
    this.el.outcome.hidden = true;
    this.renderStrip();
    this.jump(start);
    this.play();
  }

  private jump(i: number): void {
    if (!this.steps.length) return;
    this.map.cancelTravel();
    this.playToken++;
    const wasPlaying = this.playing;
    this.current = Math.max(0, Math.min(this.steps.length - 1, i));
    this.detailNode = null;
    this.renderCurrent();
    if (wasPlaying) this.schedule();
  }

  /** Step forward one, animating the travel if the packet crosses a link. */
  private async advance(auto: boolean): Promise<void> {
    if (this.current >= this.steps.length - 1) {
      this.pause();
      return;
    }
    const token = ++this.playToken;
    const from = this.steps[this.current];
    if (from.linkId) {
      const ms = auto ? 900 / SPEEDS[this.speedIdx] : 260;
      await this.map.travel(from.linkId, from.nodeId, from.after, ms);
      if (token !== this.playToken) return;
    }
    this.current++;
    this.detailNode = null;
    this.renderCurrent();
    if (this.playing) this.schedule();
  }

  private schedule(): void {
    const token = ++this.playToken;
    const s = this.steps[this.current];
    // Give each step time to read. Steps with more to say linger a little longer.
    const words = s.narrative.split(' ').length + s.actions.length * 8;
    const base = Math.min(3600, 1100 + words * 32);
    window.setTimeout(() => {
      if (token !== this.playToken || !this.playing) return;
      void this.advance(true);
    }, base / SPEEDS[this.speedIdx]);
  }

  private play(): void {
    if (!this.steps.length) return;
    if (this.current >= this.steps.length - 1) this.current = -1 + (this.steps.length === 1 ? 1 : 0);
    if (this.current < 0) this.current = 0;
    this.playing = true;
    this.renderTransport();
    this.renderCurrent();
    if (this.current < this.steps.length - 1) this.schedule();
    else this.pause();
  }

  private pause(): void {
    this.playing = false;
    this.playToken++;
    if (this.el) this.renderTransport();
  }

  private togglePlay(): void {
    if (this.playing) this.pause();
    else this.play();
  }

  // ---------- rendering ----------

  private renderAll(): void {
    this.renderStrip();
    this.renderTransport();
    this.renderInspector();
    this.renderOutcome();
  }

  private renderCurrent(): void {
    this.map.showStep(this.steps, this.current);
    const strip = this.el.strip;
    strip.querySelectorAll('.on').forEach((x) => x.classList.remove('on'));
    const chip = strip.querySelector<HTMLElement>(`[data-step="${this.current}"]`);
    chip?.classList.add('on');
    strip.querySelectorAll<HTMLElement>('[data-step]').forEach((x) => x.classList.toggle('done', Number(x.dataset.step) < this.current));
    if (chip) {
      const r = chip.offsetLeft - strip.clientWidth / 2 + chip.clientWidth / 2;
      strip.scrollTo({ left: r, behavior: 'smooth' });
    }
    this.inspect.side = 'after';
    this.renderInspector();
    this.renderTransport();
    this.renderOutcome();
    if (this.custom && this.panel === 'tools') this.showPanel('tools');
  }

  private renderStrip(): void {
    if (!this.steps.length) {
      this.el.strip.innerHTML = `<p class="strip-empty">Choose a source and destination, then press <b>Send packet</b>. Each device the packet visits will appear here.</p>`;
      return;
    }
    let html = '';
    let leg = 0;
    this.steps.forEach((s, i) => {
      if (s.leg !== leg) {
        leg = s.leg;
        html += `<span class="leg-sep" title="Return trip begins">↩</span>`;
      }
      const n = this.net.nodes.get(s.nodeId)!;
      const prevSame = i > 0 && this.steps[i - 1].nodeId === s.nodeId && this.steps[i - 1].leg === s.leg;
      if (i > 0 && !prevSame && s.leg === this.steps[i - 1].leg) html += `<i class="wire"></i>`;
      html += `<button class="chip-step k-${s.kind} ${prevSame ? 'same' : ''}" data-step="${i}" title="${esc(`${i + 1}. ${s.title}`)}" aria-label="Step ${i + 1}: ${esc(s.title)}">
        ${prevSame ? `<span class="dot"></span>` : `${iconSvg(n.kind, 16)}<span class="nm">${esc(n.name.length > 11 ? n.name.slice(0, 10) + '…' : n.name)}</span>`}
      </button>`;
    });
    this.el.strip.innerHTML = html;
  }

  private renderTransport(): void {
    const has = this.steps.length > 0;
    const d = has ? '' : 'disabled';
    this.el.transport.innerHTML = `
      <button data-t="first" ${d} title="First step" aria-label="First step">⏮</button>
      <button data-t="prev" ${d} title="Previous step (←)" aria-label="Previous step">◀</button>
      <button data-t="play" ${d} class="play" title="Play or pause (space)" aria-label="${this.playing ? 'Pause' : 'Play'}">${this.playing ? '❚❚' : '▶'}</button>
      <button data-t="next" ${d} title="Next step (→)" aria-label="Next step">▶|</button>
      <button data-t="last" ${d} title="Last step" aria-label="Last step">⏭</button>
      <button data-t="speed" class="speed" title="Playback speed">${SPEEDS[this.speedIdx]}×</button>
      <span class="progress">${has ? `${this.current + 1} / ${this.steps.length}` : ''}</span>
      <span class="spacer"></span>
      <span class="caches" id="note"></span>
      <button data-t="flush-arp" class="ghost" title="Empty every ARP cache, so the next packet has to ask for MAC addresses again">Clear ARP</button>
      <button data-t="flush-mac" class="ghost" title="Empty every switch's MAC table, so switches flood unknown frames">Clear MAC tables</button>`;
  }

  private flashNote(text: string): void {
    const n = this.el.transport.querySelector<HTMLElement>('#note');
    if (n) n.textContent = text;
    window.setTimeout(() => {
      const again = this.el.transport.querySelector<HTMLElement>('#note');
      if (again?.textContent === text) again.textContent = '';
    }, 4000);
  }

  private renderOutcome(): void {
    const o = this.outcome;
    const atEnd = this.steps.length > 0 && this.current === this.steps.length - 1;
    const box = this.el.outcome;
    if (!o || !atEnd) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.className = `outcome ${o.status}`;
    const hops = this.steps.filter((s) => s.linkId).length;
    box.innerHTML = `
      <div><b>${o.status === 'delivered' ? 'Delivered' : 'Stopped'}</b><span>${esc(o.headline)} ${hops} link${hops === 1 ? '' : 's'} crossed.</span></div>
      <div class="outcome-btns">
        ${o.reply ? `<button class="btn primary" data-outcome="reply">${esc(o.reply.label)}</button>` : ''}
        <button class="btn" data-outcome="again">Send again</button>
      </div>`;
  }

  private renderInspector(): void {
    const box = this.el.inspector;
    const top = box.scrollTop;
    if (this.detailNode) {
      box.innerHTML = this.deviceDetail(this.net.nodes.get(this.detailNode)!);
      return;
    }
    if (this.current >= 0 && this.steps.length) {
      box.innerHTML = renderInspector(this.steps, this.current, this.net, this.inspect);
      box.scrollTop = top;
      const col = box.querySelector<HTMLElement>('.ledger th.cur');
      if (col) col.parentElement!.closest('.scroll-x')!.scrollLeft = col.offsetLeft - 180;
      return;
    }
    if (!this.custom) box.innerHTML = this.welcome();
  }

  private welcome(): string {
    const info = LEVELS[this.level - 1];
    const counts = new Map<string, number>();
    for (const n of this.net.nodes.values()) counts.set(KIND_LABEL[n.kind], (counts.get(KIND_LABEL[n.kind]) ?? 0) + 1);
    return `<div class="welcome">
      <h2>${esc(info.name)} network</h2>
      <p class="narr">${esc(info.blurb)}</p>
      <h4>What to look for at this level</h4>
      <p>${esc(info.teaches)}.</p>
      <h4>In this network</h4>
      <ul class="counts">${[...counts].map(([k, v]) => `<li><b>${v}</b> ${esc(v > 1 ? plural(k) : k)}</li>`).join('')}</ul>
      <h4>Try it</h4>
      <ol class="tryit">
        <li>Press <b>Send packet</b> and watch. Your message is real data, encrypted with real ciphers.</li>
        <li>At each stop, see which fields changed and why. Hover a field to find its bytes.</li>
        <li>Switch the protocol to <b>HTTP</b> and compare what an eavesdropper can read.</li>
        <li>Set <b>TTL</b> to 2 and see where the packet dies.</li>
        <li>Click any device on the map to view its tables, or use it as a source or destination.</li>
      </ol>
      <p class="fine">Handshakes aren't simulated: each packet is sent on a session that's already open, with keys created at random. Links are lossless, and IPv4 only.</p>
    </div>`;
  }

  private deviceDetail(n: NetNode): string {
    return `<div class="device-detail">
      <button class="back" data-close-detail>${this.steps.length ? '← Back to the journey' : '← Back'}</button>
      <div class="step-head">
        <div class="step-meta"><span class="dev">${iconSvg(n.kind, 15)} ${esc(n.name)} <em>${esc(KIND_LABEL[n.kind])}</em></span></div>
        <h2>${esc(n.name)}</h2>
        <p class="narr">${esc(this.net.sites.find((s) => s.id === n.siteId)?.name ?? '')}. These tables show this device's current state, including what it has learned from traffic so far.</p>
        ${this.custom ? `<button class="btn edit-device" data-edit-device="${n.id}">Edit in network tools</button>` : ''}
      </div>
      <div class="tab-body">${deviceTables(n, this.net).map(renderTable).join('')}</div>
    </div>`;
  }

  // ---------- popover ----------

  private clickNode(id: string, at: { x: number; y: number }): void {
    if (this.custom && this.tools.handleMapClick(id)) return;
    const n = this.net.nodes.get(id)!;
    const toolsOpen = this.custom && this.panel === 'tools';
    if (toolsOpen) this.tools.select(id);
    const isEndpoint = (ENDPOINT_KINDS.has(n.kind) || n.kind === 'lb' || n.kind === 'vpn') && n.ifs.length > 0;
    if (!isEndpoint) {
      this.closePopover();
      if (toolsOpen) return;
      this.detailNode = id;
      if (this.custom) this.showPanel('inspector');
      this.pause();
      this.renderInspector();
      return;
    }
    const pop = this.el.popover;
    const canSrc = ENDPOINT_KINDS.has(n.kind);
    pop.dataset.node = id;
    pop.innerHTML = `
      <div class="pop-title">${iconSvg(n.kind, 15)} <b>${esc(n.name)}</b></div>
      <div class="pop-sub">${esc(KIND_LABEL[n.kind])} · ${destinationIp(n)}</div>
      ${canSrc ? '<button data-pop="src">Send from here</button>' : ''}
      <button data-pop="dst">Send to here</button>
      <button data-pop="details">Show tables</button>
      ${this.custom && !toolsOpen ? '<button data-pop="edit">Edit in network tools</button>' : ''}`;
    pop.hidden = false;
    const host = pop.parentElement!.getBoundingClientRect();
    const w = pop.offsetWidth;
    const h = pop.offsetHeight;
    pop.style.left = `${Math.min(host.width - w - 8, Math.max(8, at.x - host.left + 12))}px`;
    pop.style.top = `${Math.min(host.height - h - 8, Math.max(8, at.y - host.top + 12))}px`;
  }

  private closePopover(): void {
    this.el.popover.hidden = true;
  }
}
