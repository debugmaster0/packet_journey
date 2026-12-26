// The custom network builder panel. It edits a Design, and every edit recompiles the network,
// so the map and the send form are always showing what the user has right now.

import { compileDesign, type Compiled } from '../sim/compile';
import {
  addDevice, addGroup, connect, connectProblem, emptyDesign, isEndpointKind, linksToMove, parseCidr, plugIn, plugInProblem, removeDevice, removeGroup, sanitizeDesign,
  type Design, type DesignDevice, type DesignGroup, type ServiceName,
} from '../sim/design';
import { KIND_LABEL, type FwRule, type NodeKind } from '../sim/network';
import { TEMPLATES } from '../sim/templates';
import { iconSvg } from './icons';
import { esc } from './text';

export type ToolTab = 'devices' | 'groups' | 'addresses' | 'firewall' | 'check';

export interface ToolsCallbacks {
  /** The design changed, and here's the new runnable network. */
  onCompiled(c: Compiled): void;
  onSelect(id: string | null): void;
  /** Picking a link target on the map: pass the ids that may be clicked, or null to stop. */
  onConnectMode(from: DesignDevice | null, targets: string[]): void;
}

const STORAGE_KEY = 'packet-journey:custom-design';

const END_KINDS: NodeKind[] = ['pc', 'laptop', 'phone', 'tablet', 'server', 'printer', 'camera'];
const NET_KINDS: NodeKind[] = ['switch', 'ap', 'router', 'firewall', 'isp', 'gnb', 'upf', 'lb', 'vpn'];

const SERVICE_LABEL: Record<ServiceName, string> = { web: 'Web (HTTP, HTTPS, HTTP/3)', ssh: 'SSH', dns: 'DNS and DNS over TLS' };

// A text field's change event fires on mousedown, before the click lands. Rebuilding the DOM at
// that moment would remove the button being clicked, so rebuilds wait for the pointer to lift.
let pointerDown = false;
let afterPointer: (() => void)[] = [];
window.addEventListener('pointerdown', () => (pointerDown = true), true);
window.addEventListener('pointerup', () => {
  pointerDown = false;
  const run = afterPointer;
  afterPointer = [];
  // After this task, so the click event for this gesture has already been delivered.
  if (run.length) window.setTimeout(() => run.forEach((f) => f()), 0);
}, true);
window.addEventListener('pointercancel', () => {
  pointerDown = false;
}, true);

/** Run now, or as soon as any click in progress has finished. */
export function whenPointerFree(fn: () => void): void {
  if (pointerDown) afterPointer.push(fn);
  else fn();
}

export class ToolsPanel {
  design: Design = emptyDesign();
  compiled!: Compiled;
  private tab: ToolTab = 'devices';
  private selected: string | null = null;
  private fwDevice: string | null = null;
  private targetGroup: string | null = null;
  private connecting = false;
  private undoStack: string[] = [];
  private note = '';
  private shareLink = '';
  private renderQueued = false;

  constructor(private root: HTMLElement, private cb: ToolsCallbacks) {
    root.addEventListener('click', (e) => this.onClick(e));
    root.addEventListener('change', (e) => this.onChange(e));
    root.addEventListener('keydown', (e) => {
      const t = e.target as HTMLElement;
      if (e.key === 'Enter' && t.matches('input:not([type=checkbox])')) (t as HTMLInputElement).blur();
    });
  }

  // ---------- loading ----------

  /** Load a design, from a shared link if given, otherwise from last time. */
  load(shared?: Design | null): void {
    this.design = shared ?? this.readSaved() ?? TEMPLATES[0].build();
    this.undoStack = [];
    this.selected = null;
    this.recompile();
    this.queueRender();
  }

  private readSaved(): Design | null {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      return raw ? sanitizeDesign(JSON.parse(raw)) : null;
    } catch {
      return null;
    }
  }

  private save(): void {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(this.design));
    } catch {
      // Private browsing or a full disk: the design just won't survive a reload.
    }
  }

  private recompile(): void {
    this.compiled = compileDesign(this.design);
    this.cb.onCompiled(this.compiled);
    this.cb.onSelect(this.selected);
  }

  private edit(change: () => void): void {
    const before = JSON.stringify(this.design);
    this.note = '';
    change();
    if (JSON.stringify(this.design) === before) {
      this.queueRender();
      return;
    }
    this.undoStack.push(before);
    if (this.undoStack.length > 100) this.undoStack.shift();
    this.shareLink = '';
    this.save();
    this.recompile();
    this.queueRender();
  }

  // ---------- selection, from the panel or from the map ----------

  select(id: string | null): void {
    this.selected = id;
    const dev = this.device(id);
    if (dev) {
      this.targetGroup = dev.groupId;
      this.tab = 'devices';
    }
    this.stopConnecting();
    this.cb.onSelect(id);
    this.queueRender();
  }

  /** The map was clicked. Returns true if that click was used to make a link. */
  handleMapClick(id: string): boolean {
    if (!this.connecting || !this.selected) return false;
    const from = this.selected;
    if (id !== from) {
      const why = plugInProblem(this.design, from, id);
      if (why) this.note = why;
      else this.plugIn(from, id);
    }
    this.stopConnecting();
    this.queueRender();
    return true;
  }

  cancelConnect(): void {
    if (!this.connecting) return;
    this.stopConnecting();
    this.queueRender();
  }

  private stopConnecting(): void {
    if (this.connecting) {
      this.connecting = false;
      this.cb.onConnectMode(null, []);
    }
  }

  /** Make a link, and say so if that meant moving an existing cable. */
  private plugIn(a: string, b: string): void {
    let moved: { device: string; from: string }[] | null = null;
    this.edit(() => {
      moved = plugIn(this.design, a, b);
    });
    const list = (moved ?? []) as { device: string; from: string }[];
    if (list.length) this.note = list.map((m) => `Moved ${m.device}'s cable off ${m.from}.`).join(' ');
  }

  private device(id: string | null | undefined): DesignDevice | undefined {
    return id ? this.design.devices.find((x) => x.id === id) : undefined;
  }

  private group(id: string): DesignGroup | undefined {
    return this.design.groups.find((g) => g.id === id);
  }

  // ---------- events ----------

  private onClick(e: Event): void {
    const b = (e.target as HTMLElement).closest<HTMLElement>('[data-act]');
    if (!b) return;
    const { act, id, i } = b.dataset;
    const index = Number(i);
    const d = this.design;
    switch (act) {
      case 'tab':
        this.tab = id as ToolTab;
        this.queueRender();
        break;
      case 'template': {
        const t = TEMPLATES.find((x) => x.id === id);
        if (t) {
          this.selected = null;
          this.tab = 'devices';
          this.edit(() => {
            this.design = t.build();
          });
          this.note = `Loaded the ${t.name} starting point. Undo brings back what you had.`;
        }
        break;
      }
      case 'undo': {
        const prev = this.undoStack.pop();
        if (prev) {
          this.design = JSON.parse(prev) as Design;
          if (!this.device(this.selected)) this.selected = null;
          this.save();
          this.recompile();
          this.queueRender();
        }
        break;
      }
      case 'share':
        this.share();
        break;
      case 'add-device':
        this.addFromPalette(id as NodeKind);
        break;
      case 'select':
        this.select(id || null);
        break;
      case 'delete-device':
        this.edit(() => removeDevice(d, id!));
        if (this.selected === id) this.selected = null;
        this.cb.onSelect(this.selected);
        break;
      case 'unlink':
        this.edit(() => {
          d.links = d.links.filter((l) => l.id !== id);
        });
        break;
      case 'pick-on-map': {
        const dev = this.device(this.selected);
        if (dev) {
          this.connecting = true;
          const targets = d.devices.filter((x) => !plugInProblem(d, dev.id, x.id)).map((x) => x.id);
          this.cb.onConnectMode(dev, targets);
          this.queueRender();
        }
        break;
      }
      case 'add-group':
        this.edit(() => {
          const type = id === 'public' ? 'public' : 'private';
          const count = d.groups.filter((g) => g.type === type).length + 1;
          const g = addGroup(d, `${type === 'public' ? 'Public' : 'Private'} group ${count}`, type);
          this.targetGroup = g.id;
        });
        break;
      case 'delete-group':
        if (this.device(this.selected)?.groupId === id) this.selected = null;
        this.edit(() => removeGroup(d, id!));
        if (this.targetGroup === id) this.targetGroup = null;
        this.cb.onSelect(this.selected);
        break;
      case 'add-vlan':
        this.edit(() => {
          const g = this.group(id!)!;
          let v = 10;
          while (g.vlans.some((x) => x.id === v)) v += 10;
          g.vlans.push({ id: v, name: `vlan-${v}`, subnet: '' });
        });
        break;
      case 'delete-vlan':
        this.edit(() => {
          const g = this.group(id!)!;
          const v = g.vlans[index];
          g.vlans.splice(index, 1);
          for (const x of d.devices) if (x.groupId === g.id && x.vlan === v.id) x.vlan = undefined;
        });
        break;
      case 'auto-all':
        this.edit(() => {
          for (const x of d.devices) {
            x.addr = {};
            x.gateway = undefined;
          }
          for (const g of d.groups) {
            g.subnet = '';
            for (const v of g.vlans) v.subnet = '';
          }
        });
        this.note = 'Every address is automatic again.';
        break;
      case 'edit-rules':
        this.fwDevice = id ?? null;
        this.tab = 'firewall';
        this.queueRender();
        break;
      case 'add-rule':
        this.edit(() => {
          const dev = this.device(id)!;
          dev.rules = [...(dev.rules ?? []), { action: 'allow', proto: 'tcp', dports: [443], note: 'New rule' }];
        });
        break;
      case 'rule-up':
      case 'rule-down':
        this.edit(() => {
          const rules = this.device(id)!.rules!;
          const j = act === 'rule-up' ? index - 1 : index + 1;
          if (j >= 0 && j < rules.length) [rules[index], rules[j]] = [rules[j], rules[index]];
        });
        break;
      case 'rule-delete':
        this.edit(() => {
          this.device(id)!.rules!.splice(index, 1);
        });
        break;
    }
  }

  private onChange(e: Event): void {
    const t = e.target as HTMLInputElement;
    const { bind, id, i, key } = t.dataset;
    if (!bind) return;
    const value = t.value.trim();
    const d = this.design;
    const dev = this.device(id);
    const index = Number(i);
    switch (bind) {
      case 'target-group':
        this.targetGroup = value;
        break;
      case 'connect':
        if (value && this.selected) this.plugIn(this.selected, value);
        break;
      case 'dev-name':
        this.edit(() => {
          if (dev && value) dev.name = value.slice(0, 40);
        });
        break;
      case 'dev-group':
        this.edit(() => {
          if (dev) {
            dev.groupId = value;
            dev.vlan = undefined;
            this.targetGroup = value;
          }
        });
        break;
      case 'dev-vlan':
        this.edit(() => {
          if (dev) dev.vlan = value ? Number(value) : undefined;
        });
        break;
      case 'dev-domain':
        this.edit(() => {
          if (dev) dev.domain = value.replace(/[^\w.-]/g, '') || undefined;
        });
        break;
      case 'dev-service':
        this.edit(() => {
          if (!dev) return;
          const name = t.value as ServiceName;
          const set = new Set(dev.services ?? []);
          if (t.checked) set.add(name);
          else set.delete(name);
          dev.services = [...set];
        });
        break;
      case 'dev-nat':
        this.edit(() => {
          if (dev) dev.nat = value === 'auto' ? undefined : value === 'on';
        });
        break;
      case 'addr':
        this.edit(() => {
          if (!dev || !key) return;
          if (value) dev.addr[key] = value;
          else delete dev.addr[key];
        });
        break;
      case 'gateway':
        this.edit(() => {
          if (dev) dev.gateway = value || undefined;
        });
        break;
      case 'group-name':
        this.edit(() => {
          if (value) this.group(id!)!.name = value.slice(0, 40);
        });
        break;
      case 'group-type':
        this.edit(() => {
          this.group(id!)!.type = value === 'public' ? 'public' : 'private';
        });
        break;
      case 'group-subnet':
        this.edit(() => {
          this.group(id!)!.subnet = value;
        });
        break;
      case 'group-mpls':
        this.edit(() => {
          this.group(id!)!.mpls = t.checked;
        });
        break;
      case 'vlan-id':
        this.edit(() => {
          const g = this.group(id!)!;
          const n = Number(value);
          if (Number.isInteger(n) && n >= 2 && n <= 4094 && !g.vlans.some((v, x) => v.id === n && x !== index)) {
            const old = g.vlans[index].id;
            g.vlans[index].id = n;
            for (const x of d.devices) if (x.groupId === g.id && x.vlan === old) x.vlan = n;
            this.note = '';
          } else {
            this.note = 'A VLAN ID must be between 2 and 4094, and unique in its group.';
          }
        });
        break;
      case 'vlan-name':
        this.edit(() => {
          if (value) this.group(id!)!.vlans[index].name = value.slice(0, 30);
        });
        break;
      case 'vlan-subnet':
        this.edit(() => {
          this.group(id!)!.vlans[index].subnet = value;
        });
        break;
      case 'fw-device':
        this.fwDevice = value;
        this.queueRender();
        break;
      case 'rule':
        this.edit(() => this.setRuleField(dev!, index, key!, value));
        break;
      case 'ipsec':
        this.edit(() => {
          if (!dev) return;
          const peer = t.value;
          const other = this.device(peer);
          const on = t.checked;
          dev.ipsec = (dev.ipsec ?? []).filter((p) => p !== peer);
          if (other) other.ipsec = (other.ipsec ?? []).filter((p) => p !== dev.id);
          if (on) dev.ipsec.push(peer);
        });
        break;
    }
  }

  private setRuleField(dev: DesignDevice, index: number, key: string, value: string): void {
    const r = dev.rules![index];
    switch (key) {
      case 'action':
        r.action = value === 'deny' ? 'deny' : 'allow';
        break;
      case 'src':
      case 'dst':
        r[key] = !value || value.toLowerCase() === 'any' ? undefined : value;
        break;
      case 'proto':
        r.proto = value === 'tcp' || value === 'udp' || value === 'icmp' ? value : undefined;
        if (r.proto !== 'tcp' && r.proto !== 'udp') r.dports = undefined;
        break;
      case 'dports': {
        const ports = value.split(/[\s,]+/).map(Number).filter((n) => Number.isInteger(n) && n > 0 && n < 65536);
        r.dports = ports.length ? ports : undefined;
        break;
      }
      case 'note':
        r.note = value.slice(0, 80) || 'Custom rule';
        break;
    }
  }

  private addFromPalette(kind: NodeKind): void {
    const d = this.design;
    this.edit(() => {
      let groupId = this.targetGroup && this.group(this.targetGroup) ? this.targetGroup : d.groups[0]?.id;
      // Carrier routers belong to the public Internet, whichever group happens to be selected.
      if (kind === 'isp' && this.group(groupId ?? '')?.type !== 'public') {
        groupId = d.groups.find((g) => g.type === 'public' && d.devices.filter((x) => x.groupId === g.id).every((x) => x.kind === 'isp'))?.id
          ?? addGroup(d, 'Internet', 'public').id;
      }
      if (!groupId) groupId = addGroup(d, 'My network', 'private').id;
      const from = this.device(this.selected);
      const dev = addDevice(d, kind, groupId);
      // Two end devices are never wired together by accident: that would use up both their ports.
      const linked = !!from && !(isEndpointKind(from.kind) && isEndpointKind(kind)) && connect(d, from.id, dev.id);
      // Keep the parent selected after adding end devices, so a switch can be filled quickly.
      if (!(linked && isEndpointKind(kind))) this.selected = dev.id;
      if (kind !== 'isp') this.targetGroup = groupId;
    });
    this.cb.onSelect(this.selected);
  }

  private share(): void {
    const payload = btoa(encodeURIComponent(JSON.stringify(this.design)));
    this.shareLink = `${location.href.split('#')[0]}#custom=${payload}`;
    navigator.clipboard?.writeText(this.shareLink).then(
      () => {
        this.note = 'Share link copied.';
        this.queueRender();
      },
      () => undefined,
    );
    this.queueRender();
  }

  // ---------- rendering ----------

  queueRender(): void {
    if (this.renderQueued) return;
    this.renderQueued = true;
    const run = () => {
      this.renderQueued = false;
      this.render();
    };
    // Also deferred past the change event, so tabbing to the next field isn't undone.
    if (pointerDown) afterPointer.push(run);
    else window.setTimeout(run, 0);
  }

  private render(): void {
    if (!this.compiled) return;
    const active = document.activeElement as HTMLElement | null;
    const focus = active && this.root.contains(active) ? { ...active.dataset } : null;
    const top = this.root.scrollTop;
    this.root.innerHTML = `<div class="tools">${this.header()}${this.tabs()}<div class="tool-body">${this.body()}</div></div>`;
    this.root.scrollTop = top;
    if (focus && (focus.bind || focus.act)) {
      const sel = Object.entries(focus)
        .filter(([k]) => ['bind', 'act', 'id', 'i', 'key'].includes(k))
        .map(([k, v]) => `[data-${k}="${CSS.escape(String(v))}"]`)
        .join('');
      this.root.querySelector<HTMLElement>(sel)?.focus();
    }
  }

  private header(): string {
    const { devices, links } = this.design;
    const warns = this.compiled.problems.filter((p) => p.severity === 'warn').length;
    return `<div class="tool-head">
      <h2>Custom network</h2>
      <p class="narr">Design your own network. The map updates as you build, and <b>Send packet</b> runs the same simulation on it as every other level.</p>
      <div class="tool-stats">
        <span><b>${devices.length}</b> device${devices.length === 1 ? '' : 's'}</span>
        <span><b>${links.length}</b> link${links.length === 1 ? '' : 's'}</span>
        <button class="stat-check ${warns ? 'bad' : 'good'}" data-act="tab" data-id="check">${warns ? `${warns} to check` : 'No problems'}</button>
        <span class="spacer"></span>
        <button class="mini" data-act="undo" ${this.undoStack.length ? '' : 'disabled'}>Undo</button>
        <button class="mini" data-act="share">Share link</button>
      </div>
      <div class="tool-templates">
        <span class="ctl-label">Start from</span>
        ${TEMPLATES.map((t) => `<button class="mini" data-act="template" data-id="${t.id}" title="${esc(t.blurb)}">${esc(t.name)}</button>`).join('')}
      </div>
      ${this.shareLink ? `<input class="share-link" readonly value="${esc(this.shareLink)}" aria-label="Share link" onfocus="this.select()" />` : ''}
      ${this.note ? `<p class="tool-note">${esc(this.note)}</p>` : ''}
    </div>`;
  }

  private tabs(): string {
    const warns = this.compiled.problems.length;
    const tab = (id: ToolTab, label: string, extra = '') =>
      `<button role="tab" aria-selected="${this.tab === id}" data-act="tab" data-id="${id}" class="${this.tab === id ? 'on' : ''}">${label}${extra}</button>`;
    return `<div class="tabs" role="tablist">
      ${tab('devices', 'Devices')}${tab('groups', 'Groups &amp; VLANs')}${tab('addresses', 'Addresses')}${tab('firewall', 'Firewall')}
      ${tab('check', 'Check', warns ? ` <span class="n">${warns}</span>` : '')}
    </div>`;
  }

  private body(): string {
    switch (this.tab) {
      case 'devices': return this.devicesTab();
      case 'groups': return this.groupsTab();
      case 'addresses': return this.addressesTab();
      case 'firewall': return this.firewallTab();
      case 'check': return this.checkTab();
    }
  }

  // ---------- devices ----------

  private devicesTab(): string {
    const sel = this.device(this.selected);
    const target = this.targetGroup && this.group(this.targetGroup) ? this.targetGroup : this.design.groups[0]?.id;
    const paletteButton = (k: NodeKind) => {
      const why = sel ? connectProblem({ ...this.design, devices: [...this.design.devices, { id: '_', kind: k, name: 'the new device', groupId: '', addr: {} }] }, sel.id, '_') : undefined;
      return `<button class="pal" data-act="add-device" data-id="${k}" title="Add ${esc(KIND_LABEL[k])}${sel && !why ? `, connected to ${esc(sel.name)}` : ''}">
        ${iconSvg(k, 20)}<span>${esc(KIND_LABEL[k].replace('Wi-Fi access point', 'Access point').replace('5G packet gateway', '5G gateway').replace('5G cell tower', 'Cell tower').replace('Load balancer', 'Balancer'))}</span>
      </button>`;
    };
    return `<section class="tool-sec">
        <div class="sec-head"><h4>Add a device</h4>
          <label class="inline">to <select data-bind="target-group" aria-label="Group for new devices">${this.design.groups.map((g) => `<option value="${g.id}" ${g.id === target ? 'selected' : ''}>${esc(g.name)}</option>`).join('')}</select></label>
        </div>
        <p class="hint">${this.paletteHint(sel)}</p>
        <div class="palette">${END_KINDS.map(paletteButton).join('')}</div>
        <div class="palette net">${NET_KINDS.map(paletteButton).join('')}</div>
      </section>
      ${sel ? this.deviceEditor(sel) : this.deviceList()}`;
  }

  private paletteHint(sel: DesignDevice | undefined): string {
    if (!sel) return 'Select a device first to connect new ones to it automatically.';
    const name = `<b>${esc(sel.name)}</b>`;
    if (!isEndpointKind(sel.kind)) return `New devices connect to ${name} when they can.`;
    const linked = this.design.links.some((l) => l.a === sel.id || l.b === sel.id);
    return linked
      ? `${name} is already connected, so new devices won't attach to it.`
      : `A new switch, router or access point connects to ${name}. New end devices stay separate.`;
  }

  private deviceList(): string {
    if (!this.design.devices.length) return '<p class="hint">No devices yet. Add one above, or pick a starting point.</p>';
    return `<section class="tool-sec"><h4>Select a device to configure it</h4>
      <p class="hint">Click it on the map, or choose one here.</p>
      ${this.design.groups.map((g) => {
        const members = this.design.devices.filter((x) => x.groupId === g.id);
        return members.length ? `<div class="chip-row"><span class="chip-label">${esc(g.name)}</span>${members.map((x) => this.deviceChip(x)).join('')}</div>` : '';
      }).join('')}
    </section>`;
  }

  private deviceChip(x: DesignDevice): string {
    return `<button class="devchip" data-act="select" data-id="${x.id}">${iconSvg(x.kind, 13)} ${esc(x.name)}</button>`;
  }

  private deviceEditor(x: DesignDevice): string {
    const d = this.design;
    const g = this.group(x.groupId)!;
    const links = d.links.filter((l) => l.a === x.id || l.b === x.id);
    const rows = this.compiled.ifaces.filter((r) => r.deviceId === x.id);
    const peerOf = (a: string, b: string) => this.device(a === x.id ? b : a)!;
    const connected = new Set(links.map((l) => (l.a === x.id ? l.b : l.a)));
    const others = d.devices.filter((o) => o !== x && !connected.has(o.id));
    const candidates = others.filter((o) => !plugInProblem(d, x.id, o.id));
    const impossible = others.filter((o) => plugInProblem(d, x.id, o.id));
    const candidateLabel = (o: DesignDevice) => {
      // Only mention a cable being moved when it's the other device's, since ours is explained below.
      const theirs = linksToMove(d, x.id, o.id).find((l) => (l.a === o.id || l.b === o.id) && l.a !== x.id && l.b !== x.id);
      const from = theirs && this.device(theirs.a === o.id ? theirs.b : theirs.a);
      return `${o.name} (${from ? `moves it off ${from.name}` : this.group(o.groupId)?.name ?? ''})`;
    };
    const single = isEndpointKind(x.kind) || x.kind === 'vpn';
    const wifiClient = isEndpointKind(x.kind) && links.some((l) => ['ap', 'gnb'].includes(peerOf(l.a, l.b).kind));
    const showVlan = g.vlans.length > 0 && (isEndpointKind(x.kind) || x.kind === 'ap');
    const apPeer = links.map((l) => peerOf(l.a, l.b)).find((p) => p.kind === 'ap');
    const gatewayCapable = x.kind === 'router' || x.kind === 'firewall';
    return `<section class="tool-sec device-editor">
      <div class="sec-head"><h4>${iconSvg(x.kind, 15)} ${esc(KIND_LABEL[x.kind])}</h4>
        <button class="mini" data-act="select" data-id="">Done</button>
      </div>
      <div class="form-grid">
        <label>Name <input data-bind="dev-name" data-id="${x.id}" value="${esc(x.name)}" maxlength="40" spellcheck="false" /></label>
        <label>Group <select data-bind="dev-group" data-id="${x.id}">${d.groups.map((o) => `<option value="${o.id}" ${o.id === x.groupId ? 'selected' : ''}>${esc(o.name)}</option>`).join('')}</select></label>
        ${showVlan && !wifiClient ? `<label>VLAN <select data-bind="dev-vlan" data-id="${x.id}">
            <option value="">Default (untagged)</option>
            ${g.vlans.map((v) => `<option value="${v.id}" ${x.vlan === v.id ? 'selected' : ''}>${v.id}: ${esc(v.name)}</option>`).join('')}
          </select></label>` : ''}
        ${showVlan && wifiClient && apPeer ? `<p class="hint full">Wi-Fi clients are on the VLAN of their access point, ${esc(apPeer.name)}.</p>` : ''}
      </div>

      <h5>Connections</h5>
      ${links.length ? `<ul class="conn-list">${links.map((l) => {
        const p = peerOf(l.a, l.b);
        const medium = this.compiled.net.links.get(l.id)?.medium ?? '';
        return `<li><button class="linklike" data-act="select" data-id="${p.id}">${iconSvg(p.kind, 13)} ${esc(p.name)}</button><span class="faint">${esc(medium ? { ethernet: 'Ethernet', fiber: 'Fiber', wifi: 'Wi-Fi', nr: '5G' }[medium] : '')}</span><button class="x" data-act="unlink" data-id="${l.id}" aria-label="Remove link to ${esc(p.name)}" title="Remove this link">✕</button></li>`;
      }).join('')}</ul>` : '<p class="hint">Not connected yet.</p>'}
      ${candidates.length ? `<div class="connect-row">
        <select data-bind="connect" aria-label="${links.length && single ? 'Move connection to' : 'Connect to'}"><option value="">${links.length && single ? 'Move connection to…' : 'Connect to…'}</option>${candidates.map((o) => `<option value="${o.id}">${esc(candidateLabel(o))}</option>`).join('')}</select>
        <button class="mini ${this.connecting ? 'on' : ''}" data-act="pick-on-map">${this.connecting ? 'Click a device on the map…' : 'Pick on map'}</button>
      </div>` : ''}
      ${links.length && single && candidates.length ? `<p class="hint">${esc(x.name)} has one network port, so choosing another device moves its cable there.</p>` : ''}
      ${impossible.length ? `<details class="why-not"><summary>Why can't it connect to ${impossible.length === 1 ? esc(impossible[0].name) : `${impossible.length} other devices`}?</summary><ul>${impossible.map((o) => `<li><b>${esc(o.name)}:</b> ${esc(plugInProblem(d, x.id, o.id) ?? '')}</li>`).join('')}</ul></details>` : ''}

      ${x.kind === 'server' ? `<h5>Runs</h5><div class="checks">${(Object.keys(SERVICE_LABEL) as ServiceName[]).map((s) => `<label class="check"><input type="checkbox" data-bind="dev-service" data-id="${x.id}" value="${s}" ${x.services?.includes(s) ? 'checked' : ''}/> ${esc(SERVICE_LABEL[s])}</label>`).join('')}</div>` : ''}
      ${x.kind === 'server' || x.kind === 'lb' ? `<div class="form-grid"><label>Domain name <input data-bind="dev-domain" data-id="${x.id}" value="${esc(x.domain ?? '')}" placeholder="${x.name.includes('.') ? esc(x.name) : 'shop.example'}" spellcheck="false" /></label></div>` : ''}

      ${rows.length ? `<h5>Addresses <span class="faint">leave blank for automatic</span></h5>
        <div class="addr-row addr-head"><span>Interface</span><span>Address</span>${isEndpointKind(x.kind) ? '<span>Gateway</span>' : ''}</div>
        ${rows.map((r) => this.addressRow(r, x, false)).join('')}` : ''}

      ${gatewayCapable ? `<h5>Gateway settings</h5>
        <div class="form-grid"><label>NAT <select data-bind="dev-nat" data-id="${x.id}">
          <option value="auto" ${x.nat === undefined ? 'selected' : ''}>Automatic</option>
          <option value="on" ${x.nat === true ? 'selected' : ''}>On</option>
          <option value="off" ${x.nat === false ? 'selected' : ''}>Off</option>
        </select></label></div>
        <button class="mini" data-act="edit-rules" data-id="${x.id}">${x.kind === 'firewall' ? 'Edit firewall rules' : 'Add access rules'} (${x.rules?.length ?? 0})</button>` : ''}

      <div class="danger-row"><button class="mini danger" data-act="delete-device" data-id="${x.id}">Delete device</button></div>
    </section>`;
  }

  private addressRow(r: Compiled['ifaces'][number], x: DesignDevice, withDevice: boolean): string {
    const manual = x.addr[r.key] ?? '';
    const bad = manual && !parseCidr(manual);
    const isHost = isEndpointKind(x.kind);
    return `<div class="addr-row">
      ${withDevice ? `<button class="linklike addr-dev" data-act="select" data-id="${x.id}">${iconSvg(x.kind, 13)} ${esc(x.name)}</button>` : ''}
      <span class="addr-net" title="${esc(r.name)}">${esc(r.network.startsWith('5G') ? r.network : `${r.name}: ${r.network}`)}</span>
      <input class="mono ${bad ? 'bad' : manual ? 'manual' : ''}" data-bind="addr" data-id="${x.id}" data-key="${esc(r.key)}" value="${esc(manual)}" placeholder="${esc(r.ip)}" aria-label="Address of ${esc(x.name)} ${esc(r.name)}" spellcheck="false" />
      ${isHost && !r.network.startsWith('5G') ? `<input class="mono gw ${x.gateway ? 'manual' : ''}" data-bind="gateway" data-id="${x.id}" value="${esc(x.gateway ?? '')}" placeholder="${esc(r.gateway ?? 'no gateway')}" aria-label="Gateway of ${esc(x.name)}" title="Default gateway" spellcheck="false" />` : ''}
    </div>`;
  }

  // ---------- groups and VLANs ----------

  private groupsTab(): string {
    const d = this.design;
    return `<p class="hint">Groups appear as boxes on the map. <b>Private</b> groups sit behind NAT, like a home or office. <b>Public</b> groups are part of the Internet, like an ISP or web host.</p>
      ${d.groups.map((g) => this.groupCard(g)).join('')}
      <div class="row-buttons">
        <button class="mini" data-act="add-group" data-id="private">Add private group</button>
        <button class="mini" data-act="add-group" data-id="public">Add public group</button>
      </div>`;
  }

  private groupCard(g: DesignGroup): string {
    const members = this.design.devices.filter((x) => x.groupId === g.id);
    const badRange = g.subnet && (parseCidr(g.subnet)?.len ?? -1) < 0;
    const hasIsp = members.some((x) => x.kind === 'isp');
    return `<section class="tool-sec group-card">
      <div class="form-grid">
        <label>Name <input data-bind="group-name" data-id="${g.id}" value="${esc(g.name)}" maxlength="40" /></label>
        <label>Type <select data-bind="group-type" data-id="${g.id}">
          <option value="private" ${g.type === 'private' ? 'selected' : ''}>Private</option>
          <option value="public" ${g.type === 'public' ? 'selected' : ''}>Public</option>
        </select></label>
        <label class="full">Address range <input class="mono ${badRange ? 'bad' : g.subnet ? 'manual' : ''}" data-bind="group-subnet" data-id="${g.id}" value="${esc(g.subnet)}" placeholder="${esc(this.compiled.groupSubnets.get(g.id) ?? '')}" spellcheck="false" /></label>
      </div>
      ${g.type === 'public' && hasIsp ? `<label class="check"><input type="checkbox" data-bind="group-mpls" data-id="${g.id}" ${g.mpls ? 'checked' : ''}/> MPLS backbone between these ISP routers</label>` : ''}
      <h5>VLANs</h5>
      ${g.vlans.length ? `<div class="vlan-head"><span>ID</span><span>Name</span><span>Subnet</span><span></span></div>` : '<p class="hint">None. Add one to split this group into separate networks on the same switches.</p>'}
      ${g.vlans.map((v, i) => {
        const bad = v.subnet && (parseCidr(v.subnet)?.len ?? -1) < 0;
        return `<div class="vlan-row">
          <input class="mono" type="number" min="2" max="4094" data-bind="vlan-id" data-id="${g.id}" data-i="${i}" value="${v.id}" aria-label="VLAN ID" />
          <input data-bind="vlan-name" data-id="${g.id}" data-i="${i}" value="${esc(v.name)}" aria-label="VLAN name" />
          <input class="mono ${bad ? 'bad' : v.subnet ? 'manual' : ''}" data-bind="vlan-subnet" data-id="${g.id}" data-i="${i}" value="${esc(v.subnet)}" placeholder="${esc(this.compiled.vlanSubnets.get(`${g.id}/${v.id}`) ?? 'automatic')}" aria-label="VLAN subnet" spellcheck="false" />
          <button class="x" data-act="delete-vlan" data-id="${g.id}" data-i="${i}" aria-label="Remove VLAN ${v.id}" title="Remove this VLAN">✕</button>
        </div>`;
      }).join('')}
      <div class="row-buttons">
        <button class="mini" data-act="add-vlan" data-id="${g.id}">Add VLAN</button>
        <span class="spacer"></span>
        <button class="mini danger" data-act="delete-group" data-id="${g.id}">Delete group${members.length ? ` and ${members.length} device${members.length > 1 ? 's' : ''}` : ''}</button>
      </div>
      ${members.length ? `<div class="chip-row">${members.map((x) => this.deviceChip(x)).join('')}</div>` : ''}
    </section>`;
  }

  // ---------- addresses ----------

  private addressesTab(): string {
    const sections = this.design.groups.map((g) => {
      const order = this.design.devices.map((x) => x.id);
      const rows = this.compiled.ifaces
        .filter((r) => this.device(r.deviceId)?.groupId === g.id)
        .sort((a, b) => order.indexOf(a.deviceId) - order.indexOf(b.deviceId))
        .map((r) => this.addressRow(r, this.device(r.deviceId)!, true));
      return rows.length ? `<section class="tool-sec"><h4>${esc(g.name)}</h4>
        <div class="addr-row addr-head has-dev"><span>Device</span><span>Interface and network</span><span>Address</span><span>Gateway</span></div>
        ${rows.join('')}</section>` : '';
    }).join('');
    return `<div class="sec-head"><p class="hint">Grey addresses were generated for you. Type over one to set it by hand, or clear it to go back to automatic. Hosts also show their gateway.</p>
        <button class="mini" data-act="auto-all">Auto-generate all</button></div>
      ${sections || '<p class="hint">Connect some devices, and their addresses will appear here.</p>'}`;
  }

  // ---------- firewall ----------

  private firewallTab(): string {
    const d = this.design;
    const gates = d.devices.filter((x) => x.kind === 'firewall' || x.kind === 'router');
    if (!gates.length) return '<p class="hint">Add a firewall or router from the Devices tab, and its rules can be written here.</p>';
    const firewalls = gates.filter((x) => x.kind === 'firewall');
    const cur = this.device(this.fwDevice) ?? firewalls[0] ?? gates[0];
    const rules = cur.rules ?? [];
    const ranges = d.groups.flatMap((g) => [
      `<option value="${esc(this.compiled.groupSubnets.get(g.id) ?? '')}">${esc(g.name)}</option>`,
      ...g.vlans.map((v) => `<option value="${esc(this.compiled.vlanSubnets.get(`${g.id}/${v.id}`) ?? v.subnet)}">${esc(g.name)}: ${esc(v.name)}</option>`),
    ]).join('');
    const peers = gates.filter((x) => x !== cur);
    const isPeer = (o: DesignDevice) => cur.ipsec?.includes(o.id) || o.ipsec?.includes(cur.id);
    return `<section class="tool-sec">
      <div class="form-grid"><label class="full">Device <select data-bind="fw-device">${gates.map((x) => `<option value="${x.id}" ${x === cur ? 'selected' : ''}>${esc(x.name)} (${esc(KIND_LABEL[x.kind])})</option>`).join('')}</select></label></div>
      <p class="hint">Rules are checked from the top and the first match wins. ${cur.kind === 'router' ? 'A router with no rules forwards everything. Once it has rules, anything unmatched is denied.' : 'Replies to allowed connections always pass.'}</p>
      <datalist id="ranges"><option value="any"></option>${ranges}</datalist>
      <ol class="rules">
        ${rules.map((r, i) => this.ruleCard(cur, r, i, rules.length)).join('')}
        ${cur.kind === 'firewall' || rules.length ? `<li class="rule implicit"><span class="rule-num">${rules.length + 1}</span><b class="deny">DENY</b> anything else <span class="faint">(always last)</span></li>` : ''}
      </ol>
      <button class="mini" data-act="add-rule" data-id="${cur.id}">Add rule</button>
    </section>
    ${peers.length ? `<section class="tool-sec"><h4>Site-to-site IPsec from ${esc(cur.name)}</h4>
      <p class="hint">Each end needs a link to a public network. Routes and firewall rules for the tunnel are added for you.</p>
      <div class="checks">${peers.map((o) => `<label class="check"><input type="checkbox" data-bind="ipsec" data-id="${cur.id}" value="${o.id}" ${isPeer(o) ? 'checked' : ''}/> ${esc(o.name)} <span class="faint">${esc(this.group(o.groupId)?.name ?? '')}</span></label>`).join('')}</div>
    </section>` : ''}`;
  }

  private ruleCard(dev: DesignDevice, r: FwRule, i: number, total: number): string {
    const common = `data-bind="rule" data-id="${dev.id}" data-i="${i}"`;
    const badRange = (v?: string) => !!v && (parseCidr(v)?.len ?? -1) < 0;
    const hasPorts = r.proto === 'tcp' || r.proto === 'udp';
    return `<li class="rule ${r.action}">
      <span class="rule-num">${i + 1}</span>
      <div class="rule-body">
        <div class="rule-line">
          <select ${common} data-key="action" aria-label="Action" class="rule-action ${r.action}">
            <option value="allow" ${r.action === 'allow' ? 'selected' : ''}>ALLOW</option>
            <option value="deny" ${r.action === 'deny' ? 'selected' : ''}>DENY</option>
          </select>
          <input ${common} data-key="src" class="mono ${badRange(r.src) ? 'bad' : ''}" list="ranges" value="${esc(r.src ?? '')}" placeholder="any source" aria-label="Source" spellcheck="false" />
          <span class="faint">→</span>
          <input ${common} data-key="dst" class="mono ${badRange(r.dst) ? 'bad' : ''}" list="ranges" value="${esc(r.dst ?? '')}" placeholder="any destination" aria-label="Destination" spellcheck="false" />
        </div>
        <div class="rule-line">
          <select ${common} data-key="proto" aria-label="Protocol">
            ${['any', 'tcp', 'udp', 'icmp'].map((p) => `<option value="${p === 'any' ? '' : p}" ${(r.proto ?? '') === (p === 'any' ? '' : p) ? 'selected' : ''}>${p === 'any' ? 'any protocol' : p.toUpperCase()}</option>`).join('')}
          </select>
          ${hasPorts ? `<input ${common} data-key="dports" class="mono ports" value="${esc(r.dports?.join(', ') ?? '')}" placeholder="any port" aria-label="Destination ports" spellcheck="false" />` : ''}
          <input ${common} data-key="note" class="rule-note" value="${esc(r.note)}" aria-label="Why this rule exists" placeholder="Why this rule exists" />
        </div>
      </div>
      <div class="rule-tools">
        <button class="x" data-act="rule-up" data-id="${dev.id}" data-i="${i}" ${i === 0 ? 'disabled' : ''} aria-label="Move rule up" title="Move up">↑</button>
        <button class="x" data-act="rule-down" data-id="${dev.id}" data-i="${i}" ${i === total - 1 ? 'disabled' : ''} aria-label="Move rule down" title="Move down">↓</button>
        <button class="x" data-act="rule-delete" data-id="${dev.id}" data-i="${i}" aria-label="Delete rule" title="Delete">✕</button>
      </div>
    </li>`;
  }

  // ---------- check ----------

  private checkTab(): string {
    const { problems } = this.compiled;
    if (!problems.length) {
      return '<p class="all-good">No problems found. Send a packet and see what happens.</p>';
    }
    const order = [...problems].sort((a, b) => Number(a.severity === 'info') - Number(b.severity === 'info'));
    return `<p class="hint">None of these stop you sending. A packet that hits one of them will fail the way it would on a real network, which can be a useful thing to watch.</p>
      <ul class="problems">${order.map((p) => `<li class="prob ${p.severity}">
        ${p.deviceId ? `<button class="linklike" data-act="select" data-id="${p.deviceId}">${esc(p.text)}</button>` : `<span>${esc(p.text)}</span>`}
      </li>`).join('')}</ul>`;
  }
}
