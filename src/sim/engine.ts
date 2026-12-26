// The simulator. Nothing here is scripted: each device inspects the bytes it has, consults
// its own tables and decides what to do. A packet's path, rewrites and fate all follow
// from that, and every decision is recorded as a Step for the UI to replay.

import { BROADCAST_MAC, ZERO_MAC, inPrefix, isPrivateIp, toHex } from './bytes';
import {
  ENDPOINT_KINDS, otherEnd,
  type FwRule, type L3If, type NetNode, type Network, type Route, type Tunnel,
} from './network';
import {
  isSealing, LAYER_META, mk,
  type ArpLayer, type DnsLayer, type EspLayer, type EthLayer, type GtpLayer, type IcmpLayer, type Ipv4Layer, type Layer, type LlcLayer,
  type MplsLayer, type NrLayer, type QuicLayer, type SshLayer, type Stack, type TcpLayer, type TlsLayer, type UdpLayer, type WgLayer, type WifiLayer, type AppLayer,
} from './packet';

export type Proto = 'ping' | 'http' | 'https' | 'http3' | 'dns' | 'dot' | 'ssh';

export const PROTOCOLS: { id: Proto; name: string; detail: string; secure: boolean; transport: 'tcp' | 'udp' | 'icmp'; port: number }[] = [
  { id: 'https', name: 'HTTPS', detail: 'TLS, TCP 443', secure: true, transport: 'tcp', port: 443 },
  { id: 'http', name: 'HTTP', detail: 'plain text, TCP 80', secure: false, transport: 'tcp', port: 80 },
  { id: 'http3', name: 'HTTP/3', detail: 'QUIC, UDP 443', secure: true, transport: 'udp', port: 443 },
  { id: 'dns', name: 'DNS', detail: 'lookup, UDP 53', secure: false, transport: 'udp', port: 53 },
  { id: 'dot', name: 'DNS over TLS', detail: 'TCP 853', secure: true, transport: 'tcp', port: 853 },
  { id: 'ssh', name: 'SSH', detail: 'TCP 22', secure: true, transport: 'tcp', port: 22 },
  { id: 'ping', name: 'Ping', detail: 'ICMP echo', secure: false, transport: 'icmp', port: 0 },
];

export interface SendRequest {
  srcId: string;
  dstId: string;
  proto: Proto;
  message: string;
  ttl: number;
  viaVpn: boolean;
}

export interface Table {
  title: string;
  columns: string[];
  rows: string[][];
  /** Row indexes that this decision used. */
  hit: number[];
  note?: string;
}

type ActionTag = 'learn' | 'lookup' | 'rewrite' | 'lock' | 'unlock' | 'wrap' | 'unwrap' | 'check' | 'drop' | 'ok';

interface Action {
  tag: ActionTag;
  text: string;
}

type StepKind = 'build' | 'arp' | 'forward' | 'deliver' | 'drop';

export interface Step {
  index: number;
  leg: number;
  kind: StepKind;
  nodeId: string;
  title: string;
  narrative: string;
  actions: Action[];
  tables: Table[];
  /** Highest OSI layer this device had to look at. */
  osi: number;
  before?: Stack;
  after: Stack;
  /** Set when the packet leaves over a link at the end of this step. */
  linkId?: string;
  toNodeId?: string;
  /** Links lit up by a broadcast or flood during this step. */
  flashLinks?: string[];
  /** Path links of a unicast side exchange, like an ARP reply. */
  pulseLinks?: string[];
}

export interface ReplyPlan {
  /** What the reply is, for the button label. */
  label: string;
  nodeId: string;
  stack: Stack;
  /** Destination of the original sender, so delivery can be recognized. */
  kind: 'response' | 'error';
}

export interface Outcome {
  status: 'delivered' | 'dropped';
  nodeId: string;
  headline: string;
  reply?: ReplyPlan;
}

export interface Trace {
  steps: Step[];
  outcome: Outcome;
}

const HOP_LIMIT = 400;

// ---------- small helpers ----------

function lookupRoute(n: NetNode, ip: string): { route: Route; index: number } | undefined {
  let best: { route: Route; index: number } | undefined;
  n.routes.forEach((route, index) => {
    if (inPrefix(ip, route.prefix, route.len) && (!best || route.len > best.route.len)) best = { route, index };
  });
  return best;
}

const routeTable = (n: NetNode, hit?: number): Table => ({
  title: 'Routing table',
  columns: ['Destination', 'Next hop', 'Interface', 'Learned by', 'Note'],
  rows: n.routes.map((r) => [
    `${r.prefix}/${r.len}`,
    r.tunnel ? r.tunnel.label : (r.via ?? 'direct'),
    r.ifName ?? (r.tunnel ? 'tunnel' : '-'),
    r.proto,
    r.note ?? '',
  ]),
  hit: hit === undefined ? [] : [hit],
  note: 'The most specific matching prefix wins (longest prefix match).',
});

const arpTable = (n: NetNode, hitIp?: string): Table => {
  const entries = [...n.arp.entries()];
  return {
    title: 'ARP cache',
    columns: ['IP address', 'MAC address'],
    rows: entries.map(([ip, mac]) => [ip, mac]),
    hit: hitIp ? entries.flatMap(([ip], i) => (ip === hitIp ? [i] : [])) : [],
  };
};

const macTableView = (n: NetNode, hitKey?: string): Table => {
  const entries = [...n.macTable.entries()];
  return {
    title: 'MAC address table',
    columns: ['VLAN', 'MAC address', 'Port'],
    rows: entries.map(([k, port]) => {
      const [vlan, mac] = k.split('|');
      return [vlan, mac, n.ports[port]?.name ?? String(port)];
    }),
    hit: hitKey ? entries.flatMap(([k], i) => (k === hitKey ? [i] : [])) : [],
    note: 'Switches learn these by watching source addresses of the frames passing through.',
  };
};

const natTable = (n: NetNode, hit?: number): Table => ({
  title: `NAT table (${n.nat!.label})`,
  columns: ['Protocol', 'Inside', 'Translated to', 'Remote'],
  rows: n.nat!.entries.map((e) => [e.proto, `${e.insideIp}:${e.insidePort}`, `${e.outsideIp}:${e.outsidePort}`, `${e.remoteIp}:${e.remotePort}`]),
  hit: hit === undefined ? [] : [hit],
});

const ruleText = (r: FwRule): string[] => [
  r.action.toUpperCase(),
  r.src ?? 'any',
  r.dst ?? 'any',
  r.proto ? `${r.proto}${r.dports ? ' ' + r.dports.join(',') : ''}` : 'any',
  r.note,
];

const firewallTable = (n: NetNode, hit: number): Table => ({
  title: 'Firewall rules',
  columns: ['Action', 'Source', 'Destination', 'Service', 'Why'],
  rows: [
    ['ALLOW', 'tracked', 'tracked', 'any', 'Connections already allowed (stateful)'],
    ...n.rules!.map(ruleText),
    ['DENY', 'any', 'any', 'any', 'Anything not explicitly allowed'],
  ],
  hit: [hit],
  note: 'Rules are checked from the top, and the first match wins.',
});

/** The current contents of every table on a device, for browsing outside a journey. */
export function deviceTables(n: NetNode, net: Network): Table[] {
  const out: Table[] = [];
  if (n.ifs.length) {
    out.push({
      title: 'Interfaces', columns: ['Name', 'Address', 'MAC', 'VLAN'], hit: [],
      rows: n.ifs.map((i) => [i.name, `${i.ip}/${i.len}`, i.mac, i.vlan === undefined ? '' : String(i.vlan)]),
    });
  }
  if (n.kind === 'switch' || n.kind === 'ap') {
    out.push({
      title: 'Ports', columns: ['Port', 'Mode', 'VLAN', 'Connected to'], hit: [],
      rows: n.ports.map((p) => {
        const far = otherEnd(net.links.get(p.linkId)!, n.id);
        return [p.name, p.mode, p.mode === 'trunk' ? 'all' : String(p.vlan ?? 1), net.nodes.get(far.node)!.name];
      }),
    });
    out.push(macTableView(n));
  }
  if (n.routes.length) out.push(routeTable(n));
  if (n.ifs.length && n.kind !== 'gnb' && !n.phoneRadio) out.push(arpTable(n));
  if (n.nat) out.push(natTable(n));
  if (n.rules) out.push({ ...firewallTable(n, -1), hit: [] });
  if (n.lb) {
    out.push({ title: 'Backends', columns: ['Address'], rows: n.lb.backends.map((b) => [b.ip]), hit: [] });
  }
  if (n.services.length) {
    out.push({ title: 'Listening services', columns: ['Protocol', 'Port', 'Service'], rows: n.services.map((x) => [x.proto, String(x.port), x.name]), hit: [] });
  }
  const held = [...net.keys.values()].filter((k) => k.holders.includes(n.id));
  if (held.length) {
    out.push({
      title: 'Encryption keys held', columns: ['Key', 'Cipher', 'Shared with'], hit: [],
      rows: held.map((k) => [k.name, k.cipher, k.holders.filter((h) => h !== n.id).map((h) => net.nodes.get(h)!.name).join(', ')]),
    });
  }
  return out;
}

interface Flow {
  proto: string;
  sport: number;
  dport: number;
}

function flowOf(inner: Stack): Flow {
  const t = inner[1];
  if (t?.kind === 'tcp') return { proto: 'tcp', sport: t.sport, dport: t.dport };
  if (t?.kind === 'udp') return { proto: 'udp', sport: t.sport, dport: t.dport };
  if (t?.kind === 'icmp') return { proto: 'icmp', sport: t.id, dport: t.id };
  return { proto: t?.kind ?? '?', sport: 0, dport: 0 };
}

const isIcmpError = (l: Layer | undefined): l is IcmpLayer & { quoted: Layer[] } => l?.kind === 'icmp' && !!l.quoted;
const ipOf = (inner: Stack): Ipv4Layer => inner[0] as Ipv4Layer;
const withIp = (inner: Stack, patch: Partial<Ipv4Layer>): Layer[] => [{ ...ipOf(inner), ...patch }, ...inner.slice(1)];
const rewriteFlow = (inner: Stack, side: 'src' | 'dst', port: number): Layer[] =>
  inner.map((l, i) => {
    if (i !== 1) return l;
    if (l.kind === 'tcp' || l.kind === 'udp') return side === 'src' ? { ...l, sport: port } : { ...l, dport: port };
    if (l.kind === 'icmp') return { ...l, id: port };
    return l;
  });

/**
 * For each layer, can this observer read it? Pass a node id for a device on the path,
 * or null for a passive eavesdropper who holds no keys at all.
 */
export function readableBy(stack: Stack, holder: string | null, net: Network): boolean[] {
  let sealed = false;
  return stack.map((l) => {
    const visible = !sealed;
    if (isSealing(l) && !(holder && net.keys.get(l.keyId)?.holders.includes(holder))) sealed = true;
    return visible;
  });
}

// ---------- simulator ----------

class Sim {
  steps: Step[] = [];
  next: { nodeId: string; port: number; stack: Stack } | null = null;
  outcome: Outcome | null = null;

  constructor(readonly net: Network, readonly leg: number, readonly firstIndex: number, readonly isReply: boolean) {}

  node(id: string): NetNode {
    return this.net.nodes.get(id)!;
  }

  ipOwner(ip: string): NetNode | undefined {
    for (const n of this.net.nodes.values()) if (n.ifs.some((i) => i.ip === ip)) return n;
    return undefined;
  }

  step(s: Omit<Step, 'index' | 'leg'>): Step {
    const full: Step = { ...s, index: this.firstIndex + this.steps.length, leg: this.leg };
    this.steps.push(full);
    return full;
  }

  /** Put a frame on a link, and record where it goes next. */
  transmit(step: Step, n: NetNode, port: number, stack: Stack): void {
    const linkId = n.ports[port].linkId;
    const link = this.net.links.get(linkId)!;
    const far = otherEnd(link, n.id);
    step.linkId = linkId;
    step.toNodeId = far.node;
    this.next = { nodeId: far.node, port: far.port, stack };
  }

  finish(o: Outcome): void {
    this.outcome = o;
    this.next = null;
  }

  counter(n: NetNode, key: string): number {
    n.counters[key] = (n.counters[key] ?? 0) + 1;
    return n.counters[key];
  }

  run(): Trace {
    let guard = 0;
    while (this.next && guard++ < HOP_LIMIT) {
      const { nodeId, port, stack } = this.next;
      this.next = null;
      const n = this.node(nodeId);
      if (n.kind === 'switch') this.atSwitch(n, port, stack);
      else if (n.kind === 'ap') this.atAccessPoint(n, port, stack);
      else this.atL3(n, port, stack);
    }
    if (!this.outcome) {
      const last = this.steps[this.steps.length - 1];
      this.outcome = { status: 'dropped', nodeId: last.nodeId, headline: 'The simulation stopped: too many hops.' };
    }
    return { steps: this.steps, outcome: this.outcome };
  }

  // ---------- L2: switch ----------

  atSwitch(n: NetNode, port: number, stack: Stack): void {
    const eth = stack[0] as EthLayer;
    const inPort = n.ports[port];
    const vlan = inPort.mode === 'trunk' ? (eth.vlan ?? 1) : (inPort.vlan ?? 1);
    const actions: Step['actions'] = [];
    const srcKey = `${vlan}|${eth.src}`;
    if (n.macTable.get(srcKey) !== port) {
      n.macTable.set(srcKey, port);
      actions.push({ tag: 'learn', text: `Learned: \`${eth.src}\` lives on port \`${inPort.name}\`.` });
    }
    const dstKey = `${vlan}|${eth.dst}`;
    let out = n.macTable.get(dstKey);
    let flash: string[] | undefined;
    if (out === undefined) {
      flash = n.ports.flatMap((p, i) => (i !== port && this.portCarries(p, vlan) ? [p.linkId] : []));
      out = this.findMacPort(n, port, vlan, eth.dst);
      actions.push({ tag: 'lookup', text: `\`${eth.dst}\` is not in the table, so the switch floods the frame out of every other port in VLAN ${vlan}.` });
      if (out === undefined) {
        const s = this.step({
          kind: 'drop', nodeId: n.id, osi: 2, title: `${n.name} floods the frame, but nobody answers`,
          narrative: 'No device on this network has that MAC address, so the copies of the frame simply go nowhere.',
          actions, tables: [macTableView(n)], before: stack, after: stack, flashLinks: flash,
        });
        this.finish({ status: 'dropped', nodeId: s.nodeId, headline: 'No device has the destination MAC address.' });
        return;
      }
    } else {
      actions.push({ tag: 'lookup', text: `MAC table says \`${eth.dst}\` is on port \`${n.ports[out].name}\`.` });
    }
    if (out === port) {
      actions.push({ tag: 'drop', text: 'The destination is on the same port the frame came from, so the switch filters it.' });
      const s = this.step({
        kind: 'drop', nodeId: n.id, osi: 2, title: `${n.name} filters the frame`,
        narrative: 'Sending a frame back the way it came would achieve nothing, so switches discard it.',
        actions, tables: [macTableView(n, dstKey)], before: stack, after: stack,
      });
      this.finish({ status: 'dropped', nodeId: s.nodeId, headline: 'The switch filtered the frame.' });
      return;
    }
    const outPort = n.ports[out];
    const tagged = outPort.mode === 'trunk';
    const frame: Stack = [{ ...eth, vlan: tagged ? vlan : undefined }, ...stack.slice(1)];
    const tagChange = tagged !== (eth.vlan !== undefined);
    if (tagChange) {
      actions.push(tagged
        ? { tag: 'wrap', text: `Leaving on a trunk port, so the switch adds an 802.1Q tag for VLAN ${vlan}. The checksum at the end of the frame changes too.` }
        : { tag: 'unwrap', text: `Leaving on an access port, so the switch removes the VLAN ${vlan} tag. End devices never see it.` });
    }
    const s = this.step({
      kind: 'forward', nodeId: n.id, osi: 2,
      title: `${n.name} switches the frame`,
      narrative: tagChange
        ? 'A switch reads only the Ethernet header. It has no idea what an IP address is. Apart from the VLAN tag, the frame goes through untouched.'
        : 'A switch reads only the Ethernet header and has no idea what an IP address is. It forwards the frame without changing a single byte.',
      actions, tables: [macTableView(n, dstKey)], before: stack, after: frame, flashLinks: flash,
    });
    this.transmit(s, n, out, frame);
  }

  portCarries(p: { mode: string; vlan?: number; blocked?: boolean }, vlan: number): boolean {
    return !p.blocked && (p.mode === 'trunk' || (p.vlan ?? 1) === vlan);
  }

  /** Where a flood would actually reach this MAC: used to follow the one copy that matters. */
  findMacPort(n: NetNode, inPort: number, vlan: number, mac: string): number | undefined {
    const seen = new Set([n.id]);
    const search = (cur: NetNode, from: number, v: number | undefined): boolean => {
      for (let i = 0; i < cur.ports.length; i++) {
        if (i === from) continue;
        const p = cur.ports[i];
        if (cur.kind === 'switch' && !this.portCarries(p, v ?? 1)) continue;
        const link = this.net.links.get(p.linkId)!;
        const far = otherEnd(link, cur.id);
        const peer = this.node(far.node);
        if (seen.has(peer.id)) continue;
        seen.add(peer.id);
        if (peer.ifs.some((x) => x.mac === mac && x.port === far.port)) return true;
        if (peer.kind === 'switch' || peer.kind === 'ap') {
          if (search(peer, far.port, v)) return true;
        }
      }
      return false;
    };
    for (let i = 0; i < n.ports.length; i++) {
      if (i === inPort || !this.portCarries(n.ports[i], vlan)) continue;
      const far = otherEnd(this.net.links.get(n.ports[i].linkId)!, n.id);
      const peer = this.node(far.node);
      if (peer.ifs.some((x) => x.mac === mac && x.port === far.port)) return i;
      if ((peer.kind === 'switch' || peer.kind === 'ap') && !seen.has(peer.id)) {
        seen.add(peer.id);
        if (search(peer, far.port, vlan)) return i;
      }
    }
    return undefined;
  }

  // ---------- L2: access point ----------

  clientPort(ap: NetNode, mac: string): number | undefined {
    for (let i = 0; i < ap.ports.length; i++) {
      const link = this.net.links.get(ap.ports[i].linkId)!;
      if (link.medium !== 'wifi') continue;
      const peer = this.node(otherEnd(link, ap.id).node);
      if (peer.ifs[0]?.mac === mac) return i;
    }
    return undefined;
  }

  wifiDown(ap: NetNode, dst: string, src: string, inner: Stack): Layer[] {
    const keyId = ap.wifiKeys!.get(dst)!;
    const pn = this.counter(ap, keyId);
    return [
      mk<WifiLayer>({ kind: 'wifi', toDS: false, addr1: dst, addr2: ap.bssid!, addr3: src, seq: pn, pn, keyId }),
      mk<LlcLayer>({ kind: 'llc' }),
      ...inner,
    ];
  }

  atAccessPoint(n: NetNode, port: number, stack: Stack): void {
    const first = stack[0];
    const actions: Step['actions'] = [];
    const tables: Table[] = [];
    let src: string;
    let dst: string;
    let inner: Stack;
    const fromAir = first.kind === 'wifi';
    if (fromAir) {
      src = first.addr2;
      dst = first.addr3;
      inner = stack.slice(2);
      actions.push({ tag: 'unlock', text: `Decrypted with \`${this.net.keys.get(first.keyId)!.name}\`, checked the 8-byte integrity tag.` });
      actions.push({ tag: 'unwrap', text: 'Removed the 802.11 header. Its three addresses map onto source and destination.' });
    } else {
      const eth = first as EthLayer;
      src = eth.src;
      dst = eth.dst;
      inner = stack.slice(1);
      actions.push({ tag: 'unwrap', text: 'Removed the Ethernet header.' });
    }
    const key = `1|${src}`;
    if (n.macTable.get(key) !== port) {
      n.macTable.set(key, port);
      actions.push({ tag: 'learn', text: `Learned: \`${src}\` is on \`${n.ports[port].name}\`.` });
    }
    const radioPort = this.clientPort(n, dst);
    if (radioPort !== undefined && radioPort !== port) {
      const frame = this.wifiDown(n, dst, src, inner);
      actions.push({ tag: 'lock', text: `\`${dst}\` is associated with this AP. Re-encrypted with that client's own key, \`${this.net.keys.get(n.wifiKeys!.get(dst)!)!.name}\`.` });
      actions.push({ tag: 'wrap', text: 'Built a new 802.11 frame marked From-DS.' });
      tables.push(macTableView(n, key));
      const s = this.step({
        kind: 'forward', nodeId: n.id, osi: 2,
        title: `${n.name} sends the frame over the air`,
        narrative: fromAir
          ? 'Wi-Fi encryption only protects the hop between a device and the AP. Each client has its own key, so the AP has to decrypt and re-encrypt, and it briefly sees this layer in the clear.'
          : 'The AP translates wired Ethernet into Wi-Fi. It encrypts the frame with the key it shares with this one client, and the radio link is the only place that key is used.',
        actions, tables, before: stack, after: frame,
      });
      this.transmit(s, n, radioPort, frame);
      return;
    }
    // Uplink: everything that isn't a local client goes to the wired side.
    const up = n.ports.findIndex((p) => this.net.links.get(p.linkId)!.medium !== 'wifi');
    if (fromAir && up < 0) {
      actions.push({ tag: 'drop', text: 'This access point has no wired uplink, and the destination is not one of its clients.' });
      const s = this.step({
        kind: 'drop', nodeId: n.id, osi: 2, title: `${n.name} has nowhere to send the frame`,
        narrative: 'An access point only bridges its wireless clients to its wired port. With no wired port connected, traffic can only reach other clients of this AP.',
        actions, tables: [macTableView(n, key)], before: stack, after: stack,
      });
      this.finish({ status: 'dropped', nodeId: s.nodeId, headline: `${n.name} has no wired uplink.` });
      return;
    }
    if (fromAir) {
      const frame: Stack = [mk<EthLayer>({ kind: 'eth', src, dst }), ...inner];
      actions.push({ tag: 'wrap', text: 'Built an Ethernet header for the wired side.' });
      const s = this.step({
        kind: 'forward', nodeId: n.id, osi: 2, title: `${n.name} bridges Wi-Fi to Ethernet`,
        narrative: 'The Wi-Fi encryption ends here. From now on this frame travels the wired network without it, so anything inside that isn\'t separately encrypted is now readable on the cable.',
        actions, tables: [macTableView(n, key)], before: stack, after: frame,
      });
      this.transmit(s, n, up, frame);
    } else {
      const s = this.step({
        kind: 'drop', nodeId: n.id, osi: 2, title: `${n.name} has no such client`,
        narrative: `\`${dst}\` isn't associated with this access point, so the frame is discarded.`,
        actions, tables: [], before: stack, after: stack,
      });
      this.finish({ status: 'dropped', nodeId: s.nodeId, headline: 'Destination is not associated with the access point.' });
    }
  }

  // ---------- L3 devices and end hosts ----------

  atL3(n: NetNode, port: number, stack: Stack): void {
    const first = stack[0];
    const actions: Step['actions'] = [];
    let inner: Stack;
    let inIf: L3If | undefined;
    if (first.kind === 'eth') {
      inIf = n.ifs.find((i) => i.port === port && i.vlan === first.vlan) ?? n.ifs.find((i) => i.port === port);
      if (!n.ifs.some((i) => i.mac === first.dst)) {
        const s = this.step({
          kind: 'drop', nodeId: n.id, osi: 2, title: `${n.name} ignores the frame`,
          narrative: 'The destination MAC address is not one of this device\'s addresses, so the network card discards the frame.',
          actions: [{ tag: 'drop', text: `\`${first.dst}\` is not this device.` }], tables: [], before: stack, after: stack,
        });
        this.finish({ status: 'dropped', nodeId: s.nodeId, headline: 'Wrong destination MAC.' });
        return;
      }
      inner = stack.slice(1);
      actions.push({ tag: 'unwrap', text: `The destination MAC is ours${first.vlan !== undefined ? `, arrived tagged for VLAN ${first.vlan} on \`${inIf?.name}\`` : ''}. Checked the frame's CRC and removed the Ethernet header.` });
    } else if (first.kind === 'wifi') {
      inIf = n.ifs[0];
      inner = stack.slice(2);
      actions.push({ tag: 'unlock', text: `Decrypted the Wi-Fi frame with \`${this.net.keys.get(first.keyId)!.name}\`.` });
      actions.push({ tag: 'unwrap', text: 'Removed the 802.11 and LLC headers.' });
    } else if (first.kind === 'nr') {
      inIf = n.ifs[0];
      inner = stack.slice(1);
      actions.push({ tag: 'unlock', text: `Decrypted the 5G radio layer with \`${this.net.keys.get(first.keyId)!.name}\` (AES-128-CTR).` });
      actions.push({ tag: 'unwrap', text: 'Removed the radio headers.' });
    } else {
      throw new Error(`${n.name} received an unframed ${first.kind}`);
    }
    this.process(n, inIf, inner, stack, actions);
  }

  isLocal(n: NetNode, ip: string): boolean {
    return n.ifs.some((i) => i.ip === ip) || n.wgClient?.innerIp === ip;
  }

  /** The core IP decision. `arrived` is the full frame as received, for the step's before-view. */
  process(n: NetNode, inIf: L3If | undefined, innerIn: Stack, arrived: Stack, actions: Step['actions']): void {
    let inner = innerIn;
    const tables: Table[] = [];

    // MPLS: the IP header isn't consulted for TTL here.
    let label: MplsLayer | undefined;
    if (inner[0].kind === 'mpls') {
      label = inner[0];
      inner = inner.slice(1);
      actions.push({ tag: 'lookup', text: `Arrived with MPLS label \`${label.label}\`, which this router assigned to this destination.` });
    }

    // Destination NAT at a load balancer: a new or existing connection to the VIP.
    const ip0 = ipOf(inner);
    if (n.lb && ip0.dst === n.lb.vip && (inner[1].kind === 'tcp' || inner[1].kind === 'udp')) {
      const flow = flowOf(inner);
      const serves = n.services.some((x) => x.proto === flow.proto && x.port === flow.dport);
      if (serves) {
        let conn = n.lb.conns.find((c) => c.proto === flow.proto && c.clientIp === ip0.src && c.clientPort === flow.sport && c.vipPort === flow.dport);
        const isNew = !conn;
        if (!conn) {
          const b = n.lb.backends[n.lb.next++ % n.lb.backends.length];
          conn = { proto: flow.proto, clientIp: ip0.src, clientPort: flow.sport, vip: n.lb.vip, vipPort: flow.dport, backendIp: b.ip };
          n.lb.conns.push(conn);
        }
        actions.push({ tag: 'check', text: isNew ? `New connection to the public address, so the round-robin scheduler picks a backend: \`${conn.backendIp}\`.` : `Known connection, so it stays on backend \`${conn.backendIp}\`.` });
        actions.push({ tag: 'rewrite', text: `Destination NAT: destination IP \`${ip0.dst}\` becomes \`${conn.backendIp}\`. The TLS payload is untouched: this balancer never decrypts anything.` });
        tables.push(this.lbTable(n, conn.backendIp, flow.sport));
        inner = withIp(inner, { dst: conn.backendIp });
      }
    }

    // Reverse translation for traffic coming back from a backend.
    if (n.lb) {
      const ip = ipOf(inner);
      const flow = flowOf(inner);
      const conn = n.lb.conns.find((c) => c.backendIp === ip.src && c.clientIp === ip.dst && c.clientPort === flow.dport && c.proto === flow.proto);
      if (conn) {
        actions.push({ tag: 'rewrite', text: `Reverse NAT: source IP \`${ip.src}\` becomes the public address \`${conn.vip}\`, so the client sees the server it expected.` });
        tables.push(this.lbTable(n, conn.backendIp, conn.clientPort));
        inner = withIp(inner, { src: conn.vip });
      }
    }

    // Source NAT, return direction.
    if (n.nat && inIf?.role === 'outside' || (n.nat && n.kind === 'vpn')) {
      const res = this.natInbound(n, inner, actions, tables);
      inner = res;
    }

    const ip = ipOf(inner);

    if (this.isLocal(n, ip.dst)) {
      this.local(n, inIf, inner, arrived, actions, tables);
      return;
    }

    if (ENDPOINT_KINDS.has(n.kind)) {
      const s = this.step({
        kind: 'drop', nodeId: n.id, osi: 3, title: `${n.name} discards a packet not meant for it`,
        narrative: 'End hosts do not forward packets for others.',
        actions, tables, before: arrived, after: inner,
      });
      this.finish({ status: 'dropped', nodeId: s.nodeId, headline: 'Packet reached a host it was not addressed to.' });
      return;
    }

    this.forward(n, inIf, inner, arrived, actions, tables, label);
  }

  lbTable(n: NetNode, backendIp: string, clientPort: number): Table {
    const conns = n.lb!.conns;
    return {
      title: 'Load balancer connections',
      columns: ['Protocol', 'Client', 'Public address', 'Backend'],
      rows: conns.map((c) => [c.proto, `${c.clientIp}:${c.clientPort}`, `${c.vip}:${c.vipPort}`, c.backendIp]),
      hit: conns.flatMap((c, i) => (c.backendIp === backendIp && c.clientPort === clientPort ? [i] : [])),
    };
  }

  natInbound(n: NetNode, inner: Stack, actions: Step['actions'], tables: Table[]): Stack {
    const nat = n.nat!;
    const ip = ipOf(inner);
    const t = inner[1];
    if (ip.dst !== nat.publicIp || t.kind === 'esp') return inner;
    if (isIcmpError(t)) {
      // An error about a packet we translated: the original flow is quoted inside.
      const q = t.quoted;
      const qflow = flowOf(q);
      const idx = nat.entries.findIndex((e) => e.proto === qflow.proto && e.outsidePort === qflow.sport);
      if (idx >= 0) {
        const e = nat.entries[idx];
        actions.push({ tag: 'rewrite', text: `This ICMP error quotes a translated packet, so NAT matches the quote against its table and restores \`${e.insideIp}\` in both the IP header and the quote.` });
        tables.push(natTable(n, idx));
        const quoted = rewriteFlow(withIp(q, { src: e.insideIp }), 'src', e.insidePort);
        const icmp: IcmpLayer = { ...t, quoted };
        return [{ ...ip, dst: e.insideIp }, icmp, ...inner.slice(2)];
      }
      return inner;
    }
    const flow = flowOf(inner);
    const idx = nat.entries.findIndex((e) => e.proto === flow.proto && e.outsidePort === flow.dport && e.remoteIp === ip.src && (flow.proto === 'icmp' || e.remotePort === flow.sport));
    if (idx < 0) {
      if (flow.proto === 'udp' && inner[2]?.kind === 'wg' && n.kind === 'vpn') return inner;
      actions.push({ tag: 'lookup', text: `No NAT entry matches \`${ip.src}\` to port \`${flow.dport}\`. Nobody inside asked for this.` });
      tables.push(natTable(n));
      return inner;
    }
    const e = nat.entries[idx];
    tables.push(natTable(n, idx));
    actions.push({ tag: 'rewrite', text: `Found a NAT entry. Destination \`${ip.dst}:${flow.dport}\` becomes \`${e.insideIp}:${e.insidePort}\`.` });
    return rewriteFlow(withIp(inner, { dst: e.insideIp }), 'dst', e.insidePort);
  }

  natOutbound(n: NetNode, inner: Stack, actions: Step['actions'], tables: Table[]): Stack {
    const nat = n.nat!;
    const ip = ipOf(inner);
    const flow = flowOf(inner);
    const remotePort = flow.proto === 'icmp' ? 0 : flow.dport;
    let idx = nat.entries.findIndex((e) => e.proto === flow.proto && e.insideIp === ip.src && e.insidePort === flow.sport && e.remoteIp === ip.dst && e.remotePort === remotePort);
    if (idx < 0) {
      nat.entries.push({
        proto: flow.proto, insideIp: ip.src, insidePort: flow.sport, outsideIp: nat.publicIp, outsidePort: nat.nextPort++,
        remoteIp: ip.dst, remotePort,
      });
      idx = nat.entries.length - 1;
    }
    const e = nat.entries[idx];
    const portWord = flow.proto === 'icmp' ? 'ICMP id' : 'port';
    actions.push({ tag: 'rewrite', text: `Source NAT: \`${ip.src}\` ${portWord} \`${flow.sport}\` becomes \`${e.outsideIp}\` ${portWord} \`${e.outsidePort}\`. The private address can't be routed on the Internet, and this is remembered for the way back.` });
    tables.push(natTable(n, idx));
    return rewriteFlow(withIp(inner, { src: e.outsideIp }), 'src', e.outsidePort);
  }

  /** A stateful firewall verdict. Returns false if the packet was dropped. */
  filter(n: NetNode, inner: Stack, arrived: Stack, actions: Step['actions'], tables: Table[]): boolean {
    const rules = n.rules!;
    const ip = ipOf(inner);
    const flow = flowOf(inner);
    const fwd = `${flow.proto}|${ip.src}|${flow.sport}|${ip.dst}|${flow.dport}`;
    const rev = `${flow.proto}|${ip.dst}|${flow.dport}|${ip.src}|${flow.sport}`;
    const ct = n.conntrack!;
    const quoted = isIcmpError(inner[1]) ? inner[1].quoted : undefined;
    if (quoted) {
      const qi = ipOf(quoted);
      const qf = flowOf(quoted);
      if (ct.has(`${qf.proto}|${qi.src}|${qf.sport}|${qi.dst}|${qf.dport}`)) {
        actions.push({ tag: 'check', text: 'Firewall: this ICMP error relates to a known connection, so it may pass.' });
        tables.push(firewallTable(n, 0));
        return true;
      }
    }
    if (ct.has(rev) || ct.has(fwd)) {
      actions.push({ tag: 'check', text: 'Firewall: belongs to a known connection, so it may pass without re-checking the rules.' });
      tables.push(firewallTable(n, 0));
      return true;
    }
    const match = rules.findIndex((r) =>
      (!r.src || inPrefix(ip.src, r.src.split('/')[0], Number(r.src.split('/')[1]))) &&
      (!r.dst || inPrefix(ip.dst, r.dst.split('/')[0], Number(r.dst.split('/')[1]))) &&
      (!r.proto || r.proto === flow.proto) &&
      (!r.dports || r.dports.includes(flow.dport)));
    const rule = match >= 0 ? rules[match] : undefined;
    tables.push(firewallTable(n, match >= 0 ? match + 1 : rules.length + 1));
    if (rule?.action === 'allow') {
      ct.add(fwd);
      actions.push({ tag: 'check', text: `Firewall rule ${match + 1} allows this: ${rule.note}. The connection is now tracked.` });
      return true;
    }
    const why = rule ? rule.note : 'Nothing explicitly allows this traffic';
    actions.push({ tag: 'drop', text: `Firewall: ${why}. Dropped silently, with no error sent back.` });
    const s = this.step({
      kind: 'drop', nodeId: n.id, osi: flow.proto === 'icmp' ? 3 : 4, title: `${n.name} blocks the packet`,
      narrative: `The firewall matches the IP addresses and ${flow.proto === 'icmp' ? 'protocol' : 'ports'} against its rule list. ${why}. The sender gets no notification, so its connection would just time out.`,
      actions, tables, before: arrived, after: inner,
    });
    this.finish({ status: 'dropped', nodeId: s.nodeId, headline: `Blocked by the firewall on ${n.name}: ${why}.` });
    return false;
  }

  icmpError(n: NetNode, inIf: L3If | undefined, inner: Stack, type: number, code: number, label: string): ReplyPlan | undefined {
    const ip = ipOf(inner);
    if (isIcmpError(inner[1]) || !inIf) return undefined;
    const stack: Stack = [
      mk<Ipv4Layer>({ kind: 'ipv4', src: inIf.ip, dst: ip.src, ttl: 64, id: this.net.randInt(1, 65535), dscp: 0 }),
      mk<IcmpLayer>({ kind: 'icmp', type, code, id: 0, seq: 0, data: '', quoted: inner.slice(0, 2).map((l) => l) }),
    ];
    return { label, nodeId: n.id, stack, kind: 'error' };
  }

  forward(n: NetNode, inIf: L3If | undefined, innerIn: Stack, arrived: Stack, actions: Step['actions'], tables: Table[], label?: MplsLayer): void {
    let inner = innerIn;
    const ipStart = ipOf(inner);

    if (n.rules && !this.filter(n, inner, arrived, actions, tables)) return;

    const found = lookupRoute(n, ipStart.dst);
    if (!found) {
      actions.push({ tag: 'drop', text: `No route matches \`${ipStart.dst}\`, and this router has no default route.` });
      const priv = isPrivateIp(ipStart.dst);
      const reply = this.icmpError(n, inIf, inner, 3, 0, 'Follow the ICMP "network unreachable" back');
      const s = this.step({
        kind: 'drop', nodeId: n.id, osi: 3, title: `${n.name} has no route to ${ipStart.dst}`,
        narrative: priv
          ? `\`${ipStart.dst}\` is a private address. The same private range is reused by millions of networks, so Internet routers carry no route for it. To reach a private host from outside you need a VPN or a port-forward.`
          : 'Routers only forward to destinations they have a route for. With no match the packet is discarded, and the router reports this to the sender.',
        actions, tables: [routeTable(n), ...tables], before: arrived, after: inner,
      });
      this.finish({ status: 'dropped', nodeId: s.nodeId, headline: `${n.name} has no route to ${ipStart.dst}.`, reply });
      return;
    }
    const { route, index } = found;
    tables.unshift(routeTable(n, index));
    actions.push({ tag: 'lookup', text: `Route lookup for \`${ipStart.dst}\`: the best match is \`${route.prefix}/${route.len}\` (${route.proto})${route.via ? `, next hop \`${route.via}\`` : ''}.` });

    // TTL
    const relay = n.kind === 'gnb'; // a tower relays between radio and tunnel, and does not count as an IP hop
    const oldTtl = label ? label.ttl : ipStart.ttl;
    const newTtl = relay ? oldTtl : oldTtl - 1;
    if (newTtl <= 0) {
      actions.push({ tag: 'drop', text: `TTL was ${oldTtl} and has reached 0, so the packet dies here.` });
      const reply = this.icmpError(n, inIf, inner, 11, 0, 'Follow the ICMP "time exceeded" back');
      const s = this.step({
        kind: 'drop', nodeId: n.id, osi: 3, title: `TTL expires at ${n.name}`,
        narrative: 'Time To Live stops packets circling forever if routes ever form a loop. The router discards the packet and sends an ICMP "time exceeded" message to the sender. The traceroute tool is built on exactly this: it sends packets with TTL 1, 2, 3 and so on, then listens for these errors.',
        actions, tables, before: arrived, after: inner,
      });
      this.finish({ status: 'dropped', nodeId: s.nodeId, headline: `TTL expired at ${n.name}.`, reply });
      return;
    }
    const arrivedIp = arrived.find((l): l is Ipv4Layer => l.kind === 'ipv4');
    const keepIpFrozen = !!label && this.nextIsMpls(n, route);
    const ingress = !label && this.nextIsMpls(n, route);
    if (!relay && !keepIpFrozen && !ingress) {
      inner = withIp(inner, { ttl: newTtl });
      if (!label) actions.push({ tag: 'rewrite', text: `TTL ${oldTtl} → ${newTtl}, then recalculate the IP header checksum.` });
    }

    // Source NAT for traffic leaving to the outside.
    const outIfBefore = route.ifName ? n.ifs.find((i) => i.name === route.ifName) : undefined;
    if (n.nat && !route.tunnel && outIfBefore?.role === 'outside' && isPrivateIp(ipOf(inner).src)) {
      inner = this.natOutbound(n, inner, actions, tables);
    }

    const translated = !!arrivedIp && (arrivedIp.src !== ipOf(inner).src || arrivedIp.dst !== ipOf(inner).dst);
    const translatedIn = translated && arrivedIp!.dst !== ipOf(inner).dst;

    // Tunnels wrap the packet and look up a new route for the outer header.
    let outerRoute = route;
    if (route.tunnel) {
      const w = this.encapsulate(n, route.tunnel, inner, actions);
      if (!w) {
        const s = this.step({
          kind: 'drop', nodeId: n.id, osi: 3, title: `${n.name} has no tunnel peer for this address`,
          narrative: 'The route points into a tunnel, but no peer has connected from that address.',
          actions, tables, before: arrived, after: inner,
        });
        this.finish({ status: 'dropped', nodeId: s.nodeId, headline: 'No tunnel peer.' });
        return;
      }
      inner = w;
      const second = lookupRoute(n, ipOf(inner).dst);
      if (!second) {
        actions.push({ tag: 'drop', text: `The tunnel's far end \`${ipOf(inner).dst}\` can't be reached: there's no route to it.` });
        const s = this.step({
          kind: 'drop', nodeId: n.id, osi: 3, title: `${n.name} can't reach the far end of its tunnel`,
          narrative: 'A tunnel still needs an ordinary route to its far end. Without one, the encrypted packet has nowhere to go.',
          actions, tables, before: arrived, after: inner,
        });
        this.finish({ status: 'dropped', nodeId: s.nodeId, headline: 'The tunnel endpoint is unreachable.' });
        return;
      }
      outerRoute = second.route;
      actions.push({ tag: 'lookup', text: `Second route lookup, for the outer destination \`${ipOf(inner).dst}\`: next hop \`${outerRoute.via ?? 'direct'}\`.` });
    }

    // MPLS, on the way out
    if (n.mpls && !route.tunnel) {
      const toLabel = this.nextIsMpls(n, route);
      if (toLabel) {
        const out = this.labelFor(route.via!, route);
        const ttl = newTtl;
        const mpls: MplsLayer = label ? { ...label, label: out, ttl } : mk<MplsLayer>({ kind: 'mpls', label: out, ttl });
        if (label) {
          actions.push({ tag: 'rewrite', text: `Label swap: \`${label.label}\` → \`${out}\`. Label TTL ${oldTtl} → ${ttl}. The IP header isn't touched at all.` });
        } else {
          actions.push({ tag: 'wrap', text: `Ingress to the MPLS core: pushed label \`${out}\`. Routers inside the core will forward on this alone. TTL moves into the label: ${ttl}.` });
        }
        tables.push(this.lfibTable(n, route));
        inner = [mpls, ...inner];
      } else if (label) {
        actions.push({ tag: 'unwrap', text: `Leaving the MPLS core: popped label \`${label.label}\` and copied its TTL back into IP: ${newTtl}.` });
      }
    } else if (label) {
      actions.push({ tag: 'unwrap', text: `Popped label \`${label.label}\`.` });
    }

    this.sendOut(n, inner, outerRoute, arrived, actions, tables, {
      kind: 'forward',
      osi: this.osiFor(n, tables),
      title: this.forwardTitle(n, route, label),
      narrative: translated ? this.natNarrative(n, translatedIn) : this.forwardNarrative(n, route, label),
    }, inIf, innerIn);
  }

  nextIsMpls(n: NetNode, route: Route): boolean {
    if (!n.mpls || !route.via) return false;
    const peer = this.ipOwner(route.via);
    return !!peer?.mpls && peer.siteId === n.siteId;
  }

  labelFor(viaIp: string, route: Route): number {
    const owner = this.ipOwner(viaIp)!;
    const text = `${owner.id}:${route.prefix}/${route.len}`;
    let h = 7;
    for (const ch of text) h = (Math.imul(h, 31) + ch.charCodeAt(0)) >>> 0;
    return 16 + (h % 99000);
  }

  lfibTable(n: NetNode, current: Route): Table {
    const rows: string[][] = [];
    const hit: number[] = [];
    n.routes.forEach((r) => {
      if (!this.nextIsMpls(n, r)) return;
      if (r === current) hit.push(rows.length);
      const self = n.ifs[0];
      rows.push([`${r.prefix}/${r.len}`, String(this.labelFor(self.ip, r)), String(this.labelFor(r.via!, r)), r.via!]);
    });
    return { title: 'MPLS label table', columns: ['Traffic class', 'Incoming label', 'Outgoing label', 'Next hop'], rows, hit };
  }

  osiFor(n: NetNode, tables: Table[]): number {
    if (tables.some((t) => t.title.startsWith('NAT') || t.title.startsWith('Firewall') || t.title.startsWith('Load'))) return 4;
    return n.mpls ? 2.5 : 3;
  }

  forwardTitle(n: NetNode, route: Route, label?: MplsLayer): string {
    if (route.tunnel?.kind === 'esp') return `${n.name} encrypts into the IPsec tunnel`;
    if (route.tunnel?.kind === 'wg') return `${n.name} encrypts into the WireGuard tunnel`;
    if (route.tunnel?.kind === 'gtp') return `${n.name} wraps the packet in a GTP-U tunnel`;
    if (n.mpls && (label || this.nextIsMpls(n, route))) return `${n.name} label-switches the packet`;
    if (n.kind === 'firewall') return `${n.name} inspects and forwards`;
    if (n.kind === 'lb') return `${n.name} translates and forwards`;
    return `${n.name} routes the packet`;
  }

  natNarrative(n: NetNode, inbound: boolean): string {
    if (n.lb) {
      return inbound
        ? 'A load balancer spreads connections across several servers. It rewrites the destination from the one public address to a private backend, remembering the choice so the whole connection stays on that server. Encrypted data passes through unread.'
        : 'The backend\'s reply is on its way out. The balancer puts the public address back as the source, so the client never learns that a private server answered.';
    }
    const who = n.nat?.label ?? 'NAT';
    return inbound
      ? `Unusually, this packet's addresses do change here, because of ${who}. It was addressed to the shared public address, and only this device's translation table knows which inside device asked for it. The original private address and port go back in, and the IP and transport checksums are recomputed.`
      : `Unusually, this packet's addresses do change here, because of ${who}. Private addresses aren't routable on the Internet, so many inside devices share one public address, told apart by port number. The source address and port are rewritten, and the IP and transport checksums are recomputed because both cover the addresses.`;
  }

  forwardNarrative(n: NetNode, route: Route, label?: MplsLayer): string {
    const t = route.tunnel;
    if (t?.kind === 'esp') return 'Site-to-site VPN. The entire original packet, including its private addresses, is encrypted and placed inside a new IP packet between the two gateways. Internet routers see only the gateways talking.';
    if (t?.kind === 'wg') return 'The reply goes back into the encrypted tunnel towards the client, addressed to wherever that client last connected from.';
    if (t?.kind === 'gtp') {
      return n.kind === 'gnb'
        ? 'The tower doesn\'t route on the phone\'s IP address. Every phone packet is carried through the carrier\'s network inside a tunnel to the packet gateway, so the phone keeps its IP even when it moves between towers.'
        : 'The packet gateway knows which tower currently serves this phone, and tunnels the packet there.';
    }
    if (n.mpls && (label || this.nextIsMpls(n, route))) return 'Inside this carrier\'s backbone, routers forward on a short label rather than searching the routing table for each packet. It also lets the carrier pick paths and run VPNs over a shared core.';
    switch (route.proto) {
      case 'BGP': return 'This route was learned with BGP, the protocol autonomous systems use to tell each other what they can reach. The packet crosses from one network operator to another here or further along the AS path. Only the Ethernet header and the TTL change: the IP addresses stay the same.';
      case 'OSPF': return 'This route was learned with OSPF, which routers within one operator use to map their network and calculate shortest paths.';
      default:
        return n.kind === 'firewall'
          ? 'A firewall is a router with rules. It reads IP addresses and ports to decide if the packet may pass. If it can, it forwards it exactly as a router would.'
          : 'A router works at the IP layer. It strips the incoming Ethernet header, looks up the destination IP, reduces the TTL and builds a brand-new Ethernet header for the next link. The IP addresses stay the same, and the MAC addresses change.';
    }
  }

  encapsulate(n: NetNode, t: Tunnel, inner: Stack, actions: Step['actions']): Stack | undefined {
    if (t.kind === 'esp') {
      const seq = this.counter(n, t.keyId);
      actions.push({ tag: 'lock', text: `Encrypted the whole IP packet with ChaCha20-Poly1305, using \`${this.net.keys.get(t.keyId)!.name}\`.` });
      actions.push({ tag: 'wrap', text: `Added an ESP header and a new IP header: \`${t.local}\` → \`${t.peer}\`.` });
      return [
        mk<Ipv4Layer>({ kind: 'ipv4', src: t.local, dst: t.peer, ttl: 64, id: this.net.randInt(1, 65535), dscp: 0 }),
        mk<EspLayer>({ kind: 'esp', spi: t.spi, seq, keyId: t.keyId }),
        ...inner,
      ];
    }
    if (t.kind === 'gtp') {
      const ip = ipOf(inner);
      const teid = n.kind === 'gnb' ? (n.teids!.get(ip.src) ?? 0) : t.teid;
      actions.push({ tag: 'wrap', text: `Wrapped in GTP-U (tunnel ID \`0x${teid.toString(16)}\`), UDP and a new IP header: \`${t.local}\` → \`${t.peer}\`. GTP-U itself doesn't encrypt.` });
      return [
        mk<Ipv4Layer>({ kind: 'ipv4', src: t.local, dst: t.peer, ttl: 64, id: this.net.randInt(1, 65535), dscp: 0 }),
        mk<UdpLayer>({ kind: 'udp', sport: 2152, dport: 2152 }),
        mk<GtpLayer>({ kind: 'gtp', teid }),
        ...inner,
      ];
    }
    const peer = n.vpnPool?.peers.find((p) => p.innerIp === ipOf(inner).dst);
    if (!peer) return undefined;
    const counter = this.counter(n, peer.keyId);
    const self = n.ifs.find((i) => i.role === 'outside')!;
    actions.push({ tag: 'lock', text: `Encrypted the whole IP packet with ChaCha20-Poly1305, using \`${this.net.keys.get(peer.keyId)!.name}\`.` });
    actions.push({ tag: 'wrap', text: `Added WireGuard, UDP and IP headers, addressed to where the client last connected from: \`${peer.endpointIp}:${peer.endpointPort}\`.` });
    return [
      mk<Ipv4Layer>({ kind: 'ipv4', src: self.ip, dst: peer.endpointIp, ttl: 64, id: this.net.randInt(1, 65535), dscp: 0 }),
      mk<UdpLayer>({ kind: 'udp', sport: 51820, dport: peer.endpointPort }),
      mk<WgLayer>({ kind: 'wg', receiver: peer.receiver, counter, keyId: peer.keyId }),
      ...inner,
    ];
  }

  /** Resolve the next hop, build the link-layer header and transmit. */
  sendOut(
    n: NetNode, inner: Stack, route: Route, arrived: Stack | undefined, actions: Step['actions'], tables: Table[],
    info: { kind: Step['kind']; osi: number; title: string; narrative: string },
    inIf?: L3If, originalInner?: Stack,
  ): void {
    const ipLayer = inner.find((l): l is Ipv4Layer => l.kind === 'ipv4')!;
    const dstIp = ipLayer.dst;

    // Phone-side radio: no ARP, no MAC addresses.
    if (route.proto === 'radio') {
      if (n.kind === 'gnb') {
        const r = n.radio!.get(dstIp)!;
        const sn = this.counter(n, r.keyId);
        const frame: Stack = [mk<NrLayer>({ kind: 'nr', rnti: r.rnti, sn, uplink: false, keyId: r.keyId }), ...inner];
        actions.push({ tag: 'lock', text: `Encrypted for the air with \`${this.net.keys.get(r.keyId)!.name}\` (AES-128-CTR).` });
        actions.push({ tag: 'wrap', text: `Added radio headers addressed to C-RNTI \`0x${r.rnti.toString(16)}\`.` });
        const s = this.step({ ...info, nodeId: n.id, actions, tables, before: arrived, after: frame });
        this.transmit(s, n, r.port, frame);
        return;
      }
      const pr = n.phoneRadio!;
      const sn = this.counter(n, pr.keyId);
      const frame: Stack = [mk<NrLayer>({ kind: 'nr', rnti: pr.rnti, sn, uplink: true, keyId: pr.keyId }), ...inner];
      actions.push({ tag: 'lock', text: `Encrypted for the air with \`${this.net.keys.get(pr.keyId)!.name}\` (AES-128-CTR).` });
      actions.push({ tag: 'wrap', text: 'Added 5G radio headers. There is no ARP and there are no MAC addresses on this link: the tower is the only other end.' });
      const s = this.step({ ...info, nodeId: n.id, actions, tables, before: arrived, after: frame });
      this.transmit(s, n, 0, frame);
      return;
    }

    const outIf = n.ifs.find((i) => i.name === route.ifName);
    if (!outIf) {
      actions.push({ tag: 'drop', text: `The route for \`${dstIp}\` doesn't lead out of any interface.` });
      const s = this.step({
        kind: 'drop', nodeId: n.id, osi: 3, title: `${n.name} can't forward this packet`,
        narrative: 'The matching route points at something that can carry no traffic here, such as a tunnel whose far end sits inside the tunnel itself.',
        actions, tables, before: arrived, after: inner,
      });
      this.finish({ status: 'dropped', nodeId: s.nodeId, headline: `${n.name} has no usable way to send this packet.` });
      return;
    }
    const nextHop = route.via ?? dstIp;

    // ARP for the next hop's MAC address, if we don't have it yet.
    let mac = n.arp.get(nextHop);
    if (!mac) {
      mac = this.arpResolve(n, outIf, nextHop);
      if (!mac) {
        actions.push({ tag: 'drop', text: `Nobody answered the ARP request for \`${nextHop}\`.` });
        const reply = inIf && originalInner ? this.icmpError(n, inIf, originalInner, 3, 1, 'Follow the ICMP "host unreachable" back') : undefined;
        const s = this.step({
          kind: 'drop', nodeId: n.id, osi: 3, title: `${nextHop} doesn't answer ARP`,
          narrative: 'The address is in a directly connected subnet, but no device there claims it, so no Ethernet frame can be addressed to it.',
          actions, tables, before: arrived, after: inner,
        });
        this.finish({ status: 'dropped', nodeId: s.nodeId, headline: `Nobody has the address ${nextHop}.`, reply });
        return;
      }
    }
    tables.push(arpTable(n, nextHop));

    const link = this.net.links.get(n.ports[outIf.port].linkId)!;
    if (link.medium === 'wifi') {
      const ap = this.node(otherEnd(link, n.id).node);
      const keyId = ap.wifiKeys!.get(outIf.mac)!;
      const pn = this.counter(n, keyId);
      const frame: Stack = [
        mk<WifiLayer>({ kind: 'wifi', toDS: true, addr1: ap.bssid!, addr2: outIf.mac, addr3: mac, seq: pn, pn, keyId }),
        mk<LlcLayer>({ kind: 'llc' }),
        ...inner,
      ];
      actions.push({ tag: 'lock', text: `Encrypted for the air with \`${this.net.keys.get(keyId)!.name}\` (AES-128-CCM).` });
      actions.push({ tag: 'wrap', text: `Built an 802.11 frame addressed to the AP, with final destination \`${mac}\`.` });
      const s = this.step({ ...info, nodeId: n.id, actions, tables, before: arrived, after: frame });
      this.transmit(s, n, outIf.port, frame);
      return;
    }

    const prevEth = arrived?.[0]?.kind === 'eth' ? arrived[0] : undefined;
    const eth: EthLayer = prevEth
      ? { ...prevEth, src: outIf.mac, dst: mac, vlan: outIf.vlan }
      : mk<EthLayer>({ kind: 'eth', src: outIf.mac, dst: mac, vlan: outIf.vlan });
    const frame: Stack = [eth, ...inner];
    actions.push({ tag: 'wrap', text: `New Ethernet header: from \`${outIf.mac}\` (\`${outIf.name}\`) to next hop \`${mac}\`${outIf.vlan !== undefined ? `, tagged VLAN ${outIf.vlan}` : ''}.` });
    const s = this.step({ ...info, nodeId: n.id, actions, tables, before: arrived, after: frame });
    this.transmit(s, n, outIf.port, frame);
  }

  arpResolve(n: NetNode, outIf: L3If, targetIp: string): string | undefined {
    const flood: string[] = [];
    type Hop = { node: NetNode; outPort: number; vlan: number };
    const visited = new Set<string>([n.id]);
    let found: { node: NetNode; ifc: L3If; path: Hop[]; links: string[] } | undefined;

    const walk = (cur: NetNode, outPort: number, vlan: number | undefined, path: Hop[], links: string[]): void => {
      const linkId = cur.ports[outPort].linkId;
      const link = this.net.links.get(linkId)!;
      flood.push(linkId);
      const far = otherEnd(link, cur.id);
      const peer = this.node(far.node);
      if (visited.has(peer.id)) return;
      visited.add(peer.id);
      const pathLinks = [...links, linkId];
      if (peer.kind === 'switch' || peer.kind === 'ap') {
        const inP = peer.ports[far.port];
        const v = peer.kind === 'ap' ? vlan : inP.mode === 'trunk' ? (vlan ?? 1) : (inP.vlan ?? 1);
        const key = `${peer.kind === 'ap' ? 1 : (v ?? 1)}|${outIf.mac}`;
        peer.macTable.set(key, far.port);
        peer.ports.forEach((p, i) => {
          if (i === far.port) return;
          if (peer.kind === 'switch' && !this.portCarries(p, v ?? 1)) return;
          walk(peer, i, v, [...path, { node: peer, outPort: i, vlan: peer.kind === 'ap' ? 1 : (v ?? 1) }], pathLinks);
        });
      } else {
        const ifc = peer.ifs.find((x) => x.port === far.port && x.ip === targetIp && (x.vlan === undefined || x.vlan === vlan));
        if (ifc) found = { node: peer, ifc, path, links: pathLinks };
      }
    };
    walk(n, outIf.port, outIf.vlan, [], []);

    const senderIp = outIf.ip;
    const reqFrame: Stack = [
      mk<EthLayer>({ kind: 'eth', src: outIf.mac, dst: BROADCAST_MAC, vlan: outIf.vlan }),
      mk<ArpLayer>({ kind: 'arp', op: 1, senderMac: outIf.mac, senderIp, targetMac: ZERO_MAC, targetIp }),
    ];
    this.step({
      kind: 'arp', nodeId: n.id, osi: 2.5, title: `${n.name} asks: who has ${targetIp}?`,
      narrative: `To send a frame to the next hop, ${n.name} needs its MAC address, and all it has is an IP. So it broadcasts an ARP request. Every device on this local network receives it, and every switch on the way learns where ${n.name} is. The packet itself waits.`,
      actions: [
        { tag: 'lookup', text: `\`${targetIp}\` isn't in the ARP cache.` },
        { tag: 'wrap', text: 'Broadcast to `ff:ff:ff:ff:ff:ff`, so it floods the whole VLAN.' },
      ],
      tables: [arpTable(n)], after: reqFrame, flashLinks: [...new Set(flood)],
    });

    if (!found) return undefined;
    const hit = found as { node: NetNode; ifc: L3If; path: Hop[]; links: string[] };
    hit.node.arp.set(senderIp, outIf.mac);
    n.arp.set(targetIp, hit.ifc.mac);
    for (const h of hit.path) h.node.macTable.set(`${h.vlan}|${hit.ifc.mac}`, h.outPort);
    const replyFrame: Stack = [
      mk<EthLayer>({ kind: 'eth', src: hit.ifc.mac, dst: outIf.mac, vlan: hit.ifc.vlan }),
      mk<ArpLayer>({ kind: 'arp', op: 2, senderMac: hit.ifc.mac, senderIp: targetIp, targetMac: outIf.mac, targetIp: senderIp }),
    ];
    this.step({
      kind: 'arp', nodeId: n.id, osi: 2.5, title: `${hit.node.name} answers: ${targetIp} is at ${hit.ifc.mac}`,
      narrative: `Only ${hit.node.name} owns that address, so only it replies, in a unicast frame straight back. Switches on the way now learn its location as well. The answer is cached, so the next packet skips all this.`,
      actions: [
        { tag: 'learn', text: `${n.name} caches \`${targetIp}\` = \`${hit.ifc.mac}\`.` },
        { tag: 'learn', text: `${hit.node.name} also caches \`${senderIp}\` = \`${outIf.mac}\`, since it will likely need it.` },
      ],
      tables: [arpTable(n, targetIp)], after: replyFrame, pulseLinks: hit.links,
    });
    return hit.ifc.mac;
  }

  // ---------- packets addressed to this device ----------

  local(n: NetNode, inIf: L3If | undefined, inner: Stack, arrived: Stack, actions: Step['actions'], tables: Table[]): void {
    const t = inner[1];
    const tn = inner[2];

    if (t.kind === 'esp') {
      const key = this.net.keys.get(t.keyId)!;
      actions.push({ tag: 'unlock', text: `Verified and decrypted the ESP packet with \`${key.name}\`.` });
      actions.push({ tag: 'unwrap', text: 'Removed the outer IP and ESP headers. The original packet, with its private addresses, appears intact.' });
      const decapped = inner.slice(2);
      this.step({
        kind: 'forward', nodeId: n.id, osi: 3, title: `${n.name} decrypts the IPsec tunnel`,
        narrative: 'This gateway is the far end of the tunnel. From here on, the inner packet travels in the clear across this trusted network, unless it has encryption of its own.',
        actions, tables, before: arrived, after: decapped,
      });
      this.process(n, inIf, decapped, decapped, []);
      return;
    }
    if (t.kind === 'udp' && tn?.kind === 'gtp') {
      actions.push({ tag: 'unwrap', text: `Removed the outer IP, UDP and GTP-U headers. Tunnel ID \`0x${tn.teid.toString(16)}\` identifies this phone's session.` });
      const decapped = inner.slice(3);
      this.step({
        kind: 'forward', nodeId: n.id, osi: 4, title: `${n.name} unwraps the GTP-U tunnel`,
        narrative: n.kind === 'upf'
          ? 'The packet has reached the edge of the carrier\'s network. This is the point where a phone\'s traffic meets the public Internet.'
          : 'The tunnel from the packet gateway ends at this tower. The phone\'s packet comes out unchanged.',
        actions, tables, before: arrived, after: decapped,
      });
      this.process(n, inIf, decapped, decapped, []);
      return;
    }
    if (t.kind === 'udp' && tn?.kind === 'wg') {
      const key = this.net.keys.get(tn.keyId)!;
      const decapped = inner.slice(3);
      if (n.vpnPool) {
        const inIp = ipOf(decapped).src;
        const peer = n.vpnPool.peers.find((p) => p.innerIp === inIp);
        if (peer) {
          peer.endpointIp = ipOf(inner).src;
          peer.endpointPort = t.sport;
        }
      }
      actions.push({ tag: 'unlock', text: `Verified and decrypted the tunnel with \`${key.name}\`.` });
      actions.push({ tag: 'unwrap', text: 'Removed the outer IP, UDP and WireGuard headers.' });
      this.step({
        kind: 'forward', nodeId: n.id, osi: 3, title: `${n.name} decrypts the WireGuard tunnel`,
        narrative: n.vpnPool
          ? 'The original packet emerges. On its way here, networks could see only that the sender was talking to a VPN server, not where the packet was really going. From this point, the VPN provider can see that instead.'
          : 'The tunnel ends at this device, and the inner packet comes out exactly as it was sealed at the other end.',
        actions, tables, before: arrived, after: decapped,
      });
      this.process(n, inIf, decapped, decapped, []);
      return;
    }

    this.deliver(n, inIf, inner, arrived, actions, tables);
  }

  deliver(n: NetNode, inIf: L3If | undefined, inner: Stack, arrived: Stack, actions: Step['actions'], tables: Table[]): void {
    const ip = ipOf(inner);
    const t = inner[1];

    // Replies and errors end here: the sender's own stack absorbs them.
    const flow = flowOf(inner);
    const isEchoReply = t.kind === 'icmp' && t.type === 0;
    const offers = (proto: string, port: number) => n.services.some((x) => x.proto === proto && x.port === port);

    if (isIcmpError(t)) {
      actions.push({ tag: 'ok', text: 'The quoted header tells the operating system which connection this error belongs to.' });
      const s = this.step({
        kind: 'deliver', nodeId: n.id, osi: 3, title: `${n.name} receives the ICMP error`,
        narrative: t.type === 11
          ? 'The sender now knows its packet died on the way and which router reported it. Programs like traceroute print that router\'s address as one line of their output.'
          : 'The sender now knows the destination can\'t be reached, and the application can fail straight away instead of waiting for a timeout.',
        actions, tables, before: arrived, after: inner,
      });
      this.finish({ status: 'delivered', nodeId: s.nodeId, headline: `The error reached ${n.name}.` });
      return;
    }

    // Unsolicited traffic at a router or NAT box.
    const isResponse = this.isReply;
    const accepted = isResponse || isEchoReply
      || (t.kind === 'icmp' && t.type === 8)
      || (t.kind === 'tcp' || t.kind === 'udp') && offers(flow.proto, flow.dport);

    if (!accepted) {
      const portTxt = `${flow.proto.toUpperCase()} port ${flow.dport}`;
      if (!ENDPOINT_KINDS.has(n.kind)) {
        actions.push({ tag: 'drop', text: `Nothing here listens on ${portTxt}, and no NAT entry claims it.` });
        const s = this.step({
          kind: 'drop', nodeId: n.id, osi: 4, title: `${n.name} discards the unsolicited packet`,
          narrative: 'This is why devices behind NAT can\'t simply be reached from the Internet: the NAT box has no idea which inside device this is for, since no inside device asked for it.',
          actions, tables, before: arrived, after: inner,
        });
        this.finish({ status: 'dropped', nodeId: s.nodeId, headline: `${n.name} has no mapping for ${portTxt}, so it dropped the packet.` });
        return;
      }
      actions.push({ tag: 'drop', text: `No program here is listening on ${portTxt}.` });
      const tcp = t.kind === 'tcp';
      const reply: ReplyPlan | undefined = tcp
        ? {
            label: 'Follow the TCP reset back', nodeId: n.id, kind: 'response',
            stack: [
              mk<Ipv4Layer>({ kind: 'ipv4', src: ip.dst, dst: ip.src, ttl: 64, id: this.net.randInt(1, 65535), dscp: 0 }),
              mk<TcpLayer>({ kind: 'tcp', sport: flow.dport, dport: flow.sport, seq: t.ack, ack: t.seq, flags: ['RST', 'ACK'], window: 0 }),
            ],
          }
        : this.icmpError(n, inIf, inner, 3, 3, 'Follow the ICMP "port unreachable" back');
      const s = this.step({
        kind: 'drop', nodeId: n.id, osi: 4, title: `${n.name} refuses: port ${flow.dport} is closed`,
        narrative: tcp
          ? 'The packet crossed the whole network and reached the right machine, but no program is listening on that port. The operating system answers with a TCP reset. This is what a "connection refused" error is.'
          : 'The packet crossed the whole network and reached the right machine, but no program is listening on that port. The operating system answers with an ICMP "port unreachable".',
        actions, tables, before: arrived, after: inner,
      });
      this.finish({ status: 'dropped', nodeId: s.nodeId, headline: `${n.name} has nothing listening on ${portTxt}.`, reply });
      return;
    }

    actions.push({ tag: 'ok', text: `The destination IP \`${ip.dst}\` is ours, so the packet is for this device.` });
    let cur: Stack = inner;
    this.step({
      kind: 'deliver', nodeId: n.id, osi: 3, title: `${n.name} accepts the packet`,
      narrative: 'The network\'s job is finished. Now the packet climbs this device\'s own network stack, with each layer removing its header.',
      actions, tables, before: arrived, after: cur,
    });

    if (t.kind === 'icmp') {
      const s = this.step({
        kind: 'deliver', nodeId: n.id, osi: 3, title: t.type === 8 ? `${n.name} answers the ping` : `${n.name} gets the ping reply`,
        narrative: t.type === 8
          ? 'The operating system itself handles ping. It copies the payload into an echo reply.'
          : 'The round trip is complete. Ping measures the time between request and reply.',
        actions: [{ tag: 'ok', text: `ICMP type ${t.type}, payload ${JSON.stringify(t.data)}.` }], tables: [], after: cur,
      });
      const reply: ReplyPlan | undefined = t.type === 8 ? {
        label: 'Follow the echo reply back', nodeId: n.id, kind: 'response',
        stack: [
          mk<Ipv4Layer>({ kind: 'ipv4', src: ip.dst, dst: ip.src, ttl: 64, id: this.net.randInt(1, 65535), dscp: 0 }),
          mk<IcmpLayer>({ kind: 'icmp', type: 0, code: 0, id: t.id, seq: t.seq, data: t.data }),
        ],
      } : undefined;
      this.finish({ status: 'delivered', nodeId: s.nodeId, headline: `${t.type === 8 ? 'Ping' : 'Ping reply'} delivered to ${n.name}.`, reply });
      return;
    }

    // Transport
    const after = inner.slice(2);
    if (!after.length) {
      const s = this.step({
        kind: 'deliver', nodeId: n.id, osi: 4, title: `${n.name} closes the connection`,
        narrative: 'A TCP reset has no data. The application is told "connection refused".',
        actions: [{ tag: 'ok', text: 'Transport flags: RST, ACK.' }], tables: [], before: cur, after: [t],
      });
      this.finish({ status: 'delivered', nodeId: s.nodeId, headline: `${n.name} received the reset.` });
      return;
    }
    this.step({
      kind: 'deliver', nodeId: n.id, osi: 4, title: `${LAYER_META[t.kind].name} hands data to port ${flow.dport}`,
      narrative: 'The destination port picks which program gets this data. The transport checksum is verified and the header removed.',
      actions: [{ tag: 'unwrap', text: `Removed the IP and ${LAYER_META[t.kind].name} headers and verified the checksum.` }],
      tables: [], before: cur, after,
    });
    cur = after;

    // Optional encryption layer
    const sec = cur[0];
    if (sec.kind === 'tls' || sec.kind === 'quic' || sec.kind === 'ssh') {
      const key = this.net.keys.get(sec.keyId)!;
      const plain = cur.slice(1);
      this.step({
        kind: 'deliver', nodeId: n.id, osi: 6, title: `${LAYER_META[sec.kind].name} decrypts the data`,
        narrative: `Here is the moment your data becomes readable again. Since the sender, this is the first device that holds the key. Every device in between carried ciphertext it couldn't read.`,
        actions: [
          { tag: 'unlock', text: `Verified the authentication tag and decrypted with \`${key.name}\` (ChaCha20-Poly1305).` },
        ],
        tables: [], before: cur, after: plain,
      });
      cur = plain;
    }

    const app = cur[0];
    const summary = app.kind === 'app' ? `Application received: ${JSON.stringify(app.text.split('\r\n').pop())}` : app.kind === 'dns' ? `Resolver read the question: ${app.qname}` : 'Application received the data.';
    const s = this.step({
      kind: 'deliver', nodeId: n.id, osi: 7, title: `The application on ${n.name} gets the data`,
      narrative: 'Delivered. Of all the headers added and rewritten along the way, only this data was what the sender actually wanted to communicate.',
      actions: [{ tag: 'ok', text: summary }], tables: [], after: cur,
    });

    const reply = isResponse ? undefined : this.buildResponse(n, inner);
    this.finish({ status: 'delivered', nodeId: s.nodeId, headline: `Delivered to ${n.name}.`, reply });
  }

  buildResponse(n: NetNode, inner: Stack): ReplyPlan | undefined {
    const ip = ipOf(inner);
    const t = inner[1];
    const newIp = mk<Ipv4Layer>({ kind: 'ipv4', src: ip.dst, dst: ip.src, ttl: 64, id: this.net.randInt(1, 65535), dscp: 0 });
    const rest = inner.slice(2);
    const innerMost = rest[rest.length - 1];
    const seal = (l: Layer): Layer => {
      if (l.kind === 'tls') return mk<TlsLayer>({ kind: 'tls', keyId: l.keyId, counter: this.counter(n, l.keyId) });
      if (l.kind === 'quic') return mk<QuicLayer>({ kind: 'quic', keyId: l.keyId, dcid: toHex(this.net.randBytes(8)), pn: this.counter(n, l.keyId) });
      if (l.kind === 'ssh') return mk<SshLayer>({ kind: 'ssh', keyId: l.keyId, counter: this.counter(n, l.keyId) });
      return l;
    };
    const size = encodeLen(innerMost);
    let body: Layer;
    if (innerMost.kind === 'dns') {
      const answer = this.net.dnsZone.get(innerMost.qname);
      body = mk<DnsLayer>({ kind: 'dns', id: innerMost.id, response: true, qname: innerMost.qname, answer, rcode: answer ? 0 : 3 });
    } else if (innerMost.kind === 'app') {
      const text = innerMost.proto === 'SSH channel data'
        ? `echo: ${lastLine(innerMost.text)}`
        : innerMost.proto === 'HTTP/3'
          ? `:status 200\ncontent-type: text/plain\n\nreceived ${size} bytes`
          : `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nreceived ${size} bytes`;
      body = mk<AppLayer>({ kind: 'app', proto: innerMost.proto, text });
    } else {
      return undefined;
    }
    const middle = rest.slice(0, -1).map(seal);
    let transport: Layer;
    if (t.kind === 'tcp') {
      transport = mk<TcpLayer>({ kind: 'tcp', sport: t.dport, dport: t.sport, seq: t.ack, ack: (t.seq + size) >>> 0, flags: ['PSH', 'ACK'], window: 64240 });
    } else if (t.kind === 'udp') {
      transport = mk<UdpLayer>({ kind: 'udp', sport: t.dport, dport: t.sport });
    } else {
      return undefined;
    }
    return { label: 'Follow the response back', nodeId: n.id, kind: 'response', stack: [newIp, transport, ...middle, body] };
  }
}

const encodeLen = (l: Layer): number => (l.kind === 'app' ? new TextEncoder().encode(l.text).length : 40);
const lastLine = (t: string) => t.split('\n').pop() ?? t;

// ---------- originating a packet ----------

const httpRequest = (host: string, msg: string): string =>
  `POST /notes HTTP/1.1\r\nHost: ${host}\r\nContent-Type: text/plain\r\nContent-Length: ${new TextEncoder().encode(msg).length}\r\n\r\n${msg}`;
const h3Request = (host: string, msg: string): string =>
  `:method POST\n:authority ${host}\n:path /notes\n\n${msg}`;

function sessionKey(net: Network, prefix: string, name: string, cipher: 'chacha20-poly1305', holders: string[]): string {
  const id = `${prefix}:${holders.join(':')}`;
  if (!net.keys.has(id)) net.keys.set(id, { id, name, cipher, bytes: net.randBytes(32), holders });
  return id;
}

function targetHost(dst: NetNode): string {
  return dst.domain ?? dst.ifs.find((i) => i.role === 'outside')?.ip ?? dst.ifs[0]?.ip ?? '';
}

export function destinationIp(dst: NetNode): string {
  if (dst.lb) return dst.lb.vip;
  return dst.ifs.find((i) => i.role === 'outside')?.ip ?? dst.ifs[0]?.ip ?? '';
}

export function simulateSend(net: Network, req: SendRequest, firstIndex = 0): Trace {
  const sim = new Sim(net, 0, firstIndex, false);
  const src = net.nodes.get(req.srcId)!;
  const dst = net.nodes.get(req.dstId)!;
  const proto = PROTOCOLS.find((p) => p.id === req.proto)!;
  const host = targetHost(dst);
  const holders = dst.lb ? [src.id, ...dst.lb.backends.map((b) => b.id)] : [src.id, dst.id];

  // Source IP depends on whether a VPN is in use.
  const vpnNode = req.viaVpn ? [...net.nodes.values()].find((n) => n.kind === 'vpn' && n.id !== src.id && n.id !== dst.id) : undefined;
  let srcIp = src.ifs[0].ip;
  if (vpnNode) {
    const keyId = sessionKey(net, 'wg', 'WireGuard session key', 'chacha20-poly1305', [src.id, vpnNode.id]);
    const pool = vpnNode.vpnPool!;
    let peer = pool.peers.find((p) => p.keyId === keyId);
    if (!peer) {
      peer = { innerIp: `10.8.0.${pool.next++}`, endpointIp: '', endpointPort: 0, keyId, receiver: net.randInt(1, 0xfffffff) };
      pool.peers.push(peer);
    }
    src.wgClient = {
      innerIp: peer.innerIp, serverId: vpnNode.id, serverIp: destinationIp(vpnNode), sport: net.randInt(49152, 65535), keyId, receiver: net.randInt(1, 0xfffffff),
    };
    srcIp = peer.innerIp;
  } else {
    src.wgClient = undefined;
  }
  const dstIp = destinationIp(dst);
  const sport = net.randInt(49152, 65535);

  // --- application data ---
  let payload: Stack;
  let appTitle: string;
  let appText: string;
  switch (req.proto) {
    case 'http': case 'https': {
      payload = [mk<AppLayer>({ kind: 'app', proto: 'HTTP/1.1', text: httpRequest(host, req.message) })];
      appTitle = 'The browser writes an HTTP request';
      appText = 'It all starts as plain text in an application. Your message goes into the body of an HTTP POST. No addresses exist yet, beyond the name of the website.';
      break;
    }
    case 'http3':
      payload = [mk<AppLayer>({ kind: 'app', proto: 'HTTP/3', text: h3Request(host, req.message) })];
      appTitle = 'The browser writes an HTTP/3 request';
      appText = 'HTTP/3 uses the same request semantics as earlier versions, but it is carried by QUIC. (Shown as readable text here. Real HTTP/3 compresses headers with QPACK.)';
      break;
    case 'dns': case 'dot':
      payload = [mk<DnsLayer>({ kind: 'dns', id: net.randInt(1, 65535), response: false, qname: req.message.trim().replace(/[^\w.-]/g, '') || 'example.example', rcode: 0 })];
      appTitle = 'The resolver writes a DNS query';
      appText = 'A program needs an IP address for a name, so the operating system\'s resolver writes a question in the DNS wire format.';
      break;
    case 'ssh':
      payload = [mk<AppLayer>({ kind: 'app', proto: 'SSH channel data', text: req.message })];
      appTitle = 'You type into an SSH session';
      appText = 'Your keystrokes become channel data on a shell session that is already authenticated.';
      break;
    case 'ping':
      payload = [];
      appTitle = '';
      appText = '';
      break;
  }
  if (req.proto !== 'ping') {
    sim.step({ kind: 'build', nodeId: src.id, osi: 7, title: appTitle!, narrative: appText!, actions: [{ tag: 'ok', text: `Application data created: ${proto.name}.` }], tables: [], after: payload! });
  }

  // --- encryption ---
  let stack: Stack = payload!;
  const sealStep = (title: string, narrative: string, next: Stack, keyName: string, holdersText: string) => {
    sim.step({
      kind: 'build', nodeId: src.id, osi: 6, title, narrative,
      actions: [
        { tag: 'lock', text: `Encrypted with \`${keyName}\` using ChaCha20-Poly1305, and added a 16-byte authentication tag.` },
        { tag: 'ok', text: `Key holders: ${holdersText}. No other device on the path has it.` },
      ], tables: [], before: stack, after: next,
    });
    stack = next;
  };
  const holdersText = `${src.name} and ${dst.lb ? 'the backends of ' + dst.name : dst.name}`;
  if (req.proto === 'https' || req.proto === 'dot') {
    const keyId = sessionKey(net, 'tls', 'TLS session key', 'chacha20-poly1305', holders);
    sealStep('TLS encrypts the data', 'This is end-to-end encryption. The key was agreed in a handshake before this packet (not shown). From here on, only the two endpoints can read the data, whichever networks carry it.',
      [mk<TlsLayer>({ kind: 'tls', counter: sim.counter(src, keyId), keyId }), ...stack], 'TLS session key', holdersText);
  } else if (req.proto === 'http3') {
    const keyId = sessionKey(net, 'quic', 'QUIC session key', 'chacha20-poly1305', holders);
    sealStep('QUIC encrypts the data', 'QUIC has TLS 1.3 built in, so the transport details are encrypted too, not just the application data. The key was agreed in a handshake before this packet (not shown).',
      [mk<QuicLayer>({ kind: 'quic', dcid: toHex(net.randBytes(8)), pn: sim.counter(src, keyId), keyId }), ...stack], 'QUIC session key', holdersText);
  } else if (req.proto === 'ssh') {
    const keyId = sessionKey(net, 'ssh', 'SSH session key', 'chacha20-poly1305', holders);
    sealStep('SSH encrypts the data', 'The session key came from a key exchange when the connection opened (not shown). Every keystroke is encrypted, and padded so its length tells an observer little.',
      [mk<SshLayer>({ kind: 'ssh', counter: sim.counter(src, keyId), keyId }), ...stack], 'SSH session key', holdersText);
  }

  // --- transport ---
  if (proto.transport === 'tcp') {
    const next: Stack = [mk<TcpLayer>({ kind: 'tcp', sport, dport: proto.port, seq: net.randInt(1, 2 ** 31), ack: net.randInt(1, 2 ** 31), flags: ['PSH', 'ACK'], window: 64240 }), ...stack];
    sim.step({
      kind: 'build', nodeId: src.id, osi: 4, title: 'TCP adds ports and sequence numbers',
      narrative: `The destination port ${proto.port} says which service should get this. The source port ${sport} is picked at random, so the reply finds its way back to this exact connection. This is a data segment on a connection that is already open: the three-way handshake happened earlier.`,
      actions: [{ tag: 'wrap', text: `Added a 20-byte TCP header: \`${sport}\` → \`${proto.port}\`, flags PSH+ACK.` }], tables: [], before: stack, after: next,
    });
    stack = next;
  } else if (proto.transport === 'udp') {
    const next: Stack = [mk<UdpLayer>({ kind: 'udp', sport, dport: proto.port }), ...stack];
    sim.step({
      kind: 'build', nodeId: src.id, osi: 4, title: 'UDP adds ports',
      narrative: `UDP adds just ports, a length and a checksum. There is no connection and no guarantee of delivery. The destination port ${proto.port} says which service should get this.`,
      actions: [{ tag: 'wrap', text: `Added an 8-byte UDP header: \`${sport}\` → \`${proto.port}\`.` }], tables: [], before: stack, after: next,
    });
    stack = next;
  } else {
    stack = [mk<IcmpLayer>({ kind: 'icmp', type: 8, code: 0, id: sport & 0xffff, seq: 1, data: req.message || 'ping' })];
    sim.step({
      kind: 'build', nodeId: src.id, osi: 3, title: 'The ping tool builds an ICMP echo request',
      narrative: 'Ping is about the simplest packet there is: "please send this back". ICMP sits directly on IP and has no ports. An identifier lets the reply find the right ping program.',
      actions: [{ tag: 'wrap', text: `ICMP echo request, id ${sport & 0xffff}, seq 1, with your message as the payload.` }], tables: [], after: stack,
    });
  }

  // --- network layer ---
  const ipLayer = mk<Ipv4Layer>({ kind: 'ipv4', src: srcIp, dst: dstIp, ttl: req.ttl, id: net.randInt(1, 65535), dscp: 0 });
  let packet: Stack = [ipLayer, ...stack];
  sim.step({
    kind: 'build', nodeId: src.id, osi: 3, title: 'IP adds the addresses',
    narrative: `The packet now says who it's from and where it's going. ${isPrivateIp(srcIp) ? `\`${srcIp}\` is a private address, which is only valid on this local network.` : `\`${srcIp}\` is a public address.`} TTL starts at ${req.ttl}, and every router will subtract 1.`,
    actions: [{ tag: 'wrap', text: `Added a 20-byte IPv4 header: \`${srcIp}\` → \`${dstIp}\`.` }], tables: [], before: stack, after: packet,
  });

  if (src.wgClient) {
    const wg = src.wgClient;
    const counter = sim.counter(src, wg.keyId);
    const peer = net.nodes.get(wg.serverId)!.vpnPool!.peers.find((p) => p.keyId === wg.keyId)!;
    const outer: Stack = [
      mk<Ipv4Layer>({ kind: 'ipv4', src: src.ifs[0].ip, dst: wg.serverIp, ttl: 64, id: net.randInt(1, 65535), dscp: 0 }),
      mk<UdpLayer>({ kind: 'udp', sport: wg.sport, dport: 51820 }),
      mk<WgLayer>({ kind: 'wg', receiver: peer.receiver, counter, keyId: wg.keyId }),
      ...packet,
    ];
    sim.step({
      kind: 'build', nodeId: src.id, osi: 3, title: 'WireGuard encrypts the entire packet',
      narrative: `The VPN treats the whole IP packet as data, destination address included. Everyone between here and \`${wg.serverIp}\` sees only an encrypted UDP stream to the VPN server.`,
      actions: [
        { tag: 'lock', text: `Encrypted the inner IP packet with \`WireGuard session key\` (ChaCha20-Poly1305).` },
        { tag: 'wrap', text: `Added WireGuard, UDP and a new IP header: \`${src.ifs[0].ip}\` → \`${wg.serverIp}\`.` },
      ], tables: [], before: packet, after: outer,
    });
    packet = outer;
  }

  // --- out of the machine ---
  originate(sim, src, packet);
  return sim.run();
}

function originate(sim: Sim, n: NetNode, packet: Stack): void {
  const ip = ipOf(packet);
  const actions: Action[] = [];
  const isLocalIp = sim.isLocal(n, ip.dst);
  if (isLocalIp) {
    const s = sim.step({
      kind: 'deliver', nodeId: n.id, osi: 3, title: `${n.name} is sending to itself`,
      narrative: 'The destination is this same device, so the packet loops back inside the operating system and never reaches the network.',
      actions: [], tables: [], after: packet,
    });
    sim.finish({ status: 'delivered', nodeId: s.nodeId, headline: 'Delivered locally, without touching the network.' });
    return;
  }
  const found = lookupRoute(n, ip.dst);
  if (!found) {
    const s = sim.step({
      kind: 'drop', nodeId: n.id, osi: 3, title: `${n.name} has no route`,
      narrative: `This device has no default gateway and \`${ip.dst}\` isn't on its local network, so the packet can't even leave.`,
      actions: [{ tag: 'drop', text: `No route matches \`${ip.dst}\`.` }], tables: [routeTable(n)], after: packet,
    });
    sim.finish({ status: 'dropped', nodeId: s.nodeId, headline: `${n.name} has no route to ${ip.dst}.` });
    return;
  }
  const route = found.route;
  const tables: Table[] = [routeTable(n, found.index)];
  const localSubnet = route.proto === 'connected';
  actions.push({ tag: 'lookup', text: localSubnet
    ? `\`${ip.dst}\` is on this device's own subnet (\`${route.prefix}/${route.len}\`), so it can be reached directly.`
    : route.proto === 'radio'
      ? 'Every destination goes out over the cellular radio.'
      : `\`${ip.dst}\` is outside the local subnet, so it goes to the default gateway \`${route.via}\`.` });

  // Hosts with their own tunnel route etc. share sendOut for link-layer work.
  const medium = sim.net.links.get(n.ports[n.ifs[0].port]?.linkId)?.medium;
  sim.sendOut(n, packet, route, packet, actions, tables, {
    kind: 'build', osi: 2,
    title: medium === 'wifi' ? 'Wi-Fi wraps and encrypts the frame' : medium === 'nr' ? 'The 5G modem wraps and encrypts the data' : 'Ethernet wraps the packet in a frame',
    narrative: localSubnet
      ? 'The destination is on the same network, so the frame can be addressed to it directly.'
      : 'The destination IP is far away, but a frame can only reach the next device on this link. So the frame is addressed to the gateway\'s MAC, while the IP packet inside stays addressed to the final destination.',
  });
}

export function simulateReply(net: Network, plan: ReplyPlan, leg: number, firstIndex: number): Trace {
  const sim = new Sim(net, leg, firstIndex, true);
  const n = net.nodes.get(plan.nodeId)!;
  const app = plan.stack[plan.stack.length - 1];
  const isErr = plan.kind === 'error';
  const sealing = plan.stack.find(isSealing);
  sim.step({
    kind: 'build', nodeId: n.id, osi: isErr ? 3 : app.kind === 'tcp' ? 4 : 7,
    title: isErr ? `${n.name} composes an ICMP error` : `${n.name} writes the response`,
    narrative: isErr
      ? `The device reports the problem to the original sender, quoting the start of the failed packet. It has its own source address, \`${ipOf(plan.stack).src}\`, which is how traceroute learns the identity of each router.`
      : `The response is a new packet going the other way, with source and destination swapped. ${sealing ? 'It is encrypted under the same session key as the request.' : 'Nothing protects its content, so anyone on the path can read it.'}`,
    actions: sealing ? [{ tag: 'lock', text: `Encrypted with \`${net.keys.get((sealing as { keyId: string }).keyId)!.name}\`.` }] : [{ tag: 'wrap', text: `Built an IP packet: \`${ipOf(plan.stack).src}\` → \`${ipOf(plan.stack).dst}\`.` }],
    tables: [], after: plan.stack,
  });
  originate(sim, n, plan.stack);
  return sim.run();
}

