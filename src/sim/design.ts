// The editable description of a custom network: what the user draws in the tools panel.
// This file holds the model and its editing rules. compile.ts turns it into a runnable Network.

import { ENDPOINT_KINDS, KIND_LABEL, type FwRule, type Medium, type NodeKind } from './network';

export type ServiceName = 'web' | 'ssh' | 'dns';

interface DesignVlan {
  id: number;
  name: string;
  /** CIDR, or empty to auto-assign. */
  subnet: string;
}

export interface DesignGroup {
  id: string;
  name: string;
  /** Private groups sit behind NAT. Public groups are reachable from the Internet. */
  type: 'private' | 'public';
  /** CIDR that this group's addresses come from, or empty to auto-assign. */
  subnet: string;
  vlans: DesignVlan[];
  mpls?: boolean;
}

export interface DesignDevice {
  id: string;
  kind: NodeKind;
  name: string;
  groupId: string;
  /** VLAN of an end device or access point. */
  vlan?: number;
  services?: ServiceName[];
  domain?: string;
  /** Manual addresses ("ip" or "ip/len") by interface key. Anything absent is auto-assigned. */
  addr: Record<string, string>;
  /** Manual default gateway for an end device. */
  gateway?: string;
  /** NAT on this device. Undefined means automatic: on at the edge of a private group. */
  nat?: boolean;
  rules?: FwRule[];
  /** Devices this one has a site-to-site IPsec tunnel with. */
  ipsec?: string[];
}

export interface DesignLink {
  id: string;
  a: string;
  b: string;
}

export interface Design {
  version: 1;
  nextId: number;
  groups: DesignGroup[];
  devices: DesignDevice[];
  links: DesignLink[];
}

export const emptyDesign = (): Design => ({ version: 1, nextId: 1, groups: [], devices: [], links: [] });

const freshId = (d: Design, prefix: string): string => `${prefix}${d.nextId++}`;

const SHORT_NAME: Partial<Record<NodeKind, string>> = {
  switch: 'sw', ap: 'ap', router: 'rtr', firewall: 'fw', isp: 'isp', gnb: 'gnb', upf: 'upf',
};

export function addGroup(d: Design, name: string, type: DesignGroup['type'], subnet = ''): DesignGroup {
  const g: DesignGroup = { id: freshId(d, 'g'), name, type, subnet, vlans: [] };
  d.groups.push(g);
  return g;
}

export function removeGroup(d: Design, id: string): void {
  for (const dev of d.devices.filter((x) => x.groupId === id)) removeDevice(d, dev.id);
  d.groups = d.groups.filter((g) => g.id !== id);
}

export function addDevice(d: Design, kind: NodeKind, groupId: string, opts: Partial<DesignDevice> = {}): DesignDevice {
  let name = opts.name;
  if (!name) {
    const stem = SHORT_NAME[kind] ?? kind;
    let n = 1;
    while (d.devices.some((x) => x.name === `${stem}-${n}`)) n++;
    name = `${stem}-${n}`;
  }
  const dev: DesignDevice = { addr: {}, ...opts, id: freshId(d, 'd'), kind, name, groupId };
  if (kind === 'server' && !dev.services) dev.services = ['web', 'ssh'];
  if (kind === 'firewall' && !dev.rules) dev.rules = defaultFirewallRules();
  d.devices.push(dev);
  return dev;
}

/** A new firewall lets inside devices out, so the first packet through it isn't a surprise. */
const defaultFirewallRules = (): FwRule[] => [
  { action: 'allow', src: '10.0.0.0/8', note: 'Private 10.x devices may go out' },
  { action: 'allow', src: '192.168.0.0/16', note: 'Private 192.168.x devices may go out' },
];

export function removeDevice(d: Design, id: string): void {
  d.links = d.links.filter((l) => l.a !== id && l.b !== id);
  d.devices = d.devices.filter((x) => x.id !== id);
  for (const x of d.devices) if (x.ipsec) x.ipsec = x.ipsec.filter((p) => p !== id);
}

export const isEndpointKind = (k: NodeKind): boolean => ENDPOINT_KINDS.has(k);

const linksOf = (d: Design, id: string): DesignLink[] => d.links.filter((l) => l.a === id || l.b === id);
const peerOf = (d: Design, l: DesignLink, id: string): DesignDevice | undefined =>
  d.devices.find((x) => x.id === (l.a === id ? l.b : l.a));

/** Which physical medium joins two device kinds. */
export function mediumFor(a: NodeKind, b: NodeKind, sameGroup: boolean): Medium {
  const has = (k: NodeKind) => a === k || b === k;
  if (has('ap') && (isEndpointKind(a) || isEndpointKind(b))) return 'wifi';
  if (has('gnb') && (isEndpointKind(a) || isEndpointKind(b))) return 'nr';
  if (has('isp') || has('gnb') || !sameGroup) return 'fiber';
  return 'ethernet';
}

/** Why two devices can't be connected, or undefined if they can. */
export function connectProblem(d: Design, aId: string, bId: string): string | undefined {
  const a = d.devices.find((x) => x.id === aId);
  const b = d.devices.find((x) => x.id === bId);
  if (!a || !b) return 'That device no longer exists.';
  if (a === b) return "A device can't connect to itself.";
  if (d.links.some((l) => (l.a === aId && l.b === bId) || (l.a === bId && l.b === aId))) return 'They are already connected.';
  return oneSided(d, a, b) ?? oneSided(d, b, a);
}

function oneSided(d: Design, x: DesignDevice, y: DesignDevice): string | undefined {
  const count = linksOf(d, x.id).length;
  const label = `${x.name}`;
  if (isEndpointKind(x.kind) && count >= 1) return `${label} has one network connection, and it's in use.`;
  if ((x.kind === 'phone' || x.kind === 'tablet') && y.kind !== 'ap' && y.kind !== 'gnb') {
    return `${label} is wireless only, so it needs an access point or a cell tower.`;
  }
  if (x.kind === 'vpn' && count >= 1) return `${label} uses a single connection.`;
  if (x.kind === 'ap' && !isEndpointKind(y.kind)) {
    if (y.kind === 'gnb') return 'Access points and cell towers are separate networks.';
    const wired = linksOf(d, x.id).filter((l) => !isEndpointKind(peerOf(d, l, x.id)?.kind ?? 'pc')).length;
    if (wired >= 1) return `${label} already has its wired uplink.`;
  }
  if (x.kind === 'gnb') {
    if (isEndpointKind(y.kind)) {
      if (y.kind === 'server' || y.kind === 'printer' || y.kind === 'camera' || y.kind === 'pc') return `${KIND_LABEL[y.kind]}s don't have a 5G modem here.`;
      return undefined;
    }
    if (y.kind !== 'upf') return 'A cell tower connects to phones, and to one 5G packet gateway.';
    const hasBackhaul = linksOf(d, x.id).some((l) => peerOf(d, l, x.id)?.kind === 'upf');
    if (hasBackhaul) return `${label} already has a packet gateway.`;
  }
  return undefined;
}

export function connect(d: Design, aId: string, bId: string): boolean {
  if (connectProblem(d, aId, bId)) return false;
  d.links.push({ id: freshId(d, 'l'), a: aId, b: bId });
  return true;
}

/** Devices with a single network port. Connecting one elsewhere moves its cable. */
const isSinglePort = (k: NodeKind): boolean => isEndpointKind(k) || k === 'vpn';

/** The existing links that connecting a and b would have to unplug. */
export function linksToMove(d: Design, aId: string, bId: string): DesignLink[] {
  return d.links.filter((l) => {
    if ((l.a === aId && l.b === bId) || (l.a === bId && l.b === aId)) return false;
    return [aId, bId].some((id) => (l.a === id || l.b === id) && isSinglePort(d.devices.find((x) => x.id === id)?.kind ?? 'switch'));
  });
}

/** Why two devices can't be connected, even after moving a single-port device's existing cable. */
export function plugInProblem(d: Design, aId: string, bId: string): string | undefined {
  const moved = new Set(linksToMove(d, aId, bId));
  return connectProblem({ ...d, links: d.links.filter((l) => !moved.has(l)) }, aId, bId);
}

/** Connect two devices, moving a cable if needed. Returns what was unplugged, or null if it's impossible. */
export function plugIn(d: Design, aId: string, bId: string): { device: string; from: string }[] | null {
  if (plugInProblem(d, aId, bId)) return null;
  const moved = linksToMove(d, aId, bId);
  const name = (id: string) => d.devices.find((x) => x.id === id)?.name ?? id;
  const report = moved.map((l) => {
    const device = l.a === aId || l.a === bId ? l.a : l.b;
    return { device: name(device), from: name(l.a === device ? l.b : l.a) };
  });
  d.links = d.links.filter((l) => !moved.includes(l));
  connect(d, aId, bId);
  return report;
}

// ---------- loading untrusted designs ----------

const ID = /^[A-Za-z0-9_-]{1,40}$/;
const KINDS = Object.keys(KIND_LABEL) as NodeKind[];
const text = (v: unknown, max = 120): string => (typeof v === 'string' ? v.slice(0, max) : '');

/** Accept a design from storage or a shared link, keeping only well-formed parts. */
export function sanitizeDesign(raw: unknown): Design | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (!Array.isArray(r.groups) || !Array.isArray(r.devices) || !Array.isArray(r.links)) return null;
  const groups: DesignGroup[] = (r.groups as Record<string, unknown>[]).filter((g) => ID.test(String(g?.id))).map((g) => ({
    id: String(g.id),
    name: text(g.name) || 'Group',
    type: g.type === 'public' ? 'public' : 'private',
    subnet: text(g.subnet, 20),
    mpls: !!g.mpls,
    vlans: (Array.isArray(g.vlans) ? (g.vlans as Record<string, unknown>[]) : [])
      .filter((v) => Number.isInteger(v?.id) && (v.id as number) >= 2 && (v.id as number) <= 4094)
      .map((v) => ({ id: v.id as number, name: text(v.name) || `vlan-${v.id}`, subnet: text(v.subnet, 20) })),
  }));
  const groupIds = new Set(groups.map((g) => g.id));
  const devices: DesignDevice[] = (r.devices as Record<string, unknown>[])
    .filter((x) => ID.test(String(x?.id)) && KINDS.includes(x.kind as NodeKind) && groupIds.has(String(x.groupId)))
    .map((x) => ({
      id: String(x.id), kind: x.kind as NodeKind, name: text(x.name, 40) || String(x.id), groupId: String(x.groupId),
      vlan: Number.isInteger(x.vlan) ? (x.vlan as number) : undefined,
      services: Array.isArray(x.services) ? (x.services as ServiceName[]).filter((s) => ['web', 'ssh', 'dns'].includes(s)) : undefined,
      domain: text(x.domain, 80).replace(/[^\w.-]/g, '') || undefined,
      addr: Object.fromEntries(Object.entries((x.addr as Record<string, unknown>) ?? {}).filter(([k]) => /^[\w.-]{1,50}$/.test(k)).map(([k, v]) => [k, text(v, 20)])),
      gateway: text(x.gateway, 20) || undefined,
      nat: typeof x.nat === 'boolean' ? x.nat : undefined,
      rules: Array.isArray(x.rules) ? (x.rules as Record<string, unknown>[]).map((q) => ({
        action: q.action === 'deny' ? 'deny' as const : 'allow' as const,
        src: text(q.src, 20) || undefined,
        dst: text(q.dst, 20) || undefined,
        proto: (['tcp', 'udp', 'icmp'] as const).find((p) => p === q.proto),
        dports: Array.isArray(q.dports) ? (q.dports as unknown[]).filter((p): p is number => Number.isInteger(p)) : undefined,
        note: text(q.note) || 'Custom rule',
      })) : undefined,
      ipsec: Array.isArray(x.ipsec) ? (x.ipsec as unknown[]).filter((p): p is string => typeof p === 'string' && ID.test(p)) : undefined,
    }));
  const out: Design = { version: 1, nextId: Math.max(Number(r.nextId) || 1, 1), groups, devices: [], links: [] };
  // Re-apply the connection rules, so a hand-edited design can't produce an impossible network.
  out.devices = devices;
  out.nextId = Math.max(out.nextId, 1 + Math.max(0, ...[...groups, ...devices].map((x) => Number(x.id.replace(/\D/g, '')) || 0)));
  for (const l of r.links as Record<string, unknown>[]) {
    const id = String(l?.id);
    if (ID.test(id) && !connectProblem(out, String(l.a), String(l.b))) {
      out.links.push({ id, a: String(l.a), b: String(l.b) });
      out.nextId = Math.max(out.nextId, 1 + (Number(id.replace(/\D/g, '')) || 0));
    }
  }
  return out;
}

export const parseCidr = (s: string): { ip: string; len: number } | null => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(s.trim());
  if (!m) return null;
  if (m.slice(1, 5).some((o) => Number(o) > 255)) return null;
  const len = m[5] === undefined ? -1 : Number(m[5]);
  if (len > 32) return null;
  return { ip: m.slice(1, 5).map(Number).join('.'), len };
};
