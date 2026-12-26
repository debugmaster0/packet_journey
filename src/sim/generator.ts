// Builds a random but fully working network for a complexity level and a seed.
// The same (level, seed) pair always gives the same network.

import { Rng, intToIp, ipToInt, networkOf } from './bytes';
import type { Cipher, KeyRing } from './packet';
import type { FwRule, L3If, Link, Medium, NetNode, Network, NodeKind, Port, Service, Site } from './network';

export interface LevelInfo {
  level: number;
  name: string;
  blurb: string;
  teaches: string;
}

export const LEVELS: LevelInfo[] = [
  { level: 1, name: 'Single LAN', blurb: 'One switch, one Wi-Fi access point, a few devices.', teaches: 'MAC addresses, ARP, switching, Wi-Fi encryption' },
  { level: 2, name: 'Home', blurb: 'A home network connected through an ISP to public servers.', teaches: 'Routing, TTL, NAT, DNS, HTTP vs HTTPS' },
  { level: 3, name: 'Office', blurb: 'VLANs, a firewall and a DMZ, plus a mobile carrier and a VPN provider.', teaches: 'VLAN tags, firewall rules, 5G tunnels, WireGuard' },
  { level: 4, name: 'Enterprise', blurb: 'HQ and a branch joined by IPsec, a load-balanced data center, several ISPs.', teaches: 'IPsec tunnels, load balancing, BGP between ISPs' },
  { level: 5, name: 'Global', blurb: 'Many autonomous systems with an MPLS backbone and sites everywhere.', teaches: 'MPLS label switching, longer paths, route choice' },
];

const WEB_SERVICES: Service[] = [
  { proto: 'tcp', port: 80, name: 'HTTP' },
  { proto: 'tcp', port: 443, name: 'HTTPS' },
  { proto: 'udp', port: 443, name: 'HTTP/3' },
  { proto: 'tcp', port: 22, name: 'SSH' },
];
const DNS_SERVICES: Service[] = [
  { proto: 'udp', port: 53, name: 'DNS' },
  { proto: 'tcp', port: 853, name: 'DNS over TLS' },
];

const STREETS = ['Maple Street', 'Cedar Lane', 'Harbor Road', 'Willow Court', 'Orchard Way', 'Birch Hill'];
const COMPANIES = ['Brightwell', 'Tallgrass', 'Kestrel', 'Lumen Row', 'Copperfield', 'Northgate'];
const CITIES = ['Lisbon', 'Osaka', 'Denver', 'Nairobi', 'Tromsø', 'Quito'];
const ISP_NAMES = ['Tidewater Net', 'Meridian Transit', 'Ridgeline Fiber', 'Polar Exchange', 'Sunbelt IX', 'Cobalt Backbone'];
const CARRIERS = ['Vireo Mobile', 'Altura 5G', 'Swift Cellular'];
const WEB_NAMES = ['news', 'photos', 'weather', 'forum', 'maps', 'library'];
const SHOP_NAMES = ['shop', 'video', 'tickets', 'market'];
const PUBLIC_FIRST_OCTETS = [23, 37, 45, 62, 81, 93, 104, 151, 185, 198];

const SPEED: Record<Medium, string> = { ethernet: '1 Gb/s', fiber: '10 Gb/s', wifi: 'Wi-Fi 6', nr: '5G NR' };

interface AsInfo {
  asn: number;
  name: string;
  base: string; // A.B
  siteId: string;
  routers: NetNode[];
  nextNet: number;
  nextP2p: number;
  /** Prefixes that belong to a router in this AS, and the next hop out of that router. */
  owned: { prefix: string; len: number; router: NetNode; via: string }[];
}

class Builder {
  rng: Rng;
  nodes = new Map<string, NetNode>();
  links = new Map<string, Link>();
  sites: Site[] = [];
  keys: KeyRing = new Map();
  dnsZone = new Map<string, string>();
  ases: AsInfo[] = [];
  defaults = { src: '', dst: '' };
  private attachments = new Map<string, { router: NetNode; as: AsInfo }>();
  private nextId = 1;
  private used = new Set<string>();
  private counts = new Map<string, number>();

  constructor(seed: string) {
    this.rng = new Rng(seed);
  }

  unique<T extends string>(list: readonly T[]): T {
    const free = list.filter((x) => !this.used.has(x));
    const pick = this.rng.pick(free.length ? free : list);
    this.used.add(pick);
    return pick;
  }

  site(name: string, kind: Site['kind'], subtitle: string): Site {
    const s: Site = { id: `site${this.sites.length + 1}`, name, kind, subtitle };
    this.sites.push(s);
    return s;
  }

  node(kind: NodeKind, site: Site, name?: string): NetNode {
    const id = `n${this.nextId++}`;
    let label = name;
    if (!label) {
      const short: Partial<Record<NodeKind, string>> = { switch: 'sw', ap: 'ap', router: 'rtr', firewall: 'fw', isp: 'rtr', gnb: 'gnb', upf: 'upf' };
      const stem = short[kind] ?? kind;
      const key = `${site.id}:${stem}`;
      const c = (this.counts.get(key) ?? 0) + 1;
      this.counts.set(key, c);
      label = `${stem}-${c}`;
    }
    const n: NetNode = {
      id, kind, name: label, siteId: site.id, ports: [], ifs: [], routes: [], arp: new Map(), macTable: new Map(),
      services: [], counters: {},
    };
    this.nodes.set(id, n);
    return n;
  }

  connect(a: NetNode, b: NetNode, medium: Medium, aPort: Partial<Port> = {}, bPort: Partial<Port> = {}): { a: number; b: number; link: Link } {
    const id = `l${this.links.size + 1}`;
    const portName = (n: NetNode): string => {
      const i = n.ports.length;
      if (medium === 'wifi') return n.kind === 'ap' ? `radio.${i}` : 'wlan0';
      if (medium === 'nr') return n.kind === 'gnb' ? `cell.${i}` : 'nr0';
      return n.kind === 'switch' || n.kind === 'router' || n.kind === 'firewall' || n.kind === 'isp' ? `ge-0/${i}` : `eth${i}`;
    };
    const pa: Port = { name: portName(a), linkId: id, mode: 'routed', ...aPort };
    const pb: Port = { name: portName(b), linkId: id, mode: 'routed', ...bPort };
    a.ports.push(pa);
    b.ports.push(pb);
    const link: Link = {
      id, medium, speed: SPEED[medium],
      a: { node: a.id, port: a.ports.length - 1 }, b: { node: b.id, port: b.ports.length - 1 },
      siteId: a.siteId === b.siteId ? a.siteId : undefined,
    };
    this.links.set(id, link);
    return { a: link.a.port, b: link.b.port, link };
  }

  /** Give a node an interface and its connected route. */
  iface(n: NetNode, port: number, ip: string, len: number, extra: Partial<L3If> = {}): L3If {
    const name = extra.name ?? (extra.vlan !== undefined ? `${n.ports[port].name}.${extra.vlan}` : n.ports[port].name);
    const i: L3If = { name, ip, len, mac: this.rng.mac(), port, ...extra };
    n.ifs.push(i);
    n.routes.push({ prefix: networkOf(ip, len), len, ifName: name, proto: 'connected' });
    return i;
  }

  key(id: string, name: string, cipher: Cipher, holders: string[]): string {
    this.keys.set(id, { id, name, cipher, holders, bytes: this.rng.bytes(32) });
    return id;
  }

  /** Attach a wired end host to a switch port. */
  wiredHost(kind: NodeKind, site: Site, sw: NetNode, ip: string, len: number, gw: string | undefined, vlan?: number, name?: string): NetNode {
    const h = this.node(kind, site, name);
    const c = this.connect(h, sw, 'ethernet', {}, { mode: 'access', vlan });
    this.iface(h, c.a, ip, len);
    if (gw) h.routes.push({ prefix: '0.0.0.0', len: 0, via: gw, ifName: h.ifs[0].name, proto: 'static', note: 'default gateway' });
    return h;
  }

  wifiHost(kind: NodeKind, site: Site, ap: NetNode, ip: string, len: number, gw: string | undefined): NetNode {
    const h = this.node(kind, site);
    const c = this.connect(h, ap, 'wifi');
    this.iface(h, c.a, ip, len);
    if (gw) h.routes.push({ prefix: '0.0.0.0', len: 0, via: gw, ifName: h.ifs[0].name, proto: 'static', note: 'default gateway' });
    const keyId = this.key(`wpa:${h.id}`, `WPA pairwise key of ${h.name}`, 'aes-ccm', [h.id, ap.id]);
    ap.wifiKeys!.set(h.ifs[0].mac, keyId);
    return h;
  }

  ap(site: Site, sw: NetNode, vlan?: number): NetNode {
    const ap = this.node('ap', site);
    ap.bssid = this.rng.mac();
    ap.wifiKeys = new Map();
    this.connect(ap, sw, 'ethernet', { mode: 'access', vlan }, { mode: 'access', vlan });
    return ap;
  }

  newAs(): AsInfo {
    const asn = 64512 + this.rng.int(0, 900);
    const name = this.unique(ISP_NAMES);
    const site = this.site(name, 'as', `AS${asn}`);
    let base = '';
    do base = `${this.rng.pick(PUBLIC_FIRST_OCTETS)}.${this.rng.int(1, 250)}`; while (this.ases.some((a) => a.base === base));
    const as: AsInfo = { asn, name, base, siteId: site.id, routers: [], nextNet: this.rng.int(1, 40), nextP2p: 0, owned: [] };
    this.ases.push(as);
    return as;
  }

  p2p(as: AsInfo): [string, string] {
    const base = ipToInt(`${as.base}.250.0`) + as.nextP2p * 4;
    as.nextP2p++;
    return [intToIp(base + 1), intToIp(base + 2)];
  }

  netBlock(as: AsInfo): string {
    return `${as.base}.${as.nextNet++}`;
  }

  /** Link a site's edge device to a carrier router, using a /30 and a default route. */
  attach(edge: NetNode, as: AsInfo): string {
    const router = this.rng.pick(as.routers);
    const [ispIp, edgeIp] = this.p2p(as);
    const c = this.connect(router, edge, 'fiber');
    this.iface(router, c.a, ispIp, 30);
    const wan = this.iface(edge, c.b, edgeIp, 30, { role: 'outside' });
    edge.routes.push({ prefix: '0.0.0.0', len: 0, via: ispIp, ifName: wan.name, proto: 'static', note: 'default route to ISP' });
    this.attachments.set(edge.id, { router, as });
    return edgeIp;
  }

  /** Announce a public prefix that lives behind a site edge. */
  announce(edge: NetNode, prefix: string, len: number): void {
    const { router, as } = this.attachments.get(edge.id)!;
    as.owned.push({ prefix, len, router, via: edge.ifs.find((i) => i.role === 'outside')!.ip });
  }
}

const nat = (publicIp: string, b: Builder, label: string): NetNode['nat'] => ({
  publicIp, entries: [], nextPort: b.rng.int(20000, 60000), label,
});

// ---------- sites ----------

function pickClient(rng: Rng): NodeKind {
  return rng.pick<NodeKind>(['pc', 'pc', 'laptop', 'printer', 'camera']);
}

function buildLan(b: Builder): void {
  const site = b.site(`${b.rng.pick(STREETS)} LAN`, 'lan', 'One subnet, no router');
  const sw = b.node('switch', site);
  site.rootId = sw.id;
  const netBase = `192.168.${b.rng.int(0, 200)}`;
  let host = b.rng.int(10, 40);
  const nas = b.wiredHost('server', site, sw, `${netBase}.${host++}`, 24, undefined, undefined, 'nas.local');
  nas.services = [...WEB_SERVICES, ...DNS_SERVICES];
  nas.domain = 'nas.local';
  b.dnsZone.set('nas.local', nas.ifs[0].ip);
  for (let i = 0, n = b.rng.int(1, 3); i < n; i++) b.wiredHost(pickClient(b.rng), site, sw, `${netBase}.${host++}`, 24, undefined);
  const ap = b.ap(site, sw);
  const phone = b.wifiHost('phone', site, ap, `${netBase}.${host++}`, 24, undefined);
  if (b.rng.chance(0.7)) b.wifiHost('laptop', site, ap, `${netBase}.${host++}`, 24, undefined);
  b.defaults = { src: phone.id, dst: nas.id };
}

function buildHome(b: Builder, as: AsInfo, small = false): { phone: NetNode } {
  const site = b.site(`${b.unique(STREETS)} home`, 'home', '');
  const gw = b.node('router', site, 'home-router');
  site.rootId = gw.id;
  const publicIp = b.attach(gw, as);
  gw.nat = nat(publicIp, b, 'home NAT');
  const netBase = `192.168.${b.rng.int(0, 200)}`;
  site.subtitle = `${netBase}.0/24 behind NAT`;
  const sw = b.node('switch', site);
  const up = b.connect(gw, sw, 'ethernet', {}, { mode: 'access' });
  const gwIp = `${netBase}.1`;
  b.iface(gw, up.a, gwIp, 24, { role: 'inside' });
  let host = b.rng.int(10, 40);
  b.wiredHost('pc', site, sw, `${netBase}.${host++}`, 24, gwIp);
  if (!small && b.rng.chance(0.6)) b.wiredHost(b.rng.pick<NodeKind>(['printer', 'camera']), site, sw, `${netBase}.${host++}`, 24, gwIp);
  const ap = b.ap(site, sw);
  const phone = b.wifiHost('phone', site, ap, `${netBase}.${host++}`, 24, gwIp);
  if (b.rng.chance(0.7)) b.wifiHost(b.rng.pick<NodeKind>(['laptop', 'tablet']), site, ap, `${netBase}.${host++}`, 24, gwIp);
  return { phone };
}

interface OfficeOpts {
  name: string;
  as: AsInfo;
  octet: number;
  vlans: number;
  accessSwitches: number;
}

interface OfficeResult {
  fw: NetNode;
  wan: string;
  prefix: string;
  hosts: NetNode[];
  guestPhone?: NetNode;
  insideServer?: NetNode;
  dmzServer?: NetNode;
}

function buildOffice(b: Builder, o: OfficeOpts): OfficeResult {
  const { rng } = b;
  const site = b.site(o.name, 'office', '');
  const fw = b.node('firewall', site, 'edge-fw');
  site.rootId = fw.id;
  const wan = b.attach(fw, o.as);
  fw.nat = nat(wan, b, 'office NAT');
  const prefix = `10.${o.octet}.0.0`;
  site.subtitle = `${prefix}/16, ${o.vlans} VLANs + DMZ`;

  // Firewall <-> core router
  const core = b.node('router', site, 'core-rtr');
  const transit = b.connect(fw, core, 'ethernet');
  b.iface(fw, transit.a, `10.${o.octet}.255.1`, 30, { role: 'inside' });
  b.iface(core, transit.b, `10.${o.octet}.255.2`, 30);
  core.routes.push({ prefix: '0.0.0.0', len: 0, via: `10.${o.octet}.255.1`, ifName: core.ifs[0].name, proto: 'static', note: 'default to firewall' });
  fw.routes.push({ prefix, len: 16, via: `10.${o.octet}.255.2`, ifName: fw.ifs[1].name, proto: 'static', note: 'internal networks' });

  // VLANs as sub-interfaces of the core router, on a trunk to the distribution switch
  const dist = b.node('switch', site);
  const trunk = b.connect(core, dist, 'ethernet', { mode: 'trunk' }, { mode: 'trunk' });
  const vlanPlan = [
    { id: 10, name: 'staff' },
    { id: 20, name: 'guest' },
    { id: 30, name: 'servers' },
    { id: 40, name: 'devices' },
  ].slice(0, o.vlans);
  const vlanBase = (v: number) => `10.${o.octet}.${v}`;
  for (const v of vlanPlan) {
    b.iface(core, trunk.a, `${vlanBase(v.id)}.1`, 24, { vlan: v.id, role: 'inside' });
  }

  const guest = vlanPlan.find((v) => v.name === 'guest');
  const guestNet = guest ? `${vlanBase(guest.id)}.0/24` : undefined;
  if (guestNet) {
    core.rules = [
      { action: 'deny', src: guestNet, dst: `${prefix}/16`, note: 'Guests may not reach internal networks' },
      { action: 'allow', note: 'Everything else is routed' },
    ];
    core.conntrack = new Set();
  }

  const accessSwitches: NetNode[] = [];
  for (let i = 0; i < o.accessSwitches; i++) {
    const sw = b.node('switch', site);
    b.connect(dist, sw, 'ethernet', { mode: 'trunk' }, { mode: 'trunk' });
    accessSwitches.push(sw);
  }

  const hosts: NetNode[] = [];
  let guestPhone: NetNode | undefined;
  let insideServer: NetNode | undefined;
  const counters = new Map<number, number>();
  const nextIp = (v: number) => {
    const c = counters.get(v) ?? rng.int(10, 60);
    counters.set(v, c + 1);
    return `${vlanBase(v)}.${c}`;
  };
  for (const v of vlanPlan) {
    const gw = `${vlanBase(v.id)}.1`;
    const sw = rng.pick(accessSwitches);
    if (v.name === 'guest') {
      const ap = b.ap(site, sw, v.id);
      guestPhone = b.wifiHost('phone', site, ap, nextIp(v.id), 24, gw);
      if (rng.chance(0.6)) b.wifiHost('laptop', site, ap, nextIp(v.id), 24, gw);
    } else if (v.name === 'servers') {
      const srv = b.wiredHost('server', site, sw, nextIp(v.id), 24, gw, v.id, `files.${o.name.split(' ')[0].toLowerCase()}.example`);
      srv.services = [...WEB_SERVICES];
      insideServer = srv;
    } else if (v.name === 'devices') {
      b.wiredHost('printer', site, sw, nextIp(v.id), 24, gw, v.id);
      b.wiredHost('camera', site, sw, nextIp(v.id), 24, gw, v.id);
    } else {
      hosts.push(b.wiredHost('pc', site, sw, nextIp(v.id), 24, gw, v.id));
      const ap = b.ap(site, rng.pick(accessSwitches), v.id);
      hosts.push(b.wifiHost('laptop', site, ap, nextIp(v.id), 24, gw));
      if (rng.chance(0.5)) hosts.push(b.wiredHost('pc', site, rng.pick(accessSwitches), nextIp(v.id), 24, gw, v.id));
    }
  }

  // DMZ with publicly addressed servers
  const dmzBase = b.netBlock(o.as);
  const dmzSw = b.node('switch', site);
  const dmzLink = b.connect(fw, dmzSw, 'ethernet', {}, { mode: 'access' });
  b.iface(fw, dmzLink.a, `${dmzBase}.1`, 24, { role: 'inside' });
  b.announce(fw, `${dmzBase}.0`, 24);
  const domain = `www.${o.name.split(' ')[0].toLowerCase()}.example`;
  const dmzServer = b.wiredHost('server', site, dmzSw, `${dmzBase}.10`, 24, `${dmzBase}.1`, undefined, domain);
  dmzServer.services = [...WEB_SERVICES];
  dmzServer.domain = domain;
  b.dnsZone.set(domain, dmzServer.ifs[0].ip);

  const allowSsh = rng.chance(0.5);
  const allowVpn = rng.chance(0.6);
  const staffNet = `${vlanBase(10)}.0/24`;
  const rules: FwRule[] = [
    { action: 'allow', dst: `${dmzBase}.0/24`, proto: 'tcp', dports: [80, 443], note: 'Anyone may reach the public website' },
    { action: 'allow', dst: `${dmzBase}.0/24`, proto: 'udp', dports: [443], note: 'Anyone may reach the public website over HTTP/3' },
    { action: 'allow', src: `${prefix}/16`, proto: 'tcp', dports: [80, 443, 853], note: 'Staff may browse the web and use DoT' },
    { action: 'allow', src: `${prefix}/16`, proto: 'udp', dports: [53, 443], note: 'DNS and HTTP/3 outbound' },
    { action: 'allow', src: `${prefix}/16`, proto: 'icmp', note: 'Ping outbound' },
    allowSsh
      ? { action: 'allow', src: staffNet, proto: 'tcp', dports: [22], note: 'Staff VLAN may use SSH' }
      : { action: 'deny', proto: 'tcp', dports: [22], note: 'SSH is blocked by policy' },
    allowVpn
      ? { action: 'allow', src: `${prefix}/16`, proto: 'udp', dports: [51820], note: 'WireGuard allowed outbound' }
      : { action: 'deny', proto: 'udp', dports: [51820], note: 'Third-party VPNs are blocked' },
  ];
  fw.rules = rules;
  fw.conntrack = new Set();
  return { fw, wan, prefix, hosts, guestPhone, insideServer, dmzServer };
}

function buildBranch(b: Builder, name: string, as: AsInfo, octet: number): OfficeResult {
  const site = b.site(name, 'branch', '');
  const fw = b.node('firewall', site, 'vpn-gw');
  site.rootId = fw.id;
  const wan = b.attach(fw, as);
  fw.nat = nat(wan, b, 'branch NAT');
  const prefix = `10.${octet}.0.0`;
  site.subtitle = `${prefix}/16 over IPsec`;
  const sw = b.node('switch', site);
  const l = b.connect(fw, sw, 'ethernet', {}, { mode: 'access' });
  const gw = `10.${octet}.1.1`;
  b.iface(fw, l.a, gw, 24, { role: 'inside' });
  let host = b.rng.int(10, 60);
  const hosts = [b.wiredHost('pc', site, sw, `10.${octet}.1.${host++}`, 24, gw)];
  if (b.rng.chance(0.5)) hosts.push(b.wiredHost('pc', site, sw, `10.${octet}.1.${host++}`, 24, gw));
  const ap = b.ap(site, sw);
  hosts.push(b.wifiHost('laptop', site, ap, `10.${octet}.1.${host++}`, 24, gw));
  fw.rules = [
    { action: 'allow', src: `${prefix}/16`, note: 'Branch users may go anywhere' },
    { action: 'allow', dst: `${prefix}/16`, src: '10.0.0.0/8', note: 'Internal traffic arriving through the IPsec tunnel' },
  ];
  fw.conntrack = new Set();
  return { fw, wan, prefix, hosts };
}

function linkIpsec(b: Builder, hq: OfficeResult, branch: OfficeResult, branchName: string): void {
  const keyId = b.key(`esp:${hq.fw.id}:${branch.fw.id}`, `IPsec key, HQ to ${branchName}`, 'chacha20-poly1305', [hq.fw.id, branch.fw.id]);
  const spi = b.rng.int(0x1000, 0xfffffff);
  hq.fw.routes.push({
    prefix: branch.prefix, len: 16, proto: 'tunnel', note: `IPsec to ${branchName}`,
    tunnel: { kind: 'esp', local: hq.wan, peer: branch.wan, spi, keyId, label: `IPsec to ${branchName}` },
  });
  branch.fw.routes.push({
    prefix: hq.prefix, len: 16, proto: 'tunnel', note: 'IPsec to HQ',
    tunnel: { kind: 'esp', local: branch.wan, peer: hq.wan, spi: spi + 1, keyId, label: 'IPsec to HQ' },
  });
  hq.fw.rules!.unshift({ action: 'allow', src: `${branch.prefix}/16`, dst: `${hq.prefix}/16`, note: `Internal traffic from ${branchName} through IPsec` });
  hq.fw.rules!.unshift({ action: 'allow', src: `${hq.prefix}/16`, dst: `${branch.prefix}/16`, note: `Internal traffic to ${branchName} through IPsec` });
}

function buildHosting(b: Builder, as: AsInfo, opts: { web: number; dns: boolean; vpn: boolean }): { web: NetNode[]; dns?: NetNode; vpn?: NetNode } {
  const netBase = b.netBlock(as);
  const site = b.site(`${b.rng.pick(CITIES)} hosting`, 'hosting', `${netBase}.0/24 public`);
  const edge = b.node('router', site, 'edge-rtr');
  site.rootId = edge.id;
  b.attach(edge, as);
  const sw = b.node('switch', site);
  const l = b.connect(edge, sw, 'ethernet', {}, { mode: 'access' });
  const gw = `${netBase}.1`;
  b.iface(edge, l.a, gw, 24);
  b.announce(edge, `${netBase}.0`, 24);
  let host = 10;
  const web: NetNode[] = [];
  for (let i = 0; i < opts.web; i++) {
    const domain = `${b.unique(WEB_NAMES)}.example`;
    const s = b.wiredHost('server', site, sw, `${netBase}.${host++}`, 24, gw, undefined, domain);
    s.services = [...WEB_SERVICES];
    s.domain = domain;
    b.dnsZone.set(domain, s.ifs[0].ip);
    web.push(s);
  }
  let dns: NetNode | undefined;
  if (opts.dns) {
    dns = b.wiredHost('server', site, sw, `${netBase}.${host++}`, 24, gw, undefined, 'dns.example');
    dns.services = [...DNS_SERVICES];
    dns.domain = 'dns.example';
    b.dnsZone.set('dns.example', dns.ifs[0].ip);
  }
  let vpn: NetNode | undefined;
  if (opts.vpn) {
    vpn = b.node('vpn', site, 'vpn.example');
    vpn.domain = 'vpn.example';
    const c = b.connect(vpn, sw, 'ethernet', {}, { mode: 'access' });
    const i = b.iface(vpn, c.a, `${netBase}.${host++}`, 24, { role: 'outside' });
    vpn.routes.push({ prefix: '0.0.0.0', len: 0, via: gw, ifName: i.name, proto: 'static', note: 'default route' });
    vpn.routes.push({ prefix: '10.8.0.0', len: 24, proto: 'tunnel', note: 'WireGuard clients', tunnel: { kind: 'wg', label: 'WireGuard to client' } });
    vpn.nat = nat(i.ip, b, 'VPN exit NAT');
    vpn.vpnPool = { prefix: '10.8.0.0', len: 24, next: 2, peers: [] };
    vpn.services = [{ proto: 'udp', port: 51820, name: 'WireGuard' }];
    b.dnsZone.set('vpn.example', i.ip);
  }
  return { web, dns, vpn };
}

function buildDatacenter(b: Builder, as: AsInfo, octet: number): NetNode {
  const netBase = b.netBlock(as);
  const site = b.site(`${b.rng.pick(CITIES)} data center`, 'datacenter', `VIP + private backends`);
  const edge = b.node('router', site, 'dc-edge');
  site.rootId = edge.id;
  b.attach(edge, as);
  const domain = `${b.unique(SHOP_NAMES)}.example`;
  const lb = b.node('lb', site, domain);
  lb.domain = domain;
  const l = b.connect(edge, lb, 'ethernet');
  b.iface(edge, l.a, `${netBase}.1`, 24);
  b.announce(edge, `${netBase}.0`, 24);
  const vip = `${netBase}.80`;
  b.iface(lb, l.b, vip, 24, { role: 'outside' });
  lb.routes.push({ prefix: '0.0.0.0', len: 0, via: `${netBase}.1`, ifName: lb.ifs[0].name, proto: 'static', note: 'default route' });
  const sw = b.node('switch', site);
  const inner = b.connect(lb, sw, 'ethernet', {}, { mode: 'access' });
  const priv = `10.${octet}.0`;
  b.iface(lb, inner.a, `${priv}.1`, 24, { role: 'inside' });
  const backends: { id: string; ip: string }[] = [];
  for (let i = 0, n = b.rng.int(2, 3); i < n; i++) {
    const s = b.wiredHost('server', site, sw, `${priv}.${10 + i}`, 24, `${priv}.1`, undefined, `web-${i + 1}`);
    s.services = [...WEB_SERVICES];
    backends.push({ id: s.id, ip: s.ifs[0].ip });
  }
  lb.lb = { vip, backends, next: b.rng.int(0, backends.length - 1), conns: [] };
  lb.services = WEB_SERVICES.slice(0, 3);
  b.dnsZone.set(domain, vip);
  return lb;
}

function buildCarrier(b: Builder, as: AsInfo, towers: number, octet: number): NetNode[] {
  const name = b.unique(CARRIERS);
  const site = b.site(name, 'carrier', '5G mobile network');
  const upf = b.node('upf', site, 'upf-1');
  site.rootId = upf.id;
  const publicIp = b.attach(upf, as);
  upf.nat = nat(publicIp, b, 'carrier-grade NAT');
  const phones: NetNode[] = [];
  let phoneHost = b.rng.int(2, 120);
  for (let t = 0; t < towers; t++) {
    const gnb = b.node('gnb', site);
    const back = b.connect(upf, gnb, 'fiber');
    const upfIp = `10.200.${octet}.${t * 4 + 1}`;
    const gnbIp = `10.200.${octet}.${t * 4 + 2}`;
    b.iface(upf, back.a, upfIp, 30, { role: 'inside' });
    b.iface(gnb, back.b, gnbIp, 30);
    gnb.teids = new Map();
    gnb.radio = new Map();
    gnb.routes.push({
      prefix: '0.0.0.0', len: 0, proto: 'tunnel', note: 'all phone traffic goes to the packet gateway',
      tunnel: { kind: 'gtp', local: gnbIp, peer: upfIp, teid: 0, label: 'GTP-U to UPF' },
    });
    for (let p = 0, n = b.rng.int(1, 2); p < n; p++) {
      const phone = b.node(p === 1 && b.rng.chance(0.4) ? 'tablet' : 'phone', site);
      const radio = b.connect(phone, gnb, 'nr');
      const phoneIp = `100.64.${octet}.${phoneHost++}`;
      b.iface(phone, radio.a, phoneIp, 32);
      phone.routes.push({ prefix: '0.0.0.0', len: 0, ifName: phone.ifs[0].name, proto: 'radio', note: 'everything goes over the radio' });
      const keyId = b.key(`pdcp:${phone.id}`, `5G air-interface key of ${phone.name}`, 'aes-ctr', [phone.id, gnb.id]);
      const rnti = b.rng.int(0x4601, 0xfff0);
      phone.phoneRadio = { rnti, keyId };
      gnb.radio.set(phoneIp, { rnti, keyId, port: radio.b });
      gnb.routes.push({ prefix: phoneIp, len: 32, ifName: gnb.ports[radio.b].name, proto: 'radio', note: phone.name });
      gnb.teids.set(phoneIp, b.rng.int(0x10000, 0xffffff));
      upf.routes.push({
        prefix: phoneIp, len: 32, proto: 'tunnel', note: `${phone.name} via ${gnb.name}`,
        tunnel: { kind: 'gtp', local: upfIp, peer: gnbIp, teid: b.rng.int(0x10000, 0xffffff), label: `GTP-U to ${gnb.name}` },
      });
      phones.push(phone);
    }
  }
  return phones;
}

// ---------- the public Internet ----------

function buildAsGraph(b: Builder, count: number, routersPerAs: () => number, mpls: boolean): void {
  for (let i = 0; i < count; i++) {
    const as = b.newAs();
    const site = b.sites.find((s) => s.id === as.siteId)!;
    const routerCount = routersPerAs();
    for (let r = 0; r < routerCount; r++) {
      const n = b.node('isp', site, `${as.name.split(' ')[0].toLowerCase()}-${r + 1}`);
      n.mpls = mpls && routerCount >= 3;
      as.routers.push(n);
      if (r > 0) {
        const [x, y] = b.p2p(as);
        const other = as.routers[r - 1];
        const c = b.connect(other, n, 'fiber');
        b.iface(other, c.a, x, 30);
        b.iface(n, c.b, y, 30);
      }
    }
    if (routerCount >= 3) {
      const [x, y] = b.p2p(as);
      const c = b.connect(as.routers[0], as.routers[routerCount - 1], 'fiber');
      b.iface(as.routers[0], c.a, x, 30);
      b.iface(as.routers[routerCount - 1], c.b, y, 30);
    }
    if (b.ases.length > 1) {
      // Peer with an earlier AS so the graph stays connected, sometimes with a second path.
      const peers = b.rng.shuffle(b.ases.slice(0, -1)).slice(0, b.rng.chance(0.5) ? 2 : 1);
      for (const peer of peers) peerAs(b, as, peer);
    }
  }
}

function peerAs(b: Builder, x: AsInfo, y: AsInfo): void {
  const rx = b.rng.pick(x.routers);
  const ry = b.rng.pick(y.routers);
  const [ipx, ipy] = b.p2p(x);
  const c = b.connect(rx, ry, 'fiber');
  b.iface(rx, c.a, ipx, 30);
  b.iface(ry, c.b, ipy, 30);
}

/** Shortest-path routing across the carrier graph: OSPF inside an AS, BGP between them. */
function computeInternetRoutes(b: Builder): void {
  const asOf = new Map<string, AsInfo>();
  for (const as of b.ases) for (const r of as.routers) asOf.set(r.id, as);

  type Adj = { to: NetNode; via: string; ifName: string; cost: number };
  const adj = new Map<string, Adj[]>();
  for (const as of b.ases) {
    for (const r of as.routers) {
      const list: Adj[] = [];
      for (const i of r.ifs) {
        const link = b.links.get(r.ports[i.port].linkId)!;
        const end = link.a.node === r.id ? link.b : link.a;
        const peer = b.nodes.get(end.node)!;
        if (!asOf.has(peer.id)) continue;
        const peerIf = peer.ifs.find((x) => x.port === end.port)!;
        const inter = asOf.get(peer.id) !== as;
        list.push({ to: peer, via: peerIf.ip, ifName: i.name, cost: inter ? 100 : 10 });
      }
      adj.set(r.id, list);
    }
  }

  /** Dijkstra from one router. Returns, per reached router, cost and first-hop adjacency and the AS path. */
  const spf = (src: NetNode, sameAsOnly: boolean) => {
    const dist = new Map<string, { cost: number; first?: Adj; path: number[] }>();
    dist.set(src.id, { cost: 0, path: [asOf.get(src.id)!.asn] });
    const open = new Set<string>([src.id]);
    while (open.size) {
      let cur = '';
      let best = Infinity;
      for (const id of open) {
        const d = dist.get(id)!.cost;
        if (d < best || (d === best && id < cur)) {
          best = d;
          cur = id;
        }
      }
      open.delete(cur);
      const curInfo = dist.get(cur)!;
      for (const e of adj.get(cur) ?? []) {
        if (sameAsOnly && asOf.get(e.to.id) !== asOf.get(src.id)) continue;
        const c = curInfo.cost + e.cost;
        const known = dist.get(e.to.id);
        if (!known || c < known.cost) {
          const asn = asOf.get(e.to.id)!.asn;
          const path = curInfo.path[curInfo.path.length - 1] === asn ? curInfo.path : [...curInfo.path, asn];
          dist.set(e.to.id, { cost: c, first: curInfo.first ?? e, path });
          open.add(e.to.id);
        }
      }
    }
    return dist;
  };

  for (const as of b.ases) {
    for (const r of as.routers) {
      const local = spf(r, true);
      const global = spf(r, false);
      // Prefixes inside this AS
      for (const o of as.owned) {
        if (o.router === r) {
          const i = r.ifs.find((x) => x.len === 30 && networkOf(x.ip, 30) === networkOf(o.via, 30))!;
          r.routes.push({ prefix: o.prefix, len: o.len, via: o.via, ifName: i.name, proto: 'static', note: 'customer network' });
        } else {
          const d = local.get(o.router.id);
          if (d?.first) r.routes.push({ prefix: o.prefix, len: o.len, via: d.first.via, ifName: d.first.ifName, proto: 'OSPF', metric: d.cost, note: `inside ${as.name}` });
        }
      }
      // Customer edge links of routers in this AS (reached for public NAT addresses)
      for (const peer of as.routers) {
        if (peer === r) continue;
        const d = local.get(peer.id);
        if (!d?.first) continue;
        for (const i of peer.ifs) {
          if (i.len !== 30) continue;
          const link = b.links.get(peer.ports[i.port].linkId)!;
          const end = link.a.node === peer.id ? link.b : link.a;
          if (asOf.has(end.node)) continue; // carrier-internal transit isn't a destination
          r.routes.push({ prefix: networkOf(i.ip, 30), len: 30, via: d.first.via, ifName: d.first.ifName, proto: 'OSPF', metric: d.cost, note: `customer link via ${peer.name}` });
        }
      }
      // Other autonomous systems: one aggregate per AS
      for (const other of b.ases) {
        if (other === as) continue;
        let best: { cost: number; first?: Adj; path: number[] } | undefined;
        for (const rr of other.routers) {
          const d = global.get(rr.id);
          if (d && (!best || d.cost < best.cost)) best = d;
        }
        if (best?.first) {
          r.routes.push({
            prefix: `${other.base}.0.0`, len: 16, via: best.first.via, ifName: best.first.ifName, proto: 'BGP',
            note: `AS path ${best.path.slice(1).join(' ')}`,
          });
        }
      }
    }
  }
}

/**
 * Routers on point-to-point links have talked to each other for months, so their ARP entries
 * already exist. Only LAN devices start cold, which is where ARP is worth watching.
 */
function primeInfrastructureArp(b: Builder): void {
  for (const l of b.links.values()) {
    const x = b.nodes.get(l.a.node)!;
    const y = b.nodes.get(l.b.node)!;
    const ix = x.ifs.find((i) => i.port === l.a.port && i.len === 30);
    const iy = y.ifs.find((i) => i.port === l.b.port && i.len === 30);
    if (ix && iy) {
      x.arp.set(iy.ip, iy.mac);
      y.arp.set(ix.ip, ix.mac);
    }
  }
}

// ---------- assembly ----------

export function generateNetwork(level: number, seed: string): Network {
  const b = new Builder(`${level}:${seed}`);
  const { rng } = b;
  let octet = rng.int(10, 60);
  const nextOctet = () => (octet += rng.int(1, 9));
  const phoneOf = (arr: NetNode[]) => arr.find((p) => p.kind === 'phone') ?? arr[0];

  switch (level) {
    case 1:
      buildLan(b);
      break;
    case 2: {
      buildAsGraph(b, 1, () => rng.int(2, 3), false);
      const [as] = b.ases;
      const home = buildHome(b, as);
      const hosting = buildHosting(b, as, { web: rng.int(1, 2), dns: true, vpn: false });
      b.defaults.src = home.phone.id;
      b.defaults.dst = hosting.web[0].id;
      break;
    }
    case 3: {
      buildAsGraph(b, 2, () => rng.int(2, 3), false);
      const [a, c] = b.ases;
      const office = buildOffice(b, {
        name: `${b.unique(COMPANIES)} office`, as: a, octet: nextOctet(), vlans: rng.pick([2, 3]), accessSwitches: rng.int(1, 2),
      });
      const hosting = buildHosting(b, c, { web: rng.int(1, 2), dns: true, vpn: true });
      buildCarrier(b, c, 1, nextOctet());
      if (rng.chance(0.5)) buildHome(b, rng.pick(b.ases), true);
      b.defaults.src = office.hosts.find((h) => h.kind === 'laptop')?.id ?? office.hosts[0].id;
      b.defaults.dst = hosting.web[0].id;
      break;
    }
    case 4: {
      buildAsGraph(b, 3, () => rng.int(2, 3), false);
      const [x, y, z] = rng.shuffle(b.ases);
      const company = b.unique(COMPANIES);
      const hq = buildOffice(b, { name: `${company} HQ`, as: x, octet: nextOctet(), vlans: rng.pick([3, 4]), accessSwitches: 2 });
      const branchName = `${rng.pick(CITIES)} branch`;
      const branch = buildBranch(b, branchName, y, nextOctet());
      linkIpsec(b, hq, branch, branchName);
      buildHosting(b, z, { web: rng.int(1, 2), dns: true, vpn: true });
      buildDatacenter(b, y, nextOctet());
      buildHome(b, z, true);
      buildCarrier(b, rng.pick(b.ases), 1, nextOctet());
      b.defaults.src = branch.hosts[0].id;
      b.defaults.dst = hq.insideServer?.id ?? hq.hosts[0].id;
      break;
    }
    default: {
      buildAsGraph(b, rng.int(4, 6), () => rng.int(2, 4), true);
      const pick = () => rng.pick(b.ases);
      const company = b.unique(COMPANIES);
      const hq = buildOffice(b, { name: `${company} HQ`, as: pick(), octet: nextOctet(), vlans: 3, accessSwitches: 2 });
      const branchName = `${rng.pick(CITIES)} branch`;
      const branch = buildBranch(b, branchName, pick(), nextOctet());
      linkIpsec(b, hq, branch, branchName);
      buildHosting(b, pick(), { web: 1, dns: true, vpn: true });
      const lb = buildDatacenter(b, pick(), nextOctet());
      if (rng.chance(0.6)) buildDatacenter(b, pick(), nextOctet());
      buildHome(b, pick(), true);
      buildHome(b, pick(), true);
      const phones = buildCarrier(b, pick(), rng.int(1, 2), nextOctet());
      b.defaults.src = phoneOf(phones).id;
      b.defaults.dst = lb.id;
    }
  }

  computeInternetRoutes(b);
  primeInfrastructureArp(b);
  for (const s of b.sites) {
    if (s.kind === 'as' && !s.rootId) s.rootId = b.ases.find((a) => a.siteId === s.id)?.routers[0].id;
  }

  const sessionRng = new Rng(`session:${level}:${seed}`);
  return {
    level, seed, nodes: b.nodes, links: b.links, sites: b.sites, keys: b.keys, dnsZone: b.dnsZone,
    randBytes: (n) => sessionRng.bytes(n),
    randInt: (min, max) => sessionRng.int(min, max),
    defaults: b.defaults,
  };
}
