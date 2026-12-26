// Turns a Design into the same Network the simulator runs for generated levels. Whatever the
// user leaves blank is worked out here: port modes, subnets, addresses, gateways, NAT and routes.
// Mistakes don't stop the build. They are reported, and the packet fails in the realistic way.

import { Rng, inPrefix, intToIp, ipToInt, isPrivateIp, maskOf, networkOf } from './bytes';
import { mediumFor, parseCidr, type Design, type DesignDevice, type DesignGroup, type DesignLink } from './design';
import {
  ENDPOINT_KINDS, ROUTED_KINDS,
  type FwRule, type L3If, type Link, type Medium, type NetNode, type Network, type Port, type Service, type Site,
} from './network';
import type { KeyRing } from './packet';

interface Problem {
  severity: 'warn' | 'info';
  text: string;
  deviceId?: string;
}

interface IfaceRow {
  deviceId: string;
  key: string;
  name: string;
  network: string;
  ip: string;
  len: number;
  manual: boolean;
  gateway?: string;
}

export interface Compiled {
  net: Network;
  problems: Problem[];
  ifaces: IfaceRow[];
  /** Effective address block of each group, for placeholders. */
  groupSubnets: Map<string, string>;
  /** Effective subnet by "groupId/vlanId". */
  vlanSubnets: Map<string, string>;
}

const SPEED: Record<Medium, string> = { ethernet: '1 Gb/s', fiber: '10 Gb/s', wifi: 'Wi-Fi 6', nr: '5G NR' };
const PUBLIC_OCTETS = [23, 37, 45, 62, 81, 93, 104, 151, 185, 198];

const WEB: Service[] = [
  { proto: 'tcp', port: 80, name: 'HTTP' },
  { proto: 'tcp', port: 443, name: 'HTTPS' },
  { proto: 'udp', port: 443, name: 'HTTP/3' },
];
const SSH: Service[] = [{ proto: 'tcp', port: 22, name: 'SSH' }];
const DNS: Service[] = [{ proto: 'udp', port: 53, name: 'DNS' }, { proto: 'tcp', port: 853, name: 'DNS over TLS' }];

class UnionFind {
  private p = new Map<string, string>();
  find(x: string): string {
    if (!this.p.has(x)) this.p.set(x, x);
    let r = x;
    while (this.p.get(r) !== r) r = this.p.get(r)!;
    this.p.set(x, r);
    return r;
  }
  /** Returns false if they were already joined. */
  union(a: string, b: string): boolean {
    const [x, y] = [this.find(a), this.find(b)];
    if (x === y) return false;
    this.p.set(x, y);
    return true;
  }
}

interface Spec {
  dev: DesignDevice;
  node: NetNode;
  port: number;
  vlan?: number;
  key: string;
  link: DesignLink;
  token: string;
  iface?: L3If;
}

interface Domain {
  root: string;
  specs: Spec[];
  vlan?: number;
  group?: DesignGroup;
  prefix: string;
  len: number;
}

/** Hands out non-overlapping blocks inside each group's address range. */
class Allocator {
  private used: { ip: number; size: number }[] = [];

  reserve(ip: string, len: number): void {
    this.used.push({ ip: ipToInt(networkOf(ip, len)), size: 2 ** (32 - len) });
  }

  private free(ip: number, size: number): boolean {
    return !this.used.some((u) => ip < u.ip + u.size && u.ip < ip + size);
  }

  /** Prefer a block at `preferred`, else the first free one, from the top of the range for /30s. */
  take(base: string, baseLen: number, len: number, preferred?: string): string | null {
    const size = 2 ** (32 - len);
    const start = ipToInt(networkOf(base, baseLen));
    if (preferred && inPrefix(preferred, base, baseLen) && baseLen <= len && this.free(ipToInt(preferred), size)) {
      this.used.push({ ip: ipToInt(preferred), size });
      return preferred;
    }
    if (baseLen > len) return null;
    const count = 2 ** (len - baseLen);
    const fromTop = len >= 30;
    // The first /24 of a range stays free for readability when the range is big enough to spare it.
    const skip = !fromTop && count > 1 ? 1 : 0;
    for (let i = skip; i < count && i < 65536; i++) {
      const ip = fromTop ? start + (count - 1 - i) * size : start + i * size;
      if (this.free(ip, size)) {
        this.used.push({ ip, size });
        return intToIp(ip);
      }
    }
    return null;
  }
}

const idNumber = (id: string): number => Number(id.replace(/\D/g, '')) || 0;

export function compileDesign(d: Design): Compiled {
  const problems: Problem[] = [];
  const warn = (text: string, deviceId?: string) => problems.push({ severity: 'warn', text, deviceId });
  const info = (text: string, deviceId?: string) => problems.push({ severity: 'info', text, deviceId });

  const groupOf = new Map(d.groups.map((g) => [g.id, g]));
  const devOf = new Map(d.devices.map((x) => [x.id, x]));
  const nodes = new Map<string, NetNode>();
  const links = new Map<string, Link>();
  const keys: KeyRing = new Map();
  const dnsZone = new Map<string, string>();
  const groupSubnets = new Map<string, string>();
  const vlanSubnets = new Map<string, string>();
  const group = (x: DesignDevice): DesignGroup => groupOf.get(x.groupId)!;
  const isL2 = (x: DesignDevice) => x.kind === 'switch' || x.kind === 'ap';
  const isRouted = (x: DesignDevice) => ROUTED_KINDS.has(x.kind);
  const isEnd = (x: DesignDevice) => ENDPOINT_KINDS.has(x.kind);
  /** Does this device route like an Internet router, with a full table and no default? */
  const isPublicRouter = (x: DesignDevice) => group(x).type === 'public' && x.kind !== 'upf';

  const addKey = (id: string, name: string, cipher: 'aes-ccm' | 'aes-ctr', holders: string[]) => {
    keys.set(id, { id, name, cipher, holders, bytes: new Rng(`key:${id}`).bytes(32) });
    return id;
  };

  // ---------- nodes and physical links ----------

  for (const x of d.devices) {
    nodes.set(x.id, {
      id: x.id, kind: x.kind, name: x.name, siteId: x.groupId, ports: [], ifs: [], routes: [], arp: new Map(), macTable: new Map(),
      services: [], counters: {},
    });
  }
  const portName = (n: NetNode, medium: Medium): string => {
    const i = n.ports.length;
    if (medium === 'wifi') return n.kind === 'ap' ? `radio.${i}` : 'wlan0';
    if (medium === 'nr') return n.kind === 'gnb' ? `cell.${i}` : 'nr0';
    return n.kind === 'switch' || n.kind === 'router' || n.kind === 'firewall' || n.kind === 'isp' ? `ge-0/${i}` : `eth${i}`;
  };
  const liveLinks = d.links.filter((l) => devOf.has(l.a) && devOf.has(l.b));
  const stp = new UnionFind();
  for (const l of liveLinks) {
    const [x, y] = [devOf.get(l.a)!, devOf.get(l.b)!];
    const [nx, ny] = [nodes.get(x.id)!, nodes.get(y.id)!];
    const medium = mediumFor(x.kind, y.kind, x.groupId === y.groupId);
    const pa: Port = { name: portName(nx, medium), linkId: l.id, mode: 'routed' };
    const pb: Port = { name: portName(ny, medium), linkId: l.id, mode: 'routed' };
    nx.ports.push(pa);
    ny.ports.push(pb);
    links.set(l.id, {
      id: l.id, medium, speed: SPEED[medium],
      a: { node: x.id, port: nx.ports.length - 1 }, b: { node: y.id, port: ny.ports.length - 1 },
      siteId: x.groupId === y.groupId ? x.groupId : undefined,
    });
    // Spanning tree: a link that would close a loop between switches stays blocked.
    if (isL2(x) && isL2(y) && !stp.union(x.id, y.id)) {
      pa.blocked = true;
      pb.blocked = true;
      info(`The link ${x.name} to ${y.name} closes a loop, so spanning tree blocks it.`, x.id);
    }
  }

  // ---------- VLANs and port modes ----------

  const vlanOf = (x: DesignDevice): number | undefined => {
    if (x.vlan === undefined) return undefined;
    return group(x).vlans.some((v) => v.id === x.vlan) ? x.vlan : undefined;
  };
  const hasVlans = (g: DesignGroup) => g.vlans.length > 0;
  const subifCapable = (x: DesignDevice) => x.kind === 'router' || x.kind === 'firewall';

  const trunkVlans = (sw: DesignDevice): number[] => {
    const g = group(sw);
    const out = g.vlans.map((v) => v.id);
    const anyDefault = d.devices.some((x) => x.groupId === g.id && (isEnd(x) || x.kind === 'ap') && vlanOf(x) === undefined && !isRadioClient(x));
    return anyDefault ? [1, ...out] : out;
  };
  const isRadioClient = (x: DesignDevice) => liveLinks.some((l) => {
    if (l.a !== x.id && l.b !== x.id) return false;
    const peer = devOf.get(l.a === x.id ? l.b : l.a)!;
    return peer.kind === 'ap' || peer.kind === 'gnb';
  });

  for (const l of liveLinks) {
    const link = links.get(l.id)!;
    const ends: [DesignDevice, number, DesignDevice, number][] = [
      [devOf.get(l.a)!, link.a.port, devOf.get(l.b)!, link.b.port],
      [devOf.get(l.b)!, link.b.port, devOf.get(l.a)!, link.a.port],
    ];
    for (const [me, myPort, peer, peerPort] of ends) {
      const port = nodes.get(me.id)!.ports[myPort];
      const peerNodePort = nodes.get(peer.id)!.ports[peerPort];
      if (me.kind === 'ap' && !isEnd(peer)) {
        port.mode = 'access';
        port.vlan = vlanOf(me);
      }
      if (me.kind !== 'switch') continue;
      if (isEnd(peer) || peer.kind === 'ap') {
        port.mode = 'access';
        port.vlan = vlanOf(peer);
      } else if (peer.kind === 'switch') {
        port.mode = hasVlans(group(me)) || hasVlans(group(peer)) ? 'trunk' : 'access';
      } else if (subifCapable(peer) && hasVlans(group(me))) {
        port.mode = 'trunk';
        peerNodePort.mode = 'trunk';
      } else {
        port.mode = 'access';
      }
    }
  }

  // ---------- broadcast domains ----------

  const uf = new UnionFind();
  const specs: Spec[] = [];
  const swTok = (id: string, vlan: number | undefined) => `sw:${id}:${vlan ?? 1}`;
  const endSpec = (x: DesignDevice, port: number, l: DesignLink, vlan?: number): string => {
    const key = vlan === undefined ? l.id : `${l.id}.${vlan}`;
    const token = `if:${x.id}:${key}`;
    specs.push({ dev: x, node: nodes.get(x.id)!, port, vlan, key, link: l, token });
    return token;
  };
  for (const l of liveLinks) {
    const link = links.get(l.id)!;
    const [x, y] = [devOf.get(l.a)!, devOf.get(l.b)!];
    const [px, py] = [link.a.port, link.b.port];
    if (link.medium === 'nr') continue;
    const blocked = nodes.get(x.id)!.ports[px].blocked;
    if (isL2(x) && isL2(y)) {
      if (blocked) continue;
      if (x.kind === 'switch' && y.kind === 'switch') {
        const trunk = nodes.get(x.id)!.ports[px].mode === 'trunk';
        const vlans = trunk ? [...new Set([1, ...trunkVlans(x), ...trunkVlans(y)])] : [1];
        for (const v of vlans) uf.union(swTok(x.id, v), swTok(y.id, v));
      } else if (x.kind === 'ap' && y.kind === 'ap') {
        uf.union(`ap:${x.id}`, `ap:${y.id}`);
      } else {
        const [ap, sw] = x.kind === 'ap' ? [x, y] : [y, x];
        uf.union(`ap:${ap.id}`, swTok(sw.id, vlanOf(ap)));
      }
      continue;
    }
    const attach = (l3: DesignDevice, port: number, l2: DesignDevice) => {
      if (l2.kind === 'ap') {
        uf.union(endSpec(l3, port, l), `ap:${l2.id}`);
      } else if (nodes.get(l3.id)!.ports[port].mode === 'trunk') {
        for (const v of trunkVlans(l2)) uf.union(endSpec(l3, port, l, v), swTok(l2.id, v));
      } else {
        uf.union(endSpec(l3, port, l), swTok(l2.id, isEnd(l3) ? vlanOf(l3) : undefined));
      }
    };
    if (isL2(x)) attach(y, py, x);
    else if (isL2(y)) attach(x, px, y);
    else uf.union(endSpec(x, px, l), endSpec(y, py, l));
  }

  const domains = new Map<string, Domain>();
  for (const s of specs) {
    const root = uf.find(s.token);
    if (!domains.has(root)) domains.set(root, { root, specs: [], prefix: '', len: 0 });
    domains.get(root)!.specs.push(s);
  }
  // A VLAN-tagged switch segment tells us which VLAN (and group) a domain is.
  for (const x of d.devices) {
    if (x.kind !== 'switch') continue;
    for (const v of group(x).vlans) {
      const dom = domains.get(uf.find(swTok(x.id, v.id)));
      if (dom) {
        dom.vlan = v.id;
        dom.group = group(x);
      }
    }
  }

  // ---------- address plan ----------

  const alloc = new Allocator();
  const baseOf = new Map<string, { ip: string; len: number }>();
  for (const g of d.groups) {
    const parsed = g.subnet ? parseCidr(g.subnet) : null;
    if (g.subnet && (!parsed || parsed.len < 0)) warn(`"${g.subnet}" isn't a valid address range for ${g.name}. Use a form like 10.1.0.0/16.`);
    if (parsed && parsed.len >= 0) {
      const base = { ip: networkOf(parsed.ip, parsed.len), len: parsed.len };
      baseOf.set(g.id, base);
      if (g.type === 'public' && isPrivateIp(base.ip)) warn(`${g.name} is public but uses private addresses, so Internet routers won't carry them.`);
    }
  }
  for (const g of d.groups) {
    if (baseOf.has(g.id)) continue;
    const n = idNumber(g.id);
    // Derived from the group's id, so adding a group never renumbers the others.
    const ip = g.type === 'private'
      ? `10.${10 + ((n * 7) % 230)}.0.0`
      : `${PUBLIC_OCTETS[n % PUBLIC_OCTETS.length]}.${20 + ((n * 13) % 220)}.0.0`;
    baseOf.set(g.id, { ip, len: 16 });
  }
  for (const g of d.groups) {
    const b = baseOf.get(g.id)!;
    groupSubnets.set(g.id, `${b.ip}/${b.len}`);
    for (const v of g.vlans) {
      const p = v.subnet ? parseCidr(v.subnet) : null;
      if (v.subnet && (!p || p.len < 0)) warn(`"${v.subnet}" isn't a valid subnet for VLAN ${v.id}. Use a form like 10.1.10.0/24.`);
      if (p && p.len >= 0) alloc.reserve(p.ip, p.len);
    }
  }

  // Phone-style radio clients are handled later. Everything else gets a subnet from its domain.
  let fallback = 0;
  const blockFor = (g: DesignGroup, len: number, preferred?: string): { prefix: string; len: number } => {
    const b = baseOf.get(g.id)!;
    // A range smaller than the block we'd like is simply used whole.
    const want = Math.max(len, b.len);
    const got = alloc.take(b.ip, b.len, want, preferred);
    if (got) return { prefix: got, len: want };
    warn(`${g.name}'s address range ${b.ip}/${b.len} is full. Give it a larger range.`);
    return { prefix: `172.31.${fallback++ % 256}.0`, len: 24 };
  };

  const domainList = [...domains.values()];
  for (const dom of domainList) {
    const members = dom.specs.map((s) => s.dev);
    const pub = members.find((x) => group(x).type === 'public');
    const routed = dom.specs.filter((s) => isRouted(s.dev));
    const g = dom.group ?? (pub ? group(pub) : group(members.find(isEnd) ?? members[0]));
    const vlan = dom.vlan ? g.vlans.find((v) => v.id === dom.vlan) : undefined;
    const lbInside = routed.some((s) => s.dev.kind === 'lb') && members.some((x) => x.kind === 'server');

    if (vlan?.subnet && parseCidr(vlan.subnet)?.len !== undefined && parseCidr(vlan.subnet)!.len >= 0) {
      const p = parseCidr(vlan.subnet)!;
      dom.prefix = networkOf(p.ip, p.len);
      dom.len = p.len;
    } else if (vlan) {
      const b = baseOf.get(g.id)!;
      const octets = b.ip.split('.');
      const preferred = b.len <= 16 && vlan.id <= 254 ? `${octets[0]}.${octets[1]}.${vlan.id}.0` : undefined;
      const block = blockFor(g, 24, preferred);
      dom.prefix = block.prefix;
      dom.len = block.len;
    } else if (lbInside) {
      // Backends live on private addresses, even in a public group.
      const base = `10.${100 + (idNumber(routed[0].dev.id) % 150)}.0.0`;
      const block = alloc.take(base, 16, 24);
      dom.prefix = block ?? `172.31.${fallback++ % 256}.0`;
      dom.len = 24;
    } else if (routed.length === 2 && members.length === 2) {
      const block = blockFor(g, 30);
      dom.prefix = block.prefix;
      dom.len = block.len;
    } else {
      const block = blockFor(g, 24);
      dom.prefix = block.prefix;
      dom.len = block.len;
    }
    dom.group = g;
    if (vlan) vlanSubnets.set(`${g.id}/${vlan.id}`, `${dom.prefix}/${dom.len}`);
  }

  // ---------- interface addresses ----------

  const rows: IfaceRow[] = [];
  const allIps = new Map<string, string>();
  const manualOf = (s: Spec) => {
    const manualText = s.dev.addr[s.key];
    const manual = manualText ? parseCidr(manualText) : null;
    if (manualText && !manual) warn(`"${manualText}" on ${s.dev.name} isn't a valid address, so an automatic one is used instead.`, s.dev.id);
    return { manual };
  };

  for (const dom of domainList) {
    const taken = new Set<string>();
    const size = 2 ** (32 - dom.len);
    const start = ipToInt(dom.prefix);
    // Manual addresses claim their spots first, so automatic ones can't collide with them.
    const pending = dom.specs.map((s) => ({ s, ...manualOf(s) }));
    for (const p of pending) if (p.manual) taken.add(p.manual.ip);
    const next = (from: number): string | null => {
      for (let i = from; i < size - (size > 2 ? 1 : 0); i++) {
        const ip = intToIp(start + i);
        if (!taken.has(ip)) {
          taken.add(ip);
          return ip;
        }
      }
      return null;
    };
    // Routers first, so the gateway is the familiar .1 whichever was connected first.
    const ordered = [...pending].sort((a, b) => Number(isRouted(b.s.dev)) - Number(isRouted(a.s.dev)));
    for (const p of ordered) {
      const { s, manual } = p;
      let ip: string;
      let len = dom.len;
      if (manual) {
        ip = manual.ip;
        len = manual.len >= 0 ? manual.len : dom.len;
        if (!inPrefix(ip, dom.prefix, dom.len)) {
          warn(`${s.dev.name} has ${ip}, which is outside its network ${dom.prefix}/${dom.len}. Neighbours won't be able to reach it normally.`, s.dev.id);
        }
      } else {
        const hostStart = isRouted(s.dev) || size <= 4 ? 1 : Math.min(10, Math.max(1, size - 3));
        const got = next(hostStart);
        if (!got) {
          warn(`Network ${dom.prefix}/${dom.len} has run out of addresses.`, s.dev.id);
          continue;
        }
        ip = got;
      }
      const scoped = isPrivateIp(ip) ? `${dom.group!.id}/${ip}` : ip;
      if (allIps.has(scoped)) warn(`${ip} is used by both ${allIps.get(scoped)} and ${s.dev.name}.`, s.dev.id);
      allIps.set(scoped, s.dev.name);
      const portObj = s.node.ports[s.port];
      const name = s.vlan !== undefined ? `${portObj.name}.${s.vlan}` : portObj.name;
      s.iface = { name, ip, len, mac: new Rng(`mac:${s.dev.id}:${s.key}`).mac(), port: s.port, vlan: s.vlan };
      s.node.ifs.push(s.iface);
      s.node.routes.push({ prefix: networkOf(ip, len), len, ifName: name, proto: 'connected' });
      const label = dom.vlan ? `VLAN ${dom.vlan}, ${dom.prefix}/${dom.len}` : `${dom.prefix}/${dom.len}`;
      rows.push({ deviceId: s.dev.id, key: s.key, name, network: label, ip, len, manual: !!manual });
    }
  }

  // ---------- roles and NAT ----------

  const domainOfSpec = new Map<Spec, Domain>();
  for (const dom of domainList) for (const s of dom.specs) domainOfSpec.set(s, dom);
  const specsOf = (id: string) => specs.filter((s) => s.dev.id === id && s.iface);

  for (const x of d.devices) {
    if (!isRouted(x) || x.kind === 'gnb') continue;
    const mine = specsOf(x.id);
    const n = nodes.get(x.id)!;
    if (x.kind === 'vpn') {
      mine.forEach((s) => (s.iface!.role = 'outside'));
    } else if (x.kind === 'upf') {
      for (const s of mine) {
        const peer = devOf.get(s.link.a === x.id ? s.link.b : s.link.a)!;
        s.iface!.role = peer.kind === 'gnb' ? 'inside' : 'outside';
      }
    } else if (x.kind === 'lb') {
      for (const s of mine) {
        const hasServers = domainOfSpec.get(s)!.specs.some((o) => o.dev.kind === 'server');
        s.iface!.role = hasServers ? 'inside' : 'outside';
      }
    } else if (group(x).type === 'private') {
      for (const s of mine) {
        const others = domainOfSpec.get(s)!.specs.filter((o) => o.dev !== x);
        const toPublic = others.some((o) => group(o.dev).type === 'public' && isRouted(o.dev));
        s.iface!.role = toPublic ? 'outside' : 'inside';
      }
    }
    const outside = n.ifs.find((i) => i.role === 'outside');
    const wantsNat = x.kind === 'upf' || x.kind === 'vpn' || (x.nat ?? (group(x).type === 'private' && (x.kind === 'router' || x.kind === 'firewall')));
    if (outside && wantsNat) {
      const label = x.kind === 'upf' ? 'carrier-grade NAT' : x.kind === 'vpn' ? 'VPN exit NAT' : `${group(x).name} NAT`;
      n.nat = { publicIp: outside.ip, entries: [], nextPort: new Rng(`nat:${x.id}`).int(20000, 60000), label };
    } else if (outside && group(x).type === 'private' && !wantsNat) {
      warn(`NAT is off on ${x.name}. Private addresses can leave, but replies won't find their way back.`, x.id);
    }
  }

  // ---------- end hosts ----------

  for (const x of d.devices) {
    const n = nodes.get(x.id)!;
    if (!isEnd(x)) continue;
    if (!liveLinks.some((l) => l.a === x.id || l.b === x.id)) info(`${x.name} isn't connected to anything yet.`, x.id);
    const spec = specsOf(x.id)[0];
    if (!spec) continue;
    const dom = domainOfSpec.get(spec)!;
    const autoGw = dom.specs.filter((s) => isRouted(s.dev) && s.iface).map((s) => s.iface!)[0]?.ip;
    let gw = autoGw;
    if (x.gateway) {
      const p = parseCidr(x.gateway);
      if (!p) warn(`"${x.gateway}" isn't a valid gateway on ${x.name}.`, x.id);
      else {
        gw = p.ip;
        if (!inPrefix(gw, spec.iface!.ip, spec.iface!.len)) warn(`${x.name}'s gateway ${gw} is outside its own network, so it can't be reached directly.`, x.id);
      }
    }
    const row = rows.find((r) => r.deviceId === x.id);
    if (row) row.gateway = gw;
    // Operating systems refuse a gateway that isn't on the device's own subnet, and so does this.
    if (gw && inPrefix(gw, spec.iface!.ip, spec.iface!.len)) {
      n.routes.push({ prefix: '0.0.0.0', len: 0, via: gw, ifName: spec.iface!.name, proto: 'static', note: 'default gateway' });
    } else if (gw && !x.gateway) {
      warn(`${x.name}'s address is outside its network, so it can't use the gateway ${gw}.`, x.id);
    } else if (d.devices.some(isRouted)) info(`${x.name}'s network has no router, so it can only reach devices on the same network.`, x.id);
  }

  // ---------- access points ----------

  for (const x of d.devices) {
    if (x.kind !== 'ap') continue;
    const n = nodes.get(x.id)!;
    n.bssid = new Rng(`bssid:${x.id}`).mac();
    n.wifiKeys = new Map();
    for (const l of liveLinks) {
      if (l.a !== x.id && l.b !== x.id) continue;
      const peer = devOf.get(l.a === x.id ? l.b : l.a)!;
      if (!isEnd(peer)) continue;
      const iface = nodes.get(peer.id)!.ifs[0];
      if (iface) n.wifiKeys.set(iface.mac, addKey(`wpa:${peer.id}`, `WPA pairwise key of ${peer.name}`, 'aes-ccm', [peer.id, x.id]));
    }
  }

  // ---------- dynamic routing ----------

  interface Edge { to: DesignDevice; via: string; ifName: string; own: L3If; cost: number }
  const adj = new Map<string, Edge[]>();
  const routers = d.devices.filter((x) => isRouted(x) && x.kind !== 'gnb');
  for (const r of routers) adj.set(r.id, []);
  for (const dom of domainList) {
    const rs = dom.specs.filter((s) => isRouted(s.dev) && s.dev.kind !== 'gnb' && s.iface);
    for (const a of rs) {
      for (const b of rs) {
        if (a.dev === b.dev) continue;
        const cost = a.dev.groupId === b.dev.groupId ? 10 : 100;
        adj.get(a.dev.id)!.push({ to: b.dev, via: b.iface!.ip, ifName: a.iface!.name, own: a.iface!, cost });
      }
    }
  }
  type Reach = { cost: number; first?: Edge; path: DesignDevice[] };
  const spf = (src: DesignDevice, allow: (e: Edge) => boolean): Map<string, Reach> => {
    const dist = new Map<string, Reach>([[src.id, { cost: 0, path: [src] }]]);
    const open = new Set([src.id]);
    while (open.size) {
      let cur = '';
      let best = Infinity;
      for (const id of open) {
        const c = dist.get(id)!.cost;
        if (c < best) {
          best = c;
          cur = id;
        }
      }
      open.delete(cur);
      const at = dist.get(cur)!;
      for (const e of adj.get(cur) ?? []) {
        if (!allow(e)) continue;
        const c = at.cost + e.cost;
        const known = dist.get(e.to.id);
        if (!known || c < known.cost) {
          dist.set(e.to.id, { cost: c, first: at.first ?? e, path: [...at.path, e.to] });
          open.add(e.to.id);
        }
      }
    }
    return dist;
  };

  // Every prefix and the routers directly attached to it.
  const prefixes = new Map<string, { prefix: string; len: number; on: Set<string> }>();
  for (const r of routers) {
    for (const i of nodes.get(r.id)!.ifs) {
      const prefix = networkOf(i.ip, i.len);
      const k = `${prefix}/${i.len}`;
      if (!prefixes.has(k)) prefixes.set(k, { prefix, len: i.len, on: new Set() });
      prefixes.get(k)!.on.add(r.id);
    }
  }

  const privateReach = new Map<string, Map<string, Reach>>();
  for (const r of routers) {
    const n = nodes.get(r.id)!;
    const pub = isPublicRouter(r);
    // Private prefixes never cross into public routers, or out through a NAT edge.
    const priv = pub ? new Map<string, Reach>() : spf(r, (e) => e.own.role !== 'outside' && !isPublicRouter(e.to));
    privateReach.set(r.id, priv);
    const all = spf(r, () => true);

    // Default route: out of our own outside interface, or towards whoever has one.
    let hasDefault = false;
    if (!pub) {
      const outEdge = adj.get(r.id)!.find((e) => e.own.role === 'outside' && isPublicRouter(e.to)) ?? adj.get(r.id)!.find((e) => e.own.role === 'outside');
      if (outEdge) {
        n.routes.push({ prefix: '0.0.0.0', len: 0, via: outEdge.via, ifName: outEdge.ifName, proto: 'static', note: 'default route to the outside' });
        hasDefault = true;
      } else {
        let best: Reach | undefined;
        for (const other of routers) {
          if (other === r) continue;
          const has = nodes.get(other.id)!.ifs.some((i) => i.role === 'outside');
          const reach = priv.get(other.id);
          if (has && reach?.first && (!best || reach.cost < best.cost)) best = reach;
        }
        if (best?.first) {
          n.routes.push({ prefix: '0.0.0.0', len: 0, via: best.first.via, ifName: best.first.ifName, proto: 'static', note: 'default towards the edge' });
          hasDefault = true;
        }
      }
    }

    for (const p of prefixes.values()) {
      if (p.on.has(r.id)) continue;
      const isPriv = isPrivateIp(p.prefix);
      const table = isPriv ? priv : all;
      if (isPriv && pub) continue;
      if (!isPriv && !pub && hasDefault) continue;
      let best: Reach | undefined;
      for (const id of p.on) {
        const reach = table.get(id);
        if (reach?.first && (!best || reach.cost < best.cost)) best = reach;
      }
      if (!best?.first) continue;
      const crosses = best.path.some((x) => x.groupId !== r.groupId);
      const groupsOnPath = [...new Set(best.path.slice(1).map((x) => group(x).name))];
      n.routes.push({
        prefix: p.prefix, len: p.len, via: best.first.via, ifName: best.first.ifName, metric: best.cost,
        proto: crosses && pub ? 'BGP' : 'OSPF',
        note: crosses && pub ? `path through ${groupsOnPath.join(', ')}` : `inside ${group(r).name}`,
      });
    }
  }

  // ---------- firewall rules ----------

  for (const x of d.devices) {
    const n = nodes.get(x.id)!;
    if (x.kind !== 'firewall' && !(x.kind === 'router' && x.rules?.length)) continue;
    const good: FwRule[] = [];
    (x.rules ?? []).forEach((r, i) => {
      const bad = (v?: string) => !!v && (() => {
        const p = parseCidr(v);
        return !p || p.len < 0;
      })();
      if (bad(r.src) || bad(r.dst)) {
        warn(`Rule ${i + 1} on ${x.name} has an address that isn't a valid range, so it's ignored. Use a form like 10.1.0.0/16 or "any".`, x.id);
        return;
      }
      good.push({ ...r, note: r.note || 'Custom rule' });
    });
    n.rules = good;
    n.conntrack = new Set();
    if (x.kind === 'firewall' && !good.some((r) => r.action === 'allow')) warn(`${x.name} has no allow rules, so it blocks all new traffic.`, x.id);
  }

  // ---------- services, DNS, load balancers, VPN ----------

  for (const x of d.devices) {
    const n = nodes.get(x.id)!;
    if (x.kind === 'server') {
      const s = x.services ?? [];
      n.services = [...(s.includes('web') ? WEB : []), ...(s.includes('ssh') ? SSH : []), ...(s.includes('dns') ? DNS : [])];
      if (x.domain) n.domain = x.domain;
      else if (x.name.includes('.')) n.domain = x.name.replace(/[^\w.-]/g, '');
      const ip = n.ifs[0]?.ip;
      if (n.domain && ip) dnsZone.set(n.domain, ip);
    }
  }
  for (const x of d.devices) {
    const n = nodes.get(x.id)!;
    if (x.kind === 'lb') {
      const inner = specsOf(x.id).find((s) => s.iface!.role === 'inside');
      const outer = n.ifs.find((i) => i.role === 'outside') ?? n.ifs[0];
      const backends = inner
        ? domainOfSpec.get(inner)!.specs.filter((s) => s.dev.kind === 'server' && s.iface && nodes.get(s.dev.id)!.services.some((v) => v.port === 443)).map((s) => ({ id: s.dev.id, ip: s.iface!.ip }))
        : [];
      if (backends.length && outer) {
        n.lb = { vip: outer.ip, backends, next: 0, conns: [] };
        n.services = WEB;
        if (x.domain) n.domain = x.domain;
        else if (x.name.includes('.')) n.domain = x.name.replace(/[^\w.-]/g, '');
        if (n.domain) dnsZone.set(n.domain, outer.ip);
      } else {
        warn(`${x.name} needs web servers on a network behind it before it can balance anything.`, x.id);
      }
    }
    if (x.kind === 'vpn') {
      const i = n.ifs[0];
      n.services = [{ proto: 'udp', port: 51820, name: 'WireGuard' }];
      n.routes.push({ prefix: '10.8.0.0', len: 24, proto: 'tunnel', note: 'WireGuard clients', tunnel: { kind: 'wg', label: 'WireGuard to client' } });
      n.vpnPool = { prefix: '10.8.0.0', len: 24, next: 2, peers: [] };
      if (!i) warn(`${x.name} isn't connected yet.`, x.id);
      else if (isPrivateIp(i.ip)) warn(`${x.name} has a private address, so clients on the Internet can't reach it.`, x.id);
      n.domain = x.domain ?? (x.name.includes('.') ? x.name : undefined);
    }
  }

  // ---------- 5G ----------

  let radioCount = 0;
  for (const x of d.devices) {
    if (x.kind !== 'gnb') continue;
    const gnb = nodes.get(x.id)!;
    gnb.teids = new Map();
    gnb.radio = new Map();
    const towerRng = new Rng(`gnb:${x.id}`);
    const backhaul = specsOf(x.id)[0];
    const upf = backhaul ? devOf.get(backhaul.link.a === x.id ? backhaul.link.b : backhaul.link.a) : undefined;
    const upfSpec = upf && specsOf(upf.id).find((s) => s.link === backhaul!.link);
    if (backhaul && upfSpec) {
      gnb.routes.push({
        prefix: '0.0.0.0', len: 0, proto: 'tunnel', note: 'all phone traffic goes to the packet gateway',
        tunnel: { kind: 'gtp', local: backhaul.iface!.ip, peer: upfSpec.iface!.ip, teid: 0, label: 'GTP-U to UPF' },
      });
    } else {
      warn(`${x.name} needs a 5G packet gateway before its phones can reach anything.`, x.id);
    }
    const block = (radioCount++ % 200) + 10;
    let host = 2;
    for (const l of liveLinks) {
      if ((l.a !== x.id && l.b !== x.id) || links.get(l.id)!.medium !== 'nr') continue;
      const phone = devOf.get(l.a === x.id ? l.b : l.a)!;
      const pn = nodes.get(phone.id)!;
      const link = links.get(l.id)!;
      const manualText = phone.addr[l.id];
      const manual = manualText ? parseCidr(manualText) : null;
      if (manualText && !manual) warn(`"${manualText}" on ${phone.name} isn't a valid address.`, phone.id);
      const ip = manual?.ip ?? `100.64.${block}.${host++}`;
      const myPort = link.a.node === phone.id ? link.a.port : link.b.port;
      const towerPort = link.a.node === phone.id ? link.b.port : link.a.port;
      const name = pn.ports[myPort].name;
      pn.ifs.push({ name, ip, len: 32, mac: new Rng(`mac:${phone.id}:${l.id}`).mac(), port: myPort });
      pn.routes.push({ prefix: ip, len: 32, ifName: name, proto: 'connected' });
      pn.routes.push({ prefix: '0.0.0.0', len: 0, ifName: name, proto: 'radio', note: 'everything goes over the radio' });
      rows.push({ deviceId: phone.id, key: l.id, name, network: `5G via ${x.name}`, ip, len: 32, manual: !!manual });
      const keyId = addKey(`pdcp:${phone.id}`, `5G air-interface key of ${phone.name}`, 'aes-ctr', [phone.id, x.id]);
      const rnti = towerRng.int(0x4601, 0xfff0);
      pn.phoneRadio = { rnti, keyId };
      gnb.radio.set(ip, { rnti, keyId, port: towerPort });
      gnb.routes.push({ prefix: ip, len: 32, ifName: gnb.ports[towerPort].name, proto: 'radio', note: phone.name });
      gnb.teids.set(ip, towerRng.int(0x10000, 0xffffff));
      if (upf && upfSpec && backhaul) {
        nodes.get(upf.id)!.routes.push({
          prefix: ip, len: 32, proto: 'tunnel', note: `${phone.name} via ${x.name}`,
          tunnel: { kind: 'gtp', local: upfSpec.iface!.ip, peer: backhaul.iface!.ip, teid: towerRng.int(0x10000, 0xffffff), label: `GTP-U to ${x.name}` },
        });
      }
    }
  }
  for (const x of d.devices) {
    if (x.kind === 'upf' && !nodes.get(x.id)!.ifs.some((i) => i.role === 'outside')) {
      warn(`${x.name} has no link to a router, so phones can't reach the Internet through it.`, x.id);
    }
  }

  // ---------- site-to-site IPsec ----------

  const doneTunnels = new Set<string>();
  for (const x of d.devices) {
    for (const peerId of x.ipsec ?? []) {
      const y = devOf.get(peerId);
      if (!y) continue;
      const pair = [x.id, y.id].sort().join(':');
      if (doneTunnels.has(pair)) continue;
      doneTunnels.add(pair);
      const [nx, ny] = [nodes.get(x.id)!, nodes.get(y.id)!];
      const [ox, oy] = [nx.ifs.find((i) => i.role === 'outside'), ny.ifs.find((i) => i.role === 'outside')];
      if (!ox || !oy) {
        warn(`The IPsec tunnel between ${x.name} and ${y.name} needs both to have a link to a public network.`, x.id);
        continue;
      }
      const behind = (n: NetNode) => n.routes.filter((r) => r.len > 0 && r.len < 30 && !r.tunnel && isPrivateIp(r.prefix)).map((r) => ({ prefix: r.prefix, len: r.len }));
      const [nets1, nets2] = [behind(nx), behind(ny)];
      const overlap = nets1.find((a) => nets2.some((b) => rangesOverlap(a, b)));
      if (overlap) {
        warn(`${x.name} and ${y.name} both use ${overlap.prefix}/${overlap.len}. A tunnel can't route between overlapping networks, so give their groups different ranges.`, x.id);
        continue;
      }
      const keyId = `esp:${pair}`;
      keys.set(keyId, { id: keyId, name: `IPsec key, ${x.name} to ${y.name}`, cipher: 'chacha20-poly1305', bytes: new Rng(`key:${keyId}`).bytes(32), holders: [x.id, y.id] });
      const rng = new Rng(`spi:${pair}`);
      const install = (n: NetNode, local: string, peer: string, peerName: string, nets: { prefix: string; len: number }[], spi: number) => {
        for (const net of nets) {
          const label = `IPsec to ${peerName}`;
          n.routes.push({ prefix: net.prefix, len: net.len, proto: 'tunnel', note: label, tunnel: { kind: 'esp', local, peer, spi, keyId, label } });
          n.rules?.unshift({ action: 'allow', dst: `${net.prefix}/${net.len}`, note: `Automatic: traffic to ${peerName} through IPsec` });
          n.rules?.unshift({ action: 'allow', src: `${net.prefix}/${net.len}`, note: `Automatic: traffic from ${peerName} through IPsec` });
        }
      };
      const spi = rng.int(0x1000, 0xfffffff);
      install(nx, ox.ip, oy.ip, y.name, nets2, spi);
      install(ny, oy.ip, ox.ip, x.name, nets1, spi + 1);
    }
  }

  // ---------- MPLS ----------

  for (const x of d.devices) if (x.kind === 'isp' && group(x).mpls) nodes.get(x.id)!.mpls = true;

  // ---------- routers already know their point-to-point neighbours ----------

  for (const dom of domainList) {
    if (dom.len < 30) continue;
    const both = dom.specs.filter((s) => s.iface);
    if (both.length !== 2) continue;
    both[0].node.arp.set(both[1].iface!.ip, both[1].iface!.mac);
    both[1].node.arp.set(both[0].iface!.ip, both[0].iface!.mac);
  }

  // ---------- sites for the diagram ----------

  const sites: Site[] = d.groups.map((g) => {
    const members = d.devices.filter((x) => x.groupId === g.id);
    const onlyCarriers = members.length > 0 && members.every((x) => x.kind === 'isp');
    const cellular = members.some((x) => x.kind === 'upf' || x.kind === 'gnb');
    const kind: Site['kind'] = onlyCarriers ? 'as' : cellular ? 'carrier' : g.type === 'public' ? 'hosting' : 'lan';
    const crossLink = (x: DesignDevice) => liveLinks.some((l) => (l.a === x.id || l.b === x.id) && devOf.get(l.a === x.id ? l.b : l.a)!.groupId !== g.id);
    const root = members.find((x) => isRouted(x) && crossLink(x)) ?? members.find(isRouted) ?? members.find((x) => x.kind === 'switch') ?? members[0];
    const vlanText = g.vlans.length ? `, ${g.vlans.length} VLAN${g.vlans.length > 1 ? 's' : ''}` : '';
    return { id: g.id, name: g.name, kind, rootId: root?.id, subtitle: `${groupSubnets.get(g.id)}${vlanText}` };
  });

  // ---------- defaults for the send form ----------

  const usable = d.devices.filter((x) => nodes.get(x.id)!.ifs.length && isEnd(x));
  const src = usable.find((x) => x.kind !== 'server') ?? usable[0];
  const dst = usable.find((x) => x !== src && x.kind === 'server' && x.services?.includes('web')) ?? usable.find((x) => x !== src);

  const session = new Rng('session:custom');
  const net: Network = {
    level: 0, seed: 'custom', nodes, links, sites, keys, dnsZone,
    randBytes: (n) => session.bytes(n),
    randInt: (min, max) => session.int(min, max),
    defaults: { src: src?.id ?? '', dst: dst?.id ?? '' },
  };
  return { net, problems, ifaces: rows, groupSubnets, vlanSubnets };
}

const rangesOverlap = (a: { prefix: string; len: number }, b: { prefix: string; len: number }): boolean => {
  const len = Math.min(a.len, b.len);
  return ((ipToInt(a.prefix) & maskOf(len)) >>> 0) === ((ipToInt(b.prefix) & maskOf(len)) >>> 0);
};

