// The network data model: devices, links and the tables a packet's fate depends on.

import type { Bytes } from './bytes';
import type { KeyRing } from './packet';

export type NodeKind =
  | 'pc' | 'laptop' | 'phone' | 'tablet' | 'printer' | 'camera' | 'server'
  | 'switch' | 'ap' | 'router' | 'firewall' | 'isp' | 'gnb' | 'upf' | 'lb' | 'vpn';

export const ENDPOINT_KINDS: ReadonlySet<NodeKind> = new Set<NodeKind>([
  'pc', 'laptop', 'phone', 'tablet', 'printer', 'camera', 'server',
]);
/** Devices that make forwarding decisions on IP addresses. */
export const ROUTED_KINDS: ReadonlySet<NodeKind> = new Set<NodeKind>(['router', 'firewall', 'isp', 'gnb', 'upf', 'lb', 'vpn']);

export const KIND_LABEL: Record<NodeKind, string> = {
  pc: 'Desktop', laptop: 'Laptop', phone: 'Phone', tablet: 'Tablet', printer: 'Printer', camera: 'IP camera',
  server: 'Server', switch: 'Switch', ap: 'Wi-Fi access point', router: 'Router', firewall: 'Firewall',
  isp: 'ISP router', gnb: '5G cell tower', upf: '5G packet gateway', lb: 'Load balancer', vpn: 'VPN server',
};

export type Medium = 'ethernet' | 'fiber' | 'wifi' | 'nr';

export interface Port {
  name: string;
  linkId: string;
  mode: 'access' | 'trunk' | 'routed';
  /** VLAN of an access port. */
  vlan?: number;
  /** Held down by spanning tree, to stop a switching loop. */
  blocked?: boolean;
}

export interface L3If {
  name: string;
  ip: string;
  len: number;
  mac: string;
  port: number;
  /** Set on router sub-interfaces, which tag their frames. */
  vlan?: number;
  role?: 'inside' | 'outside';
}

export type Tunnel =
  | { kind: 'esp'; local: string; peer: string; spi: number; keyId: string; label: string }
  | { kind: 'gtp'; local: string; peer: string; teid: number; label: string }
  | { kind: 'wg'; label: string };

export interface Route {
  prefix: string;
  len: number;
  via?: string;
  ifName?: string;
  proto: 'connected' | 'static' | 'OSPF' | 'BGP' | 'tunnel' | 'radio';
  metric?: number;
  note?: string;
  tunnel?: Tunnel;
}

export interface Service {
  proto: 'tcp' | 'udp';
  port: number;
  name: string;
}

export interface FwRule {
  action: 'allow' | 'deny';
  src?: string; // "prefix/len"
  dst?: string;
  proto?: 'tcp' | 'udp' | 'icmp';
  dports?: number[];
  note: string;
}

interface NatEntry {
  proto: string;
  insideIp: string;
  insidePort: number;
  outsideIp: string;
  outsidePort: number;
  remoteIp: string;
  remotePort: number;
}

interface LbConn {
  proto: string;
  clientIp: string;
  clientPort: number;
  vip: string;
  vipPort: number;
  backendIp: string;
}

interface VpnPeer {
  innerIp: string;
  endpointIp: string;
  endpointPort: number;
  keyId: string;
  receiver: number;
}

interface WgClient {
  innerIp: string;
  serverId: string;
  serverIp: string;
  sport: number;
  keyId: string;
  receiver: number;
}

export interface NetNode {
  id: string;
  kind: NodeKind;
  name: string;
  siteId: string;
  ports: Port[];
  ifs: L3If[];
  routes: Route[];
  arp: Map<string, string>;
  /** Switch/AP forwarding table, keyed "vlan|mac". */
  macTable: Map<string, number>;
  services: Service[];
  // optional capabilities
  bssid?: string;
  /** Wi-Fi client key ids on an AP, by client MAC. */
  wifiKeys?: Map<string, string>;
  nat?: { publicIp: string; entries: NatEntry[]; nextPort: number; label: string };
  rules?: FwRule[];
  conntrack?: Set<string>;
  lb?: { vip: string; backends: { id: string; ip: string }[]; next: number; conns: LbConn[] };
  vpnPool?: { prefix: string; len: number; next: number; peers: VpnPeer[] };
  wgClient?: WgClient;
  /** Uplink tunnel ids by phone IP, on a cell tower. */
  teids?: Map<string, number>;
  /** Radio link details by phone IP, on a cell tower. */
  radio?: Map<string, { rnti: number; keyId: string; port: number }>;
  /** Cell-side details on a phone. */
  phoneRadio?: { rnti: number; keyId: string };
  mpls?: boolean;
  counters: Record<string, number>;
  /** Host names this server answers to. */
  domain?: string;
}

export interface Link {
  id: string;
  a: { node: string; port: number };
  b: { node: string; port: number };
  medium: Medium;
  speed: string;
  siteId?: string;
}

export interface Site {
  id: string;
  name: string;
  kind: 'home' | 'office' | 'branch' | 'hosting' | 'datacenter' | 'carrier' | 'lan' | 'as';
  rootId?: string;
  subtitle: string;
}

export interface Network {
  level: number;
  seed: string;
  nodes: Map<string, NetNode>;
  links: Map<string, Link>;
  sites: Site[];
  keys: KeyRing;
  dnsZone: Map<string, string>;
  /** Session randomness, kept here so replays of a seed match. */
  randBytes: (n: number) => Bytes;
  randInt: (min: number, max: number) => number;
  defaults: { src: string; dst: string };
}

export const nodeList = (net: Network): NetNode[] => [...net.nodes.values()];
export const endpoints = (net: Network): NetNode[] =>
  nodeList(net).filter((n) => (ENDPOINT_KINDS.has(n.kind) || n.kind === 'lb' || n.kind === 'vpn') && n.ifs.length > 0);

export const otherEnd = (link: Link, nodeId: string): { node: string; port: number } =>
  link.a.node === nodeId ? link.b : link.a;

/** Wipe learned state: ARP caches and/or switch MAC tables. */
export function flushCaches(net: Network, what: { arp?: boolean; mac?: boolean }): void {
  for (const n of net.nodes.values()) {
    if (what.arp) n.arp.clear();
    if (what.mac) n.macTable.clear();
  }
}
