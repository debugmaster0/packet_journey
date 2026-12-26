// The packet model. A packet is a stack of layers, outermost first, and encode()
// turns it into the exact bytes on the wire with real lengths, checksums, CRCs and
// ciphertext. Every field is tracked to its byte offset so the UI can link
// field tables to the hex dump.

import {
  concat, crc32, fromHex, hex16, hex8, inetChecksum, ipBytes, macBytes, toHex, u16, u24, u32, u64, u8, utf8,
  type Bytes,
} from './bytes';
import { aesCcm, aesCtr, chachaPoly, counterNonce } from './crypto';

export type Cipher = 'aes-ccm' | 'aes-ctr' | 'chacha20-poly1305';

interface SessionKey {
  id: string;
  /** What a learner would call this key, e.g. "TLS session key". */
  name: string;
  cipher: Cipher;
  bytes: Bytes;
  /** Ids of the nodes that hold this key. */
  holders: string[];
}
export type KeyRing = Map<string, SessionKey>;

interface Base {
  /** Stable identity across rewrites, so diffs can say "this header changed" rather than "replaced". */
  uid: number;
}
export interface EthLayer extends Base { kind: 'eth'; dst: string; src: string; vlan?: number }
export interface WifiLayer extends Base {
  kind: 'wifi'; toDS: boolean; addr1: string; addr2: string; addr3: string; seq: number; pn: number; keyId: string;
}
export interface LlcLayer extends Base { kind: 'llc' }
export interface NrLayer extends Base { kind: 'nr'; rnti: number; sn: number; uplink: boolean; keyId: string }
export interface MplsLayer extends Base { kind: 'mpls'; label: number; ttl: number }
export interface ArpLayer extends Base {
  kind: 'arp'; op: 1 | 2; senderMac: string; senderIp: string; targetMac: string; targetIp: string;
}
export interface Ipv4Layer extends Base {
  kind: 'ipv4'; src: string; dst: string; ttl: number; id: number; dscp: number;
}
export interface TcpLayer extends Base {
  kind: 'tcp'; sport: number; dport: number; seq: number; ack: number; flags: string[]; window: number;
}
export interface UdpLayer extends Base { kind: 'udp'; sport: number; dport: number }
export interface IcmpLayer extends Base {
  kind: 'icmp'; type: number; code: number; id: number; seq: number; data: string;
  /** For ICMP errors: the start of the packet that caused the error. */
  quoted?: Layer[];
}
export interface EspLayer extends Base { kind: 'esp'; spi: number; seq: number; keyId: string }
export interface WgLayer extends Base { kind: 'wg'; receiver: number; counter: number; keyId: string }
export interface GtpLayer extends Base { kind: 'gtp'; teid: number }
export interface TlsLayer extends Base { kind: 'tls'; counter: number; keyId: string }
export interface QuicLayer extends Base { kind: 'quic'; dcid: string; pn: number; keyId: string }
export interface SshLayer extends Base { kind: 'ssh'; counter: number; keyId: string }
export interface DnsLayer extends Base {
  kind: 'dns'; id: number; response: boolean; qname: string; answer?: string; rcode: number;
}
export interface AppLayer extends Base { kind: 'app'; proto: string; text: string }

export type Layer =
  | EthLayer | WifiLayer | LlcLayer | NrLayer | MplsLayer | ArpLayer | Ipv4Layer | TcpLayer | UdpLayer | IcmpLayer
  | EspLayer | WgLayer | GtpLayer | TlsLayer | QuicLayer | SshLayer | DnsLayer | AppLayer;
export type Stack = readonly Layer[];

let nextUid = 1;
/** Create a layer with a fresh identity. */
export const mk = <T extends Layer>(layer: Omit<T, 'uid'>): T => ({ ...layer, uid: nextUid++ }) as T;

export type Tone = 'link' | 'radio' | 'label' | 'net' | 'transport' | 'tunnel' | 'crypto' | 'app';

export const LAYER_META: Record<Layer['kind'], { name: string; osi: number; tone: Tone; blurb: string }> = {
  eth: { name: 'Ethernet', osi: 2, tone: 'link', blurb: 'Gets the frame across this one cable. Replaced at every router.' },
  wifi: { name: '802.11 Wi-Fi', osi: 2, tone: 'radio', blurb: 'Gets the frame across the air between a station and an access point, encrypted with WPA.' },
  llc: { name: 'LLC/SNAP', osi: 2, tone: 'radio', blurb: 'A short shim telling the receiver that IPv4 comes next (Wi-Fi has no EtherType field of its own).' },
  nr: { name: '5G NR radio', osi: 2, tone: 'radio', blurb: 'Gets data across the air between a phone and a cell tower. Its PDCP sublayer does the encryption.' },
  mpls: { name: 'MPLS label', osi: 2.5, tone: 'label', blurb: 'A short label that lets carrier routers forward without reading the IP header.' },
  arp: { name: 'ARP', osi: 2.5, tone: 'net', blurb: 'Finds the MAC address that belongs to an IP address on the local network.' },
  ipv4: { name: 'IPv4', osi: 3, tone: 'net', blurb: 'Carries the packet end to end across networks, using addresses that routers understand.' },
  tcp: { name: 'TCP', osi: 4, tone: 'transport', blurb: 'Reliable, ordered byte stream between two ports.' },
  udp: { name: 'UDP', osi: 4, tone: 'transport', blurb: 'Minimal, connectionless datagrams between two ports.' },
  icmp: { name: 'ICMP', osi: 3, tone: 'net', blurb: 'Network diagnostics and error messages, including ping.' },
  esp: { name: 'IPsec ESP', osi: 3, tone: 'crypto', blurb: 'Encrypts a whole IP packet so two gateways can tunnel it over the Internet.' },
  wg: { name: 'WireGuard', osi: 3, tone: 'crypto', blurb: 'A VPN tunnel: encrypts a whole IP packet and sends it inside UDP.' },
  gtp: { name: 'GTP-U tunnel', osi: 4, tone: 'tunnel', blurb: 'Carries a phone\'s packet through the mobile core, from the tower to the packet gateway.' },
  tls: { name: 'TLS 1.3', osi: 6, tone: 'crypto', blurb: 'End-to-end encryption between client and server. Only the two endpoints hold the key.' },
  quic: { name: 'QUIC', osi: 4, tone: 'crypto', blurb: 'Encrypted transport over UDP, used by HTTP/3. Only the two endpoints hold the key.' },
  ssh: { name: 'SSH', osi: 6, tone: 'crypto', blurb: 'Encrypted remote shell session. Only the two endpoints hold the key.' },
  dns: { name: 'DNS', osi: 7, tone: 'app', blurb: 'Looks up the IP address for a name. Classic DNS is unencrypted.' },
  app: { name: 'Application data', osi: 7, tone: 'app', blurb: 'What the application actually wanted to send.' },
};

export const isSealing = (l: Layer): l is WifiLayer | NrLayer | EspLayer | WgLayer | TlsLayer | QuicLayer | SshLayer =>
  'keyId' in l;

// ---------- field description ----------

interface Field {
  key: string;
  label: string;
  bytes: Bytes;
  value: string;
  desc: string;
}
export interface EncodedField extends Field {
  start: number;
  /** Encrypted on the wire: `bytes` holds plaintext, and the wire holds ciphertext at the same offset. */
  sealed: boolean;
  /** True for the field that covers a whole encrypted body; overlaps inner fields. */
  body?: boolean;
}
export interface EncodedLayer {
  layer: Layer;
  index: number;
  fields: EncodedField[];
  start: number;
  length: number;
  /** Keys needed, outermost first, to read this layer's fields. Empty means it travels in the clear. */
  sealedBy: string[];
}
export interface Encoded {
  bytes: Bytes;
  layers: EncodedLayer[];
}

const f = (key: string, label: string, bytes: Bytes, value: string | number, desc: string): Field => ({
  key, label, bytes, value: String(value), desc,
});

const ETHERTYPE_NAME: Record<number, string> = { 0x0800: 'IPv4', 0x0806: 'ARP', 0x8847: 'MPLS' };
const etherTypeOf = (next?: Layer): number =>
  next?.kind === 'arp' ? 0x0806 : next?.kind === 'mpls' ? 0x8847 : 0x0800;
const IP_PROTO_NAME: Record<number, string> = { 1: 'ICMP', 4: 'IPv4-in-IPv4', 6: 'TCP', 17: 'UDP', 50: 'ESP' };
const ipProtoOf = (next?: Layer): number => {
  switch (next?.kind) {
    case 'tcp': return 6;
    case 'udp': return 17;
    case 'icmp': return 1;
    case 'esp': return 50;
    default: return 0;
  }
};

const PORT_NAMES: Record<number, string> = {
  22: 'SSH', 53: 'DNS', 80: 'HTTP', 443: 'HTTPS', 853: 'DNS-over-TLS', 2152: 'GTP-U', 51820: 'WireGuard',
};
const portText = (p: number): string => (PORT_NAMES[p] ? `${p} (${PORT_NAMES[p]})` : String(p));

interface Parts {
  head: Field[];
  sealed?: { keyId: string; trailer: Field[]; tagLen: number; nonce: (head: Bytes) => Bytes; aad: (head: Bytes) => Bytes; ctrIv?: Bytes };
  tail?: (soFar: Bytes) => Field[];
}

const pseudoHeader = (ip: Ipv4Layer, proto: number, len: number): Bytes =>
  concat(ipBytes(ip.src), ipBytes(ip.dst), u8(0), u8(proto), u16(len));

function dnsName(name: string): Bytes {
  const labels = name.split('.').filter(Boolean);
  return concat(...labels.map((l) => concat(u8(l.length), utf8(l.slice(0, 63)))), u8(0));
}

function describe(l: Layer, payload: Bytes, next: Layer | undefined, ip: Ipv4Layer | undefined, rings: KeyRing): Parts {
  switch (l.kind) {
    case 'eth': {
      const et = etherTypeOf(next);
      const head = [
        f('dst', 'Destination MAC', macBytes(l.dst), l.dst, 'The next device on this link. Switches forward on this field. It changes at every router.'),
        f('src', 'Source MAC', macBytes(l.src), l.src, 'The device that put this frame on this cable, which is usually not the original sender.'),
      ];
      if (l.vlan !== undefined) {
        head.push(f('tag', '802.1Q VLAN tag', concat(u16(0x8100), u16(l.vlan & 0xfff)), `VLAN ${l.vlan}`, 'Marks which virtual LAN this frame belongs to. Only present on trunk links between switches and routers.'));
      }
      head.push(f('ethertype', 'EtherType', u16(et), `${hex16(et)} (${ETHERTYPE_NAME[et]})`, 'Which protocol is inside this frame.'));
      return {
        head,
        tail: (soFar) => {
          const crc = crc32(soFar);
          const b = u32(crc).reverse();
          return [f('fcs', 'Frame check sequence', b, '0x' + toHex(b), 'CRC-32 over the whole frame, so the receiver can detect corruption on this link. Recomputed for every link.')];
        },
      };
    }
    case 'wifi': {
      const fc = Uint8Array.of(0x88, (l.toDS ? 0x01 : 0x02) | 0x40);
      const [a1, a2, a3] = l.toDS ? ['BSSID (AP)', 'Source', 'Destination'] : ['Destination', 'BSSID (AP)', 'Source'];
      const pn = u64(l.pn).slice(2); // 48-bit packet number, big-endian
      const ccmp = Uint8Array.of(pn[5], pn[4], 0, 0x20, pn[3], pn[2], pn[1], pn[0]);
      const head = [
        f('fc', 'Frame control', fc, `QoS data, ${l.toDS ? 'To-DS' : 'From-DS'}, protected`, 'Frame type and direction. To-DS means station to AP, From-DS means AP to station. "Protected" means the body is encrypted.'),
        f('duration', 'Duration', u16(44), '44 µs', 'How long other radios should stay quiet. The air is a shared medium, so stations politely take turns.'),
        f('addr1', `Address 1: ${a1}`, macBytes(l.addr1), l.addr1, 'Wi-Fi frames carry three addresses because the radio receiver and the final destination can differ.'),
        f('addr2', `Address 2: ${a2}`, macBytes(l.addr2), l.addr2, 'The radio transmitter, or where the AP got the frame from.'),
        f('addr3', `Address 3: ${a3}`, macBytes(l.addr3), l.addr3, 'The address on the far side of the AP. This is how Wi-Fi maps onto Ethernet\'s source and destination.'),
        f('seqctl', 'Sequence control', u16((l.seq & 0xfff) << 4), l.seq, 'Lets the receiver detect retransmitted frames.'),
        f('qos', 'QoS control', u16(0), 'best effort', 'Traffic priority class.'),
        f('ccmp', 'CCMP header', ccmp, `PN ${l.pn}`, 'Packet number: a counter that is never reused with the same key, which blocks replay attacks.'),
      ];
      return {
        head,
        sealed: {
          keyId: l.keyId,
          trailer: [],
          tagLen: 8,
          nonce: () => concat(u8(0), macBytes(l.addr2), pn),
          aad: () => concat(Uint8Array.of(0x88, (l.toDS ? 0x01 : 0x02) | 0x40), macBytes(l.addr1), macBytes(l.addr2), macBytes(l.addr3), u16(0), u16(0)),
        },
        tail: (soFar) => {
          const b = u32(crc32(soFar)).reverse();
          return [f('fcs', 'Frame check sequence', b, '0x' + toHex(b), 'CRC-32 over the whole frame, covering this one radio transmission.')];
        },
      };
    }
    case 'llc':
      return {
        head: [
          f('dsap', 'DSAP / SSAP / control', Uint8Array.of(0xaa, 0xaa, 0x03), 'SNAP', 'Marks this as an LLC/SNAP header.'),
          f('oui', 'Organization code', u24(0), '00:00:00', 'Zero means the next field is a normal EtherType.'),
          f('ethertype', 'EtherType', u16(etherTypeOf(next)), `${hex16(etherTypeOf(next))} (${ETHERTYPE_NAME[etherTypeOf(next)]})`, 'Which protocol is inside.'),
        ],
      };
    case 'nr': {
      const dir = l.uplink ? 0 : 1;
      const iv = concat(u32(l.sn), Uint8Array.of((1 << 3) | (dir << 2), 0, 0, 0), new Uint8Array(8));
      return {
        head: [
          f('rnti', 'C-RNTI', u16(l.rnti), hex16(l.rnti), 'The temporary radio ID of this phone within the cell. It stands in for the permanent subscriber identity, for privacy.'),
          f('bearer', 'Logical channel', u8(4), 'DRB 1', 'Which radio bearer (user-data pipe) this belongs to.'),
          f('sn', 'PDCP sequence number', u24(0x800000 | (l.sn & 0x3ffff)), l.sn, 'Counter that feeds the cipher, so every radio packet encrypts differently.'),
        ],
        sealed: { keyId: l.keyId, trailer: [], tagLen: 0, nonce: () => iv, aad: () => new Uint8Array(0), ctrIv: iv },
      };
    }
    case 'mpls': {
      const word = ((l.label & 0xfffff) * 4096 + (1 << 8) + (l.ttl & 0xff)) >>> 0;
      return { head: [f('entry', 'Label entry', u32(word), `label ${l.label}, TTL ${l.ttl}`, 'Carrier routers swap this 20-bit label at each hop, using a simple lookup table. The bottom-of-stack bit is set and the IP packet follows.')] };
    }
    case 'arp':
      return {
        head: [
          f('hw', 'Hardware / protocol type', concat(u16(1), u16(0x0800), u8(6), u8(4)), 'Ethernet / IPv4', 'ARP can map any address type. This is the standard combination.'),
          f('op', 'Operation', u16(l.op), l.op === 1 ? '1 (who-has request)' : '2 (is-at reply)', 'A request asks who has an IP address. A reply answers with a MAC address.'),
          f('smac', 'Sender MAC', macBytes(l.senderMac), l.senderMac, 'The asker\'s MAC address. Every host that sees this can also cache it.'),
          f('sip', 'Sender IP', ipBytes(l.senderIp), l.senderIp, 'The asker\'s IP address.'),
          f('tmac', 'Target MAC', macBytes(l.targetMac), l.targetMac, 'All zeroes in a request: this is the unknown being asked for.'),
          f('tip', 'Target IP', ipBytes(l.targetIp), l.targetIp, 'The IP address whose MAC is wanted.'),
        ],
      };
    case 'ipv4': {
      const total = 20 + payload.length;
      const proto = ipProtoOf(next);
      const mk16 = (ck: number) =>
        concat(u8(0x45), u8(l.dscp << 2), u16(total), u16(l.id), u16(0x4000), u8(l.ttl), u8(proto), u16(ck), ipBytes(l.src), ipBytes(l.dst));
      const ck = inetChecksum(mk16(0));
      return {
        head: [
          f('verihl', 'Version / header length', u8(0x45), 'IPv4, 20 bytes', 'Always 0x45 for a plain IPv4 header.'),
          f('dscp', 'DSCP / ECN', u8(l.dscp << 2), l.dscp, 'Priority marking that routers can use for quality of service.'),
          f('len', 'Total length', u16(total), `${total} bytes`, 'Size of this IP packet, including its header.'),
          f('id', 'Identification', u16(l.id), hex16(l.id), 'Used to reassemble fragments.'),
          f('frag', 'Flags / fragment offset', u16(0x4000), "Don't Fragment", 'DF means routers must not split this packet.'),
          f('ttl', 'Time to live', u8(l.ttl), l.ttl, 'Every router subtracts 1, and the packet is discarded at 0. This stops packets looping forever.'),
          f('proto', 'Protocol', u8(proto), `${proto} (${IP_PROTO_NAME[proto] ?? '?'})`, 'What is inside this IP packet.'),
          f('checksum', 'Header checksum', u16(ck), hex16(ck), 'Covers this header only. It must be recomputed whenever a field like TTL or an address changes.'),
          f('src', 'Source IP', ipBytes(l.src), l.src, 'Who sent this packet. Normally fixed end to end, unless NAT rewrites it.'),
          f('dst', 'Destination IP', ipBytes(l.dst), l.dst, 'Where it is going. Routers make their decision on this field.'),
        ],
      };
    }
    case 'tcp': {
      const FLAG_BITS: Record<string, number> = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16 };
      const bits = l.flags.reduce((n, x) => n | FLAG_BITS[x], 0);
      const build = (ck: number) =>
        concat(u16(l.sport), u16(l.dport), u32(l.seq), u32(l.ack), Uint8Array.of(0x50, bits), u16(l.window), u16(ck), u16(0));
      const pseudo = ip ? pseudoHeader(ip, 6, 20 + payload.length) : new Uint8Array(0);
      const ck = inetChecksum(pseudo, build(0), payload);
      return {
        head: [
          f('sport', 'Source port', u16(l.sport), portText(l.sport), 'Identifies the sending application. NAT may rewrite this.'),
          f('dport', 'Destination port', u16(l.dport), portText(l.dport), 'Identifies the receiving service.'),
          f('seq', 'Sequence number', u32(l.seq), l.seq >>> 0, 'Position of this data in the byte stream.'),
          f('ack', 'Acknowledgment', u32(l.ack), l.ack >>> 0, 'The next byte expected from the other side.'),
          f('flags', 'Offset / flags', Uint8Array.of(0x50, bits), l.flags.join(', '), 'Control bits. PSH+ACK marks data on a connection that is already established. RST aborts a connection.'),
          f('window', 'Window', u16(l.window), l.window, 'How many more bytes the receiver can accept (flow control).'),
          f('checksum', 'Checksum', u16(ck), hex16(ck), 'Covers the segment and also the IP addresses, so NAT must recompute it when rewriting an address.'),
          f('urg', 'Urgent pointer', u16(0), 0, 'Rarely used.'),
        ],
      };
    }
    case 'udp': {
      const len = 8 + payload.length;
      const pseudo = ip ? pseudoHeader(ip, 17, len) : new Uint8Array(0);
      const ck = inetChecksum(pseudo, u16(l.sport), u16(l.dport), u16(len), u16(0), payload) || 0xffff;
      return {
        head: [
          f('sport', 'Source port', u16(l.sport), portText(l.sport), 'Identifies the sending application. NAT may rewrite this.'),
          f('dport', 'Destination port', u16(l.dport), portText(l.dport), 'Identifies the receiving service.'),
          f('len', 'Length', u16(len), `${len} bytes`, 'Header plus data.'),
          f('checksum', 'Checksum', u16(ck), hex16(ck), 'Covers the datagram and also the IP addresses, so NAT must recompute it when rewriting an address.'),
        ],
      };
    }
    case 'icmp': {
      const data = l.quoted ? encode(l.quoted, rings).bytes.slice(0, 28) : utf8(l.data);
      const rest = l.quoted ? u32(0) : concat(u16(l.id), u16(l.seq));
      const ck = inetChecksum(u8(l.type), u8(l.code), u16(0), rest, data);
      const typeName: Record<number, string> = {
        0: 'Echo reply', 3: 'Destination unreachable', 8: 'Echo request', 11: 'Time exceeded',
      };
      const head = [
        f('type', 'Type', u8(l.type), `${l.type} (${typeName[l.type] ?? '?'})`, 'The kind of ICMP message.'),
        f('code', 'Code', u8(l.code), l.code, 'Further detail within the type.'),
        f('checksum', 'Checksum', u16(ck), hex16(ck), 'Covers the whole ICMP message.'),
      ];
      if (l.quoted) {
        head.push(f('rest', 'Unused', rest, '0', 'Reserved in this message type.'));
        head.push(f('data', 'Quoted packet', data, `${data.length} bytes of the original`, 'The first bytes of the packet that caused this error, so the sender can work out which connection it belongs to.'));
      } else {
        head.push(f('idseq', 'Identifier / sequence', rest, `id ${l.id}, seq ${l.seq}`, 'Matches replies to requests. NAT rewrites the identifier as if it were a port.'));
        head.push(f('data', 'Payload', data, JSON.stringify(l.data), 'Echo payload. The reply must return it unchanged.'));
      }
      return { head };
    }
    case 'esp':
      return {
        head: [
          f('spi', 'SPI', u32(l.spi), '0x' + l.spi.toString(16), 'Security Parameters Index: tells the receiver which tunnel and key to use.'),
          f('seq', 'Sequence number', u32(l.seq), l.seq, 'Counter used to reject replayed packets.'),
          f('iv', 'IV', u64(l.seq), toHex(u64(l.seq)), 'Makes each encryption unique. It can be public, but must never repeat.'),
        ],
        sealed: {
          keyId: l.keyId,
          tagLen: 16,
          trailer: (() => {
            const pad = (4 - ((payload.length + 2) % 4)) % 4;
            const padBytes = Uint8Array.from({ length: pad }, (_, i) => i + 1);
            return [
              f('pad', 'Padding', padBytes, `${pad} bytes`, 'Aligns the encrypted data. It also slightly hides the true length.'),
              f('padlen', 'Pad length', u8(pad), pad, 'How many padding bytes to remove.'),
              f('nexthdr', 'Next header', u8(4), '4 (IPv4)', 'What is inside: a complete original IP packet. Encrypted, so even the protocol is hidden.'),
            ];
          })(),
          nonce: () => concat(u32(l.spi), u64(l.seq)),
          aad: (h) => h.slice(0, 8),
        },
      };
    case 'wg':
      return {
        head: [
          f('type', 'Message type', Uint8Array.of(4, 0, 0, 0), '4 (transport data)', 'Marks this as encrypted tunnel data.'),
          f('receiver', 'Receiver index', u32(l.receiver), '0x' + l.receiver.toString(16), 'Tells the peer which session key to use.'),
          f('counter', 'Counter', u64(l.counter).reverse(), l.counter, 'Nonce and replay protection.'),
        ],
        sealed: { keyId: l.keyId, tagLen: 16, trailer: [], nonce: () => counterNonce(l.counter), aad: () => new Uint8Array(0) },
      };
    case 'gtp':
      return {
        head: [
          f('flags', 'Version / flags', u8(0x30), 'GTPv1', 'GTP user-plane header.'),
          f('type', 'Message type', u8(0xff), '255 (T-PDU)', 'This message carries a user packet.'),
          f('len', 'Length', u16(payload.length), `${payload.length} bytes`, 'Size of the carried packet.'),
          f('teid', 'Tunnel ID (TEID)', u32(l.teid), '0x' + l.teid.toString(16), 'Identifies this phone\'s data session, so the packet gateway can find it even as the phone moves between towers.'),
        ],
      };
    case 'tls': {
      const len = payload.length + 1 + 16;
      return {
        head: [
          f('type', 'Record type', u8(23), '23 (application data)', 'TLS 1.3 labels all encrypted records as application data, which hides the real type.'),
          f('version', 'Legacy version', u16(0x0303), '0x0303', 'Always 0x0303 for compatibility with older middleboxes.'),
          f('len', 'Record length', u16(len), `${len} bytes`, 'Size of the ciphertext and tag. The length is visible to everyone, even though the content is not.'),
        ],
        sealed: {
          keyId: l.keyId,
          tagLen: 16,
          trailer: [f('ctype', 'Inner content type', u8(23), '23 (application data)', 'The real record type, hidden inside the encryption.')],
          nonce: () => counterNonce(l.counter),
          aad: (h) => h.slice(0, 5),
        },
      };
    }
    case 'quic':
      return {
        head: [
          f('flags', 'Header flags', u8(0x41), 'short header', 'Short-header QUIC packet. In real QUIC these bits are also masked by header protection.'),
          f('dcid', 'Destination connection ID', fromHex(l.dcid), l.dcid, 'Identifies the connection, so it can survive a change of IP address, like moving from Wi-Fi to 5G.'),
          f('pn', 'Packet number', u16(l.pn), l.pn, 'Counter used as the encryption nonce.'),
        ],
        sealed: { keyId: l.keyId, tagLen: 16, trailer: [], nonce: () => counterNonce(l.pn), aad: (h) => h },
      };
    case 'ssh': {
      const pad = 8 - ((payload.length + 5) % 8 || 8) + 4;
      return {
        head: [
          f('len', 'Packet length', u32(payload.length + pad), payload.length + pad, 'Size of the SSH packet. Real OpenSSH also encrypts this field.'),
        ],
        sealed: {
          keyId: l.keyId,
          tagLen: 16,
          trailer: [f('padding', 'Random padding', new Uint8Array(pad), `${pad} bytes`, 'Hides the exact length of what you typed.')],
          nonce: () => counterNonce(l.counter),
          aad: (h) => h,
        },
      };
    }
    case 'dns': {
      const flags = l.response ? 0x8180 | l.rcode : 0x0100;
      const q = concat(dnsName(l.qname), u16(1), u16(1));
      const head = [
        f('id', 'Transaction ID', u16(l.id), hex16(l.id), 'Matches a response to its query.'),
        f('flags', 'Flags', u16(flags), l.response ? (l.rcode ? 'response, name not found' : 'response, no error') : 'standard query, recursion desired', 'Is this a query or a response, and how did it go?'),
        f('counts', 'Section counts', concat(u16(1), u16(l.answer ? 1 : 0), u16(0), u16(0)), `${l.answer ? 1 : 0} answer(s)`, 'Number of records in each section.'),
        f('question', 'Question', q, `${l.qname} A IN`, 'The name being looked up, readable by anyone on the path unless DNS runs inside TLS.'),
      ];
      if (l.answer) {
        head.push(f('answer', 'Answer', concat(u16(0xc00c), u16(1), u16(1), u32(300), u16(4), ipBytes(l.answer)), `${l.answer}, TTL 300 s`, 'The resolved address, which may be cached for 300 seconds.'));
      }
      return { head };
    }
    case 'app':
      return { head: [f('data', l.proto, utf8(l.text), JSON.stringify(l.text), 'The application data itself. Anyone who can read this field can read your message.')] };
  }
}

function seal(l: Layer, parts: NonNullable<Parts['sealed']>, head: Bytes, plain: Bytes, rings: KeyRing): Bytes {
  const key = rings.get(parts.keyId);
  if (!key) throw new Error(`Unknown key ${parts.keyId} for layer ${l.kind}`);
  switch (key.cipher) {
    case 'aes-ccm':
      return aesCcm(key.bytes.slice(0, 16), parts.nonce(head), parts.aad(head), plain, parts.tagLen);
    case 'aes-ctr':
      return aesCtr(key.bytes.slice(0, 16), parts.ctrIv!, plain);
    case 'chacha20-poly1305':
      return chachaPoly(key.bytes, parts.nonce(head), parts.aad(head), plain);
  }
}

/** Encode a stack (outermost layer first) into its bytes on the wire. */
export function encode(stack: Stack, rings: KeyRing): Encoded {
  const build = (i: number): Encoded => {
    if (i >= stack.length) return { bytes: new Uint8Array(0), layers: [] };
    const l = stack[i];
    const inner = build(i + 1);
    let ip: Ipv4Layer | undefined;
    for (let j = i - 1; j >= 0; j--) {
      const c = stack[j];
      if (c.kind === 'ipv4') {
        ip = c;
        break;
      }
    }
    const parts = describe(l, inner.bytes, stack[i + 1], ip, rings);
    const head = concat(...parts.head.map((x) => x.bytes));
    const fields: EncodedField[] = [];
    let at = 0;
    for (const x of parts.head) {
      fields.push({ ...x, start: at, sealed: false });
      at += x.bytes.length;
    }
    let body: Bytes = inner.bytes;
    const shift = head.length;
    if (parts.sealed) {
      const trailerBytes = concat(...parts.sealed.trailer.map((x) => x.bytes));
      const plain = concat(inner.bytes, trailerBytes);
      body = seal(l, parts.sealed, head, plain, rings);
      const ctLen = plain.length;
      fields.push({
        key: 'ciphertext', label: 'Encrypted body', bytes: body.slice(0, ctLen),
        value: `${ctLen} bytes of ciphertext`,
        desc: `Unreadable without the key (${rings.get(parts.sealed.keyId)!.name}).`,
        start: at, sealed: false, body: true,
      });
      let tAt = at + inner.bytes.length;
      for (const x of parts.sealed.trailer) {
        fields.push({ ...x, start: tAt, sealed: true });
        tAt += x.bytes.length;
      }
      at += ctLen;
      if (parts.sealed.tagLen) {
        fields.push({
          key: 'tag', label: 'Authentication tag', bytes: body.slice(ctLen), value: `${parts.sealed.tagLen} bytes`,
          desc: 'A cryptographic checksum. If anyone alters a single bit of the ciphertext, verification fails and the receiver discards the data.',
          start: at, sealed: false,
        });
        at += parts.sealed.tagLen;
      }
    } else {
      at += inner.bytes.length;
    }
    let bytes = concat(head, body);
    if (parts.tail) {
      for (const x of parts.tail(bytes)) {
        fields.push({ ...x, start: at, sealed: false });
        at += x.bytes.length;
      }
      bytes = concat(bytes, ...parts.tail(bytes).map((x) => x.bytes));
    }
    const sealingKey = parts.sealed?.keyId;
    const innerLayers = inner.layers.map((il) => ({
      ...il,
      start: il.start + shift,
      fields: il.fields.map((x) => ({ ...x, start: x.start + shift, sealed: x.sealed || !!sealingKey })),
      sealedBy: sealingKey ? [sealingKey, ...il.sealedBy] : il.sealedBy,
    }));
    return {
      bytes,
      layers: [{ layer: l, index: i, fields, start: 0, length: bytes.length, sealedBy: [] }, ...innerLayers],
    };
  };
  return build(0);
}

/** One-line summary used in stack diagrams and timelines. */
export function layerSummary(l: Layer): string {
  switch (l.kind) {
    case 'eth': return `${l.src} → ${l.dst}${l.vlan !== undefined ? `, VLAN ${l.vlan}` : ''}`;
    case 'wifi': return l.toDS ? `${l.addr2} → AP ${l.addr1}` : `AP ${l.addr2} → ${l.addr1}`;
    case 'llc': return 'IPv4 follows';
    case 'nr': return `C-RNTI ${hex16(l.rnti)}, ${l.uplink ? 'uplink' : 'downlink'}`;
    case 'mpls': return `label ${l.label}`;
    case 'arp': return l.op === 1 ? `who has ${l.targetIp}? tell ${l.senderIp}` : `${l.senderIp} is at ${l.senderMac}`;
    case 'ipv4': return `${l.src} → ${l.dst}, TTL ${l.ttl}`;
    case 'tcp': return `${l.sport} → ${l.dport} [${l.flags.join(', ')}]`;
    case 'udp': return `${l.sport} → ${l.dport}`;
    case 'icmp': return l.type === 8 ? 'echo request' : l.type === 0 ? 'echo reply' : l.type === 11 ? 'time exceeded' : 'destination unreachable';
    case 'esp': return `SPI ${hex8(l.spi & 0xff)}…, seq ${l.seq}`;
    case 'wg': return `peer ${hex8(l.receiver & 0xff)}…, counter ${l.counter}`;
    case 'gtp': return `TEID 0x${l.teid.toString(16)}`;
    case 'tls': return 'application data record';
    case 'quic': return `conn ${l.dcid.slice(0, 8)}…`;
    case 'ssh': return 'encrypted channel data';
    case 'dns': return l.response ? `${l.qname} = ${l.answer ?? 'not found'}` : `query ${l.qname}`;
    case 'app': return `"${l.text.split('\r\n')[0].slice(0, 40)}"`;
  }
}
