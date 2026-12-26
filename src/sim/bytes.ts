// Small byte-level helpers shared by the packet encoder and the simulator.

export type Bytes = Uint8Array;

export const concat = (...parts: Bytes[]): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};

export const u8 = (n: number): Bytes => Uint8Array.of(n & 0xff);
export const u16 = (n: number): Bytes => Uint8Array.of((n >>> 8) & 0xff, n & 0xff);
export const u24 = (n: number): Bytes => Uint8Array.of((n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
export const u32 = (n: number): Bytes =>
  Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
export const u64 = (n: number): Bytes => {
  const hi = Math.floor(n / 2 ** 32);
  return concat(u32(hi), u32(n >>> 0));
};

export const utf8 = (s: string): Bytes => new TextEncoder().encode(s);
export const fromUtf8 = (b: Bytes): string => new TextDecoder().decode(b);

export const toHex = (b: Bytes, sep = ''): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, '0')).join(sep);

export const fromHex = (s: string): Bytes => {
  const clean = s.replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(clean.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
};

export const hex16 = (n: number): string => '0x' + n.toString(16).padStart(4, '0');
export const hex8 = (n: number): string => '0x' + n.toString(16).padStart(2, '0');

export const bytesEqual = (a: Bytes, b: Bytes): boolean =>
  a.length === b.length && a.every((v, i) => v === b[i]);

/** The 16-bit one's-complement checksum used by IPv4, ICMP, TCP and UDP (RFC 1071). */
export function inetChecksum(...parts: Bytes[]): number {
  const data = concat(...parts);
  let sum = 0;
  for (let i = 0; i + 1 < data.length; i += 2) sum += (data[i] << 8) | data[i + 1];
  if (data.length % 2) sum += data[data.length - 1] << 8;
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return ~sum & 0xffff;
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

/** IEEE CRC-32, as used by the Ethernet and 802.11 frame check sequence. */
export function crc32(data: Bytes): number {
  let c = 0xffffffff;
  for (const b of data) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// ---------- addresses ----------

export const ipToInt = (ip: string): number =>
  ip.split('.').reduce((acc, o) => ((acc << 8) | Number(o)) >>> 0, 0);
export const intToIp = (n: number): string =>
  [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
export const ipBytes = (ip: string): Bytes => Uint8Array.from(ip.split('.').map(Number));
export const macBytes = (mac: string): Bytes => Uint8Array.from(mac.split(':').map((x) => parseInt(x, 16)));

export const maskOf = (len: number): number => (len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0);
export const inPrefix = (ip: string, prefix: string, len: number): boolean =>
  ((ipToInt(ip) & maskOf(len)) >>> 0) === ((ipToInt(prefix) & maskOf(len)) >>> 0);
export const networkOf = (ip: string, len: number): string => intToIp((ipToInt(ip) & maskOf(len)) >>> 0);

/** RFC 1918 and RFC 6598 (carrier-grade NAT) space: not routable on the public Internet. */
export const isPrivateIp = (ip: string): boolean =>
  inPrefix(ip, '10.0.0.0', 8) ||
  inPrefix(ip, '172.16.0.0', 12) ||
  inPrefix(ip, '192.168.0.0', 16) ||
  inPrefix(ip, '100.64.0.0', 10);

export const BROADCAST_MAC = 'ff:ff:ff:ff:ff:ff';
export const ZERO_MAC = '00:00:00:00:00:00';

// ---------- seeded randomness ----------

export class Rng {
  private s: number;
  constructor(seed: string | number) {
    let h = 1779033703 ^ String(seed).length;
    for (const ch of String(seed)) {
      h = Math.imul(h ^ ch.charCodeAt(0), 3432918353);
      h = (h << 13) | (h >>> 19);
    }
    this.s = h >>> 0;
  }
  /** mulberry32: uniform float in [0, 1). */
  next(): number {
    this.s = (this.s + 0x6d2b79f5) >>> 0;
    let t = this.s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  int(min: number, max: number): number {
    return min + Math.floor(this.next() * (max - min + 1));
  }
  pick<T>(items: readonly T[]): T {
    return items[Math.floor(this.next() * items.length)];
  }
  chance(p: number): boolean {
    return this.next() < p;
  }
  shuffle<T>(items: readonly T[]): T[] {
    const a = items.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(this.next() * (i + 1));
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  }
  bytes(n: number): Bytes {
    return Uint8Array.from({ length: n }, () => this.int(0, 255));
  }
  mac(): string {
    // Locally administered unicast address, with a random remainder.
    const b = this.bytes(6);
    b[0] = (b[0] & 0xfc) | 0x02;
    return toHex(b, ':');
  }
}
