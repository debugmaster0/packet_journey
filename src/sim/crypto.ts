// Real symmetric ciphers, so the ciphertext shown in the app is genuine output:
// AES-128 (FIPS 197) in CTR and CCM modes, and ChaCha20-Poly1305 (RFC 8439).
// Keys come from a seeded generator: handshakes are not simulated, and nothing
// here should protect actual data.

import { concat, u32, u64, type Bytes } from './bytes';

// ---------- AES-128 ----------

const SBOX = (() => {
  const s = new Uint8Array(256);
  let p = 1;
  let q = 1;
  do {
    p = (p ^ (p << 1) ^ (p & 0x80 ? 0x1b : 0)) & 0xff;
    q ^= q << 1;
    q ^= q << 2;
    q ^= q << 4;
    q &= 0xff;
    if (q & 0x80) q ^= 0x09;
    const x = q ^ ((q << 1) | (q >>> 7)) ^ ((q << 2) | (q >>> 6)) ^ ((q << 3) | (q >>> 5)) ^ ((q << 4) | (q >>> 4));
    s[p] = (x ^ 0x63) & 0xff;
  } while (p !== 1);
  s[0] = 0x63;
  return s;
})();

const xtime = (x: number): number => ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 0xff;

function expandKey(key: Bytes): Uint8Array {
  const w = new Uint8Array(176);
  w.set(key);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t = w.slice(i - 4, i);
    if (i % 16 === 0) {
      t = Uint8Array.of(SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]);
      rcon = xtime(rcon);
    }
    for (let j = 0; j < 4; j++) w[i + j] = w[i - 16 + j] ^ t[j];
  }
  return w;
}

export function aesEncryptBlock(key: Bytes, block: Bytes): Bytes {
  const w = expandKey(key);
  const s = block.slice(0, 16);
  const addRound = (r: number) => {
    for (let i = 0; i < 16; i++) s[i] ^= w[r * 16 + i];
  };
  addRound(0);
  for (let r = 1; r <= 10; r++) {
    for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    const t = s.slice();
    for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) s[c * 4 + row] = t[((c + row) % 4) * 4 + row];
    if (r !== 10) {
      for (let c = 0; c < 4; c++) {
        const [a, b, d, e] = [s[c * 4], s[c * 4 + 1], s[c * 4 + 2], s[c * 4 + 3]];
        s[c * 4] = xtime(a) ^ xtime(b) ^ b ^ d ^ e;
        s[c * 4 + 1] = a ^ xtime(b) ^ xtime(d) ^ d ^ e;
        s[c * 4 + 2] = a ^ b ^ xtime(d) ^ xtime(e) ^ e;
        s[c * 4 + 3] = xtime(a) ^ a ^ b ^ d ^ xtime(e);
      }
    }
    addRound(r);
  }
  return s;
}

/** AES-CTR: the counter block occupies the full 16 bytes and increments big-endian. */
export function aesCtr(key: Bytes, iv: Bytes, data: Bytes): Bytes {
  const out = new Uint8Array(data.length);
  const ctr = iv.slice(0, 16);
  for (let off = 0; off < data.length; off += 16) {
    const ks = aesEncryptBlock(key, ctr);
    for (let i = 0; i < 16 && off + i < data.length; i++) out[off + i] = data[off + i] ^ ks[i];
    for (let i = 15; i >= 0; i--) {
      ctr[i] = (ctr[i] + 1) & 0xff;
      if (ctr[i]) break;
    }
  }
  return out;
}

/** AES-CCM (RFC 3610), the mode behind Wi-Fi's WPA2/WPA3 CCMP. Returns ciphertext || tag. */
export function aesCcm(key: Bytes, nonce: Bytes, aad: Bytes, plain: Bytes, tagLen: number): Bytes {
  const L = 15 - nonce.length;
  const b0 = new Uint8Array(16);
  b0[0] = (aad.length ? 0x40 : 0) | (((tagLen - 2) / 2) << 3) | (L - 1);
  b0.set(nonce, 1);
  for (let i = 0, n = plain.length; i < L; i++, n = Math.floor(n / 256)) b0[15 - i] = n & 0xff;

  let aadBlock = new Uint8Array(0) as Bytes;
  if (aad.length) {
    aadBlock = concat(Uint8Array.of(aad.length >> 8, aad.length & 0xff), aad);
    aadBlock = concat(aadBlock, new Uint8Array((16 - (aadBlock.length % 16)) % 16));
  }
  const padded = concat(plain, new Uint8Array((16 - (plain.length % 16)) % 16));
  const macInput = concat(b0, aadBlock, padded);
  let x = new Uint8Array(16) as Bytes;
  for (let off = 0; off < macInput.length; off += 16) {
    const blk = x.slice();
    for (let i = 0; i < 16; i++) blk[i] ^= macInput[off + i];
    x = aesEncryptBlock(key, blk);
  }

  const a0 = new Uint8Array(16);
  a0[0] = L - 1;
  a0.set(nonce, 1);
  const s0 = aesEncryptBlock(key, a0);
  const tag = x.slice(0, tagLen).map((v, i) => v ^ s0[i]);
  const a1 = a0.slice();
  a1[15] = 1;
  return concat(aesCtr(key, a1, plain), tag);
}

// ---------- ChaCha20-Poly1305 ----------

const rotl = (v: number, c: number): number => ((v << c) | (v >>> (32 - c))) >>> 0;

function chachaBlock(key: Bytes, counter: number, nonce: Bytes): Bytes {
  const view = (b: Bytes, i: number) => (b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24)) >>> 0;
  const init = new Uint32Array(16);
  init.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) init[4 + i] = view(key, i * 4);
  init[12] = counter >>> 0;
  for (let i = 0; i < 3; i++) init[13 + i] = view(nonce, i * 4);
  const x = init.slice();
  const qr = (a: number, b: number, c: number, d: number) => {
    x[a] = (x[a] + x[b]) >>> 0;
    x[d] = rotl(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0;
    x[b] = rotl(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0;
    x[d] = rotl(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0;
    x[b] = rotl(x[b] ^ x[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12);
    qr(1, 5, 9, 13);
    qr(2, 6, 10, 14);
    qr(3, 7, 11, 15);
    qr(0, 5, 10, 15);
    qr(1, 6, 11, 12);
    qr(2, 7, 8, 13);
    qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const v = (x[i] + init[i]) >>> 0;
    out[i * 4] = v & 255;
    out[i * 4 + 1] = (v >>> 8) & 255;
    out[i * 4 + 2] = (v >>> 16) & 255;
    out[i * 4 + 3] = v >>> 24;
  }
  return out;
}

function chacha20(key: Bytes, counter: number, nonce: Bytes, data: Bytes): Bytes {
  const out = new Uint8Array(data.length);
  for (let off = 0, c = counter; off < data.length; off += 64, c++) {
    const ks = chachaBlock(key, c, nonce);
    for (let i = 0; i < 64 && off + i < data.length; i++) out[off + i] = data[off + i] ^ ks[i];
  }
  return out;
}

export function poly1305(key: Bytes, msg: Bytes): Bytes {
  const le = (b: Bytes): bigint => {
    let n = 0n;
    for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
    return n;
  };
  const r = le(key.slice(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = le(key.slice(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const blk = msg.slice(off, off + 16);
    acc = ((acc + le(blk) + (1n << BigInt(8 * blk.length))) * r) % p;
  }
  let tag = (acc + s) & ((1n << 128n) - 1n);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = Number(tag & 0xffn);
    tag >>= 8n;
  }
  return out;
}

/** ChaCha20-Poly1305 AEAD (RFC 8439 §2.8). Returns ciphertext || 16-byte tag. */
export function chachaPoly(key: Bytes, nonce: Bytes, aad: Bytes, plain: Bytes): Bytes {
  const otk = chachaBlock(key, 0, nonce).slice(0, 32);
  const ct = chacha20(key, 1, nonce, plain);
  const pad = (b: Bytes) => new Uint8Array((16 - (b.length % 16)) % 16);
  const le64 = (n: number) => u64(n).reverse();
  const tag = poly1305(otk, concat(aad, pad(aad), ct, pad(ct), le64(aad.length), le64(ct.length)));
  return concat(ct, tag);
}

/** 12-byte nonce built from a message counter: the construction TLS 1.3 and WireGuard share in spirit. */
export const counterNonce = (counter: number): Bytes => concat(u32(0), u64(counter).reverse());
