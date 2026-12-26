import { describe, expect, it } from 'vitest';
import { fromHex, toHex, utf8, crc32, inetChecksum } from '../src/sim/bytes';
import { aesCcm, aesEncryptBlock, chachaPoly, poly1305 } from '../src/sim/crypto';

describe('published test vectors', () => {
  it('AES-128 matches FIPS 197 appendix C.1', () => {
    const out = aesEncryptBlock(fromHex('000102030405060708090a0b0c0d0e0f'), fromHex('00112233445566778899aabbccddeeff'));
    expect(toHex(out)).toBe('69c4e0d86a7b0430d8cdb78070b4c55a');
  });

  it('AES-CCM matches RFC 3610 packet vector #1', () => {
    const key = fromHex('C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF');
    const nonce = fromHex('00000003020100A0A1A2A3A4A5');
    const aad = fromHex('0001020304050607');
    const plain = fromHex('08090A0B0C0D0E0F101112131415161718191A1B1C1D1E');
    expect(toHex(aesCcm(key, nonce, aad, plain, 8))).toBe('588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0');
  });

  it('Poly1305 matches RFC 8439 §2.5.2', () => {
    const key = fromHex('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b');
    expect(toHex(poly1305(key, utf8('Cryptographic Forum Research Group')))).toBe('a8061dc1305136c6c22b8baf0c0127a9');
  });

  it('ChaCha20-Poly1305 matches RFC 8439 §2.8.2', () => {
    const key = fromHex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
    const nonce = fromHex('070000004041424344454647');
    const aad = fromHex('50515253c0c1c2c3c4c5c6c7');
    const pt = utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    const out = toHex(chachaPoly(key, nonce, aad, pt));
    expect(out.slice(0, 32)).toBe('d31a8d34648e60db7b86afbc53ef7ec2');
    expect(out.slice(-32)).toBe('1ae10b594f09e26a7e902ecbd0600691');
  });

  it('checksums', () => {
    expect(crc32(utf8('123456789'))).toBe(0xcbf43926);
    expect(inetChecksum(fromHex('4500003c1c4640004006000 0ac100a63ac100a0c'))).toBe(0xb1e6);
  });
});
