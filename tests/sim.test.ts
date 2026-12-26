import { describe, expect, it } from 'vitest';
import { generateNetwork } from '../src/sim/generator';
import { simulateReply, simulateSend, PROTOCOLS, readableBy, destinationIp, type Proto, type Trace } from '../src/sim/engine';
import { encode, type Stack } from '../src/sim/packet';
import { endpoints, flushCaches, ROUTED_KINDS, type Network } from '../src/sim/network';
import { fromUtf8, inetChecksum, isPrivateIp } from '../src/sim/bytes';

const send = (net: Network, srcId: string, dstId: string, proto: Proto, message = 'top secret', ttl = 64, viaVpn = false): Trace =>
  simulateSend(net, { srcId, dstId, proto, message, ttl, viaVpn });

const findByKind = (net: Network, ...kinds: string[]) => [...net.nodes.values()].filter((n) => kinds.includes(n.kind));
const hasLayer = (t: Trace, kind: string) => t.steps.some((s) => s.linkId && s.after.some((l) => l.kind === kind));

/** All wire frames a trace put on a link. */
const frames = (t: Trace) => t.steps.filter((s) => s.linkId);

/** Find (level, seed) satisfying a predicate, so tests don't hinge on one seed's layout. */
function withNet<T>(level: number, pick: (n: Network) => T | undefined | false, tries = 40): [Network, T] {
  for (let i = 0; i < tries; i++) {
    const net = generateNetwork(level, `t${i}`);
    const got = pick(net);
    if (got) return [net, got];
  }
  throw new Error('no seed matched');
}

function assertValidIpChecksums(stack: Stack, net: Network) {
  const enc = encode(stack, net.keys);
  for (const l of enc.layers) {
    if (l.layer.kind !== 'ipv4') continue;
    const isSealed = l.sealedBy.length > 0;
    if (isSealed) continue;
    expect(inetChecksum(enc.bytes.slice(l.start, l.start + 20))).toBe(0);
  }
}

describe('generator', () => {
  it('is deterministic for a seed', () => {
    const shape = (n: Network) => [...n.nodes.values()].map((x) => [x.kind, x.name, x.ifs.map((i) => i.ip)]);
    expect(shape(generateNetwork(4, 'abc'))).toEqual(shape(generateNetwork(4, 'abc')));
    expect(shape(generateNetwork(4, 'abc'))).not.toEqual(shape(generateNetwork(4, 'abd')));
  });

  it('grows with complexity', () => {
    const size = (level: number) => generateNetwork(level, 'size').nodes.size;
    for (let l = 1; l < 5; l++) expect(size(l + 1)).toBeGreaterThan(size(l));
  });

  it('has globally unique public IPs, per-site unique private IPs, and unique MACs', () => {
    for (let level = 1; level <= 5; level++) {
      for (let s = 0; s < 10; s++) {
        const net = generateNetwork(level, `uniq${s}`);
        // Private ranges are deliberately reused between sites, as in real life.
        const ips = [...net.nodes.values()].flatMap((n) => n.ifs.map((i) => (isPrivateIp(i.ip) ? `${n.siteId}/${i.ip}` : i.ip)));
        expect(new Set(ips).size).toBe(ips.length);
        const macs = [...net.nodes.values()].flatMap((n) => n.ifs.map((i) => i.mac));
        expect(new Set(macs).size).toBe(macs.length);
      }
    }
  });
});

describe('every endpoint pair and protocol across many networks', () => {
  it('terminates with a coherent outcome, and valid packets throughout', () => {
    let delivered = 0;
    let dropped = 0;
    const headlines = new Set<string>();
    for (let level = 1; level <= 5; level++) {
      for (let s = 0; s < 6; s++) {
        const net = generateNetwork(level, `sweep${s}`);
        const eps = endpoints(net);
        for (const a of eps) {
          for (const b of eps) {
            if (a === b || !a.ifs.length) continue;
            if (a.kind === 'lb' || a.kind === 'vpn') continue;
            for (const p of PROTOCOLS) {
              const t = send(net, a.id, b.id, p.id);
              expect(t.outcome.headline).not.toContain('too many hops');
              t.outcome.status === 'delivered' ? delivered++ : dropped++;
              headlines.add(t.outcome.headline.replace(/[\d.]+|[\w-]+\.example|[a-z]+-\d+/g, '#'));
              for (const st of t.steps) {
                if (st.linkId) {
                  assertValidIpChecksums(st.after, net);
                }
                // The explanation must never contradict what actually happened to the packet.
                const ipBefore = st.before?.find((l) => l.kind === 'ipv4') as { uid: number; src: string; dst: string } | undefined;
                const ipAfter = st.after.find((l) => l.uid === ipBefore?.uid) as { src: string; dst: string } | undefined;
                if (ipBefore && ipAfter && (ipBefore.src !== ipAfter.src || ipBefore.dst !== ipAfter.dst)) {
                  expect(st.narrative).not.toMatch(/addresses stay the same/);
                }
                if (st.narrative.includes('without changing a single byte')) {
                  expect(encode(st.before!, net.keys).bytes).toEqual(encode(st.after, net.keys).bytes);
                }
              }
              if (t.outcome.reply) {
                const r = simulateReply(net, t.outcome.reply, 1, t.steps.length);
                expect(r.outcome.headline).not.toContain('too many hops');
              }
            }
          }
        }
      }
    }
    expect(delivered).toBeGreaterThan(100);
    expect(dropped).toBeGreaterThan(100);
  }, 240_000);

  it('public-to-public web traffic is delivered, with the response arriving back at the sender', () => {
    for (let level = 2; level <= 5; level++) {
      for (let s = 0; s < 8; s++) {
        const net = generateNetwork(level, `rt${s}`);
        const src = net.nodes.get(net.defaults.src)!;
        const web = [...net.nodes.values()].filter((n) => n.domain && n.services.some((x) => x.port === 443 && x.proto === 'tcp') && n.siteId !== src.siteId);
        for (const dst of web) {
          const t = send(net, src.id, dst.id, 'https');
          // Allowed to be blocked only by an explicit firewall rule; never lost otherwise.
          if (t.outcome.status !== 'delivered') expect(t.outcome.headline).toMatch(/firewall/i);
          else {
            expect(t.outcome.reply).toBeDefined();
            const r = simulateReply(net, t.outcome.reply!, 1, t.steps.length);
            expect(r.outcome.status).toBe('delivered');
            expect(r.outcome.nodeId).toBe(src.id);
          }
        }
      }
    }
  });
});

describe('protocol behaviour', () => {
  it('switching leaves a frame byte-identical', () => {
    const net = generateNetwork(1, 'sw');
    const a = findByKind(net, 'pc', 'printer', 'camera')[0];
    const nas = findByKind(net, 'server')[0];
    const t = send(net, a.id, nas.id, 'http');
    const sw = t.steps.filter((s) => s.kind === 'forward' && net.nodes.get(s.nodeId)!.kind === 'switch');
    expect(sw.length).toBeGreaterThan(0);
    for (const s of sw) expect(encode(s.before!, net.keys).bytes).toEqual(encode(s.after, net.keys).bytes);
    expect(t.outcome.status).toBe('delivered');
  });

  it('ARP runs once, then the cache answers', () => {
    const net = generateNetwork(1, 'arp');
    const a = findByKind(net, 'pc', 'printer', 'camera')[0];
    const nas = findByKind(net, 'server')[0];
    expect(send(net, a.id, nas.id, 'ping').steps.filter((s) => s.kind === 'arp').length).toBe(2);
    expect(send(net, a.id, nas.id, 'ping').steps.filter((s) => s.kind === 'arp').length).toBe(0);
    flushCaches(net, { arp: true, mac: true });
    expect(send(net, a.id, nas.id, 'ping').steps.filter((s) => s.kind === 'arp').length).toBe(2);
  });

  it('a switch that has aged out its table floods, yet the frame still arrives', () => {
    const net = generateNetwork(1, 'flood');
    const a = findByKind(net, 'pc', 'printer', 'camera')[0];
    const nas = findByKind(net, 'server')[0];
    send(net, a.id, nas.id, 'ping');
    flushCaches(net, { mac: true });
    const t = send(net, a.id, nas.id, 'ping');
    expect(t.steps.some((s) => s.flashLinks?.length)).toBe(true);
    expect(t.outcome.status).toBe('delivered');
  });

  it('routers decrement TTL once per routed hop, and rewrite MACs but not end-to-end IPs beyond NAT', () => {
    const net = generateNetwork(2, 'ttl');
    const t = send(net, net.defaults.src, net.defaults.dst, 'ping', 'x');
    const routed = frames(t).filter((s) => ROUTED_KINDS.has(net.nodes.get(s.nodeId)!.kind));
    const ttls = routed.map((s) => (s.after.find((l) => l.kind === 'ipv4') as { ttl: number }).ttl);
    ttls.forEach((v, i) => expect(v).toBe(63 - i));
    const dst = destinationIp(net.nodes.get(net.defaults.dst)!);
    for (const s of routed) expect((s.after.find((l) => l.kind === 'ipv4') as { dst: string }).dst).toBe(dst);
  });

  it('NAT hides the private source, and the response finds its way back', () => {
    const net = generateNetwork(2, 'nat');
    const src = net.nodes.get(net.defaults.src)!;
    const t = send(net, src.id, net.defaults.dst, 'https');
    const last = frames(t).at(-1)!;
    const ip = last.after.find((l) => l.kind === 'ipv4') as { src: string };
    expect(ip.src).not.toBe(src.ifs[0].ip);
    const r = simulateReply(net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.nodeId).toBe(src.id);
    const finalHop = r.steps.filter((s) => s.linkId).at(-1)!;
    expect((finalHop.after.find((l) => l.kind === 'ipv4') as { dst: string }).dst).toBe(src.ifs[0].ip);
  });

  it('low TTL dies en route, and the ICMP error returns through NAT', () => {
    const net = generateNetwork(2, 'lowttl');
    const src = net.nodes.get(net.defaults.src)!;
    const t = send(net, src.id, net.defaults.dst, 'https', 'x', 2);
    expect(t.outcome.status).toBe('dropped');
    expect(t.outcome.headline).toMatch(/TTL/);
    const r = simulateReply(net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.nodeId).toBe(src.id);
    expect(r.outcome.status).toBe('delivered');
  });

  it('a public server cannot reach a private host: no route', () => {
    const net = generateNetwork(2, 'priv');
    const src = net.nodes.get(net.defaults.dst)!;
    const t = send(net, src.id, net.defaults.src, 'ping');
    expect(t.outcome.status).toBe('dropped');
    expect(t.outcome.headline).toMatch(/no route/);
  });

  it('a closed port draws a TCP reset', () => {
    const net = generateNetwork(1, 'closed');
    const a = findByKind(net, 'pc', 'printer', 'camera')[0];
    const b = findByKind(net, 'phone')[0];
    const t = send(net, a.id, b.id, 'https');
    expect(t.outcome.headline).toMatch(/nothing listening/);
    const r = simulateReply(net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.status).toBe('delivered');
    expect(r.outcome.nodeId).toBe(a.id);
  });

  it('HTTPS ciphertext is unchanged across all hops; only endpoints hold the key', () => {
    const net = generateNetwork(2, 'tls');
    const src = net.defaults.src;
    const t = send(net, src, net.defaults.dst, 'https');
    const tlsKeys = new Set<string>();
    const seen = new Set<string>();
    for (const s of frames(t)) {
      const enc = encode(s.after, net.keys);
      const tls = enc.layers.find((l) => l.layer.kind === 'tls');
      expect(tls).toBeDefined();
      const field = tls!.fields.find((f) => f.key === 'ciphertext')!;
      if (tls!.sealedBy.length === 0) {
        seen.add(fromUtf8(field.bytes));
      }
      const key = (tls!.layer as { keyId: string }).keyId;
      tlsKeys.add(key);
    }
    expect(seen.size).toBe(1);
    for (const k of tlsKeys) expect(net.keys.get(k)!.holders).toEqual([src, net.defaults.dst]);
    // A passive listener on any wired hop can't read past TLS, and the plaintext isn't in the bytes.
    for (const s of frames(t)) {
      expect(fromUtf8(encode(s.after, net.keys).bytes)).not.toContain('top secret');
      const readable = readableBy(s.after, null, net);
      expect(readable[s.after.findIndex((l) => l.kind === 'app')]).toBe(false);
    }
  });

  it('plain HTTP exposes the message on wired hops, but not in the Wi-Fi hop', () => {
    const net = generateNetwork(2, 'http');
    const t = send(net, net.defaults.src, net.defaults.dst, 'http');
    const [air, ...wired] = frames(t);
    expect(air.after[0].kind).toBe('wifi');
    expect(fromUtf8(encode(air.after, net.keys).bytes)).not.toContain('top secret');
    for (const s of wired) expect(fromUtf8(encode(s.after, net.keys).bytes)).toContain('top secret');
  });

  it('Wi-Fi between two stations is re-encrypted under a different key by the AP', () => {
    const [net, pair] = withNet(1, (n) => {
      const c = findByKind(n, 'phone', 'laptop');
      return c.length >= 2 ? c : undefined;
    });
    const t = send(net, pair[0].id, pair[1].id, 'ping');
    const f = frames(t).filter((s) => s.after[0].kind === 'wifi');
    const ids = f.map((s) => (s.after[0] as { keyId: string }).keyId);
    expect(new Set(ids).size).toBe(2);
    expect(t.outcome.status).toBe('delivered');
  });

  it('VLAN tags appear only on trunks, and guests are kept off the internal network', () => {
    const [net, found] = withNet(3, (n) => {
      const core = findByKind(n, 'router').find((r) => r.rules);
      if (!core) return undefined;
      const guest = findByKind(n, 'phone', 'laptop').find((h) => h.ifs[0].ip.split('.')[2] === '20');
      const staff = findByKind(n, 'pc').find((h) => h.ifs[0].ip.split('.')[2] === '10');
      return guest && staff ? { guest, staff } : undefined;
    });
    const blocked = send(net, found.guest.id, found.staff.id, 'ping');
    expect(blocked.outcome.status).toBe('dropped');
    expect(blocked.outcome.headline).toMatch(/Guests/);
    const ok = send(net, found.staff.id, net.defaults.dst, 'https');
    expect(frames(ok).some((s) => s.after[0].kind === 'eth' && s.after[0].vlan === 10)).toBe(true);
    expect(frames(ok)[0].after[0]).not.toHaveProperty('vlan', 10);
  });

  it('a phone on 5G goes through a GTP tunnel and carrier NAT, there and back', () => {
    const [net, phone] = withNet(3, (n) => findByKind(n, 'phone').find((p) => p.phoneRadio));
    const web = [...net.nodes.values()].find((n) => n.domain && n.services.some((s) => s.port === 443))!;
    const t = send(net, phone.id, web.id, 'https');
    expect(t.outcome.status).toBe('delivered');
    expect(frames(t)[0].after[0].kind).toBe('nr');
    expect(hasLayer(t, 'gtp')).toBe(true);
    const r = simulateReply(net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.nodeId).toBe(phone.id);
    expect(hasLayer(r, 'gtp')).toBe(true);
    expect(frames(r).at(-1)!.after[0].kind).toBe('nr');
    // TTL is untouched by the tower
    const gnb = t.steps.find((s) => net.nodes.get(s.nodeId)!.kind === 'gnb' && s.kind === 'forward')!;
    const innerTtls = gnb.after.filter((l) => l.kind === 'ipv4').map((l) => (l as { ttl: number }).ttl);
    expect(innerTtls.at(-1)).toBe(64);
  });

  it('WireGuard hides the real destination until the VPN server, and the reply returns', () => {
    const [net, info] = withNet(3, (n) => {
      const vpn = findByKind(n, 'vpn')[0];
      const phone = findByKind(n, 'phone').find((p) => p.phoneRadio);
      const web = [...n.nodes.values()].find((x) => x.domain && x.services.some((s) => s.port === 80) && x.siteId !== vpn?.siteId) ??
        [...n.nodes.values()].find((x) => x.domain && x.services.some((s) => s.port === 80));
      return vpn && phone && web ? { vpn, phone, web } : undefined;
    });
    const t = send(net, info.phone.id, info.web.id, 'http', 'top secret', 64, true);
    expect(t.outcome.status).toBe('delivered');
    const before = frames(t).filter((s) => s.after.some((l) => l.kind === 'wg'));
    expect(before.length).toBeGreaterThan(1);
    for (const s of before) {
      const readable = readableBy(s.after, null, net);
      const wgAt = s.after.findIndex((l) => l.kind === 'wg');
      expect(readable[wgAt + 1]).toBe(false);
      expect(fromUtf8(encode(s.after, net.keys).bytes)).not.toContain('top secret');
    }
    const r = simulateReply(net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.status).toBe('delivered');
    expect(r.outcome.nodeId).toBe(info.phone.id);
  });

  it('IPsec carries branch-to-HQ traffic with private addresses hidden', () => {
    for (let i = 0; i < 10; i++) {
      const net = generateNetwork(4, `ipsec${i}`);
      const t = send(net, net.defaults.src, net.defaults.dst, 'http');
      expect(t.outcome.status).toBe('delivered');
      const esp = frames(t).filter((s) => s.after.some((l) => l.kind === 'esp'));
      expect(esp.length).toBeGreaterThan(0);
      for (const s of esp) {
        const ips = s.after.filter((l) => l.kind === 'ipv4') as { src: string }[];
        expect(ips[0].src.startsWith('10.')).toBe(false);
        expect(readableBy(s.after, null, net)[s.after.findIndex((l) => l.kind === 'esp') + 1]).toBe(false);
      }
      const r = simulateReply(net, t.outcome.reply!, 1, t.steps.length);
      expect(r.outcome.nodeId).toBe(net.defaults.src);
    }
  });

  it('a load balancer rewrites to a private backend and back', () => {
    const [net, lb] = withNet(4, (n) => findByKind(n, 'lb')[0]);
    const src = [...net.nodes.values()].find((n) => n.kind === 'phone' && n.phoneRadio)!;
    const t = send(net, src.id, lb.id, 'https');
    expect(t.outcome.status).toBe('delivered');
    expect(lb.lb!.backends.map((b) => b.id)).toContain(t.outcome.nodeId);
    const r = simulateReply(net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.nodeId).toBe(src.id);
    const arrivalIp = r.steps.filter((s) => s.linkId).at(-1)!.after.find((l) => l.kind === 'ipv4') as { src: string };
    expect(arrivalIp.src).toBe(lb.lb!.vip);
    // Round robin picks a different backend for a new connection.
    const next = send(net, src.id, lb.id, 'https');
    expect(next.outcome.nodeId).not.toBe(t.outcome.nodeId);
  });

  it('MPLS swaps labels across a core, and pops before leaving it', () => {
    const [net, t] = withNet(5, (n) => {
      const x = send(n, n.defaults.src, n.defaults.dst, 'https');
      return frames(x).filter((s) => s.after.some((l) => l.kind === 'mpls')).length >= 2 ? x : undefined;
    }, 200);
    const labelled = frames(t).filter((s) => s.after.some((l) => l.kind === 'mpls'));
    const labels = labelled.map((s) => (s.after.find((l) => l.kind === 'mpls') as { label: number }).label);
    expect(new Set(labels).size).toBeGreaterThan(1);
    expect(frames(t).at(-1)!.after.some((l) => l.kind === 'mpls')).toBe(false);
    expect(net).toBeDefined();
  });

  it('DNS answers from the zone, and reports unknown names', () => {
    const [net, dns] = withNet(2, (n) => [...n.nodes.values()].find((x) => x.domain === 'dns.example'));
    const t = send(net, net.defaults.src, dns.id, 'dns', 'dns.example');
    expect(t.outcome.status).toBe('delivered');
    const answer = t.outcome.reply!.stack.at(-1) as { answer?: string };
    expect(answer.answer).toBe(dns.ifs[0].ip);
    const miss = send(net, net.defaults.src, dns.id, 'dns', 'nope.invalid');
    expect((miss.outcome.reply!.stack.at(-1) as { rcode: number }).rcode).toBe(3);
  });
});
