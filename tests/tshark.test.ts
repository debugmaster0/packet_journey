// Independent check: Wireshark's dissectors must accept our bytes. Skipped where tshark isn't installed.
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { toHex } from '../src/sim/bytes';
import { simulateReply, simulateSend, PROTOCOLS, type Trace } from '../src/sim/engine';
import { generateNetwork } from '../src/sim/generator';
import { encode, type Stack } from '../src/sim/packet';

const OURS = ['Ethernet', 'IPv4', 'TCP', 'UDP', 'ICMP', 'ARP', 'DNS', 'ESP', 'GTP', 'MPLS', 'TLS', 'HTTP', '802.11', 'QUIC', 'WireGuard', 'SSH'];
const available = spawnSync('tshark', ['-v']).status === 0;

function dissect(frames: Uint8Array[], linkType: number): string[][] {
  const dir = mkdtempSync(join(tmpdir(), 'pj-'));
  try {
    const hex = frames
      .map((f) => toHex(f).match(/.{2}/g)!.map((x, i) => (i % 16 === 0 ? `\n${i.toString(16).padStart(6, '0')} ` : '') + x).join(' ').trim() + '\n')
      .join('\n');
    writeFileSync(join(dir, 'in.txt'), hex);
    execFileSync('text2pcap', ['-q', '-l', String(linkType), join(dir, 'in.txt'), join(dir, 'out.pcap')], { stdio: 'pipe' });
    const out = execFileSync('tshark', [
      '-r', join(dir, 'out.pcap'),
      '-o', 'ip.check_checksum:TRUE', '-o', 'tcp.check_checksum:TRUE', '-o', 'udp.check_checksum:TRUE',
      '-o', 'eth.check_fcs:TRUE',
      '-T', 'fields', '-E', 'separator=|',
      '-e', 'frame.protocols', '-e', 'ip.checksum.status', '-e', 'tcp.checksum.status', '-e', 'udp.checksum.status',
      '-e', 'icmp.checksum.status', '-e', 'eth.fcs.status', '-e', 'wlan.fcs.status', '-e', '_ws.malformed', '-e', 'dns.qry.name',
    ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return out.trim().split('\n').map((l) => l.split('|'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function collect(t: Trace, eth: Stack[], wifi: Stack[]) {
  for (const s of t.steps) {
    if (!s.linkId && s.kind !== 'arp') continue;
    if (s.after[0].kind === 'eth') eth.push(s.after);
    if (s.after[0].kind === 'wifi') wifi.push(s.after);
  }
}

describe.skipIf(!available)('tshark accepts our packets', () => {
  it('on every level and protocol: checksums good, nothing malformed', () => {
    const protoSeen = new Set<string>();
    for (let level = 1; level <= 5; level++) {
      for (const seed of ['a', 'b', 'c']) {
        const net = generateNetwork(level, seed);
        const eth: Stack[] = [];
        const wifi: Stack[] = [];
        const eps = [...net.nodes.values()].filter((n) => n.services.length && n.id !== net.defaults.src);
        for (const p of PROTOCOLS) {
          for (const dst of eps) {
            for (const viaVpn of [false, true]) {
              const t = simulateSend(net, { srcId: net.defaults.src, dstId: dst.id, proto: p.id, message: p.id === 'dns' || p.id === 'dot' ? 'dns.example' : 'hello', ttl: 64, viaVpn });
              collect(t, eth, wifi);
              if (t.outcome.reply) collect(simulateReply(net, t.outcome.reply, 1, t.steps.length), eth, wifi);
            }
          }
        }
        const checks = [
          { stacks: eth, linkType: 1, fcsCol: 5 },
          { stacks: wifi, linkType: 105, fcsCol: 6 },
        ];
        for (const { stacks, linkType, fcsCol } of checks) {
          if (!stacks.length) continue;
          const rows = dissect(stacks.map((s) => encode(s, net.keys).bytes), linkType);
          expect(rows.length).toBe(stacks.length);
          rows.forEach((r, i) => {
            const ctx = `level ${level} seed ${seed} frame ${i}: ${r.join('|')} kinds=${stacks[i].map((l) => l.kind)}`;
            r[0].split(':').forEach((x) => protoSeen.add(x));
            // Wireshark guesses protocols from port numbers, so a random NAT port can land on
            // e.g. Quake's. Only malformed verdicts on protocols we actually generate count.
            const bad = /Malformed Packet: (\S+?)\]/.exec(r[7])?.[1];
            if (r[7]) expect(OURS, ctx).not.toContain(bad);
            for (const col of [1, 2, 3, 4]) {
              // "1" is good. Fields repeat for nested headers, and ICMP-quoted headers have their own rows.
              const vals = r[col].split(',').filter(Boolean);
              for (const v of vals) expect(['1', '2'], `col ${col} ${ctx}`).toContain(v);
            }
            if (r[fcsCol]) expect(r[fcsCol], `fcs ${ctx}`).toBe('1');
          });
        }
      }
    }
    // Wireshark must have recognized these as the real thing, not as unknown data.
    for (const expected of ['eth', 'vlan', 'ip', 'tcp', 'udp', 'icmp', 'arp', 'dns', 'esp', 'gtp', 'mpls', 'wlan', 'http', 'tls']) {
      expect([...protoSeen], expected).toContain(expected);
    }
  }, 240_000);
});
