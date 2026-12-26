import { describe, expect, it } from 'vitest';
import { Rng } from '../src/sim/bytes';
import { compileDesign } from '../src/sim/compile';
import {
  addDevice, addGroup, connect, connectProblem, emptyDesign, plugIn, plugInProblem, removeDevice, sanitizeDesign, type Design, type DesignDevice,
} from '../src/sim/design';
import { PROTOCOLS, simulateReply, simulateSend, type Proto, type Trace } from '../src/sim/engine';
import { encode, type Ipv4Layer } from '../src/sim/packet';
import { endpoints, KIND_LABEL, type NodeKind } from '../src/sim/network';
import { TEMPLATES } from '../src/sim/templates';

const send = (d: Design, a: string, b: string, proto: Proto = 'https', extra: { ttl?: number; viaVpn?: boolean } = {}): { t: Trace; c: ReturnType<typeof compileDesign> } => {
  const c = compileDesign(d);
  return { c, t: simulateSend(c.net, { srcId: a, dstId: b, proto, message: 'hello', ttl: extra.ttl ?? 64, viaVpn: !!extra.viaVpn }) };
};
const frames = (t: Trace) => t.steps.filter((s) => s.linkId);
const named = (d: Design, name: string): DesignDevice => d.devices.find((x) => x.name === name)!;
const tpl = (id: string) => TEMPLATES.find((t) => t.id === id)!.build();
const ipOf = (c: ReturnType<typeof compileDesign>, id: string) => c.net.nodes.get(id)!.ifs[0].ip;

/** Two PCs and a server on one switch. */
function flatLan(): { d: Design; a: DesignDevice; b: DesignDevice; srv: DesignDevice; sw: DesignDevice } {
  const d = emptyDesign();
  const g = addGroup(d, 'LAN', 'private');
  const sw = addDevice(d, 'switch', g.id);
  const a = addDevice(d, 'pc', g.id);
  const b = addDevice(d, 'laptop', g.id);
  const srv = addDevice(d, 'server', g.id);
  for (const x of [a, b, srv]) connect(d, x.id, sw.id);
  return { d, a, b, srv, sw };
}

describe('templates', () => {
  it.each(TEMPLATES.map((t) => t.id).filter((i) => i !== 'blank'))('%s has no warnings and delivers with a reply', (id) => {
    const d = tpl(id);
    const c = compileDesign(d);
    expect(c.problems.filter((p) => p.severity === 'warn')).toEqual([]);
    const t = simulateSend(c.net, { srcId: c.net.defaults.src, dstId: c.net.defaults.dst, proto: 'https', message: 'x', ttl: 64, viaVpn: false });
    expect(t.outcome.status).toBe('delivered');
    const r = simulateReply(c.net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.nodeId).toBe(c.net.defaults.src);
  });

  it('home NATs the phone on the way out, and restores it on the way back', () => {
    const d = tpl('home');
    const phone = named(d, 'phone-1');
    const { t, c } = send(d, phone.id, named(d, 'www.example').id);
    const last = frames(t).at(-1)!.after.find((l) => l.kind === 'ipv4') as Ipv4Layer;
    expect(last.src).not.toBe(ipOf(c, phone.id));
    expect(last.src).toBe(c.net.nodes.get(named(d, 'home-router').id)!.nat!.publicIp);
  });

  it('office: VLAN tags on the trunk, firewall blocks SSH, guests isolated', () => {
    const d = tpl('office');
    const { t: web } = send(d, named(d, 'pc-1').id, named(d, 'www.example').id);
    expect(web.outcome.status).toBe('delivered');
    expect(frames(web).some((s) => s.after[0].kind === 'eth' && s.after[0].vlan === 10)).toBe(true);
    const { t: ssh } = send(d, named(d, 'pc-1').id, named(d, 'www.example').id, 'ssh');
    expect(ssh.outcome.headline).toMatch(/SSH is blocked/);
    const { t: guest } = send(d, named(d, 'phone-1').id, named(d, 'pc-1').id, 'ping');
    expect(guest.outcome.headline).toMatch(/Guests may not/);
    const { t: staff } = send(d, named(d, 'laptop-1').id, named(d, 'pc-1').id, 'ping');
    expect(staff.outcome.status).toBe('delivered');
  });

  it('two sites reach each other over IPsec, and the private addresses stay hidden', () => {
    const d = tpl('branches');
    const { t, c } = send(d, named(d, 'pc-2').id, named(d, 'files').id, 'http');
    expect(t.outcome.status).toBe('delivered');
    const esp = frames(t).filter((s) => s.after.some((l) => l.kind === 'esp'));
    expect(esp.length).toBeGreaterThan(0);
    for (const s of esp) expect((s.after.find((l) => l.kind === 'ipv4') as Ipv4Layer).src.startsWith('10.')).toBe(false);
    const r = simulateReply(c.net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.nodeId).toBe(named(d, 'pc-2').id);
  });
});

describe('addressing', () => {
  it('auto-assigns in one subnet, with .1 for a router whichever was connected first', () => {
    const { d, a, b, sw } = flatLan();
    const r = addDevice(d, 'router', d.groups[0].id);
    connect(d, r.id, sw.id);
    const c = compileDesign(d);
    expect(ipOf(c, r.id).endsWith('.1')).toBe(true);
    expect(ipOf(c, a.id).split('.').slice(0, 3)).toEqual(ipOf(c, b.id).split('.').slice(0, 3));
    expect(c.net.nodes.get(a.id)!.routes.find((x) => x.len === 0)!.via).toBe(ipOf(c, r.id));
  });

  it('honours a manual address, and automatic ones avoid it', () => {
    const { d, a, b } = flatLan();
    const auto = compileDesign(d);
    const theirs = ipOf(auto, b.id);
    const link = d.links.find((l) => l.a === a.id || l.b === a.id)!;
    a.addr[link.id] = theirs;
    const c = compileDesign(d);
    expect(ipOf(c, a.id)).toBe(theirs);
    expect(ipOf(c, b.id)).not.toBe(theirs);
    expect(c.problems.filter((p) => p.severity === 'warn')).toEqual([]);
  });

  it('reports invalid and conflicting addresses, without stopping the build', () => {
    const { d, a, b } = flatLan();
    const la = d.links.find((l) => l.a === a.id)!;
    const lb = d.links.find((l) => l.a === b.id)!;
    a.addr[la.id] = 'not an ip';
    expect(compileDesign(d).problems.some((p) => /isn't a valid address/.test(p.text))).toBe(true);
    a.addr[la.id] = '10.99.1.5/24';
    b.addr[lb.id] = '10.99.1.5/24';
    const c = compileDesign(d);
    expect(c.problems.some((p) => /used by both/.test(p.text))).toBe(true);
    expect(c.problems.some((p) => /outside its network/.test(p.text))).toBe(true);
  });

  it('a wrong manual subnet or gateway fails realistically', () => {
    const d = tpl('home');
    const pc = named(d, 'pc-1');
    const link = d.links.find((l) => l.a === pc.id || l.b === pc.id)!;
    // A gateway on another subnet is refused outright, so there's no way off the LAN.
    pc.gateway = '172.16.77.1';
    const { t, c } = send(d, pc.id, named(d, 'www.example').id);
    expect(c.problems.some((p) => /gateway/.test(p.text))).toBe(true);
    expect(t.outcome.headline).toMatch(/no route/);
    // A gateway on the right subnet that nobody owns fails at ARP.
    pc.gateway = ipOf(c, pc.id).replace(/\.\d+$/, '.99');
    expect(send(d, pc.id, named(d, 'www.example').id).t.outcome.headline).toMatch(/Nobody has the address/);
    // An address on the wrong subnet can't use the automatic gateway.
    pc.gateway = undefined;
    pc.addr[link.id] = '172.20.0.5/24';
    const wrong = send(d, pc.id, named(d, 'www.example').id);
    expect(wrong.c.problems.some((p) => /outside its network/.test(p.text))).toBe(true);
    expect(wrong.t.outcome.status).toBe('dropped');
  });

  it('uses the group range and VLAN subnets the user gave', () => {
    const d = tpl('office');
    d.groups.find((g) => g.name === 'Office')!.vlans[0].subnet = '10.50.77.0/25';
    const c = compileDesign(d);
    expect(ipOf(c, named(d, 'pc-1').id).startsWith('10.50.77.')).toBe(true);
    expect(c.vlanSubnets.get(`${d.groups.find((g) => g.name === 'Office')!.id}/10`)).toBe('10.50.77.0/25');
  });

  it('a tiny group range reports that it is full, rather than overlapping', () => {
    const d = emptyDesign();
    const g = addGroup(d, 'Tiny', 'private', '10.1.1.0/24');
    const r = addDevice(d, 'router', g.id);
    for (let i = 0; i < 3; i++) {
      const sw = addDevice(d, 'switch', g.id);
      connect(d, r.id, sw.id);
      connect(d, sw.id, addDevice(d, 'pc', g.id).id);
    }
    expect(compileDesign(d).problems.some((p) => /is full/.test(p.text))).toBe(true);
  });
});

describe('behaviour that comes from the design', () => {
  it('turning NAT off means the packet goes out but the reply never comes back', () => {
    const d = tpl('home');
    const router = named(d, 'home-router');
    router.nat = false;
    const { t, c } = send(d, named(d, 'pc-1').id, named(d, 'www.example').id);
    expect(c.problems.some((p) => /NAT is off/.test(p.text))).toBe(true);
    expect(t.outcome.status).toBe('delivered');
    const r = simulateReply(c.net, t.outcome.reply!, 1, t.steps.length);
    expect(r.outcome.status).toBe('dropped');
    expect(r.outcome.headline).toMatch(/no route/);
  });

  it('user firewall rules decide the outcome, in order', () => {
    const d = tpl('home');
    const fw = addDevice(d, 'firewall', d.groups.find((g) => g.name === 'Home')!.id);
    const router = named(d, 'home-router');
    const sw = named(d, 'sw-2');
    d.links = d.links.filter((l) => !((l.a === router.id && l.b === sw.id) || (l.a === sw.id && l.b === router.id)));
    expect(connect(d, router.id, fw.id)).toBe(true);
    expect(connect(d, fw.id, sw.id)).toBe(true);
    const pc = named(d, 'pc-1');
    const web = named(d, 'www.example');
    fw.rules = [{ action: 'deny', proto: 'tcp', dports: [443], note: 'No HTTPS today' }, { action: 'allow', note: 'All else' }];
    expect(send(d, pc.id, web.id, 'https').t.outcome.headline).toMatch(/No HTTPS today/);
    expect(send(d, pc.id, web.id, 'http').t.outcome.status).toBe('delivered');
    fw.rules = [{ action: 'allow', note: 'All' }, { action: 'deny', proto: 'tcp', dports: [443], note: 'Too late' }];
    expect(send(d, pc.id, web.id, 'https').t.outcome.status).toBe('delivered');
    fw.rules = [];
    const blocked = compileDesign(d);
    expect(blocked.problems.some((p) => /no allow rules/.test(p.text))).toBe(true);
    expect(send(d, pc.id, web.id, 'https').t.outcome.headline).toMatch(/firewall/i);
  });

  it('a switch loop is blocked by spanning tree and traffic still flows', () => {
    const d = emptyDesign();
    const g = addGroup(d, 'Ring', 'private');
    const [s1, s2, s3] = [addDevice(d, 'switch', g.id), addDevice(d, 'switch', g.id), addDevice(d, 'switch', g.id)];
    connect(d, s1.id, s2.id);
    connect(d, s2.id, s3.id);
    connect(d, s3.id, s1.id);
    const a = addDevice(d, 'pc', g.id);
    const b = addDevice(d, 'server', g.id);
    connect(d, a.id, s1.id);
    connect(d, b.id, s3.id);
    const c = compileDesign(d);
    expect(c.problems.some((p) => /closes a loop/.test(p.text))).toBe(true);
    const t = simulateSend(c.net, { srcId: a.id, dstId: b.id, proto: 'http', message: 'x', ttl: 64, viaVpn: false });
    expect(t.outcome.status).toBe('delivered');
    const blocked = [...c.net.links.values()].find((l) => c.net.nodes.get(l.a.node)!.ports[l.a.port].blocked)!;
    expect(t.steps.every((s) => s.linkId !== blocked.id)).toBe(true);
  });

  it('each device plugged straight into a router gets its own subnet, and traffic is routed', () => {
    const d = emptyDesign();
    const g = addGroup(d, 'G', 'private');
    const r = addDevice(d, 'router', g.id);
    const a = addDevice(d, 'pc', g.id);
    const b = addDevice(d, 'pc', g.id);
    connect(d, a.id, r.id);
    connect(d, b.id, r.id);
    const { t, c } = send(d, a.id, b.id, 'ping');
    expect(ipOf(c, a.id).split('.').slice(0, 3)).not.toEqual(ipOf(c, b.id).split('.').slice(0, 3));
    expect(t.outcome.status).toBe('delivered');
    expect(frames(t).map((s) => s.nodeId)).toEqual([a.id, r.id]);
    const ip = frames(t).at(-1)!.after.find((l) => l.kind === 'ipv4') as Ipv4Layer;
    expect(ip.ttl).toBe(63);
  });

  it('a VLAN with no router is stranded; devices in it can only talk to each other', () => {
    const { d, a, b, srv } = flatLan();
    d.groups[0].vlans.push({ id: 10, name: 'red', subnet: '' }, { id: 20, name: 'blue', subnet: '' });
    a.vlan = 10;
    b.vlan = 10;
    srv.vlan = 20;
    const c = compileDesign(d);
    expect(ipOf(c, a.id).split('.').slice(0, 3)).toEqual(ipOf(c, b.id).split('.').slice(0, 3));
    expect(ipOf(c, a.id).split('.').slice(0, 3)).not.toEqual(ipOf(c, srv.id).split('.').slice(0, 3));
    expect(send(d, a.id, b.id, 'ping').t.outcome.status).toBe('delivered');
    expect(send(d, a.id, srv.id, 'ping').t.outcome.status).toBe('dropped');
  });

  it('VLANs stretch across several switches, tagged between them and untagged at the edges', () => {
    const d = emptyDesign();
    const g = addGroup(d, 'Campus', 'private');
    g.vlans.push({ id: 10, name: 'staff', subnet: '' }, { id: 20, name: 'lab', subnet: '' });
    const r = addDevice(d, 'router', g.id);
    const [core, left, right] = [addDevice(d, 'switch', g.id), addDevice(d, 'switch', g.id), addDevice(d, 'switch', g.id)];
    connect(d, r.id, core.id);
    connect(d, core.id, left.id);
    connect(d, core.id, right.id);
    const a = addDevice(d, 'pc', g.id, { vlan: 10 });
    const b = addDevice(d, 'pc', g.id, { vlan: 10 });
    const c2 = addDevice(d, 'pc', g.id, { vlan: 20 });
    connect(d, a.id, left.id);
    connect(d, b.id, right.id);
    connect(d, c2.id, right.id);
    const c = compileDesign(d);
    expect(c.problems.filter((p) => p.severity === 'warn')).toEqual([]);

    // Same VLAN across switches: switched, no router, tagged on the trunks.
    const same = simulateSend(c.net, { srcId: a.id, dstId: b.id, proto: 'ping', message: 'x', ttl: 64, viaVpn: false });
    expect(same.outcome.status).toBe('delivered');
    expect(same.steps.some((s) => s.nodeId === r.id && s.linkId)).toBe(false);
    const wire = frames(same).map((s) => (s.after[0] as { vlan?: number }).vlan);
    expect(wire[0]).toBeUndefined();
    expect(wire).toContain(10);
    expect(wire.at(-1)).toBeUndefined();

    // Different VLANs: must go up to the router and back down the same trunk.
    const across = simulateSend(c.net, { srcId: a.id, dstId: c2.id, proto: 'ping', message: 'x', ttl: 64, viaVpn: false });
    expect(across.outcome.status).toBe('delivered');
    expect(across.steps.some((s) => s.nodeId === r.id && s.linkId)).toBe(true);
    const tags = frames(across).map((s) => (s.after[0] as { vlan?: number }).vlan);
    expect(tags).toContain(10);
    expect(tags).toContain(20);
    expect(simulateReply(c.net, across.outcome.reply!, 1, across.steps.length).outcome.nodeId).toBe(a.id);
  });

  it('a DMZ group behind a firewall is reachable from outside only as the rules allow', () => {
    const d = tpl('home');
    const fw = addDevice(d, 'firewall', d.groups.find((g) => g.name === 'Home')!.id, {
      rules: [{ action: 'allow', proto: 'tcp', dports: [443], note: 'Public website' }],
    });
    connect(d, named(d, 'isp-2').id, fw.id);
    const dmz = addGroup(d, 'DMZ', 'public');
    const sw = addDevice(d, 'switch', dmz.id);
    const site = addDevice(d, 'server', dmz.id, { name: 'site' });
    connect(d, fw.id, sw.id);
    connect(d, site.id, sw.id);
    const c = compileDesign(d);
    const web = named(d, 'www.example');
    const ok = simulateSend(c.net, { srcId: web.id, dstId: site.id, proto: 'https', message: 'x', ttl: 64, viaVpn: false });
    expect(ok.outcome.status).toBe('delivered');
    expect(simulateReply(c.net, ok.outcome.reply!, 1, ok.steps.length).outcome.nodeId).toBe(web.id);
    const no = simulateSend(c.net, { srcId: web.id, dstId: site.id, proto: 'http', message: 'x', ttl: 64, viaVpn: false });
    expect(no.outcome.headline).toMatch(/firewall/i);
  });

  it('5G, load balancer and VPN can all be built by hand', () => {
    const d = tpl('home');
    const isp = named(d, 'isp-1');
    const carrier = addGroup(d, 'Carrier', 'private');
    const upf = addDevice(d, 'upf', carrier.id);
    const gnb = addDevice(d, 'gnb', carrier.id);
    const phone = addDevice(d, 'phone', carrier.id);
    expect(connect(d, upf.id, isp.id)).toBe(true);
    expect(connect(d, gnb.id, upf.id)).toBe(true);
    expect(connect(d, phone.id, gnb.id)).toBe(true);
    const dc = addGroup(d, 'DC', 'public');
    const edge = addDevice(d, 'router', dc.id);
    const lb = addDevice(d, 'lb', dc.id, { name: 'shop.example' });
    const sw = addDevice(d, 'switch', dc.id);
    const w1 = addDevice(d, 'server', dc.id);
    const w2 = addDevice(d, 'server', dc.id);
    connect(d, edge.id, isp.id);
    connect(d, edge.id, lb.id);
    connect(d, lb.id, sw.id);
    connect(d, w1.id, sw.id);
    connect(d, w2.id, sw.id);
    const vpn = addDevice(d, 'vpn', dc.id, { name: 'vpn.example' });
    connect(d, vpn.id, edge.id);
    const c = compileDesign(d);
    expect(c.problems.filter((p) => p.severity === 'warn')).toEqual([]);

    const t1 = simulateSend(c.net, { srcId: phone.id, dstId: lb.id, proto: 'https', message: 'x', ttl: 64, viaVpn: false });
    expect(t1.outcome.status).toBe('delivered');
    expect([w1.id, w2.id]).toContain(t1.outcome.nodeId);
    expect(frames(t1)[0].after[0].kind).toBe('nr');
    expect(frames(t1).some((s) => s.after.some((l) => l.kind === 'gtp'))).toBe(true);
    const r1 = simulateReply(c.net, t1.outcome.reply!, 1, t1.steps.length);
    expect(r1.outcome.nodeId).toBe(phone.id);

    const t2 = simulateSend(c.net, { srcId: named(d, 'pc-1').id, dstId: named(d, 'www.example').id, proto: 'https', message: 'x', ttl: 64, viaVpn: true });
    expect(t2.outcome.status).toBe('delivered');
    expect(frames(t2).some((s) => s.after.some((l) => l.kind === 'wg'))).toBe(true);
    const r2 = simulateReply(c.net, t2.outcome.reply!, 1, t2.steps.length);
    expect(r2.outcome.nodeId).toBe(named(d, 'pc-1').id);
  });

  it('MPLS can be switched on for a public group', () => {
    const d = emptyDesign();
    const core = addGroup(d, 'Core', 'public');
    core.mpls = true;
    const rs = [0, 1, 2].map(() => addDevice(d, 'isp', core.id));
    connect(d, rs[0].id, rs[1].id);
    connect(d, rs[1].id, rs[2].id);
    const mk = (name: string, at: DesignDevice) => {
      const g = addGroup(d, name, 'public');
      const s = addDevice(d, 'server', g.id);
      connect(d, s.id, at.id);
      return s;
    };
    const a = mk('A', rs[0]);
    const b = mk('B', rs[2]);
    const { t } = send(d, a.id, b.id, 'http');
    expect(t.outcome.status).toBe('delivered');
    expect(frames(t).some((s) => s.after.some((l) => l.kind === 'mpls'))).toBe(true);
  });
});

describe('connection rules', () => {
  it('stops physically impossible links and explains why', () => {
    const { d, a, srv, sw } = flatLan();
    const g = d.groups[0].id;
    const phone = addDevice(d, 'phone', g);
    const ap = addDevice(d, 'ap', g);
    const gnb = addDevice(d, 'gnb', g);
    expect(connectProblem(d, a.id, a.id)).toMatch(/itself/);
    expect(connectProblem(d, a.id, sw.id)).toMatch(/already/);
    expect(connectProblem(d, a.id, srv.id)).toMatch(/one network connection/);
    expect(connectProblem(d, phone.id, sw.id)).toMatch(/wireless/);
    expect(connectProblem(d, phone.id, ap.id)).toBeUndefined();
    expect(connectProblem(d, gnb.id, sw.id)).toMatch(/cell tower/);
    expect(connectProblem(d, ap.id, gnb.id)).toBeDefined();
  });

  it('a desktop can connect to a router, a switch or an access point', () => {
    for (const kind of ['router', 'switch', 'ap', 'firewall', 'isp', 'lb'] as const) {
      const d = emptyDesign();
      const g = addGroup(d, 'G', 'private');
      const pc = addDevice(d, 'pc', g.id);
      const target = addDevice(d, kind, g.id);
      expect(connectProblem(d, pc.id, target.id), kind).toBeUndefined();
      expect(connectProblem(d, target.id, pc.id), kind).toBeUndefined();
      expect(plugIn(d, pc.id, target.id), kind).toEqual([]);
    }
  });

  it('connecting a wired desktop elsewhere moves its cable, from either end', () => {
    const { d, a, sw } = flatLan();
    const g = d.groups[0].id;
    const r = addDevice(d, 'router', g);
    expect(plugIn(d, a.id, r.id)).toEqual([{ device: a.name, from: sw.name }]);
    expect(d.links.filter((l) => l.a === a.id || l.b === a.id).length).toBe(1);
    expect(d.links.some((l) => (l.a === a.id && l.b === r.id) || (l.a === r.id && l.b === a.id))).toBe(true);
    // Chosen from the switch's side this time.
    expect(plugIn(d, sw.id, a.id)).toEqual([{ device: a.name, from: r.name }]);
    expect(d.links.some((l) => l.a === r.id || l.b === r.id)).toBe(false);
  });

  it('moving never unplugs infrastructure, and still refuses what is physically impossible', () => {
    const { d, sw } = flatLan();
    const g = d.groups[0].id;
    const phone = addDevice(d, 'phone', g);
    const before = d.links.length;
    expect(plugInProblem(d, phone.id, sw.id)).toMatch(/wireless/);
    expect(plugIn(d, phone.id, sw.id)).toBeNull();
    expect(d.links.length).toBe(before);
    const other = addDevice(d, 'switch', g);
    expect(plugIn(d, sw.id, other.id)).toEqual([]);
    expect(d.links.length).toBe(before + 1);
    expect(plugInProblem(d, sw.id, other.id)).toMatch(/already/);
  });

  it('removing a device removes its links and tunnel references', () => {
    const d = tpl('branches');
    const fw = named(d, 'branch-fw');
    removeDevice(d, fw.id);
    expect(d.links.some((l) => l.a === fw.id || l.b === fw.id)).toBe(false);
    expect(named(d, 'hq-fw').ipsec).toEqual([]);
  });
});

describe('shared links', () => {
  it('round-trips a design', () => {
    const d = tpl('office');
    const back = sanitizeDesign(JSON.parse(JSON.stringify(d)))!;
    expect(back.devices.map((x) => x.name)).toEqual(d.devices.map((x) => x.name));
    expect(back.links.length).toBe(d.links.length);
    const c = compileDesign(back);
    expect(simulateSend(c.net, { srcId: c.net.defaults.src, dstId: c.net.defaults.dst, proto: 'https', message: 'x', ttl: 64, viaVpn: false }).outcome.status).toBe('delivered');
  });

  it('rejects or cleans hostile input', () => {
    expect(sanitizeDesign(null)).toBeNull();
    expect(sanitizeDesign({ groups: 'x' })).toBeNull();
    const bad = sanitizeDesign({
      groups: [{ id: 'g1', name: '<img src=x>', type: 'private', subnet: '', vlans: [{ id: 99999 }, { id: 'x' }] }, { id: '"><b>' }],
      devices: [
        { id: 'd1', kind: 'pc', groupId: 'g1', addr: {} },
        { id: 'd2', kind: 'nuke', groupId: 'g1' },
        { id: 'd3', kind: 'pc', groupId: 'nope' },
        { id: '"x', kind: 'pc', groupId: 'g1' },
      ],
      links: [{ id: 'l1', a: 'd1', b: 'd1' }, { id: 'l2', a: 'd1', b: 'ghost' }],
    })!;
    expect(bad.groups.length).toBe(1);
    expect(bad.groups[0].vlans).toEqual([]);
    expect(bad.devices.map((x) => x.id)).toEqual(['d1']);
    expect(bad.links).toEqual([]);
    expect(() => compileDesign(bad)).not.toThrow();
  });
});

describe('fuzz: whatever gets built, the simulator must never crash or hang', () => {
  const KINDS = Object.keys(KIND_LABEL) as NodeKind[];
  const JUNK = ['', 'garbage', '300.1.1.1', '10.0.0.1', '10.0.0.1/8', '192.168.1.1/33', '0.0.0.0', '255.255.255.255/32', '8.8.8.8/32', '10.10.1.1/30'];

  function randomDesign(rng: Rng): Design {
    const d = emptyDesign();
    for (let i = 0, n = rng.int(1, 4); i < n; i++) {
      const g = addGroup(d, `G${i}`, rng.chance(0.5) ? 'private' : 'public', rng.chance(0.3) ? rng.pick(['10.0.0.0/8', '10.5.0.0/16', '192.168.1.0/24', '45.1.1.0/28', 'junk']) : '');
      if (rng.chance(0.4)) g.vlans.push({ id: rng.int(2, 50), name: 'a', subnet: rng.chance(0.3) ? rng.pick(JUNK) : '' });
      if (rng.chance(0.3)) g.vlans.push({ id: rng.int(51, 99), name: 'b', subnet: '' });
      g.mpls = rng.chance(0.2);
    }
    for (let i = 0, n = rng.int(2, 18); i < n; i++) {
      const g = rng.pick(d.groups);
      const dev = addDevice(d, rng.pick(KINDS), g.id);
      if (g.vlans.length && rng.chance(0.6)) dev.vlan = rng.pick(g.vlans).id;
      if (rng.chance(0.2)) dev.nat = rng.chance(0.5);
      if (rng.chance(0.1)) dev.gateway = rng.pick(JUNK) || undefined;
      if (dev.kind === 'server' && rng.chance(0.3)) dev.services = ['dns'];
      if ((dev.kind === 'router' || dev.kind === 'firewall') && rng.chance(0.5)) {
        dev.rules = [{ action: rng.chance(0.5) ? 'allow' : 'deny', src: rng.chance(0.3) ? rng.pick(JUNK) : undefined, note: '' }];
      }
    }
    for (let i = 0, n = rng.int(1, 30); i < n; i++) connect(d, rng.pick(d.devices).id, rng.pick(d.devices).id);
    for (const l of d.links) {
      const dev = d.devices.find((x) => x.id === l.a)!;
      if (rng.chance(0.15)) dev.addr[l.id] = rng.pick(JUNK);
    }
    const gates = d.devices.filter((x) => x.kind === 'firewall' || x.kind === 'router');
    if (gates.length >= 2 && rng.chance(0.5)) gates[0].ipsec = [gates[1].id];
    return d;
  }

  it('survives 400 random networks, sending between every pair', () => {
    const PROTOS = PROTOCOLS.map((p) => p.id);
    let sends = 0;
    for (let s = 0; s < 400; s++) {
      const rng = new Rng(`fuzz${s}`);
      const d = randomDesign(rng);
      const c = compileDesign(d);
      const eps = endpoints(c.net).filter((n) => n.kind !== 'lb' && n.kind !== 'vpn');
      const all = endpoints(c.net);
      for (const a of eps.slice(0, 5)) {
        for (const b of all.slice(0, 6)) {
          if (a === b) continue;
          const ctx = `seed fuzz${s}: ${a.name} -> ${b.name}`;
          const t = simulateSend(c.net, { srcId: a.id, dstId: b.id, proto: rng.pick(PROTOS), message: 'x', ttl: rng.int(1, 64), viaVpn: rng.chance(0.2) });
          sends++;
          expect(t.outcome.headline, ctx).not.toMatch(/too many hops/);
          for (const st of t.steps) encode(st.after, c.net.keys);
          if (t.outcome.reply) {
            const r = simulateReply(c.net, t.outcome.reply, 1, t.steps.length);
            expect(r.outcome.headline, ctx).not.toMatch(/too many hops/);
          }
        }
      }
    }
    expect(sends).toBeGreaterThan(500);
  }, 240_000);
});
