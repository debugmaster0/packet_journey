// Starting points for the custom builder. Each is an ordinary design the user can then edit.

import { addDevice, addGroup, connect, emptyDesign, type Design, type DesignDevice } from './design';

export interface Template {
  id: string;
  name: string;
  blurb: string;
  build(): Design;
}

const chain = (d: Design, ...devices: DesignDevice[]) => {
  for (let i = 1; i < devices.length; i++) connect(d, devices[i - 1].id, devices[i].id);
};

function addInternet(d: Design): { isp1: DesignDevice; isp2: DesignDevice; web: DesignDevice; dns: DesignDevice } {
  const net = addGroup(d, 'Internet', 'public');
  const isp1 = addDevice(d, 'isp', net.id);
  const isp2 = addDevice(d, 'isp', net.id);
  connect(d, isp1.id, isp2.id);
  const host = addGroup(d, 'Web hosting', 'public');
  const edge = addDevice(d, 'router', host.id, { name: 'host-edge' });
  const sw = addDevice(d, 'switch', host.id);
  const web = addDevice(d, 'server', host.id, { name: 'www.example', domain: 'www.example', services: ['web', 'ssh'] });
  const dns = addDevice(d, 'server', host.id, { name: 'dns.example', domain: 'dns.example', services: ['dns'] });
  chain(d, isp2, edge, sw, web);
  connect(d, sw.id, dns.id);
  return { isp1, isp2, web, dns };
}

export const TEMPLATES: Template[] = [
  {
    id: 'blank',
    name: 'Blank',
    blurb: 'Just one empty group.',
    build() {
      const d = emptyDesign();
      addGroup(d, 'My network', 'private');
      return d;
    },
  },
  {
    id: 'home',
    name: 'Home',
    blurb: 'Router with NAT, Wi-Fi, and the Internet.',
    build() {
      const d = emptyDesign();
      const { isp1 } = addInternet(d);
      const home = addGroup(d, 'Home', 'private', '192.168.0.0/16');
      const router = addDevice(d, 'router', home.id, { name: 'home-router' });
      const sw = addDevice(d, 'switch', home.id);
      const pc = addDevice(d, 'pc', home.id);
      const ap = addDevice(d, 'ap', home.id);
      const phone = addDevice(d, 'phone', home.id);
      connect(d, isp1.id, router.id);
      chain(d, router, sw, pc);
      chain(d, sw, ap, phone);
      return d;
    },
  },
  {
    id: 'office',
    name: 'Office',
    blurb: 'Two VLANs, a firewall and a core router.',
    build() {
      const d = emptyDesign();
      const { isp1 } = addInternet(d);
      const office = addGroup(d, 'Office', 'private', '10.50.0.0/16');
      office.vlans.push({ id: 10, name: 'staff', subnet: '' }, { id: 20, name: 'guest', subnet: '' });
      const fw = addDevice(d, 'firewall', office.id, {
        name: 'edge-fw',
        rules: [
          { action: 'allow', src: '10.50.0.0/16', proto: 'tcp', dports: [80, 443, 853], note: 'Web and secure DNS outbound' },
          { action: 'allow', src: '10.50.0.0/16', proto: 'udp', dports: [53, 443], note: 'DNS and HTTP/3 outbound' },
          { action: 'allow', src: '10.50.0.0/16', proto: 'icmp', note: 'Ping outbound' },
          { action: 'deny', proto: 'tcp', dports: [22], note: 'SSH is blocked by policy' },
        ],
      });
      const core = addDevice(d, 'router', office.id, {
        name: 'core-rtr',
        rules: [
          { action: 'deny', src: '10.50.20.0/24', dst: '10.50.0.0/16', note: 'Guests may not reach internal networks' },
          { action: 'allow', note: 'Everything else is routed' },
        ],
      });
      const sw = addDevice(d, 'switch', office.id);
      const pc = addDevice(d, 'pc', office.id, { vlan: 10 });
      const staffAp = addDevice(d, 'ap', office.id, { vlan: 10 });
      const laptop = addDevice(d, 'laptop', office.id);
      const guestAp = addDevice(d, 'ap', office.id, { vlan: 20 });
      const phone = addDevice(d, 'phone', office.id);
      connect(d, isp1.id, fw.id);
      chain(d, fw, core, sw, pc);
      chain(d, sw, staffAp, laptop);
      chain(d, sw, guestAp, phone);
      return d;
    },
  },
  {
    id: 'branches',
    name: 'Two sites',
    blurb: 'HQ and a branch joined by an IPsec tunnel.',
    build() {
      const d = emptyDesign();
      const { isp1, isp2 } = addInternet(d);
      const hq = addGroup(d, 'HQ', 'private', '10.60.0.0/16');
      const fwA = addDevice(d, 'firewall', hq.id, { name: 'hq-fw' });
      const swA = addDevice(d, 'switch', hq.id);
      const files = addDevice(d, 'server', hq.id, { name: 'files', services: ['web', 'ssh'] });
      const pcA = addDevice(d, 'pc', hq.id);
      const branch = addGroup(d, 'Branch', 'private', '10.70.0.0/16');
      const fwB = addDevice(d, 'firewall', branch.id, { name: 'branch-fw' });
      const swB = addDevice(d, 'switch', branch.id);
      const pcB = addDevice(d, 'pc', branch.id);
      connect(d, isp1.id, fwA.id);
      chain(d, fwA, swA, files);
      connect(d, swA.id, pcA.id);
      connect(d, isp2.id, fwB.id);
      chain(d, fwB, swB, pcB);
      fwA.ipsec = [fwB.id];
      return d;
    },
  },
];
