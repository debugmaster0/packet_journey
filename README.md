# Packet Journey

Follow a single packet across a network and see exactly how it changes at every hop.

Generate a random network or build your own, choose a source, destination, protocol and message, then press **Send packet**. At each stop you can see what the device did and why, which bytes changed, the table row that decided it, and what an eavesdropper on the next link could read.

#launch in browser
[Launch Packet Journey](https://debugmaster0.github.io/packet_journey/)

## Getting started

You need Node.js (developed on version 22).

```sh
npm install
npm run build
```

Then open `dist/index.html` in a browser. The build is one self-contained file that needs no server or network connection, so it can be copied anywhere.

| Command | What it does |
|---|---|
| `npm run dev` | Starts a development server with live reload |
| `npm run build` | Type-checks, then writes `dist/index.html` |
| `npm test` | Runs all tests |

## Using it

1. **Choose a network** from the complexity menu.
2. **Set up the packet:** source, destination, protocol, message and TTL. Networks with a VPN provider also offer a VPN checkbox. You can also click a device on the map to use it as the source or destination.
3. **Press Send packet** and watch it travel. Each step has three views:
   - **Packet:** what changed, what an eavesdropper could read, each layer's fields, and the bytes on the wire. Hovering a field highlights its bytes, and hovering a byte highlights its field. **All keys**, **This device** and **Eavesdropper** switch whose view you see.
   - **Device tables:** the routing, MAC, ARP, NAT or firewall tables used, with the deciding row highlighted.
   - **All hops:** the packet on every link side by side, with changes highlighted.
4. **Follow the reply** when the journey ends. Responses and errors travel back through the network, including through NAT.

Keyboard: `←` and `→` step, and `Space` plays or pauses. On the map, drag to pan and scroll to zoom. **Follow** keeps the camera on the packet.

Things to try:

- Compare HTTP and HTTPS in the **Eavesdropper** view.
- Set TTL to 2 and see where the packet dies.
- Send to a private address in another network, or to a closed port.
- Send two packets in a row, and notice that ARP only happens the first time.

### Protocols

Packets: HTTPS (TLS 1.3), HTTP, HTTP/3 (QUIC), DNS, DNS over TLS, SSH and ping.

Along the way, depending on the network: Ethernet, 802.1Q VLAN tags, Wi-Fi with WPA encryption, 5G radio, GTP-U tunnels, ARP, MPLS, IPsec ESP and WireGuard.

## Complexity levels

| Level | Network | What it shows |
|---|---|---|
| Single LAN | Switch, Wi-Fi access point, a few devices | MAC addresses, ARP, switching, Wi-Fi encryption |
| Home | Home router, ISP, public servers | Routing, TTL, NAT, DNS, HTTP vs HTTPS |
| Office | VLANs, firewall, DMZ, 5G carrier, VPN provider | VLAN tags, firewall rules, GTP-U tunnels, WireGuard |
| Enterprise | HQ and branch, load-balanced data center, several ISPs | IPsec, load balancing, BGP |
| Global | Many autonomous systems, with MPLS in the larger ones | Label switching, longer paths |
| Custom | Whatever you build | See below |

A generated network depends only on its level and seed. The URL (`#3/abc12`) holds both, so it can be shared to reproduce that network.

## Building a custom network

Choose **Custom** and a tools panel opens on the right. **Send packet** minimizes it to a **Network tools** button and shows the packet details in its place, and expanding the button swaps them back. Editing the network clears the current journey, since it ran on the old design.

You can start from **Blank**, **Home**, **Office** or **Two sites**.

| Tab | What you can do |
|---|---|
| **Devices** | Add devices, name them, assign VLANs and services, set NAT, and make connections. New devices attach to the selected one when they can, but two end devices are never joined automatically. Connect from the list or by clicking the map. |
| **Groups & VLANs** | Create groups, which appear as boxes on the map. Private groups sit behind NAT, and public groups are part of the Internet. Each can have an address range and VLANs, and public groups with ISP routers can use MPLS. |
| **Addresses** | Everything is generated unless you type over it. Clearing a field makes it automatic again, and **Auto-generate all** resets every address. |
| **Firewall** | Write ordered rules for firewalls and routers (the first match wins), and set up site-to-site IPsec tunnels. |
| **Check** | Lists problems the design may run into. None of them stop you sending, because watching a packet fail realistically is often the point. |

Good to know:

- **End devices have one network port.** Connecting one somewhere else moves its cable, and **Undo** reverses that.
- **Every link into a router is its own network.** Two desktops plugged directly into a router get separate subnets, and the router routes between them. Devices on a switch share a subnet unless VLANs separate them.
- **Switch ports are set automatically.** A port to an end device or access point is an access port on that device's VLAN. Links between switches, and from a switch to a router or firewall, become trunks when the group has VLANs.
- **Routes are worked out for you.** Private addresses stay inside their group, and NAT turns on automatically at the edge of a private group. You can turn it off to see what breaks.
- **Switch loops are allowed.** The link that closes a loop is blocked, as spanning tree would do, and is drawn in red.

The design is saved in your browser. **Share link** puts the whole design in a URL.

## What's real, and what's simplified

**Real:**

- **Forwarding.** Nothing is scripted. Each device looks at the packet and its own tables (MAC, ARP, routing, NAT, firewall, connection tracking), so paths and failures follow from those tables.
- **Bytes.** Frames have correct lengths, IP/TCP/UDP/ICMP checksums and Ethernet/802.11 CRCs. A test passes the Ethernet and Wi-Fi frames to Wireshark's dissectors.
- **Ciphers.** AES-128-CCM (Wi-Fi), AES-128-CTR (5G) and ChaCha20-Poly1305 (TLS, QUIC, SSH, IPsec, WireGuard), checked against FIPS 197, RFC 3610 and RFC 8439 test vectors.

**Simplified:**

- Handshakes aren't simulated. Each packet travels on a session that is already open, using randomly generated keys rather than keys derived as the real protocols derive them. **Do not use this crypto to protect anything.**
- One packet at a time. Links never lose, delay or corrupt anything, and there is no fragmentation or MTU handling.
- IPv4 only.
- Routing tables and spanning tree results are computed directly and labelled with the protocol that would have produced them, such as OSPF or BGP. Those protocols' own messages aren't exchanged.
- Some headers are simplified: the 5G radio layer stands in for its real sublayers, QUIC omits header protection, SSH leaves its length in the clear, and HTTP/3 is shown as text rather than QPACK.
- Point-to-point router links start with ARP already resolved, so ARP shows up where it's most instructive: on LANs.

## Tests

`npm test` covers:

- **Ciphers:** published test vectors.
- **Generated networks:** every endpoint pair and protocol across all five levels, plus specific behaviour such as NAT, TTL expiry, VLANs, tunnels and load balancing.
- **Custom networks:** the starting points, addressing, firewall rules and connection rules, plus 400 randomly generated, deliberately broken designs that must never crash or hang the simulator.
- **Wireshark:** checksums and protocol recognition using `tshark` and `text2pcap`. This test is skipped if they aren't installed.

## Code map

```
src/
  main.ts            Entry point
  sim/               The simulator, with no browser dependencies
    bytes.ts         Byte, checksum and address helpers, and seeded randomness
    crypto.ts        AES and ChaCha20-Poly1305
    packet.ts        Layers, wire encoding, and mapping fields to bytes
    network.ts       Devices, links and their tables
    engine.ts        Per-device forwarding logic, which records each step
    diff.ts          What changed between two versions of a packet
    generator.ts     Random networks for the five levels
    design.ts        Custom network model and connection rules
    compile.ts       Turns a design into a runnable network
    templates.ts     Custom network starting points
  ui/                The interface
    app.ts           Controls, playback, and wiring everything together
    map.ts           The network diagram
    layout.ts        Where each device goes on the diagram
    inspector.ts     Step explanations, packet views and the hop table
    tools.ts         The custom network tools panel
    icons.ts         Device icons
    text.ts          Text escaping and formatting
    style.css        All styling
tests/               See Tests above
```
