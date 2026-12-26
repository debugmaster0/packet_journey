// Renders everything known about the current step: the explanation, the packet's
// layers and fields, the hex dump, the device's tables and the whole-journey ledger.

import { toHex } from '../sim/bytes';
import { diffStacks, type StackDiff } from '../sim/diff';
import { readableBy, type Step, type Table } from '../sim/engine';
import { KIND_LABEL, type Network } from '../sim/network';
import { encode, isSealing, LAYER_META, layerSummary, type Encoded, type EncodedLayer, type Layer, type Stack } from '../sim/packet';
import { iconSvg, LOCK, UNLOCK } from './icons';
import { esc, rich } from './text';

type ViewMode = 'all' | 'device' | 'sniffer';
type Tab = 'packet' | 'device' | 'ledger';

export interface InspectorState {
  tab: Tab;
  view: ViewMode;
  side: 'after' | 'before';
  open: Set<number>;
}

const OSI_NAMES: [number, string][] = [[7, 'Application'], [6, 'Presentation'], [5, 'Session'], [4, 'Transport'], [3, 'Network'], [2, 'Data link'], [1, 'Physical']];

const ACTION_GLYPH: Record<string, string> = {
  learn: '＋', lookup: '⌕', rewrite: '✎', lock: LOCK, unlock: UNLOCK, wrap: '⊕', unwrap: '⊖', check: '✓', drop: '✕', ok: '✓',
};
const ACTION_LABEL: Record<string, string> = {
  learn: 'Learned', lookup: 'Lookup', rewrite: 'Rewrite', lock: 'Encrypt', unlock: 'Decrypt', wrap: 'Add header', unwrap: 'Remove header', check: 'Check', drop: 'Drop', ok: 'OK',
};

export function renderTable(t: Table): string {
  if (!t.rows.length) {
    return `<section class="dtable"><h4>${esc(t.title)}</h4><p class="empty">Empty.</p></section>`;
  }
  return `<section class="dtable">
    <h4>${esc(t.title)}</h4>
    <div class="scroll-x"><table>
      <thead><tr>${t.columns.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead>
      <tbody>${t.rows.map((r, i) => `<tr class="${t.hit.includes(i) ? 'hit' : ''}">${r.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody>
    </table></div>
    ${t.note ? `<p class="note">${esc(t.note)}</p>` : ''}
  </section>`;
}

function osiMeter(osi: number): string {
  const top = Math.floor(osi);
  return `<div class="osi" title="The highest protocol layer this device had to read at this step">
    <span class="osi-cap">Reads up to</span>
    <div class="osi-bars">${OSI_NAMES.slice().reverse().map(([n, name]) => `<i class="${n <= top ? 'on' : ''}" title="Layer ${n}: ${name}"></i>`).join('')}</div>
    <span class="osi-name">L${osi} ${esc(OSI_NAMES.find(([n]) => n === top)?.[1] ?? '')}</span>
  </div>`;
}

function actionsList(step: Step): string {
  if (!step.actions.length) return '';
  return `<ol class="actions">${step.actions.map((a) => `
    <li class="act act-${a.tag}"><span class="act-glyph" title="${esc(ACTION_LABEL[a.tag])}" aria-label="${esc(ACTION_LABEL[a.tag])}">${ACTION_GLYPH[a.tag]}</span><span>${rich(a.text)}</span></li>`).join('')}</ol>`;
}

function changeSummary(diff: StackDiff): string {
  if (diff.unchanged) return `<div class="changes none">Not a single byte changed.</div>`;
  // Trailing CRCs change whenever anything does, so they don't need to lead.
  const changed = [...diff.changed].sort((a, b) => Number(a.key === 'fcs') - Number(b.key === 'fcs'));
  const items = [
    ...diff.removed.map((r) => `<li class="chg-removed"><b>${esc(r.name)}</b> header removed</li>`),
    ...diff.added.map((r) => `<li class="chg-added"><b>${esc(r.name)}</b> header added</li>`),
    ...changed.map((c) => `<li><span class="chg-field">${esc(c.layerName)}: ${esc(c.label)}</span> <code class="old">${esc(short(c.from))}</code> → <code class="new">${esc(short(c.to))}</code></li>`),
  ];
  return `<div class="changes"><h4>What changed here</h4><ul>${items.join('')}</ul></div>`;
}

const short = (s: string) => (s.length > 34 ? s.slice(0, 33) + '…' : s);

/** What a passive listener on the outgoing link learns, in plain words. */
function eavesdropperCard(step: Step, net: Network): string {
  if (!step.linkId) return '';
  const link = net.links.get(step.linkId)!;
  const vis = readableBy(step.after, null, net);
  const stack = step.after;
  const seen: string[] = [];
  const hidden: string[] = [];
  stack.forEach((l, i) => {
    const bucket = vis[i] ? seen : hidden;
    switch (l.kind) {
      case 'eth': bucket.push('MAC addresses'); break;
      case 'wifi': bucket.push('MAC addresses'); break;
      case 'nr': bucket.push('radio ID'); break;
      case 'ipv4': bucket.push(i > 0 && stack.slice(0, i).some((x) => x.kind === 'ipv4') ? 'inner IP addresses' : 'IP addresses'); break;
      case 'tcp': case 'udp': bucket.push(`${l.kind.toUpperCase()} ports`); break;
      case 'icmp': bucket.push('ICMP message'); break;
      case 'dns': bucket.push('DNS name'); break;
      case 'app': bucket.push('your message'); break;
      case 'arp': bucket.push('ARP question'); break;
      default: break;
    }
  });
  const msg = stack[stack.length - 1];
  const hasMessage = msg.kind === 'app' || msg.kind === 'dns' || (msg.kind === 'icmp' && !msg.quoted);
  const readable = vis[stack.length - 1];
  const verdict = !hasMessage ? '' : readable
    ? `<b class="exposed">Your message is readable on this link.</b>`
    : `<b class="protected">${LOCK} Your message is unreadable on this link.</b>`;
  const sealedBy = stack.filter(isSealing).map((l) => LAYER_META[l.kind].name);
  const medium = { ethernet: 'cable', fiber: 'fiber', wifi: 'Wi-Fi radio', nr: '5G radio' }[link.medium];
  return `<div class="sniffer ${hasMessage ? (readable ? 'is-exposed' : 'is-protected') : ''}">
    <h4>Someone tapping this ${medium}</h4>
    ${verdict ? `<p>${verdict}</p>` : ''}
    <p class="sniff-line"><span class="sniff-tag">Sees</span> ${esc(unique(seen).join(', ') || 'only radio noise: everything is encrypted')}</p>
    ${hidden.length ? `<p class="sniff-line"><span class="sniff-tag hide">Can't see</span> ${esc(unique(hidden).join(', '))}</p>` : ''}
    ${sealedBy.length ? `<p class="sniff-line"><span class="sniff-tag">Encrypted by</span> ${esc(sealedBy.join(' + '))}</p>` : ''}
  </div>`;
}

const unique = <T,>(a: T[]): T[] => [...new Set(a)];

function layerRows(enc: Encoded, stack: Stack, vis: boolean[], diff: StackDiff, st: InspectorState, net: Network, mode: ViewMode): string {
  const rows: string[] = [];
  let depth = 0;
  let hiddenAdded = false;
  enc.layers.forEach((l, i) => {
    const meta = LAYER_META[l.layer.kind];
    const changed = diff.added.some((a) => a.uid === l.layer.uid) ? 'is-new' : diff.changed.some((c) => c.layerUid === l.layer.uid) ? 'is-mod' : '';
    if (!vis[i] && mode !== 'all') {
      if (!hiddenAdded) {
        hiddenAdded = true;
        const outer = [...stack.slice(0, i)].reverse().find(isSealing)!;
        const field = enc.layers.find((x) => x.layer.uid === outer.uid)!.fields.find((f) => f.key === 'ciphertext')!;
        rows.push(`<div class="layer hidden-layer" style="--depth:${depth}">
          <div class="layer-head"><span class="lock">${LOCK}</span><b>Encrypted</b><span class="sum">${field.bytes.length} bytes that look like noise, with no way to tell what is inside</span></div>
        </div>`);
      }
      return;
    }
    const sealed = l.sealedBy.length > 0;
    const open = st.open.has(l.layer.uid);
    const key = isSealing(l.layer) ? net.keys.get(l.layer.keyId) : undefined;
    rows.push(`<div class="layer tone-${meta.tone} ${changed} ${sealed ? 'sealed' : ''} ${open ? 'open' : ''}" style="--depth:${depth}">
      <button class="layer-head" data-toggle-layer="${l.layer.uid}" aria-expanded="${open}">
        <span class="caret">${open ? '▾' : '▸'}</span>
        ${sealed ? `<span class="lock" title="Encrypted on the wire. Shown here because this view holds the key.">${LOCK}</span>` : ''}
        <b>${esc(meta.name)}</b>
        <span class="sum">${esc(layerSummary(l.layer))}</span>
        ${changed === 'is-new' ? '<span class="badge new">new</span>' : changed === 'is-mod' ? '<span class="badge mod">changed</span>' : ''}
      </button>
      ${open ? fieldTable(l, diff, key ? `${key.name}. Holders: ${key.holders.map((h) => net.nodes.get(h)?.name ?? h).join(', ')}` : undefined) : ''}
    </div>`);
    depth++;
  });
  return rows.join('');
}

function fieldTable(l: EncodedLayer, diff: StackDiff, keyNote?: string): string {
  const meta = LAYER_META[l.layer.kind];
  return `<div class="fields">
    <p class="blurb">${esc(meta.blurb)}</p>
    ${keyNote ? `<p class="keynote">${LOCK} ${esc(keyNote)}</p>` : ''}
    <table>${l.fields.map((f) => {
      const chg = diff.changedKeys.has(`${l.layer.uid}.${f.key}`);
      return `<tr class="frow ${chg ? 'chg' : ''}" data-start="${f.start}" data-len="${f.bytes.length}" data-desc="${esc(f.desc)}">
        <th>${esc(f.label)}</th>
        <td class="val">${esc(f.value)}</td>
        <td class="len">${f.bytes.length}B</td>
      </tr>`;
    }).join('')}</table>
    <p class="fdesc">Hover a field to see what it does and where its bytes are.</p>
  </div>`;
}

/** Colour per byte, by the layer that owns it. */
function hexDump(enc: Encoded, diff: StackDiff): string {
  const n = enc.bytes.length;
  const tone = new Array<string>(n).fill('');
  const label = new Array<string>(n).fill('');
  const changed = new Array<boolean>(n).fill(false);
  for (const l of enc.layers) {
    const meta = LAYER_META[l.layer.kind];
    for (const f of l.fields) {
      const isChanged = diff.changedKeys.has(`${l.layer.uid}.${f.key}`);
      for (let i = f.start; i < f.start + f.bytes.length && i < n; i++) {
        if (f.body) {
          tone[i] = 'cipher';
          label[i] = `${meta.name}: ${f.label}`;
        } else if (!f.sealed && !l.sealedBy.length) {
          tone[i] = meta.tone;
          label[i] = `${meta.name}: ${f.label}`;
        }
        if (isChanged && !f.sealed && !l.sealedBy.length && !f.body) changed[i] = true;
      }
    }
  }
  const rows: string[] = [];
  for (let off = 0; off < n; off += 16) {
    const cells: string[] = [];
    const ascii: string[] = [];
    for (let i = off; i < off + 16; i++) {
      if (i >= n) {
        cells.push('<span class="b pad">  </span>');
        ascii.push(' ');
        continue;
      }
      const b = enc.bytes[i];
      const c = `tone-${tone[i]}${changed[i] ? ' chg' : ''}`;
      cells.push(`<span class="b ${c}" data-i="${i}">${b.toString(16).padStart(2, '0')}</span>`);
      const ch = b >= 32 && b < 127 ? esc(String.fromCharCode(b)) : '·';
      ascii.push(`<span class="a ${c}" data-i="${i}">${ch}</span>`);
    }
    rows.push(`<div class="hexrow"><span class="off">${off.toString(16).padStart(4, '0')}</span><span class="bytes">${cells.join('')}</span><span class="ascii">${ascii.join('')}</span></div>`);
  }
  return `<div class="hex" data-labels='${esc(JSON.stringify(label))}'>${rows.join('')}</div>`;
}

function packetTab(step: Step, net: Network, st: InspectorState): string {
  const hasBefore = !!step.before;
  const side = hasBefore ? st.side : 'after';
  const stack = side === 'before' ? step.before! : step.after;
  const enc = encode(stack, net.keys);
  const diff = side === 'after' ? diffStacks(step.before, step.after, net.keys) : diffStacks(undefined, stack, net.keys);
  const vis = st.view === 'all'
    ? stack.map(() => true)
    : readableBy(stack, st.view === 'device' ? step.nodeId : null, net);
  const node = net.nodes.get(step.nodeId)!;
  const viewHelp = st.view === 'all'
    ? 'All layers, as if you held every key. The hex shows real wire bytes: encrypted parts are ciphertext.'
    : st.view === 'device'
      ? `What ${node.name} can read with the keys it holds.`
      : 'What a passive listener with no keys can read.';
  return `
    ${hasBefore && side === 'after' ? changeSummary(diff) : ''}
    ${eavesdropperCard(step, net)}
    <div class="pk-controls">
      ${hasBefore ? `<div class="seg" role="group" aria-label="Which version of the packet">
        <button data-side="before" class="${side === 'before' ? 'on' : ''}">${step.kind === 'build' ? 'Before' : 'As received'}</button>
        <button data-side="after" class="${side === 'after' ? 'on' : ''}">${step.linkId ? 'As sent' : 'After'}</button>
      </div>` : ''}
      <div class="seg" role="group" aria-label="Whose view">
        <button data-view="all" class="${st.view === 'all' ? 'on' : ''}">All keys</button>
        <button data-view="device" class="${st.view === 'device' ? 'on' : ''}">This device</button>
        <button data-view="sniffer" class="${st.view === 'sniffer' ? 'on' : ''}">Eavesdropper</button>
      </div>
    </div>
    <p class="view-help">${esc(viewHelp)}</p>
    <div class="layers" aria-label="Packet layers, outermost first">${layerRows(enc, stack, vis, diff, st, net, st.view)}</div>
    <div class="hex-wrap">
      <div class="hex-head"><h4>Bytes on the wire <span class="count">${enc.bytes.length} bytes</span></h4><span class="hex-hint" id="hexHint">Hover a byte or a field</span></div>
      ${hexDump(enc, diff)}
    </div>`;
}

function deviceTab(step: Step, net: Network): string {
  const node = net.nodes.get(step.nodeId)!;
  const held = [...net.keys.values()].filter((k) => k.holders.includes(node.id));
  const keyTable: Table | undefined = held.length ? {
    title: 'Encryption keys held', columns: ['Key', 'Cipher'], rows: held.map((k) => [k.name, k.cipher]), hit: [],
  } : undefined;
  const tables = [...step.tables, ...(keyTable ? [keyTable] : [])];
  if (!tables.length) {
    return `<p class="empty pad">${esc(node.name)} used no lookup tables at this step.</p>`;
  }
  return `<p class="tables-lead">The tables ${esc(node.name)} used at this step. Highlighted rows decided what happened.</p>${tables.map(renderTable).join('')}`;
}

// ---------- ledger ----------

function ledgerTab(steps: Step[], current: number, net: Network): string {
  const wire = steps.filter((s) => s.linkId);
  if (!wire.length) return '<p class="empty pad">The packet hasn\'t left the device yet.</p>';
  const cell = (s: Step, f: (l: readonly Layer[]) => string | undefined) => f(s.after) ?? '';
  const firstOf = <K extends Layer['kind']>(stack: readonly Layer[], k: K) => stack.find((l) => l.kind === k) as Extract<Layer, { kind: K }> | undefined;
  const l2 = (st: readonly Layer[]) => {
    const e = firstOf(st, 'eth');
    if (e) return { s: e.src, d: e.dst, v: e.vlan };
    const w = firstOf(st, 'wifi');
    if (w) return { s: w.toDS ? w.addr2 : w.addr3, d: w.toDS ? w.addr3 : w.addr1, v: undefined };
    return undefined;
  };
  const outerIp = (st: readonly Layer[]) => firstOf(st, 'ipv4');
  const innerIp = (st: readonly Layer[]) => {
    const ips = st.filter((l) => l.kind === 'ipv4');
    return ips.length > 1 ? (ips[ips.length - 1] as Extract<Layer, { kind: 'ipv4' }>) : undefined;
  };
  const transport = (st: readonly Layer[]) => st.find((l) => l.kind === 'tcp' || l.kind === 'udp') as { sport: number; dport: number } | undefined;
  const rows: [string, (l: readonly Layer[]) => string | undefined, string?][] = [
    ['Source MAC', (st) => l2(st)?.s, 'mono'],
    ['Dest MAC', (st) => l2(st)?.d, 'mono'],
    ['VLAN tag', (st) => { const v = l2(st)?.v; return v === undefined ? undefined : String(v); }],
    ['MPLS label', (st) => { const m = firstOf(st, 'mpls'); return m ? String(m.label) : undefined; }],
    ['Source IP', (st) => outerIp(st)?.src, 'mono'],
    ['Dest IP', (st) => outerIp(st)?.dst, 'mono'],
    ['TTL', (st) => { const o = outerIp(st); return o ? String(firstOf(st, 'mpls')?.ttl ?? o.ttl) : undefined; }],
    ['Ports', (st) => { const t = transport(st); return t ? `${t.sport} → ${t.dport}` : undefined; }, 'mono'],
    ['Inner IPs', (st) => { const i = innerIp(st); return i ? `${i.src} → ${i.dst}` : undefined; }, 'mono'],
    ['IP checksum', (st) => {
      const enc = encode(st, net.keys);
      const l = enc.layers.find((x) => x.layer.kind === 'ipv4');
      const fld = l?.fields.find((f) => f.key === 'checksum');
      return fld ? `0x${toHex(fld.bytes)}` : undefined;
    }, 'mono'],
  ];
  const used = rows.filter(([, f]) => wire.some((s) => f(s.after)));
  const cols = wire.map((s) => {
    const a = net.nodes.get(s.nodeId)!;
    const b = net.nodes.get(s.toNodeId!)!;
    return `<th class="${s.index === current ? 'cur' : ''}" data-goto="${s.index}">
      <span class="col-from">${iconSvg(a.kind, 13)} ${esc(trimName(a.name))}</span>
      <span class="col-to">→ ${esc(trimName(b.name))}</span>
    </th>`;
  }).join('');
  const body = used.map(([name, f, cls]) => `<tr><th>${esc(name)}</th>${wire.map((s, i) => {
    const v = cell(s, f);
    const prev = i > 0 ? cell(wire[i - 1], f) : v;
    const changed = i > 0 && v !== prev;
    return `<td class="${cls ?? ''} ${changed ? 'changed' : ''} ${s.index === current ? 'cur' : ''}">${esc(v)}</td>`;
  }).join('')}</tr>`).join('');
  const stackRow = `<tr><th>Layers</th>${wire.map((s) => `<td class="stack-cell ${s.index === current ? 'cur' : ''}">${s.after.map((l) => `<span class="chip tone-${LAYER_META[l.kind].tone}" title="${esc(LAYER_META[l.kind].name)}">${esc(shortName(l))}</span>`).join('')}</td>`).join('')}</tr>`;
  const msgRow = `<tr><th>Your message</th>${wire.map((s) => {
    const vis = readableBy(s.after, null, net);
    const open = vis[s.after.length - 1];
    return `<td class="${open ? 'msg-open' : 'msg-sealed'} ${s.index === current ? 'cur' : ''}">${open ? 'readable' : `${LOCK} sealed`}</td>`;
  }).join('')}</tr>`;
  return `<p class="tables-lead">Every time this packet was put on a wire, side by side. Highlighted cells changed since the previous link. Click a column to jump there.</p>
    <div class="scroll-x ledger"><table><thead><tr><th></th>${cols}</tr></thead><tbody>${body}${stackRow}${msgRow}</tbody></table></div>`;
}

const trimName = (s: string) => (s.length > 14 ? s.slice(0, 13) + '…' : s);
const shortName = (l: Layer): string => ({
  eth: 'Eth', wifi: 'Wi-Fi', llc: 'LLC', nr: '5G', mpls: 'MPLS', arp: 'ARP', ipv4: 'IP', tcp: 'TCP', udp: 'UDP', icmp: 'ICMP',
  esp: 'ESP', wg: 'WG', gtp: 'GTP', tls: 'TLS', quic: 'QUIC', ssh: 'SSH', dns: 'DNS', app: 'Data',
})[l.kind];

// ---------- entry ----------

export function renderInspector(steps: Step[], index: number, net: Network, st: InspectorState): string {
  const step = steps[index];
  const node = net.nodes.get(step.nodeId)!;
  const statusClass = step.kind === 'drop' ? 'st-drop' : step.kind === 'deliver' ? 'st-deliver' : step.kind === 'arp' ? 'st-arp' : '';
  return `
    <div class="step-head ${statusClass}">
      <div class="step-meta">
        <span class="dev">${iconSvg(node.kind, 15)} ${esc(node.name)} <em>${esc(KIND_LABEL[node.kind])}</em></span>
        <span class="step-num">Step ${index + 1} of ${steps.length}${step.leg > 0 ? ' · return trip' : ''}</span>
      </div>
      <h2>${esc(step.title)}</h2>
      <p class="narr">${rich(step.narrative)}</p>
      ${actionsList(step)}
      ${osiMeter(step.osi)}
    </div>
    <div class="tabs" role="tablist">
      <button role="tab" aria-selected="${st.tab === 'packet'}" data-tab="packet" class="${st.tab === 'packet' ? 'on' : ''}">Packet</button>
      <button role="tab" aria-selected="${st.tab === 'device'}" data-tab="device" class="${st.tab === 'device' ? 'on' : ''}">Device tables${step.tables.length ? ` <span class="n">${step.tables.length}</span>` : ''}</button>
      <button role="tab" aria-selected="${st.tab === 'ledger'}" data-tab="ledger" class="${st.tab === 'ledger' ? 'on' : ''}">All hops</button>
    </div>
    <div class="tab-body">
      ${st.tab === 'packet' ? packetTab(step, net, st) : st.tab === 'device' ? deviceTab(step, net) : ledgerTab(steps, index, net)}
    </div>`;
}

/** Link hovering between field rows and hex bytes. Call once on the inspector's root. */
export function bindHexHover(root: HTMLElement): void {
  const clear = () => root.querySelectorAll('.hl').forEach((x) => x.classList.remove('hl'));
  const markRange = (start: number, len: number) => {
    root.querySelectorAll<HTMLElement>('.hex [data-i]').forEach((el) => {
      const i = Number(el.dataset.i);
      if (i >= start && i < start + len) el.classList.add('hl');
    });
  };
  root.addEventListener('mouseover', (e) => {
    const t = e.target as HTMLElement;
    const row = t.closest<HTMLElement>('tr.frow');
    if (row) {
      clear();
      row.classList.add('hl');
      markRange(Number(row.dataset.start), Number(row.dataset.len));
      const desc = row.closest('.fields')?.querySelector('.fdesc');
      if (desc) desc.textContent = row.dataset.desc ?? '';
      // Scroll only inside the hex box. Moving the panel would shift the row under the pointer.
      const hex = root.querySelector<HTMLElement>('.hex');
      const first = root.querySelector<HTMLElement>('.hex .hl');
      if (hex && first) {
        const top = first.offsetTop - hex.offsetTop;
        if (top < hex.scrollTop || top > hex.scrollTop + hex.clientHeight - 20) hex.scrollTop = top - 20;
      }
      return;
    }
    const b = t.closest<HTMLElement>('.hex [data-i]');
    if (b) {
      clear();
      const i = Number(b.dataset.i);
      const labels = JSON.parse(root.querySelector<HTMLElement>('.hex')!.dataset.labels!) as string[];
      const hint = root.querySelector('#hexHint');
      if (hint) hint.textContent = `Byte ${i}: ${labels[i] || 'payload'}`;
      // Highlight the whole field this byte belongs to, preferring the smallest match.
      let best: HTMLElement | null = null;
      let bestLen = Infinity;
      root.querySelectorAll<HTMLElement>('tr.frow').forEach((r) => {
        const s = Number(r.dataset.start);
        const l = Number(r.dataset.len);
        if (i >= s && i < s + l && l < bestLen) {
          best = r;
          bestLen = l;
        }
      });
      if (best) {
        (best as HTMLElement).classList.add('hl');
        markRange(Number((best as HTMLElement).dataset.start), bestLen);
      } else {
        b.classList.add('hl');
      }
    }
  });
  root.addEventListener('mouseleave', clear);
}

