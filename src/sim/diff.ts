// Compares a packet before and after a device touched it, by layer identity.

import { bytesEqual } from './bytes';
import { encode, LAYER_META, type EncodedField, type EncodedLayer, type KeyRing, type Stack } from './packet';

interface FieldChange {
  layerUid: number;
  layerName: string;
  key: string;
  label: string;
  from: string;
  to: string;
}
export interface StackDiff {
  added: { uid: number; name: string }[];
  removed: { uid: number; name: string }[];
  changed: FieldChange[];
  /** "uid.key" for quick lookup while rendering. */
  changedKeys: Set<string>;
  unchanged: boolean;
}

const empty: StackDiff = { added: [], removed: [], changed: [], changedKeys: new Set(), unchanged: true };

const fieldOf = (l: EncodedLayer, key: string): EncodedField | undefined => l.fields.find((f) => f.key === key);

export function diffStacks(before: Stack | undefined, after: Stack, keys: KeyRing): StackDiff {
  if (!before) return empty;
  const a = encode(before, keys).layers;
  const b = encode(after, keys).layers;
  const aMap = new Map(a.map((l) => [l.layer.uid, l]));
  const bMap = new Map(b.map((l) => [l.layer.uid, l]));
  const out: StackDiff = { added: [], removed: [], changed: [], changedKeys: new Set(), unchanged: true };
  for (const l of b) {
    if (!aMap.has(l.layer.uid)) out.added.push({ uid: l.layer.uid, name: LAYER_META[l.layer.kind].name });
  }
  for (const l of a) {
    if (!bMap.has(l.layer.uid)) out.removed.push({ uid: l.layer.uid, name: LAYER_META[l.layer.kind].name });
  }
  for (const l of b) {
    const prev = aMap.get(l.layer.uid);
    if (!prev) continue;
    for (const field of l.fields) {
      const old = fieldOf(prev, field.key);
      if (!old) {
        out.changed.push({ layerUid: l.layer.uid, layerName: LAYER_META[l.layer.kind].name, key: field.key, label: field.label, from: '(none)', to: field.value });
        out.changedKeys.add(`${l.layer.uid}.${field.key}`);
      } else if (!bytesEqual(old.bytes, field.bytes)) {
        out.changed.push({ layerUid: l.layer.uid, layerName: LAYER_META[l.layer.kind].name, key: field.key, label: field.label, from: old.value, to: field.value });
        out.changedKeys.add(`${l.layer.uid}.${field.key}`);
      }
    }
    for (const field of prev.fields) {
      if (!fieldOf(l, field.key)) {
        out.changed.push({ layerUid: l.layer.uid, layerName: LAYER_META[l.layer.kind].name, key: field.key, label: field.label, from: field.value, to: '(removed)' });
      }
    }
  }
  out.unchanged = !out.added.length && !out.removed.length && !out.changed.length;
  return out;
}
