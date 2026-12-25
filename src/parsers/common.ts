import { canonicalPeer } from '../validators';

export type Obj = Record<string, unknown>;
export function record(value: unknown): Obj { return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Obj : {}; }
export function invalid(format: string): never { throw new Error('无法识别 ' + format + ' 输出'); }
export function bounded(raw: string, format: string): string {
  if (typeof raw !== 'string' || !raw.trim() || raw.length > 256 * 1024) invalid(format);
  return raw.trim();
}
export function json(raw: string, format: string, preamble = false): Obj {
  const text = bounded(raw, format);
  try { return record(JSON.parse(text)); } catch {}
  // Some CLI versions print a banner before their final, compact JSON line.
  if (preamble) {
    const last = text.slice(text.lastIndexOf('\n') + 1);
    try { return record(JSON.parse(last)); } catch {}
  }
  return invalid(format);
}
export function ms(n: unknown): number | null {
  return typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : null;
}
export function shortText(s: unknown): string | null {
  return typeof s === 'string' && s.trim() ? s.trim().slice(0, 160) : null;
}
export function ipOf(s: unknown): string | null {
  return typeof s === 'string' && s.length <= 45 ? canonicalPeer(s) : null;
}
export function round(n: number): number { return Math.round(n * 1000) / 1000; }

