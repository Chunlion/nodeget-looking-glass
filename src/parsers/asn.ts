export interface Badge { label: string; category: string }
const known: Record<string, Badge> = {
  AS4809: {label:'中国电信 CN2',category:'telecom'},
  AS4134: {label:'中国电信 163',category:'telecom'},
  AS9929: {label:'中国联通 CUII',category:'unicom'},
  AS4837: {label:'中国联通 169',category:'unicom'},
  AS58807: {label:'中国移动国际 CMI',category:'mobile'},
  AS58453: {label:'中国移动国际 CMI',category:'mobile'},
  AS9808: {label:'中国移动 CMNET',category:'mobile'},
  AS9002: {label:'RETN',category:'transit'},
};
export function normalizeAsn(input: unknown): string | null {
  if (typeof input !== 'string' && typeof input !== 'number') return null;
  const match = /^(?:AS)?([0-9]{1,10})$/i.exec(String(input).trim());
  if (!match) return null;
  const n = Number(match[1]);
  return n > 0 && n < 4294967295 ? 'AS' + n : null;
}
// An ASN identifies a network, not the commercial tier of a particular circuit.
export function asnBadge(input: unknown): Badge | null {
  const asn = normalizeAsn(input);
  return asn ? known[asn] ?? null : null;
}

