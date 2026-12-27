import {createHash} from 'node:crypto';

export function canonical(x) {
  if (Array.isArray(x)) return '[' + x.map(canonical).join(',') + ']';
  if (!x || typeof x !== 'object') return JSON.stringify(x);
  return '{' + Object.keys(x).sort().map(k => JSON.stringify(k) + ':' + canonical(x[k])).join(',') + '}';
}
export const sha = bytes => 'sha256:' + createHash('sha256').update(bytes).digest('hex');
export const hash = x => sha(canonical(x));
export const size = x => Buffer.byteLength(canonical(x));
export const pick = (x, fields) => Object.fromEntries(fields.split(' ').map(k => [k, x[k]]));
