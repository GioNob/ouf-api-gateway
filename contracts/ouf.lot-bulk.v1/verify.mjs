// Verificatore offline di ouf.lot-bulk.v1. Solo moduli standard, Node 22 o successivo.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';

const root = new URL('./', import.meta.url);
const bytes = name => readFileSync(new URL(name, root));
const load = name => JSON.parse(bytes(name));
const sha = data => 'sha256:' + createHash('sha256').update(data).digest('hex');
export function canonical(x) {
  if (Array.isArray(x)) return '[' + x.map(canonical).join(',') + ']';
  if (x && typeof x === 'object')
    return '{' + Object.keys(x).sort().map(k => JSON.stringify(k) + ':' + canonical(x[k])).join(',') + '}';
  return JSON.stringify(x);
}
const hash = x => sha(canonical(x));
const byId = (a, b) => a.handoffId < b.handoffId ? -1 : a.handoffId > b.handoffId ? 1 : 0;

class Rejected extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}
const reject = (status, code) => { throw new Rejected(status, code); };
const need = (ok, code = 'UDP_LOT_INVALID', status = 422) => { if (!ok) reject(status, code); };

// Sottoinsieme di JSON Schema usato da questi tre documenti. Una parola chiave non gestita è un errore.
const KNOWN = new Set(['$schema', '$id', '$defs', '$ref', 'title', 'description', 'type', 'additionalProperties', 'required',
  'properties', 'const', 'enum', 'pattern', 'format', 'minLength', 'minimum', 'maximum', 'minItems', 'maxItems', 'uniqueItems',
  'items', 'minProperties', 'oneOf', 'not', 'if', 'then', 'else']);
function valid(doc, s, x) {
  for (const k of Object.keys(s)) assert(KNOWN.has(k), k);
  if (s.$ref) return valid(doc, doc.$defs[s.$ref.replace('#/$defs/', '')], x);
  const object = x !== null && typeof x === 'object' && !Array.isArray(x);
  const type = { object, array: Array.isArray(x), string: typeof x === 'string', integer: Number.isSafeInteger(x),
    boolean: typeof x === 'boolean', null: x === null };
  if (s.type && ![s.type].flat().some(t => type[t])) return false;
  if ('const' in s && canonical(s.const) !== canonical(x)) return false;
  if (s.enum && !s.enum.includes(x)) return false;
  if (typeof x === 'string') {
    if (s.pattern && !new RegExp(s.pattern, 'u').test(x)) return false;
    if (s.minLength && [...x].length < s.minLength) return false;
    if (s.format === 'date-time' && Number.isNaN(Date.parse(x))) return false;
  }
  if (typeof x === 'number' && (x < (s.minimum ?? x) || x > (s.maximum ?? x))) return false;
  if (Array.isArray(x)) {
    if (x.length < (s.minItems ?? 0) || x.length > (s.maxItems ?? x.length)) return false;
    if (s.uniqueItems && new Set(x.map(canonical)).size !== x.length) return false;
    if (s.items && !x.every(v => valid(doc, s.items, v))) return false;
  }
  if (object) {
    if (Object.keys(x).length < (s.minProperties ?? 0)) return false;
    if (s.required && !s.required.every(k => Object.hasOwn(x, k))) return false;
    for (const [k, v] of Object.entries(x)) {
      if (s.properties && Object.hasOwn(s.properties, k)) { if (!valid(doc, s.properties[k], v)) return false; }
      else if (s.additionalProperties === false) return false;
    }
  }
  if (s.oneOf && s.oneOf.filter(o => valid(doc, o, x)).length !== 1) return false;
  if (s.not && valid(doc, s.not, x)) return false;
  if (s.if) { const branch = valid(doc, s.if, x) ? s.then : s.else; if (branch && !valid(doc, branch, x)) return false; }
  return true;
}

const { routes, requiredHeaders, errors } = load('routes.json');
const schemas = { MANIFEST: load(routes.MANIFEST.request), GROUP: load(routes.GROUP.request) };
const responses = load('responses.schema.json');
const answer = (name, x) => assert(valid(responses, responses.$defs[name], x), name);

function headers(route, call, raw) {
  const h = call.headers;
  need(h['Content-Length'], 'UDP_LOT_LENGTH_REQUIRED', 411);
  need(raw.length <= routes[route].maxBytes, 'UDP_LOT_TOO_LARGE', 413);
  for (const name of [...requiredHeaders, ...routes[route].headers]) need(typeof h[name] === 'string', 'UDP_LOT_HEADER_INVALID', 400);
  need(/^sha256:[0-9a-f]{64}$/.test(h['X-OUF-Content-Hash']), 'UDP_LOT_HEADER_INVALID', 400);
  need(h['Content-Type'] === routes[route].contentType, 'UDP_LOT_HEADER_INVALID', 400);
  need(sha(raw) === h['X-OUF-Content-Hash'], 'UDP_LOT_HASH_MISMATCH');
  return h;
}
function original(call) {
  const raw = Buffer.from(call.content), h = headers('ORIGINAL', call, raw);
  const [, run, n] = /^\/api\/internal\/v1\/lake\/originals\/([0-9a-f-]{36})\/parts\/([1-9][0-9]{0,5})$/.exec(call.path);
  need(h['X-OUF-Run-Id'] === run, 'UDP_LOT_SCOPE_MISMATCH');
  need(h['Idempotency-Key'] === `original:${run}:${n}`, 'UDP_LOT_HEADER_INVALID', 400);
  answer('original', call.response);
  assert.equal(call.response.part, Number(n));
  assert.equal(call.response.contentHash, sha(raw));
  assert.equal(call.response.bytes, raw.length);
}
function manifest(call, outcome, mode) {
  const raw = Buffer.from(canonical(call.body)), h = headers('MANIFEST', call, raw), m = call.body;
  need(h['Idempotency-Key'] === 'manifest:' + h['X-OUF-Content-Hash'], 'UDP_LOT_HEADER_INVALID', 400);
  need(valid(schemas.MANIFEST, schemas.MANIFEST, m));
  need(m.lot.scope.sourceId === h['X-OUF-Source-Id'] && m.lot.ingestionRunId === h['X-OUF-Run-Id']
    && m.common.ingestionRunId === m.lot.ingestionRunId, 'UDP_LOT_SCOPE_MISMATCH');
  need((mode === 'CSV') === ('fileHash' in m) && (mode !== 'CSV' || m.final));
  need(m.originals.every((o, i) => o.part === i + 1));
  if (mode === 'CSV') {
    need(m.originals.length === 1);
    need(m.originals[0].contentHash === m.fileHash, 'UDP_LOT_HASH_MISMATCH');
  }
  need(new Set(m.groups.map(g => g.itemsHash)).size === m.groups.length);
  need(m.groups.every(g => g.firstRow <= g.lastRow && (mode !== 'CSV' || g.mode === 'SHARED')));
  if (m.final) {
    need(m.outcomeHash === outcome.outcomeHash, 'UDP_LOT_CONFLICT', 409);
    need(m.groups.reduce((n, g) => n + g.elements, 0) === outcome.handoffCount);
  }
  return m;
}
// Restituisce i messaggi della consegna singola, ricomposti.
function group(call, m, rowHashes) {
  const raw = Buffer.from(canonical(call.body)), h = headers('GROUP', call, raw), g = call.body;
  need(valid(schemas.GROUP, schemas.GROUP, g));
  need(h['Idempotency-Key'] === 'group:' + g.itemsHash, 'UDP_LOT_HEADER_INVALID', 400);
  need(m.lot.scope.sourceId === h['X-OUF-Source-Id'] && m.lot.ingestionRunId === h['X-OUF-Run-Id'], 'UDP_LOT_SCOPE_MISMATCH');
  const items = g.elements.map(e => e.item).sort(byId);
  need(items.every((x, i) => !i || items[i - 1].handoffId !== x.handoffId));
  need(hash(items) === g.itemsHash, 'UDP_LOT_HASH_MISMATCH');
  const declared = m.groups.find(x => x.itemsHash === g.itemsHash);
  need(declared, 'UDP_LOT_GROUP_UNKNOWN', 409);
  need(declared.elements === g.elements.length);
  const rows = new Map(), used = new Set();
  for (const r of g.rows) {
    need(!rows.has(r.ordinal) && r.ordinal >= declared.firstRow && r.ordinal <= declared.lastRow);
    need(m.originals[r.part - 1] && (!r.bytes || r.bytes[0] <= r.bytes[1]));
    need(sha(Buffer.from(r.record)) === r.recordHash && (!rowHashes || rowHashes[r.ordinal] === r.recordHash), 'UDP_LOT_HASH_MISMATCH');
    rows.set(r.ordinal, r);
  }
  const messages = g.elements.map(e => {
    const row = rows.get(e.row);
    need(row);
    used.add(e.row);
    need(!('rawObjectRef' in e.payload) && !Object.keys(m.common).some(k => k in e.payload), 'UDP_LOT_KEY_REPEATED');
    const payload = { ...m.common, ...e.payload, rawObjectRef: m.originals[row.part - 1].ref };
    need(hash(payload) === e.item.payloadHash, 'UDP_LOT_HASH_MISMATCH');
    const at = payload.lotOccurrence;
    need(at.ordinal === e.row && at.group === row.group);
    need((payload.operation === 'UPSERT') === (declared.mode === 'SHARED'));
    if (payload.apiObservation) {
      const item = JSON.parse(row.record);
      if ('revision' in item) item.revision = String(item.revision);
      need(hash(item).slice(7) === payload.apiObservation.itemSha256.replace(/^sha256:/, ''), 'UDP_LOT_HASH_MISMATCH');
    }
    return { idempotencyKey: e.idempotencyKey, message: canonical({ contract: 'ouf.lot-handoff.v1', item: e.item, lot: m.lot, payload }) };
  });
  need(used.size === rows.size);
  return messages;
}

// Una riga CSV basta per dimostrare che l'intervallo di byte porta al record.
function cells(line) {
  const out = [];
  for (let i = 0; i <= line.length; i++) {
    if (line[i] !== '"') {
      const end = line.indexOf(',', i), cell = line.slice(i, end < 0 ? line.length : end);
      out.push(cell === '' ? null : cell);
      i += cell.length;
      continue;
    }
    let cell = '';
    for (i++; line[i] !== '"' || line[i + 1] === '"'; i++) { if (line[i] === '"') i++; cell += line[i]; }
    out.push(cell);
    i++;
  }
  return out;
}
function ranges(base) {
  let proved = 0;
  for (const { body } of base.groups) for (const row of body.rows) {
    if (!row.bytes) continue;
    const part = Buffer.from(base.originals[row.part - 1].content);
    const slice = part.subarray(...row.bytes).toString();
    if (base.mode === 'API') assert.equal(slice, row.record);
    else {
      const names = cells(part.toString().split('\n')[0]), values = cells(slice.trimEnd()), record = JSON.parse(row.record);
      for (const k of Object.keys(record)) assert.equal(values[names.indexOf(k)] ?? null, record[k], k);
      assert(names.some(k => !(k in record)), 'una colonna esclusa resta solo nell\'originale');
    }
    proved++;
  }
  return proved;
}

function complete(base) {
  base.originals.forEach(original);
  const manifests = base.manifests.map(c => manifest(c, base.outcome, base.mode));
  for (const m of manifests) m.originals.forEach((o, i) => {
    const { objectRef, contentHash, bytes: size } = base.originals[i].response;
    assert.deepEqual([o.ref, o.contentHash, o.bytes], [objectRef, contentHash, size]);
  });
  const last = manifests.at(-1);
  const messages = base.groups.flatMap(c => group(c, last, base.rowHashes));
  const order = x => JSON.parse(x.message).item;
  const sorted = list => [...list].sort((a, b) => byId(order(a), order(b)));
  assert.deepEqual(sorted(messages), sorted(base.singles), 'payload identico byte per byte alla consegna singola');
  assert.equal(hash(messages.map(order).sort(byId)), base.outcome.handoffsHash);
  assert.equal(messages.length, base.outcome.handoffCount);
  return messages.length;
}

function at(x, pointer) {
  const keys = pointer.slice(1).split('/').map(k => k.replaceAll('~1', '/').replaceAll('~0', '~'));
  return [keys.slice(0, -1).reduce((v, k) => v[k], x), keys.at(-1)];
}
function mutate(base, c) {
  const call = structuredClone(base[c.route === 'GROUP' ? 'groups' : 'manifests'][c.index]), { body } = call;
  for (const [p, q] of Object.entries(c.copy ?? {})) { const [t, k] = at(body, p), [u, j] = at(body, q); t[k] = structuredClone(u[j]); }
  for (const [p, v] of Object.entries(c.set ?? {})) { const [t, k] = at(body, p); t[k] = v; }
  for (const p of c.remove ?? []) { const [t, k] = at(body, p); if (Array.isArray(t)) t.splice(k, 1); else delete t[k]; }
  for (const k of c.recompute ?? []) {
    if (k === 'itemsHash') body.itemsHash = hash(body.elements.map(e => e.item).sort(byId));
    else body.rows.forEach(r => { r.recordHash = sha(Buffer.from(r.record)); });
  }
  const raw = Buffer.from(canonical(body)), digest = sha(raw);
  Object.assign(call.headers, { 'Content-Length': String(raw.length), 'X-OUF-Content-Hash': digest,
    'Idempotency-Key': c.route === 'GROUP' ? 'group:' + body.itemsHash : 'manifest:' + digest }, c.headers);
  return call;
}

const pack = load('manifest.json');
for (const [name, digest] of Object.entries(pack.files)) assert.equal(sha(bytes(name)), digest, name);
const bases = { csv: load('vectors/csv.json'), api: load('vectors/api.json') };
const result = { manifest: sha(bytes('manifest.json')), elements: 0, byteRanges: 0, rejections: 0 };
for (const base of Object.values(bases)) {
  result.elements += complete(base);
  result.byteRanges += ranges(base);
  // XLSX, GeoPackage e API senza intervallo di byte: stesso risultato.
  const plain = structuredClone(base);
  plain.groups = plain.groups.map((g, index) => mutate(plain, { route: 'GROUP', index, remove: g.body.rows.map((_, i) => `/rows/${i}/bytes`) }));
  assert.equal(ranges(plain), 0);
  complete(plain);
}
for (const c of load('vectors/reject.json')) {
  const base = bases[c.base], call = mutate(base, c);
  assert(errors.some(e => e.status === c.status && e.code === c.code && e.routes.includes(c.route)), c.name);
  assert.throws(() => c.route === 'GROUP' ? group(call, base.manifests.at(-1).body, base.rowHashes) : manifest(call, base.outcome, base.mode),
    e => { assert(e instanceof Rejected, c.name + ': ' + e.stack); assert.deepEqual([e.status, e.code], [c.status, c.code], c.name); return true; }, c.name);
  result.rejections++;
}
for (const [name, x] of Object.entries(load('vectors/responses.json'))) for (const value of x) answer(name, value);
// L'ordine degli item è quello dei byte ASCII: vale per TreeMap in Java e per collate "C" in PostgreSQL.
const { input, sorted } = load('vectors/ordering.json');
assert.deepEqual(input.map(handoffId => ({ handoffId })).sort(byId).map(x => x.handoffId), sorted);
assert.deepEqual([...input].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))), sorted);
console.log(result);
