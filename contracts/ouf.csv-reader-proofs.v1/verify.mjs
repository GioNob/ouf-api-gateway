// Run with Node.js. Use the exported contract directory.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';

const read = name => readFileSync(new URL(name, import.meta.url), 'utf8');
const sha = bytes => 'sha256:' + createHash('sha256').update(bytes).digest('hex');
function canonical(x) {
  if (Array.isArray(x)) return '[' + x.map(canonical).join(',') + ']';
  if (!x || typeof x !== 'object') return JSON.stringify(x);
  // Serializing an object after sorting would reorder array-index keys.
  return '{' + Object.keys(x).sort().map(k => JSON.stringify(k) + ':' + canonical(x[k])).join(',') + '}';
}
const hash = x => sha(canonical(x));
const {csv,source,proofs,transport,fullHash,proofHash} = JSON.parse(read('01.json'));
const {projection,schemaVersion,observed} = source;
assert.equal(sha(csv), observed.fileHash);
assert.equal(hash({schemaVersion,projection}), source.schemaHash);
const [header,...rows] = csv.slice(0,-1).split('\n').map(line => line.split(';'));
assert.deepEqual(header, projection.header);
assert.equal(rows.length, observed.rowCount);
header.forEach((field,i) => {
  const values = rows.map(row => row[i]).filter(Boolean);
  const freq = Object.create(null);
  for (const value of values) freq[value] = (freq[value] ?? 0) + 1;
  assert.deepEqual(observed.columns[field], {
    distinctCount: Object.keys(freq).length, nullCount: rows.length-values.length, frequenciesHash: hash(freq)
  });
});
assert.equal(hash(source), proofs.profileHash);
assert.equal(proofs.fileHash, observed.fileHash);
assert.deepEqual(proofs.unitProfileRef, source.unitProfileRef);
assert.equal(hash(proofs), fullHash);
const redacted = structuredClone(proofs);
for (const column of redacted.columns) {
  column.columnHash = hash([proofs.contract,proofs.profileHash,column]);
  for (const reader of [column.INTEGER_V1,column.DATE_ISO_V1]) {
    delete reader.min;
    delete reader.max;
  }
}
assert.deepEqual(redacted,transport);
assert.equal(hash(redacted),proofHash);
const sums = JSON.parse(read('impronte.json'));
const context = read('vectors/02-binding.json');
assert.equal(sha(context), sums.bindingVectorSha256);
assert.equal(sha(read('binding.schema.json')), sums.bindingSchemaSha256);
const {positive, negative, discovery, basis, contract} = JSON.parse(context);
assert.equal(contract, proofs.contract);
assert.equal(positive.analysisId, basis.analysisId);
assert.equal(positive.batchId, discovery.analysisId);
assert.match(positive.batchId, /^[0-9a-f]{64}$/);
assert.equal(positive.expectedRevision, 17);
assert.notEqual(positive.expectedRevision, basis.revision);
const matches = value => Object.keys(value).length === 4
    && value.practiceRef === positive.practiceRef && value.analysisId === basis.analysisId
    && value.batchId === discovery.analysisId && value.expectedRevision === 17;
assert.equal(matches(positive), true);
assert.equal(negative.length, 6);
for (const bad of negative) assert.equal(matches(bad), false);
console.log(proofHash);
