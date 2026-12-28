import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as equal} from 'node:util';
import {canonical,sha,hash,size,pick} from './wire.mjs';
import {requireThat,same,without,inspect,delivery,parse,continuity,localKey} from './consumers.mjs';
import {confirmed,comparisonHash,visibility,visibilityBase,readHash,compare,approve,differences,
  close,inherit,receipt,prepare,replay,promote,publishIntent,identityKey} from './protocol.mjs';

const read = name => readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const load = name => JSON.parse(read(name));
const schema = load('ouf.csv-version.v1.schema.json');
const native = name => load('../ouf.row-model.v2/ouf.'+name+'.schema.json');
const lotSchema = native('lot-outcome.v1');
const modelSchema = native('row-model.v2.csv-key-128');
const mappingSchema = native('mapping-bundle.v1.csv-key-128');

// Sottoinsieme JSON Schema usato dai vettori e dagli schemi locali, senza risoluzione di rete.
function matches(root,x,s=root) {
  const test = sub => matches(root,x,sub);
  if (s.$ref) return test(s.$ref.split('/').slice(1).reduce((d,k)=>d[k],root));
  if ('const' in s && !equal(x,s.const)) return false;
  if (s.enum && !s.enum.includes(x)) return false;
  if (s.allOf && !s.allOf.every(test)) return false;
  if (s.anyOf && !s.anyOf.some(test)) return false;
  if (s.oneOf && s.oneOf.filter(test).length!==1) return false;
  if (s.not && test(s.not)) return false;
  if(s.if) {
    const branch=test(s.if)?s.then:s.else;
    if(branch && !test(branch))return false;
  }
  const type = Array.isArray(x)?'array':x===null?'null':Number.isSafeInteger(x)?'integer':typeof x;
  if (s.type && !(Array.isArray(s.type)?s.type.includes(type):s.type===type)) return false;
  if (type==='integer') return !(x<s.minimum || x>s.maximum);
  if (type==='string' && s.format==='date-time' && !Number.isFinite(Date.parse(x)))return false;
  if (type==='string') return !([...x].length<s.minLength || [...x].length>s.maxLength)
    && (!s.pattern || new RegExp(s.pattern,'u').test(x));
  if (type==='array') return !(x.length<s.minItems || x.length>s.maxItems)
    && (!s.uniqueItems || new Set(x.map(canonical)).size===x.length)
    && (!s.items || x.every(v=>matches(root,v,s.items)))
    && (!s.contains || x.some(v=>matches(root,v,s.contains)));
  if (type==='object') {
    if (Object.keys(x).length<s.minProperties || s.required?.some(k=>!Object.hasOwn(x,k))) return false;
    for (const [k,v] of Object.entries(x)) {
      if (s.propertyNames && !matches(root,k,s.propertyNames)) return false;
      if (s.dependentRequired?.[k]?.some(p=>!Object.hasOwn(x,p))) return false;
      const sub = Object.hasOwn(s.properties??{},k)?s.properties[k]:s.additionalProperties;
      if (sub===false || (typeof sub==='object' && !matches(root,v,sub))) return false;
    }
  }
  return true;
}
function shape(name,x) {
  requireThat(matches(schema,x,schema.$defs[name]),'ROW_ARGUMENTS');
}
const files = ['01-new','02-corrected','03-kept','04-linked','05-renamed'].map(x=>x+'.json');
const examples = files.map(load);
const MiB = 1<<20;
function limits(candidate,installAsset) {
  const n = candidate.asset.rows;
  requireThat(n<=146800,'UDP_LOT_TOO_LARGE');
  const limit = n<=10000?2*MiB:Math.ceil(n/10000)*3*MiB;
  const {tenant,sourceId,bundleRef} = candidate.mapping.scope;
  const attestations = ['INGESTION_RUNTIME','UDP'].map(consumer=>({
    consumer,compatible:true,...pick(candidate.mapping,'configurationHash configRevision bundleHash'),
    attestationRef:consumer==='UDP'?candidate.mapping.onboardingVersionId:'ingestion:'+hash(candidate).slice(7),
    expiresAt:consumer==='UDP'?'2099-01-01T00:00:00.000000Z':'2099-01-01T00:00:00Z'
  }));
  const archive = {...candidate,evidence:{...candidate.evidence,attestations}};
  const install = {eventId:candidate.mapping.onboardingVersionId,tenant,sourceId,bundleRef,candidate:archive,asset:installAsset};
  const bytes = size(candidate), total = size(install);
  requireThat(bytes<=Math.min(limit,16*MiB,Math.max(2*MiB,200*n)) && total<=Math.min(limit,32*MiB,Math.max(2*MiB,200*n)),
    'UDP_LOT_TOO_LARGE');
  return [bytes,total];
}

// Ricezione indipendente dall'ordine, anche con una risposta persa.
function receive(ref,groups,finish,rows) {
  const saved = new Map();
  for (const g of groups) {
    shape('group',g);
    requireThat(size(g)<=MiB,'UDP_LOT_TOO_LARGE');
    same(g.comparisonRef,ref,'CSV_REF');
    same(g.itemsHash,hash(g.items),'CSV_HASH');
    const known = saved.get(g.groupNo);
    if (known) same(g,known,'CSV_GROUP_CONFLICT');
    else saved.set(g.groupNo,g);
  }
  shape('finish',finish);
  same(finish.comparisonRef,ref,'CSV_REF');
  same(saved.size,finish.groupCount,'CSV_INCOMPLETE');
  const list = [...saved.values()].sort((a,b)=>a.groupNo-b.groupNo);
  let offset = 0;
  for (const [i,g] of list.entries()) {
    same([g.groupNo,g.firstRow],[i+1,offset],'CSV_INCOMPLETE');
    for (const item of g.items) same(item.ordinal,offset++,'CSV_INCOMPLETE');
    same(g.lastRow,offset-1,'CSV_INCOMPLETE');
  }
  same(offset,rows,'CSV_INCOMPLETE');
  const received = list.map(g=>pick(g,'groupNo itemsHash'));
  same(hash(received),finish.groupsHash,'CSV_HASH');
  return list.flatMap(g=>g.items);
}

function checkVisibility(x,previous) {
  const {base,current,asked:requested,effective} = x.inheritance;
  const pin = visibilityBase(base);
  if (base?.withdrawn || current?.withdrawn) throw new Error('CSV_WITHDRAWN');
  same(base,previous?.inheritance.effective??null,'CSV_BASE_CHANGED');
  same(x.result.visibilityBase,pin,'CSV_BASE_CHANGED');
  same(x.candidate.asset.version.visibilityBase??null,pin,'CSV_BASE_CHANGED');
  for (const s of [base,current,effective].filter(Boolean))
    same(s,visibility(s.bundleRef,s.number,s.open,s.withdrawn),'CSV_VISIBILITY');
  if (base) {
    requireThat(current && base.bundleRef===current.bundleRef && current.number>=base.number,'CSV_VISIBILITY');
    if (current.number===base.number) same(current,base,'CSV_VISIBILITY');
  } else same(current,null,'CSV_VISIBILITY');
  same(requested,x.review.open,'CSV_VISIBILITY');
  const deps={'urn:test:detail':['urn:test:note','urn:test:title']};
  const known={columns:['urn:test:note','urn:test:title'],links:['urn:test:detail']};
  const empty={columns:[],links:[]};
  if(x.close) same([x.close.tenant,x.close.sourceId],[x.start.tenant,x.start.sourceId],'CSV_REF');
  same(current,x.close?close(base,x.close,base,deps):base,'CSV_VISIBILITY');
  const open=inherit(base,current,requested,base?known:empty,x.review.open,deps);
  same(effective,visibility(x.candidate.mapping.scope.bundleRef,current?current.number+1:0,open),'CSV_VISIBILITY');
  same(x.readNumber,(previous?.readNumber??0)+1+(base?1:0)+(base?.number!==current?.number?1:0),'CSV_VISIBILITY');
}

function checkPages(x,items) {
  const {result,groups,lists,listGroup,differences:query,pages}=x;
  const pin=pick(result,'comparisonRef comparisonHash');
  same(query,{...pin,offset:0,limit:2},'CSV_COMPARISON');
  let offset=0;
  for(const page of pages) {
    shape('page',page);
    requireThat(offset!==null,'CSV_COMPARISON');
    same(page,differences(x,{...query,offset},true),'CSV_COMPARISON');
    offset=page.nextOffset;
  }
  same(offset,null,'CSV_INCOMPLETE');
  same(lists,{...pin,groupNo:1},'CSV_REF');
  const projected=items.map(i=>pick(i,'ordinal rowHash group'));
  same(listGroup,{...lists,firstRow:0,lastRow:items.length-1,items:projected,itemsHash:hash(projected)},'CSV_HASH');
  same(x.lookup,{comparisonRef:result.comparisonRef},'CSV_REF');
  same(x.resume,{...x.lookup,after:0},'CSV_REF');
  const times=pick(result,'openedAt expiresAt');
  same(Date.parse(times.expiresAt)-Date.parse(times.openedAt),7*86400000,'CSV_EXPIRED');
  same(x.opened,{...x.lookup,...times,state:'RECEIVING',received:[],more:false},'CSV_DRIFT');
  same(x.progress,{...x.opened,received:groups.map(g=>pick(g,'groupNo itemsHash'))},'CSV_DRIFT');
}

function check(x,previous,registry) {
  const {create,start,result,review,candidate,request,outcome,receipt} = x;
  const {asset,mapping,evidence,publication} = candidate, {version} = asset;
  same(Object.keys(candidate).sort(),['asset','evidence','mapping','publication'],'ROW_ARGUMENTS');
  for (const k of ['create','start','progress','resume','lookup','finish','result','receipt','inheritance','lists','listGroup','differences']) shape(k,x[k]);
  for (const s of [x.bound,x.applied]) shape('result',s);
  shape('asset',asset);
  shape('asset',x.installAsset);
  shape('uuid',x.generationRef);
  same(hash(create),start.requestHash,'IDEMPOTENCY_KEY_REUSE');
  same(start.destination,create.destination,'CSV_REF');
  same(version.mode,create.destination.mode,'CSV_REF');
  const prior = previous?.outcome;
  const {lot,base} = request;
  same(Object.keys(base).length,7,'CSV_REF');
  requireThat(lot.lotId!==lot.ingestionRunId && lot.lotId!==base.lotId && lot.ingestionRunId!==base.ingestionRunId,'CSV_REF');
  same(lot.sequenceNo,(prior?.lot.sequenceNo??0)+1,'CSV_BASE_CHANGED');
  same(base.sequenceNo,lot.sequenceNo-1,'CSV_BASE_CHANGED');
  same(base.outcomeHash,prior?.outcomeHash??null,'CSV_BASE_CHANGED');
  same(base.visibleHash,prior?hash(['visible',prior.outcomeHash]):null,'CSV_BASE_CHANGED');
  same(lot.baseVisibleHash,base.visibleHash,'CSV_BASE_CHANGED');
  same(lot.scope,base.scope,'CSV_REF');
  if (prior) {
    for (const message of [start,version]) {
      same(message.baseOutcomeHash,prior.outcomeHash,'CSV_BASE_CHANGED');
      same(message.baseSequenceNo,prior.lot.sequenceNo,'CSV_BASE_CHANGED');
    }
    const dest = {mode:'REPLACE',sourceId:previous.start.sourceId,basePublicationRef:prior.lot.scope.bundleRef,
      basePracticeRef:previous.start.practiceRef};
    same(start.destination,dest,'CSV_BASE_CHANGED');
    same(pick(version,'mode sourceId basePublicationRef basePracticeRef'),dest,'CSV_BASE_CHANGED');
    same(start.continuity.identityPlanHash,previous.start.identityPlanHash,'CSV_ROLE');
    same(start.baseGenerationRef,previous.generationRef,'CSV_BASE_CHANGED');
    same(version.baseGenerationRef,previous.generationRef,'CSV_BASE_CHANGED');
    same(start.continuity,{...without(dest,'mode'),tenant:start.tenant,baseOutcomeHash:prior.outcomeHash,
      identityPlanHash:previous.start.identityPlanHash,planHash:previous.start.planHash,
      decisionId:previous.candidate.evidence.thsApproval.decisionId},'CSV_ROLE');
    same(pick(start,'tenant sourceId typeCode partitionKey'),
      pick(previous.start,'tenant sourceId typeCode partitionKey'),'CSV_DRIFT');
  } else same(create.destination,{mode:'NEW'},'CSV_BASE_CHANGED');
  const proofs=lot.sequenceNo===5?[{kind:'RENAME',from:'code',to:'identifier',
    decisionRef:'10000000-0000-4000-8000-000000000516'}]:[];
  continuity(start.identityPlan,previous?.start.identityPlan,proofs,
    previous?.review.model.source.projection.header,review.model.source.projection.header);
  if (previous) requireThat(publishIntent(previous)!==publishIntent(x),'CSV_DRIFT');
  same(start.identityPlanHash,hash(start.identityPlan),'CSV_ROLE');
  same(version.identityPlan,start.identityPlan,'CSV_ROLE');
  same(version.identityPlanHash,start.identityPlanHash,'CSV_ROLE');
  same(start.fileHash,sha(x.input.csv),'CSV_HASH');
  same(asset.fileHash,start.fileHash,'CSV_HASH');
  same(pick(asset,'unitProfileRef rows rowHashesHash rowGroupsHash'),pick(start,'unitProfileRef rows rowHashesHash rowGroupsHash'),'CSV_HASH');
  same(hash(review.rows.choices),start.choicesHash,'CSV_HASH');
  same(review.rows.outcome,start.rowGroupsHash,'CSV_HASH');
  shape('progress',x.opened);
  if (x.close) shape('close',x.close);
  const items = receive(result.comparisonRef,x.groups,x.finish,start.rows);
  same(pick(asset,'groupCount groupsHash'),pick(x.finish,'groupCount groupsHash'),'CSV_HASH');
  same(hash(items.map(i=>i.group)),start.rowGroupsHash,'CSV_HASH');
  same(hash(items.map(i=>i.rowHash)),start.rowHashesHash,'CSV_HASH');
  const records=inspect(x,items);
  const expected=compare(start,items,registry,x.input.assigned);
  const {next}=expected;
  same(x.effects,expected.effects,'CSV_COMPARISON');
  same(hash(x.effects),result.effectsHash,'CSV_COMPARISON');
  same(result.counts,expected.counts,'CSV_COUNTS');
  same(result.uncertain,expected.uncertain,'CSV_UNCERTAIN');
  checkPages(x,items);
  approve(result,version);
  const c = result.counts;
  same(c.rows,c.represented+c.excluded+c.heldRows+c.identicalCopies+c.notRecords,'CSV_COUNTS');
  same(c.represented,c.new+c.recognized,'CSV_COUNTS');
  same(c.recognized-c.returned+c.kept+c.ceased,previous?.objects.length??0,'CSV_COUNTS');
  requireThat(c.represented>0 && c.returned<=c.recognized,'CSV_COUNTS');
  same(version.confirmUncertainCessations,start.confirmUncertainCessations,'CSV_UNCERTAIN');
  requireThat(!version.confirmUncertainCessations || result.uncertain>0,'CSV_UNCERTAIN');
  checkVisibility(x,previous);
  same(result.comparisonHash,comparisonHash(start,x.finish,result),'CSV_COMPARISON');
  same(version.comparisonHash,result.comparisonHash,'CSV_COMPARISON');
  same(version.comparisonRef,result.comparisonRef,'CSV_COMPARISON');
  same(review.version,version,'CSV_COMPARISON');
  same(asset,x.installAsset,'CSV_HASH');
  same(hash(review),mapping.configurationHash,'CSV_DRIFT');
  same(hash(without(publication,'checksum')),publication.checksum,'CSV_HASH');
  same(hash(without(mapping,'bundleHash')),mapping.bundleHash,'CSV_HASH');
  same(hash(evidence),x.evidenceHash,'CSV_HASH');
  same(hash(candidate),x.candidateHash,'CSV_HASH');
  same(x.bound.candidateHash,x.candidateHash,'CSV_COMPARISON');
  same(lot.bundleHash,mapping.bundleHash,'CSV_HASH');
  same(request.commandHash,hash({lot}),'CSV_HASH');
  same(outcome.lot,lot,'CSV_REF');
  same(outcome.represented,c.represented,'CSV_COUNTS');
  same(outcome.handoffCount,x.handoffs.length,'CSV_COUNTS');
  same(hash(without(outcome,'outcomeHash')),outcome.outcomeHash,'CSV_HASH');
  same(receipt.count,x.objects.filter(o=>!x.input.denied?.includes(o.id)).length,'CSV_COUNTS');
  same(pick(receipt,'publicationRef sequenceNo lotId'),{publicationRef:lot.scope.bundleRef,...pick(lot,'sequenceNo lotId')},'CSV_REF');
  same(receipt.heldRows,c.heldRows,'CSV_COUNTS');
  same(receipt.visibleHash,readHash(hash(['visible',outcome.outcomeHash]),x.readNumber,
    prior?x.inheritance.effective.stateHash:null),'CSV_HASH');
  same(x.input.assigned.length,2*c.new,'CSV_ROLE');
  same(new Set(x.input.assigned).size,2*c.new,'CSV_ROLE');
  const used = new Set([...registry.values()].flatMap(o=>[o.id,...o.linkedIds]));
  for (const id of x.input.assigned) requireThat(!used.has(id) &&
    /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id),'CSV_ROLE');
  same(x.objects,expected.objects,'CSV_ROLE');
  requireThat(size(receipt)<=4096 && size(start)<=2*MiB && size(x.inheritance)<=262144,'UDP_LOT_TOO_LARGE');
  limits(candidate,x.installAsset);
  // L'estensione openLinksV1 è controllata a parte come in MappingBundleCompiler.
  requireThat(mapping.openLinksV1===true && evidence.thsApproval.openLinksV1===true,'CSV_VISIBILITY');
  requireThat(matches(mappingSchema,without(mapping,'openLinksV1')),'MAPPING_SCHEMA');
  requireThat(matches(modelSchema,evidence.model),'MODEL_SCHEMA');
  requireThat(matches(lotSchema,outcome),'OUTCOME_SCHEMA');
  for (const handoff of x.handoffs) requireThat(matches(lotSchema,handoff,lotSchema.$defs.lotHandoff),'HANDOFF_SCHEMA');
  delivery(x,records);
  same(result.state,'READY','CSV_DRIFT');
  same(x.bound,{...result,state:'BOUND',candidateHash:x.candidateHash},'CSV_DRIFT');
  same(x.applied,{...x.bound,state:'APPLIED',generationRef:x.generationRef},'CSV_DRIFT');
  same(lot.scope,mapping.scope,'CSV_REF');
  same(base.partitionKey,start.partitionKey,'CSV_REF');
  same([base.lotId,base.ingestionRunId],[prior?.lot.lotId??null,prior?.lot.ingestionRunId??null],'CSV_BASE_CHANGED');
  return next;
}

const snapshots = [new Map()];
for (const [i,x] of examples.entries()) snapshots.push(check(x,examples[i-1],snapshots[i]));

const get = (x,path) => path.split('.').reduce((obj,k)=>obj[k],x);
function mutate(x,{path,value,recompute}) {
  const keys = path.split('.'), field = keys.pop(), parent = keys.length?get(x,keys.join('.')):x;
  if (value===null) { assert(Object.hasOwn(parent,field)); delete parent[field]; }
  else parent[field] = typeof value==='string' && value.startsWith('@')?structuredClone(get(x,value.slice(1))):value;
  if (recompute==='duplicate') {
    x.groups[1].items[0].identity = x.groups[1].items[1].identity;
    x.groups[1].itemsHash = hash(x.groups[1].items);
  }
  if (recompute==='group') {
    for (const g of x.groups) g.itemsHash = hash(g.items);
    x.candidate.asset.groupsHash = x.finish.groupsHash = hash(x.groups.map(g=>pick(g,'groupNo itemsHash')));
  }
  if (recompute==='effects') {
    const old = x.result.comparisonHash;
    x.result.effectsHash = hash(x.effects);
    x.result.comparisonHash = comparisonHash(x.start,x.finish,x.result);
    assert.notEqual(x.result.comparisonHash,old);
  }
  if (recompute==='visibility' || recompute==='withdraw') {
    const state = recompute==='withdraw'?x.inheritance.current:x.inheritance.effective;
    if (state.withdrawn) state.open = {columns:[],links:[]};
    state.stateHash = visibility(state.bundleRef,state.number,state.open,state.withdrawn).stateHash;
  }
}
const negatives = load('negativi.json');
for (const test of negatives) {
  const i = test.example-1, x = structuredClone(examples[i]);
  mutate(x,test);
  assert.throws(()=>check(x,examples[i-1],snapshots[i]),{message:test.code},test.name);
}


// Esiti scritti a mano, senza importare il generatore.
const [first,second,third,fourth,fifth]=examples;
assert.deepEqual(examples.map(x=>['new','recognized','returned','ceased','kept','heldRows']
  .map(k=>x.result.counts[k])),[
  [3,0,0,0,0,1],[1,3,0,0,0,0],[0,2,0,1,1,2],[0,4,1,0,0,0],[0,4,0,0,0,0]
]);
assert.deepEqual(examples.map(x=>[x.readNumber,x.receipt.count,x.handoffs.length]),
  [[1,3,6],[3,4,8],[5,3,4],[8,4,8],[10,4,8]]);
assert.deepEqual(third.pages.flatMap(p=>p.items).filter(i=>i.action==='CEASED').map(i=>i.previous.id),
  [second.objects[3].id]);
assert.deepEqual(third.objects[2],second.objects[1]);
assert.deepEqual(fourth.objects[0].linkedIds,second.objects[3].linkedIds);
assert.deepEqual(fifth.objects.map(o=>o.id),second.objects.map(o=>o.id));
assert.deepEqual(fifth.objects.map(o=>o.linkedIds),second.objects.map(o=>o.linkedIds));
const reject=(fn,message)=>assert.throws(fn,{message});
const basePlan=first.start.identityPlan;
const {roleRef,scope}=basePlan.groups[0];

const partKey=(value,type='TEXT',role=roleRef)=>identityKey(first.start,
  {scope,roleRef:role,parts:[{type,value:type==='NUMBER'?BigInt(value).toString():value}]});
assert.equal(partKey('07','NUMBER'),partKey('7','NUMBER'));
assert.notEqual(partKey('07'),partKey('7'));
assert.notEqual(partKey('7'),partKey('7','NUMBER'));
assert.notEqual(partKey('2026-02-01','DATE'),partKey('2026-02-01'));
assert.notEqual(partKey('7'),partKey('7','TEXT',basePlan.nodes[0].roleRef));

for(const [last,groups] of [
  ['K4;D',['all','!COLUMN_COUNT']],
  ['K4;D;d;EXTRA',['all','!COLUMN_COUNT']],
  ['code;title;note',['all','!HEADER_REPEATED']],
  [' code ;title;note\u0085',['all','!HEADER_REPEATED']],
  ['K1\u0085;D;d',['!KEY_REPEATED','!KEY_REPEATED']],
  ['\u2007K1\u3000;D;d',['!KEY_REPEATED','!KEY_REPEATED']],
  ['\u0085;D;d',['all','!KEY_MISSING']],
  ['K4;D;d;\u00a0',['all','all']],
  ['\uFEFFK1;B;b',['all','all']],
  ['K\u0301;D;d',['all','all']]
]) {
  const csv='code;title;note\nK1;A;a\n'+last+'\n';
  const {records}=parse(csv);
  assert.deepEqual(records.map(r=>r.group),groups);
  if(records[1].invalid)assert.deepEqual(records[1].row,{code:null,title:null,note:null});
  if(groups[1]!=='all') {
    // Anche con una nuova impronta del file la quarta entrata viene rifiutata.
    const altered=structuredClone(second);
    altered.input.csv=second.input.csv.replace('K4;D;d',last);
    altered.start.fileHash=sha(altered.input.csv);
    reject(()=>inspect(altered,altered.groups[0].items),'CSV_COMPARISON');
  }
}
const model=first.review.model;
const order=['title','note','code'];
reject(()=>localKey(model,order,basePlan),'CSV_LOCAL_KEY_USAGE');
localKey({...model,plan:{...model.plan,leaves:order.map(f=>model.plan.leaves.find(l=>l.field===f))}},order,basePlan);
for(const code of ['CSV_KEY_CHANGE','CSV_RENAME']) {
  shape('failure',{status:'REJECTED',code,instruction:'Ripristina la chiave precedente o conferma la sola rinomina.'});
  reject(()=>shape('failure',{status:'REJECTED',code}),'ROW_ARGUMENTS');
}
const titleChange=[{kind:'RENAME',from:'title',to:'label',decisionRef:second.generationRef}];
continuity({...basePlan,correspondences:titleChange},basePlan,titleChange,
  ['code','title','note'],['code','label','note']);
reject(()=>continuity({...basePlan,correspondences:titleChange},basePlan,titleChange,
  ['code','title','note'],['code','title','note']),'CSV_RENAME');

// Il modello cresce. I ruoli comuni restano fissi, quelli tolti si ritrovano al ritorno.
const none={groups:[],nodes:[]};
const [rootKey]=basePlan.groups, [detailRole]=basePlan.nodes;
const component=(n,field,type='TEXT')=>({field,type,componentRef:'30000000-0000-4000-8000-'+String(n).padStart(12,'0')});
const addedGroup=(key,group='added')=>({...rootKey,group,key});
const addedNode=(n,propertyIri)=>({...detailRole,node:'added',propertyIri,roleRef:component(n).componentRef});
const grown={...basePlan,groups:[rootKey,addedGroup([component(1,'code')])],
  nodes:[detailRole,addedNode(2,'urn:test:other')]};
shape('identityPlan',grown);
continuity(grown,basePlan);
const without1={...basePlan,groups:grown.groups.slice(1),nodes:grown.nodes.slice(1),
  retired:{groups:[rootKey],nodes:[detailRole]}};
shape('identityPlan',without1);
continuity(without1,grown);
continuity({...grown,groups:[...grown.groups].reverse()},without1);
continuity(without1,without1);
// Un nome confermato raggiunge anche le voci ritirate.
const renameCode=[{kind:'RENAME',from:'code',to:'identifier',decisionRef:second.generationRef}];
const named=g=>({...g,key:g.key.map(k=>({...k,field:'identifier'}))});
continuity({...without1,correspondences:renameCode,groups:without1.groups.map(named),
  retired:{groups:[named(rootKey)],nodes:[detailRole]}},without1,renameCode);
continuity({...basePlan,groups:[rootKey,addedGroup([component(1,'code'),component(3,'title')])]},basePlan);
for(const bad of [
  {...without1,retired:none},                                             // memoria persa
  {...basePlan,retired:{...none,groups:[addedGroup([component(1,'code')])]}}, // voce mai esistita
  {...basePlan,groups:[rootKey,addedGroup([component(1,'title')])]},      // stesso tipo, altra colonna
  {...basePlan,groups:[addedGroup([component(1,'code','NUMBER')])],retired:{...none,groups:[rootKey]}},
  {...basePlan,nodes:[{...detailRole,roleRef:component(4).componentRef}]},
  {...basePlan,groups:[addedGroup([component(1,'code'),component(3,'title')])],retired:{...none,groups:[rootKey]}} // nessuna chiave prosegue
]) reject(()=>continuity(bad,basePlan),'CSV_KEY_CHANGE');
reject(()=>continuity({...grown,nodes:[detailRole,{...grown.nodes[1],roleRef:component(5).componentRef}]},
  {...basePlan,retired:{...none,nodes:[grown.nodes[1]]}}),'CSV_KEY_CHANGE');
reject(()=>continuity({...basePlan,retired:{...none,nodes:[detailRole]}},basePlan),'CSV_ROLE');
reject(()=>continuity({...basePlan,nodes:[{...detailRole,roleRef:component(4).componentRef}],
  retired:{...none,nodes:[detailRole]}},basePlan),'CSV_ROLE');
// Un'assenza non cancella la chiave: vale per il gruppo, per il collegato e per una colonna di un altro gruppo.
const numeric=addedGroup([component(6,'number','NUMBER')],'numeric');
const wide={...basePlan,groups:[rootKey,numeric]};
continuity(wide,basePlan);
const parted={...basePlan,retired:{groups:[numeric],nodes:[]}};
continuity(parted,wide);
continuity(wide,parted);
for(const name of ['numeric','another']) reject(()=>continuity({...basePlan,
  groups:[rootKey,addedGroup([component(6,'number'),component(7,'code')],name)],
  retired:name==='numeric'?none:parted.retired},parted),'CSV_KEY_CHANGE');
const keyedNode=(field,type='TEXT')=>{
  const {singlePerParent,...n}=addedNode(2,'urn:test:other');
  return {...n,resolutionStrategy:'CANONICAL_KEY',identityScope:'LOT',optionalKey:false,key:[component(8,field,type)]};
};
const linked={...basePlan,nodes:[detailRole,keyedNode('note')]};
shape('identityPlan',linked);
const unlinked={...basePlan,retired:{groups:[],nodes:[keyedNode('note')]}};
continuity(linked,basePlan);
continuity(unlinked,linked);
continuity(linked,unlinked);
for(const changed of [keyedNode('note','NUMBER'),keyedNode('title'),addedNode(2,'urn:test:other'),addedNode(9,'urn:test:other')])
  reject(()=>continuity({...basePlan,nodes:[detailRole,changed]},unlinked),'CSV_KEY_CHANGE');
// Il nome di una chiave ritirata non passa a un'altra colonna.
const taken=[{kind:'RENAME',from:'title',to:'note',decisionRef:second.generationRef}];
reject(()=>continuity({...unlinked,correspondences:taken},unlinked,taken),'CSV_KEY_CHANGE');
// La cardinalità è una prova del file di oggi.
continuity({...basePlan,nodes:[{...detailRole,singlePerParent:false}]},basePlan);
for(const kind of ['COMPONENT','ROLE']) {
  const proposed=structuredClone(basePlan);
  proposed.correspondences=[{kind,from:roleRef,to:first.generationRef,decisionRef:first.start.practiceRef}];
  shape('identityPlan',proposed);
  reject(()=>continuity(proposed,basePlan,proposed.correspondences),'CSV_KEY_CHANGE');
}
for(const type of ['nodes','groups']) {
  const p=structuredClone(basePlan);
  p[type].push({...p[type][0],roleRef:first.generationRef});
  reject(()=>continuity(p,basePlan),'CSV_ROLE');
}
const other={...basePlan.groups[0],group:'other'};
const split={...basePlan,groups:[basePlan.groups[0],other]};
continuity(split);
const one=first.groups[0].items[0];
reject(()=>compare({...first.start,identityPlan:split},[one,{...one,ordinal:1,group:'other'}],new Map(),[]),'CSV_COMPARISON');
reject(()=>continuity({...split,groups:[split.groups[0],{...other,roleRef:first.generationRef}]}),'CSV_ROLE');
const ambiguous=structuredClone(first.start);
ambiguous.identityPlan.nodes[0].singlePerParent=false;
reject(()=>compare(ambiguous,[one],new Map(),[]),'CSV_ROLE');
const held={...one,group:'!NODE_IDENTITY_AMBIGUOUS',nodes:[]};
shape('row',held);
assert.equal(compare(ambiguous,[held],snapshots[1],[]).counts.kept,1);
for(const reader of [null,'v1','v2','v3']) for(const vocabulary of [null,'v2','v3']) {
  const create={...first.create};
  if(reader)Object.assign(create,{readerProofsContract:'ouf.csv-reader-proofs.'+reader,
    batchId:'a'.repeat(64),analysisId:model.analysisId,expectedRevision:1});
  if(vocabulary)Object.assign(create,{extensions:['ouf.codelist.'+vocabulary],sourceCurrent:false,confirmedDateField:'title'});
  shape('create',create);
}

// Cento posizioni, una correzione, riordino, assenza incerta e sostituzione completa.
const item=(value,ordinal)=>({ordinal,group:value?'all':'!KEY_MISSING',
  identity:value?{roleRef,scope,parts:[{type:'TEXT',value}]}:null});
const hundred=Array.from({length:100},(_,i)=>item('K'+i,i));
const ids=Array.from({length:400},(_,i)=>'20000000-0000-4000-8000-'+String(i).padStart(12,'0'));
const gap=[...hundred.slice(0,99),item(null,99)];
const a=compare(first.start,gap,new Map(),ids);
assert.deepEqual([a.objects.length,a.counts.heldRows],[99,1]);
const b=compare(second.start,hundred,a.next,ids.slice(198));
assert.deepEqual([b.objects.length,b.counts.recognized,b.counts.new],[100,99,1]);
assert.deepEqual(b.objects.slice(0,99).map(o=>o.id),a.objects.map(o=>o.id));
const reordered=compare(third.start,hundred.toReversed().map((r,ordinal)=>({...r,ordinal})),b.next,[]);
assert.deepEqual(reordered.objects.map(o=>o.id),b.objects.map(o=>o.id).reverse());
for(const confirmUncertainCessations of [false,true]) {
  const result=compare({...third.start,confirmUncertainCessations},gap,b.next,[]);
  assert.deepEqual([result.counts.recognized,result.uncertain,result.counts.kept,result.counts.ceased],
    confirmUncertainCessations?[99,1,0,1]:[99,1,1,0]);
}
for(const group of ['excluded','!NOT_A_RECORD','!IDENTICAL_COPY']) {
  const result=compare(third.start,[...gap.slice(0,99),{...gap[99],group}],b.next,[]);
  assert.deepEqual([result.uncertain,result.counts.ceased,result.counts.heldRows],[0,1,0]);
}
reject(()=>approve(compare(third.start,[item(null,0)],b.next,[]),{}),'CSV_ALL_ROWS_QUARANTINED');
const wrong=compare(third.start,hundred.map((r,i)=>item('X'+i,i)),b.next,ids.slice(200));
const decision={confirmedCounts:{new:100,recognized:0,returned:0,kept:0,ceased:100,heldRows:0}};
reject(()=>approve(wrong,decision),'CSV_REPLACEMENT_CONFIRMATION');
approve(wrong,{...decision,confirmReplacement:true});
reject(()=>differences(third,third.differences,false),'CSV_AUTHORITY');
reject(()=>differences(third,{...third.differences,comparisonHash:second.result.comparisonHash},true),'CSV_COMPARISON');
const idsRead=new Set([third.objects[2].id]);
const partial=receipt(third,idsRead);
shape('receipt',partial);
assert.equal(partial.count,1);
reject(()=>receipt(third,new Set()),'UDP_OBJECT_NOT_VISIBLE');
reject(()=>receipt(third,idsRead,second.receipt.visibleHash),'PUBLISHED_DATA_CHANGED');

// Una chiusura tardiva sulla base originaria conserva le altre aperture esplicite.
const all=second.review.open, narrow=fourth.inheritance.effective.open;
const deps={'urn:test:detail':['urn:test:note','urn:test:title'],'urn:test:derived':['urn:test:note']};
const extra={columns:['urn:test:extra',...all.columns],links:all.links};
const empty={columns:[],links:[]}, state=third.inheritance.effective;
assert.deepEqual(inherit(state,state,extra,all,empty,deps),all);
assert.deepEqual(inherit(state,state,extra,all,extra,deps),extra);
assert.deepEqual(inherit(fourth.inheritance.effective,fourth.inheritance.effective,all,all,all,deps),narrow);
const later=visibility(fourth.receipt.publicationRef,state.number+3,
  {...extra,columns:['urn:test:derived',...extra.columns]});
const closed=close(later,fourth.close,state,deps);
assert.deepEqual(closed.open,{columns:['urn:test:extra','urn:test:title'],links:[]});
assert.equal(closed.number,later.number+1);
assert.equal(close(closed,fourth.close,state,deps),closed);
assert.deepEqual(narrow,{columns:['urn:test:title'],links:[]});

// Ripubblicazione dopo un nuovo upload. La ricevuta del comando resta distinta dalla testa.
const store={commands:new Map(),current:second,head:second.generationRef,deliveries:0};
const again=structuredClone(second);
again.create={...third.create,commandKey:fifth.create.commandKey};
again.start.requestHash=hash(again.create);
again.start.destination=again.create.destination;
again.start.baseGenerationRef=store.head;
const current=prepare(store,again);
const hundredCurrent={...second,objects:b.objects,
  start:{...second.start,fileHash:sha(hundred.map(i=>i.identity.parts[0].value).join('\n'))}};
const repeatStore={...store,commands:new Map(),current:hundredCurrent};
const repeat={...again,start:{...again.start,fileHash:hundredCurrent.start.fileHash}};
assert.equal(prepare(repeatStore,repeat).state,'CURRENT');
assert.equal(repeatStore.deliveries,0);
shape('current',current);
assert.equal(current.sequenceNo,2);
assert.notEqual(publishIntent(again),publishIntent({...again,create:{...again.create,
  extensions:['ouf.codelist.v3'],sourceCurrent:true}}));
assert.deepEqual(prepare(store,again),current);
reject(()=>prepare(store,{...again,create:{...again.create,assetId:first.create.assetId}}),'IDEMPOTENCY_KEY_REUSE');
assert.equal(store.deliveries,0);
reject(()=>prepare({...store,current:{...second,revoked:true}},again),'CSV_AUTHORITY');
reject(()=>prepare({...store,current:{...second,withdrawn:true}},again),'CSV_WITHDRAWN');
const winner=structuredClone(third), loser=structuredClone(third);
// Seconda proposta della stessa base, con una scelta diversa. Si simulano soltanto i pin del CAS.
loser.create.commandKey=fourth.create.commandKey;
loser.start.requestHash=hash(loser.create);
loser.start.practiceRef=fourth.start.practiceRef;
loser.review.open=narrow;
loser.generationRef=fourth.generationRef;
for (const part of [loser.opened,loser.result,loser.bound,loser.finish,...loser.groups])
  part.comparisonRef=fourth.result.comparisonRef;
assert.equal(prepare(store,winner).state,'RECEIVING');
assert.equal(prepare(store,loser).state,'RECEIVING');
const now=Date.parse('2026-01-05T00:00:00Z');
for(const job of [winner,loser]) {
  for(const op of ['start','finish','group']) {
    const body=op==='group'?job.groups[0]:job[op];
    assert.equal(replay(job,op,body,now).state,'READY');
    reject(()=>replay({...job,revoked:true},op,{},now),'CSV_AUTHORITY');
  }
  reject(()=>replay(job,'group',{...job.groups[0],itemsHash:first.groups[0].itemsHash},now),'CSV_GROUP_CONFLICT');
  reject(()=>replay(job,'group',first.groups[0],now),'CSV_REF');
  reject(()=>replay(job,'finish',first.finish,now),'CSV_DRIFT');
  reject(()=>replay(job,'finish',job.finish,Date.parse(job.result.expiresAt)),'CSV_EXPIRED');
  job.result=job.bound;
}
assert.equal(promote(store,winner,now).state,'APPLIED');
assert.equal(promote(store,loser,now).state,'STALE');
shape('result',loser.result);
reject(()=>promote(store,loser,now),'CSV_BASE_CHANGED');
assert.equal(promote(store,winner,Infinity).state,'APPLIED');
assert.deepEqual([store.head,store.deliveries],[third.generationRef,4]);

// Lettura incrementale dei numeri già presenti. Un arrivo dietro il cursore viene
// riscontrato dal replay identico, senza invalidare le pagine consumate.
function resumeGroups(saved,after,limit=1000) {
  const keys=[...saved.keys()].filter(k=>k>after).sort((a,b)=>a-b);
  return {received:keys.slice(0,limit).map(groupNo=>({groupNo,itemsHash:saved.get(groupNo)})),more:keys.length>limit};
}
function volume() {
  const rows=100000, ref=first.result.comparisonRef, name='G'.repeat(96);
  const x=structuredClone(first), {start,candidate,review,result}=x;
  const {mapping:m,asset,publication:p,evidence:e}=candidate;
  const {plan,source:s}=review.model;
  start.identityPlan.groups[0].group=name;
  start.identityPlanHash=hash(start.identityPlan);
  plan.groups[0].id=name;
  const groups=[], hashes=[], names=[], csv=['code;title;note'],freq={};
  let maxGroup=0,maxList=0;
  for(let i=0;i<rows;i+=1000) {
    const items=[];
    for(let ordinal=i;ordinal<i+1000;ordinal++) {
      const code='K'+ordinal;
      freq[code]=1;
      csv.push(code+';T;N');
      const rowHash=hash({code,title:'T',note:'N'});
      hashes.push(rowHash);
      names.push(name);
      items.push({...one,ordinal,rowHash,group:name,identity:{roleRef,scope,parts:[{type:'TEXT',value:code}]}});
    }
    const group={comparisonRef:ref,groupNo:groups.length+1,firstRow:i,lastRow:i+999,items,itemsHash:hash(items)};
    maxGroup=Math.max(maxGroup,size(group));
    groups.push(group);
  }
  const saved=new Map(groups.filter(g=>g.groupNo%2===0).map(g=>[g.groupNo,g.itemsHash]));
  const known=new Set();
  let after=0;
  do {
    const page=resumeGroups(saved,after,10);
    for(const entry of page.received) known.add(entry.groupNo);
    after=page.received.at(-1).groupNo;
    if(after===20) saved.set(1,groups[0].itemsHash);
    if(!page.more)break;
  } while(true);
  const missing=groups.filter(g=>!known.has(g.groupNo));
  assert.deepEqual(missing.map(g=>g.groupNo),Array.from({length:50},(_,i)=>2*i+1));
  const arrival=groups.filter(g=>saved.has(g.groupNo)).reverse().concat(missing);
  const finish={comparisonRef:ref,groupCount:100,groupsHash:hash(groups.map(g=>pick(g,'groupNo itemsHash')))};
  reject(()=>receive(ref,[groups[0],{...groups[1],groupNo:1}],finish,rows),'CSV_GROUP_CONFLICT');
  const received=receive(ref,arrival,finish,rows);
  assert.equal(received.length,rows);
  assert.ok(received.every(i=>i.group.length===96));
  const file=csv.join('\n')+'\n';
  const fileHash=sha(file);
  x.input.csv=file;
  s.observed={rowCount:rows,fileHash,columns:{
    code:{nullCount:0,distinctCount:rows,frequenciesHash:hash(freq)},
    title:{nullCount:0,distinctCount:1,frequenciesHash:hash({T:rows})},
    note:{nullCount:0,distinctCount:1,frequenciesHash:hash({N:rows})}}};
  s.projection.columns.code.nullable=false;
  s.schemaHash=hash(pick(s,'projection schemaVersion'));
  s.unitProfileRef=second.start.unitProfileRef;
  x.create.unitProfileRef=s.unitProfileRef;
  review.model.evidence[0].detail=fileHash;
  const binding={basisHash:hash(without(review.model,'result')),planHash:hash(plan),profileHash:hash(s)};
  review.model.result.binding=binding;
  Object.assign(start,binding,{rows,fileHash,unitProfileRef:s.unitProfileRef,requestHash:hash(x.create),
    rowHashesHash:hash(hashes),rowGroupsHash:hash(names)});
  shape('start',start);
  assert.ok(size(start)<=2*MiB);
  Object.assign(result.counts,{rows,represented:rows,new:rows,heldRows:0});
  const effects=received.map(({ordinal,identity})=>({keyHash:hash(['ouf.csv-version.v1',start.tenant,start.sourceId,
    roleRef,scope,identity.parts]),action:'NEW',ordinal,uncertain:false,previous:null}));
  result.effectsHash=hash(effects.sort((a,b)=>a.keyHash<b.keyHash?-1:1));
  result.comparisonHash=comparisonHash(start,finish,result);
  Object.assign(asset,pick(start,'fileHash unitProfileRef rows rowHashesHash rowGroupsHash'),pick(finish,'groupCount groupsHash'));
  Object.assign(asset.version,pick(start,'identityPlan identityPlanHash'),
    {confirmedCounts:confirmed(result.counts),comparisonHash:result.comparisonHash});
  shape('asset',asset);
  const downloaded=[];
  for(const g of groups) {
    const entries=g.items.map(i=>pick(i,'ordinal rowHash group'));
    const page={...pick(g,'comparisonRef groupNo firstRow lastRow'),comparisonHash:result.comparisonHash,
      items:entries,itemsHash:hash(entries)};
    shape('listGroup',page);
    maxList=Math.max(maxList,size(page));
    const data=JSON.parse(canonical(page));
    assert.equal(hash(data.items),data.itemsHash);
    downloaded.push(...data.items);
  }
  assert.ok(maxList<=MiB);
  assert.equal(hash(downloaded.map(i=>i.group)),asset.rowGroupsHash);
  assert.equal(hash(downloaded.map(i=>i.rowHash)),asset.rowHashesHash);
  assert.equal(size({rowGroups:names,rowHashes:hashes}),17300029);
  review.rows.outcome=start.rowGroupsHash;
  review.version=asset.version;
  Object.assign(review.pin,pick(start,'fileHash profileHash unitProfileRef'));
  p.configurationHash=hash(review);
  p.extractionProfile.selection.unitProfileRef=s.unitProfileRef;
  const runtime=p.extractionProfile.runtime;
  runtime.contentHash=fileHash;
  Object.assign(runtime.execution,{maxRows:rows,expectedSize:Buffer.byteLength(file)});
  p.checksum=hash(without(p,'checksum'));
  m.scope.bundleRef=[p.bundleId,p.bundleVersion,p.checksum].join(':');
  m.configurationHash=p.configurationHash;
  m.groups=plan.groups;
  Object.assign(m.source,pick(s,'unitProfileRef schemaHash'));
  m.model.binding=binding;
  m.model.approval.basisHash=binding.basisHash;
  m.bundleHash=hash(without(m,'bundleHash'));
  Object.assign(e,pick(m,'scope bundleHash configurationHash'));
  e.model={...review.model,result:{...review.model.result,approval:m.model.approval}};
  e.nativeDecision.configurationHash=e.thsApproval.configurationHash=p.configurationHash;
  inspect(x,received);
  requireThat(matches(mappingSchema,without(m,'openLinksV1')),'MAPPING_SCHEMA');
  requireThat(matches(modelSchema,e.model),'MODEL_SCHEMA');
  const [checkBytes,installBytes]=limits(candidate,asset);
  reject(()=>limits({...candidate,asset:{...asset,rows:146801}},asset),'UDP_LOT_TOO_LARGE');
  return {groups:groups.length,maxGroup,maxList,checkBytes,installBytes};
}
const sizes=volume();
// Tracce a tempo virtuale. Una pausa conserva lo stato UDP e l'identità
// dell'operazione. Le decisioni di recupero qui sono dati di prova.
function fault(status,cause) {
  if(cause==='AMBIGUOUS')return 'RECONCILE';
  if(status===429)return 'RATE_LIMITED';
  if(status===null || status===408 || status===425 || status>=500)return 'CSV_SERVICE_WAIT';
  throw new Error('CSV_BLOCKED');
}
for (const [status,cause,code] of [[null,null,'CSV_SERVICE_WAIT'],[503,'ABSENT','CSV_SERVICE_WAIT'],
    [502,'AMBIGUOUS','RECONCILE'],[429,null,'RATE_LIMITED'],
    [503,'PERMANENT','CSV_SERVICE_WAIT'],[500,'UNKNOWN','CSV_SERVICE_WAIT'],[429,'PERMANENT','RATE_LIMITED'],[425,'UNKNOWN','CSV_SERVICE_WAIT']]) {
  const actual=fault(status,cause);
  assert.equal(actual,code);
  shape('failure',{status:'WAITING',code:actual});
}
reject(()=>fault(422,'PERMANENT'),'CSV_BLOCKED');
reject(()=>fault(400,'UNKNOWN'),'CSV_BLOCKED');
for(const code of ['ROW_ARGUMENTS','CSV_ALL_ROWS_QUARANTINED','PUBLISHED_DATA_CHANGED','UDP_OBJECT_NOT_VISIBLE'])
  shape('failure',{status:'REJECTED',code});

// Profilo fittizio del chiamante. Il protocollo non fissa tentativi né intervalli.
const paused = {progress:examples[0].progress,attempts:0,deadline:20000,fence:1};
function wait(job,t,retryAfter=0,duration=1) {
  const delay = [2,6,12][Math.min(job.attempts,2)];
  job.attempts++;
  job.next = t+duration+Math.max(retryAfter,delay*1.1);
  if (job.attempts>=4 || job.next>=job.deadline) job.code = 'BUDGET_EXHAUSTED';
}
function resume(job,fence) {
  requireThat(job.fence===fence,'CSV_DRIFT');
  if (job.revoked || job.cancelled) throw new Error('CSV_AUTHORITY');
  if (job.code) throw new Error(job.code);
  return job.progress;
}
const restored = structuredClone(paused);
wait(restored,0,10800);
assert.equal(restored.next,10801);
assert.deepEqual(resume(JSON.parse(JSON.stringify(restored)),1),paused.progress);
for (const flag of ['cancelled','revoked']) assert.throws(()=>resume({...restored,[flag]:true},1),{message:'CSV_AUTHORITY'});
for (const attempts of [0,3]) {
  const j = {...paused,attempts};
  wait(j,0,0,attempts?1:20000);
  assert.throws(()=>resume(structuredClone(j),1),{message:'BUDGET_EXHAUSTED'});
  const renew = fence => {
    requireThat(j.fence===fence && j.code==='BUDGET_EXHAUSTED','CSV_DRIFT');
    j.history = [{attempts:j.attempts,deadline:j.deadline,code:j.code}];
    Object.assign(j,{fence:fence+1,attempts:0,deadline:40000,actor:'HUMAN',reason:'test',
      decisionRef:examples[0].start.practiceRef,code:null});
  };
  renew(1);
  assert.throws(()=>renew(1),{message:'CSV_DRIFT'});
  assert.throws(()=>resume(j,1),{message:'CSV_DRIFT'});
  assert.deepEqual(resume(j,2),paused.progress);
  assert.equal(j.history[0].attempts,attempts+1);
}

const members = ['CONTRATTO.md','ouf.csv-version.v1.schema.json','vectors.mjs','wire.mjs','consumers.mjs','protocol.mjs','verify.mjs',...files,'negativi.json'];
const manifest = load('impronte.json');
assert.deepEqual(Object.keys(manifest).sort(),[...members].sort());
for (const file of members) assert.equal(sha(read(file)),manifest[file],file);
console.log('OK ouf.csv-version.v1 | '+examples.length+' esempi | '+negatives.length+' mutazioni rifiutate | '+members.length+' impronte');
console.log('100000 righe | '+sizes.groups+' gruppi | max '+sizes.maxGroup+' B | liste '+sizes.maxList+' B | CHECK '+sizes.checkBytes+' B | INSTALL '+sizes.installBytes+' B');
