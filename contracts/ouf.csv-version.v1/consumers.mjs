// Riscontro indipendente per il profilo dei vettori (tre campi testuali senza virgolette).
import {isDeepStrictEqual as equal} from 'node:util';
import {canonical,hash,sha,pick} from './wire.mjs';

export function requireThat(ok,code) {
  if (!ok) throw new Error(code);
}
export const same = (x,y,code) => requireThat(equal(x,y),code);
export const without = (x,key) => {const copy = {...x}; delete copy[key]; return copy;};
const trim = s => s.replace(/^\p{White_Space}+|\p{White_Space}+$/gu,'');

// CsvFormatAdapter, RowCsvRows.unreadable, CellWhitespace e RowKeyPart.
export function parse(csv,field='code') {
  requireThat(!/["\0]/u.test(csv),'CSV_PROFILE');
  const [line,...lines] = csv.replace(/^\uFEFF/u,'').split(/\r\n?|\n/u);
  const header = line.split(';');
  requireThat(header.includes(field) && header.length<=1024 && header.every(f=>trim(f)&&f.length<=256)
    && new Set(header).size===header.length,'CSV_PROFILE');
  const records = [], seen = new Map();
  for (const raw of lines) {
    const cells = raw.split(';');
    if (cells.every(v=>!trim(v))) continue;
    const invalid = cells.length<header.length || cells.slice(header.length).some(trim)?'!COLUMN_COUNT':
      header.length>1 && header.every((h,i)=>trim(h)===trim(cells[i]))?'!HEADER_REPEATED':null;
    const row = Object.fromEntries(header.map((h,i)=>[h,invalid?null:cells[i]||null]));
    const key = trim((row[field]??'').normalize('NFC'));
    if (key) seen.set(key,(seen.get(key)??0)+1);
    records.push({row,key,invalid});
  }
  for(const record of records) record.group = record.invalid??(!record.key?'!KEY_MISSING':
    seen.get(record.key)>1?'!KEY_REPEATED':'all');
  return {header,records};
}

const unique = (items,key,code='CSV_ROLE') =>
  requireThat(new Set(items.map(key)).size===items.length,code);

// Riferimenti permanenti. Le decisioni sono prove esterne alla proposta.
export function continuity(plan,old,proofs=[],before=[],after=[]) {
  unique(plan.nodes,n=>canonical([n.node,n.step]));
  const root = plan.groups[0].roleRef;
  for (const group of plan.groups) same(group.roleRef,root,'CSV_ROLE');
  const everywhere = [...plan.nodes,...plan.retired.nodes];
  unique([...everywhere,{roleRef:root}],n=>n.roleRef);
  unique(everywhere,n=>canonical([n.parentRoleRef,n.direction,n.propertyIri]));
  unique([...plan.groups,...plan.retired.groups],g=>g.group);
  for (const entry of [...plan.groups,...everywhere,...plan.retired.groups]) if (entry.key) {
    unique(entry.key,k=>k.field);
    unique(entry.key,k=>k.componentRef);
  }
  const changes = plan.correspondences;
  requireThat(changes.every(c=>c.kind==='RENAME'),'CSV_KEY_CHANGE');
  unique(changes,c=>c.from,'CSV_RENAME');
  unique(changes,c=>c.to,'CSV_RENAME');
  same(changes,proofs,'CSV_RENAME');
  if (!old) {
    same(plan.retired,{groups:[],nodes:[]},'CSV_KEY_CHANGE');
    return same(changes,[],'CSV_RENAME');
  }
  same(root,old.groups[0].roleRef,'CSV_KEY_CHANGE');
  for (const {from,to} of changes) requireThat(from!==to &&
    (!before.length && !after.length || before.includes(from) && after.includes(to)),'CSV_RENAME');
  // Il nome confermato vale per la colonna, anche dove la usa una voce ritirata.
  const name = k => ({...k,field:changes.find(c=>c.from===k.field)?.to??k.field});
  const renamed = list => list.map(e=>e.key?{...e,key:e.key.map(name)}:e);
  const [groups,nodes] = [renamed(old.groups),renamed(old.nodes)];
  const [goneGroups,goneNodes] = [renamed(old.retired.groups),renamed(old.retired.nodes)];
  // Due colonne diverse non prendono lo stesso nome dentro le chiavi note.
  for (const entry of [...old.groups,...old.nodes,...old.retired.groups,...old.retired.nodes]) for (const {field} of entry.key??[])
    requireThat(!changes.some(c=>c.to===field) || changes.some(c=>c.from===field),'CSV_KEY_CHANGE');
  const columns = e => e.key.map(k=>k.field), types = e => e.key.map(k=>k.type);

  // Gruppi. Stesso nome, stessa voce, anche se era stato tolto. Uno nuovo non legge da altre colonne una chiave dello stesso tipo.
  const everyGroup = [...groups,...goneGroups];
  for (const group of plan.groups) {
    for (const part of group.key) for (const k of everyGroup.flatMap(g=>g.key))
      requireThat(k.field!==part.field || k.type===part.type,'CSV_KEY_CHANGE');
    const known = everyGroup.find(g=>g.group===group.group);
    if (known) same(group,known,'CSV_KEY_CHANGE');
    else {
      const alike = everyGroup.filter(g=>equal(types(g),types(group)));
      requireThat(!alike.length || alike.some(g=>equal(columns(g),columns(group))),'CSV_KEY_CHANGE');
    }
  }
  requireThat(plan.groups.some(p=>groups.some(g=>equal([columns(g),types(g)],[columns(p),types(p)]))),'CSV_KEY_CHANGE');
  same(plan.retired.groups,[...goneGroups,...groups].filter(g=>!plan.groups.some(p=>p.group===g.group)),'CSV_KEY_CHANGE');

  // Collegati. Il percorso trova il ruolo, vivo o ritirato. La cardinalità si prova di nuovo a ogni versione.
  const path = n => [n.parentRoleRef,n.propertyIri,n.direction];
  const role = ({node,step,recordGroup,singlePerParent,...n}) => ({...n,reference:recordGroup!==undefined});
  for (const node of plan.nodes) {
    const known = [...nodes,...goneNodes].find(n=>equal(path(n),path(node)));
    if (known) same(role(node),role(known),'CSV_KEY_CHANGE');
    else requireThat(![...nodes,...goneNodes].some(n=>n.roleRef===node.roleRef),'CSV_KEY_CHANGE');
  }
  const gone = n => !plan.nodes.some(p=>p.roleRef===n.roleRef);
  same(plan.retired.nodes,[...goneNodes.filter(gone),...nodes.filter(gone)],'CSV_KEY_CHANGE');
}

// RowLocalKey, CsvLocalKey, RowModelLocalKey, csv_access e technical_plan.
export function localKey(model,header,identityPlan) {
  const {plan,source} = model;
  same(plan.roots.dataset,'http://www.w3.org/ns/dcat#Dataset','ROW_EXECUTION_PINS');
  same(plan.leaves.map(l=>l.field),header,'CSV_LOCAL_KEY_USAGE');
  const field = identityPlan.groups[0].key[0].field;
  const local = plan.leaves.filter(l=>l.target.role==='LOCAL_KEY');
  same(local.map(l=>l.field),[field],'CSV_LOCAL_KEY_USAGE');
  const key = local[0];
  same(key.target,{node:'record',role:'LOCAL_KEY',direction:'FORWARD'},'CSV_LOCAL_KEY_INVALID');
  requireThat(key.action==='INCLUDE' && key.reader==='IDENTITY' && trim(key.reason)
    && key.dataAccessLabel==='RESTRICTED' && key.accessReason==='Riservata per difetto.'
    && source.projection.columns[field]?.type==='string','CSV_LOCAL_KEY_INVALID');
  requireThat(plan.leaves.every(l=>l.policyRef==='urn:ouf:csv:access:v1' && !l.dependsOn.includes(field)
    && l.nativeList?.listField!==field && l.codelist?.descriptionField!==field &&
    !l.constructor?.inputs?.some(i=>i.fieldName===field)),'CSV_LOCAL_KEY_USAGE');
  requireThat(plan.leaves.some(l=>l.target.node==='record' && l.target.role==='PROPERTY'
    && l.action==='INCLUDE' && l.target.propertyIri),'CSV_RECORD_PROPERTY_REQUIRED');
  same(plan.groups.filter(g=>g.action==='INCLUDE').map(g=>[g.id,g.scope,g.key]),
    identityPlan.groups.map(g=>[g.group,'LOT',g.key.map(k=>k.field)]),'CSV_LOCAL_KEY_USAGE');
  for (const g of plan.groups) requireThat(!g.when.some(w=>w.field===field),'CSV_LOCAL_KEY_USAGE');
  for (const n of plan.nodes) for (const step of n.path)
    requireThat(!step.key.includes(field)&&!step.recordGroup,'CSV_LOCAL_KEY_USAGE');
  const node=identityPlan.nodes[0];
  same(identityPlan.nodes.length,1,'CSV_ROLE');
  same([node.parentRoleRef,node.step,node.node,node.propertyIri,node.direction,node.resolutionStrategy],
    [identityPlan.groups[0].roleRef,1,plan.nodes[0].id,plan.nodes[0].path[0].propertyIri,
      plan.nodes[0].path[0].direction,'OCCURRENCE'],'CSV_ROLE');
  requireThat(node.roleRef!==node.parentRoleRef,'CSV_ROLE');
}

export function inspect(x,items) {
  const {start,review,create,candidate:{mapping:m,evidence:e,publication:p}}=x;
  const {model}=review, {source:s,plan,result}=model, {identityPlan}=start;
  const {header,records}=parse(x.input.csv,identityPlan.groups[0].key[0].field);
  localKey(model,header,identityPlan);
  same(records.length,start.rows,'CSV_COUNTS');
  const included=identityPlan.groups[0].group;
  same(records.map(r=>r.group==='all'?included:r.group),items.map(i=>i.group),'CSV_COMPARISON');
  const columns={},observed={},structure=[];
  for(const field of header) {
    const freq=new Map();
    let nullCount=0,nullable=false;
    for(const {row,invalid} of records) {
      const value=row[field];
      if (!invalid && !trim(value??'')) nullable=true;
      if (value===null) nullCount++;
      else freq.set(value,(freq.get(value)??0)+1);
    }
    structure.push({ordinal:structure.length,name:field,dataType:'STRING',nullable,role:'ATTRIBUTE',nativeType:'TEXT'});
    observed[field]={nullCount,distinctCount:freq.size,frequenciesHash:hash(Object.fromEntries(freq))};
    columns[field]={description:field,type:'string',nullable:nullCount>0};
  }
  const unitHash=hash({unitKind:'TABLE',recordModel:'ONE_ROW_ONE_SOURCE_OBJECT',columns:structure,
    keysDeclared:[],geometry:null,readParameters:{csv:{headerRow:1,encoding:'UTF-8',delimiter:';'}}});
  same(create.unitProfileRef.schemaHash,unitHash,'CSV_PROFILE');
  same(s.unitProfileRef,create.unitProfileRef,'CSV_PROFILE');
  same(start.unitProfileRef,s.unitProfileRef,'CSV_PROFILE');
  same(s.projection,{encoding:'UTF-8',delimiter:';',quote:'"',header,columns},'CSV_PROFILE');
  same(s.observed,{rowCount:records.length,fileHash:sha(x.input.csv),columns:observed},'CSV_PROFILE');
  same(s.schemaHash,hash(pick(s,'projection schemaVersion')),'CSV_PROFILE');
  same(model.evidence,[{id:'file',ref:'table:0',kind:'OBSERVED',detail:start.fileHash}],'CSV_PROFILE');
  same(result.binding,{basisHash:hash(without(model,'result')),profileHash:hash(s),planHash:hash(plan)},'CSV_HASH');
  same(pick(start,'basisHash profileHash planHash'),result.binding,'CSV_HASH');
  same(pick(review.pin,'tenant sourceId practiceRef unitProfileRef fileHash profileHash'),
    pick(start,'tenant sourceId practiceRef unitProfileRef fileHash profileHash'),'CSV_PROFILE');
  same(review.pin.assetId,create.assetId,'CSV_PROFILE');
  same(review.pin.catalog,model.catalog,'CSV_PROFILE');
  same(review.pin.contracts,['ouf.row-model.v2','ouf.mapping-bundle.v1','ouf.lot-outcome.v1'],'CSV_PROFILE');
  same(review.pin.contracts,e.contracts,'CSV_PROFILE');
  same(model.catalog.hash,hash(e.manifest),'CSV_HASH');
  same(e.model,{...model,result:{...result,approval:m.model.approval}},'CSV_DRIFT');
  same(m.model,{...pick(model,'contract analysisId revision catalog'),...pick(result,'binding status'),
    approval:{channel:'THS',basisHash:start.basisHash,rulesHash:hash(result.rules),receiptRef:e.receiptRef}},'CSV_DRIFT');
  requireThat(result.rules.some(r=>r.code==='RECORD_CLASS'&&r.owner==='SEMANTIC'&&r.status==='PASS'),'CSV_DRIFT');
  same(m.include,plan.leaves,'CSV_LOCAL_KEY_USAGE');
  same(pick(m,'nodes roots groups valueMaps'),pick(plan,'nodes roots groups valueMaps'),'CSV_DRIFT');
  same(pick(m.source,'mode schemaHash schemaVersion unitProfileRef'),pick(s,'mode schemaHash schemaVersion unitProfileRef'),'CSV_PROFILE');
  const pins='configurationHash configRevision onboardingVersionId';
  same(pick(e.nativeDecision,pins),pick(m,pins),'CSV_DRIFT');
  same(e.thsApproval,{channel:'THS',configurationHash:m.configurationHash,receiptRef:'ths:row-model:'+e.nativeDecision.decisionId,
    decisionId:e.nativeDecision.decisionId,openLinksV1:true},'CSV_DRIFT');
  same(e.receiptRef,e.thsApproval.receiptRef,'CSV_DRIFT');
  const common=pins+' scope bundleHash authorityPolicyRef generation changeRepresentationProfile';
  same(pick(m,common),pick(e,common),'CSV_DRIFT');
  same(p.configurationHash,m.configurationHash,'CSV_DRIFT');
  same([m.scope.tenant,m.scope.sourceId,m.scope.typeCode,m.onboardingVersionId],
    [start.tenant,start.sourceId,start.typeCode,start.practiceRef],'CSV_REF');
  same(m.scope.bundleRef,[p.bundleId,p.bundleVersion,p.checksum].join(':'),'CSV_REF');
  const terms=review.configuration.semanticReferenceBindings;
  const iris=terms.map(t=>t.semanticId);
  same(iris,[plan.roots.record,plan.nodes[0].path[0].classIri,plan.nodes[0].path[0].propertyIri,
    ...plan.leaves.filter(l=>l.target.propertyIri).map(l=>l.target.propertyIri)].sort(),'CSV_PROFILE');
  same(p.semanticReferenceBindings,terms.map(t=>without(t,'artifactType')),'CSV_PROFILE');
  same(p.semanticRefs,terms.map(t=>t.semanticId+'@'+t.semanticVersion),'CSV_PROFILE');
  same(p.source,{sourceId:start.sourceId,acquisitionMode:'MANAGED',sourceKind:'INTERNAL_MANAGED'},'CSV_PROFILE');
  const extraction=p.extractionProfile, {runtime}=extraction;
  same(extraction.selection.unitProfileRef,s.unitProfileRef,'CSV_PROFILE');
  same(runtime.contentHash,start.fileHash,'CSV_HASH');
  same([runtime.execution.expectedSize,runtime.execution.maxRows,runtime.execution.maxColumns,runtime.execution.maxCellChars],
    [Buffer.byteLength(x.input.csv),Math.max(10000,start.rows),1024,1000000],'CSV_PROFILE');
  same(extraction.projection,{[start.typeCode]:header},'CSV_LOCAL_KEY_USAGE');
  same(p.sourceObjectIdentityPolicy.sourceFields,['$managedRowOrdinal'],'CSV_LOCAL_KEY_USAGE');
  same(runtime.udp.resolution,{strategyId:'SOURCE',strategyVersion:'1',policyRef:m.authorityPolicyRef,
    canonicalType:plan.roots.record},'ROW_EXECUTION_PINS');
  const fields=m.include.filter(l=>l.target.role==='PROPERTY');
  same(p.semanticMapping.propertyMappings,fields.map(l=>({sourceField:l.field,
    targetPropertyIri:l.target.propertyIri,transform:l.reader})),'CSV_LOCAL_KEY_MATERIALIZED');
  same(runtime.udp.materialization.properties.map(r=>[r.propertyIri,r.sourceField,r.accessLabel]),
    fields.map(l=>[l.target.propertyIri,l.target.propertyIri,l.dataAccessLabel]),'CSV_LOCAL_KEY_MATERIALIZED');
  same(p.dataAccessPolicies.filter(r=>r.scope==='PROPERTY').map(r=>r.target),
    fields.map(l=>l.target.propertyIri),'CSV_LOCAL_KEY_MATERIALIZED');
  const {roleRef,scope}=identityPlan.groups[0];
  for(const [i,{key,row,group}] of records.entries()) {
    same(items[i].rowHash,hash(row),'CSV_HASH');
    same(items[i].identity,key?{roleRef,scope,parts:[{type:'TEXT',value:key}]}:null,'CSV_COMPARISON');
    same(items[i].nodes,group==='all'?[{...pick(identityPlan.nodes[0],'node step roleRef'),identity:null}]:[],'CSV_COMPARISON');
  }
  return records;
}

export function delivery(x,records) {
  const {handoffs,outcome,request:{lot},candidate:{mapping:m}}=x;
  const valid=records.flatMap((r,i)=>r.group==='all'?[i]:[]);
  same(handoffs.length,valid.length*2,'CSV_COUNTS');
  unique(handoffs,h=>h.item.handoffId,'CSV_DRIFT');
  const reasons=new Map();
  for (const {group} of records) if(group!=='all')reasons.set(group,(reasons.get(group)??0)+1);
  same(outcome.excluded,[...reasons].sort().map(([reason,count])=>({reason,count})),'CSV_COUNTS');
  const stats=m.include.map(({field})=>{
    const hist=new Map();
    for(const i of valid) {
      const bucket=hash(records[i].row[field]);
      hist.set(bucket,(hist.get(bucket)??0)+1);
    }
    const distribution=[...hist.keys()].sort().map(bucketHash=>({bucketHash,count:hist.get(bucketHash)}));
    return {field,observations:valid.length,missing:0,distinct:hist.size,distribution,
      coverage:{matched:hist.size,matchedRows:valid.length,unmatched:0,unmatchedRows:0,ambiguous:0,ambiguousRows:0}};
  });
  same(outcome.measures,stats,'CSV_COUNTS');
  same(outcome.rows,records.length,'CSV_COUNTS');
  for(const [i,{payload:p,item,lot:batch}] of handoffs.entries()) {
    const ordinal=valid[Math.floor(i/2)], {node,step,typeCode}=m.projections[i%2];
    const row=records[ordinal],indices=[];
    same(batch,lot,'CSV_REF');
    same(p.dataAccessLabels,[{labelId:'OPEN'},{labelId:'RESTRICTED'}],'CSV_DRIFT');
    same([p.publicationRef,p.contractRefs.bundleRef,p.ingestionRunId],[m.scope.bundleRef,m.scope.bundleRef,lot.ingestionRunId],'CSV_REF');
    same(p.lotOccurrence,{ordinal,group:row.group,node,step,indices},'CSV_DRIFT');
    const sourceObjectId=hash([hash([lot,m.source.unitProfileRef,row.group,ordinal]),node,step,indices]);
    same(p.sourceIdentity,{sourceId:m.scope.sourceId,typeCode,sourceObjectId},'CSV_DRIFT');
    const l=m.include.find(l=>l.target.node===node && l.target.role==='PROPERTY');
    same(p.canonicalPayload,{[l.target.propertyIri]:row.row[l.field]},'CSV_DRIFT');
    same(p.contentHash,hash(p.canonicalPayload),'CSV_HASH');
    same(item,{...pick(p,'lineageId handoffId'),typeCode,sourceObjectId,payloadHash:hash(p)},'CSV_HASH');
  }
  const manifest=handoffs.map(h=>h.item).sort((a,b)=>a.handoffId<b.handoffId?-1:1);
  same(outcome.handoffsHash,hash(manifest),'CSV_HASH');
}
