// Modello eseguibile per i casi del contratto. Stato in memoria, tempo fornito dal test.
import {hash,canonical,pick,sha,size} from './wire.mjs';
import {requireThat,same,without} from './consumers.mjs';

export const comparisonHash = (start,finish,result) => hash({start,groupsHash:finish.groupsHash,
  ...pick(result,'comparisonRef counts effectsHash visibilityBase uncertain openedAt expiresAt')});
export const confirmed = counts => pick(counts,'new recognized returned kept ceased heldRows');
export const readHash = (head,n,state) => sha(['ouf.read.v1',head,n,state??''].join('|'));
export const visibilityBase = v => v && pick(v,'number stateHash');
export const visibility = (bundleRef,number,open,withdrawn=false) => ({bundleRef,number,open,withdrawn,
  stateHash:hash({contract:'ouf.visibility.v1',...open,withdrawn})});
export const identityKey = (start,i) => canonical(['ouf.csv-version.v1',start.tenant,start.sourceId,i.roleRef,i.scope,i.parts]);

export function differences(snapshot,query,authorized) {
  requireThat(authorized,'CSV_AUTHORITY');
  const pin=pick(snapshot.result,'comparisonRef comparisonHash');
  same(pick(query,'comparisonRef comparisonHash'),pin,'CSV_COMPARISON');
  const {offset,limit}=query;
  requireThat(offset<snapshot.effects.length,'CSV_REF');
  const items=[];
  let nextOffset=offset;
  while(items.length<limit && nextOffset<snapshot.effects.length) {
    items.push(without(snapshot.effects[nextOffset++],'keyHash'));
    if(size({...pin,offset,items,nextOffset})>1048576) {
      items.pop();
      nextOffset--;
      break;
    }
  }
  requireThat(items.length>0,'UDP_LOT_TOO_LARGE');
  return {...pin,offset,items,nextOffset:nextOffset===snapshot.effects.length?null:nextOffset};
}

export function approve({counts,uncertain},version) {
  requireThat(counts.represented>0,'CSV_ALL_ROWS_QUARANTINED');
  same(version.confirmedCounts,confirmed(counts),'CSV_COUNTS');
  requireThat(!version.confirmUncertainCessations || uncertain>0,'CSV_UNCERTAIN');
  same(version.confirmReplacement??false,counts.ceased>0 && counts.recognized===0,'CSV_REPLACEMENT_CONFIRMATION');
}

// Registro indicizzato per il valore intero. L'impronta ordina solo gli effetti.
export function compare(start,items,registry,assigned) {
  const valid=new Map(), held=new Set(), links=start.identityPlan.nodes;
  let unknown=false;
  const c={rows:items.length,represented:0,new:0,recognized:0,returned:0,kept:0,ceased:0,
    heldRows:0,identicalCopies:0,notRecords:0,excluded:0};
  const included=new Set(start.identityPlan.groups.map(g=>g.group));
  const roots=new Set(start.identityPlan.groups.map(g=>g.roleRef));
  same(roots.size,1,'CSV_ROLE');
  for(const item of items) {
    const key=item.identity && identityKey(start,item.identity);
    if(key) requireThat(roots.has(item.identity.roleRef),'CSV_ROLE');
    if (item.group==='!NOT_A_RECORD') c.notRecords++;
    else if (item.group==='!IDENTICAL_COPY') c.identicalCopies++;
    else if (item.group.startsWith('!')) {
      c.heldRows++;
      if (key) held.add(key);
      else unknown=true;
    } else if (!included.has(item.group)) c.excluded++;
    else {
      requireThat(key && !valid.has(key),'CSV_COMPARISON');
      requireThat(!links.some(n=>n.singlePerParent===false),'CSV_ROLE');
      valid.set(key,item.ordinal);
    }
  }
  const next=structuredClone(registry),effects=[],objects=[];
  let cursor=0,uncertain=0;
  for(const key of new Set([...valid.keys(),...registry.keys()])) {
    const previous=registry.get(key)??null;
    const ordinal=valid.get(key)??null;
    const doubtful=ordinal===null && unknown && !held.has(key);
    let action;
    if(ordinal!==null) {
      c.represented++;
      action=previous?(previous.active?'RECOGNIZED':'RETURNED'):'NEW';
      if (previous) c.recognized++;
      else c.new++;
      if (action==='RETURNED') c.returned++;
      const obj={id:previous?.id??assigned[cursor++],linkedIds:previous?.linkedIds??[assigned[cursor++]],
        active:true,sequenceNo:(start.baseSequenceNo??0)+1,ordinal};
      next.set(key,obj);
      objects.push(obj);
    } else if(!previous.active) continue;
    else {
      if(doubtful) uncertain++;
      if(held.has(key) || doubtful && !start.confirmUncertainCessations) {
        action='KEPT';
        c.kept++;
        objects.push(previous);
      } else {
        action='CEASED';
        c.ceased++;
        next.set(key,{...previous,active:false});
      }
    }
    effects.push({keyHash:sha(key),action,ordinal,previous,uncertain:doubtful});
  }
  effects.sort((a,b)=>a.keyHash<b.keyHash?-1:1);
  return {counts:c,uncertain,effects,objects,next};
}

const sets=fn=>Object.fromEntries(['columns','links'].map(k=>[k,fn(k)]));
function prune(open,deps) {
  const allowed=new Set([...open.columns,...open.links]);
  let changed;
  do {
    changed=false;
    for(const k of allowed) if(deps[k]?.some(v=>!allowed.has(v))) {
      allowed.delete(k);
      changed=true;
    }
  } while(changed);
  return sets(k=>open[k].filter(v=>allowed.has(v)));
}
export function inherit(base,current,requested,history,explicit,deps) {
  requireThat(!base?.withdrawn && !current?.withdrawn,'CSV_WITHDRAWN');
  return prune(sets(k=>requested[k].filter(v=>history[k].includes(v)
    ?base.open[k].includes(v) && current.open[k].includes(v):explicit[k].includes(v))),deps);
}
export function close(now,event,origin,deps) {
  same([event.bundleRef,event.baseNumber,event.baseHash,event.number],
    [origin.bundleRef,origin.number,origin.stateHash,origin.number+1],'CSV_BASE_CHANGED');
  const open=prune(sets(k=>{
    requireThat(event.open[k].every(v=>origin.open[k].includes(v)),'CSV_VISIBILITY');
    const remove=new Set(origin.open[k].filter(v=>!event.open[k].includes(v)));
    return now.open[k].filter(v=>!remove.has(v));
  }),deps);
  return canonical(open)===canonical(now.open)?now:visibility(now.bundleRef,now.number+1,open);
}

export function receipt(x,allowed,priorRead) {
  if(priorRead && priorRead!==x.receipt.visibleHash) throw new Error('PUBLISHED_DATA_CHANGED');
  const count=x.objects.filter(o=>allowed.has(o.id)).length;
  requireThat(count>0,'UDP_OBJECT_NOT_VISIBLE');
  return {...x.receipt,count};
}
export function guard(job,time) {
  requireThat(!job.revoked && !job.cancelled,'CSV_AUTHORITY');
  requireThat(!job.withdrawn,'CSV_WITHDRAWN');
  if(job.result.state==='APPLIED') return;
  requireThat(job.result.state!=='BLOCKED','CSV_BLOCKED');
  requireThat(job.result.state!=='STALE','CSV_BASE_CHANGED');
  requireThat(time<Date.parse(job.result.expiresAt),'CSV_EXPIRED');
}
export function replay(job,operation,body,time) {
  guard(job,time);
  if(operation==='group') {
    same(body.comparisonRef,job.result.comparisonRef,'CSV_REF');
    same(body,job.groups.find(g=>g.groupNo===body.groupNo),'CSV_GROUP_CONFLICT');
  } else same(body,job[operation],'CSV_DRIFT');
  return job.result;
}
export function promote(store,job,time) {
  guard(job,time);
  if(job.result.state==='APPLIED') return job.result;
  requireThat(job.result.state==='BOUND','CSV_DRIFT');
  if(store.head!==job.start.baseGenerationRef) {
    job.result={state:'STALE',comparisonRef:job.result.comparisonRef,code:'CSV_BASE_CHANGED'};
    return job.result;
  }
  store.head=job.generationRef;
  store.deliveries+=job.handoffs.length;
  job.result={...job.result,state:'APPLIED',generationRef:job.generationRef};
  return job.result;
}

// Una sola intenzione corrente per fonte, indipendente dagli identificativi di trasporto.
export function publishIntent(x) {
  const options=Object.fromEntries(['readerProofsContract','extensions','sourceCurrent','confirmedDateField']
    .filter(k=>Object.hasOwn(x.create,k)).map(k=>[k,x.create[k]]));
  return hash([options,x.start.tenant,x.start.sourceId,x.start.fileHash,x.start.planHash,
    without(x.start.identityPlan,'correspondences'),x.review.rows,x.review.open,x.start.confirmUncertainCessations]);
}
export function prepare(store,x) {
  guard(store.current,0);
  const old=store.commands.get(x.create.commandKey);
  if(old) {
    same(old.request,hash(x.create),'IDEMPOTENCY_KEY_REUSE');
    return old.response;
  }
  const current=store.current;
  same(x.start.baseGenerationRef,store.head,'CSV_BASE_CHANGED');
  const response=publishIntent(current)===publishIntent(x)?
    {state:'CURRENT',sourceId:current.start.sourceId,practiceRef:current.start.practiceRef,
      publicationRef:current.receipt.publicationRef,sequenceNo:current.receipt.sequenceNo}:x.opened;
  store.commands.set(x.create.commandKey,{request:hash(x.create),response});
  return response;
}
