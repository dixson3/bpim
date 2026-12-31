// Contracts bind an assertion to its actual input profile and observations.
// A successful registration or a receipt with the same verb is insufficient.
import assert from 'node:assert/strict';
import {checkCuts} from './effects.mjs';
import {applyFindings} from './findings.mjs';
import {adjudicate} from './rulings.mjs';
import {reconcile,checkParents} from './predicates.mjs';
import {declaredStatuses,crossCuttingStatuses} from '../.h/b/scripts/v02-provider-kit/read-write/statuses.mjs';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';

export const read = path => readFileSync(path,'utf8');
export const digest = data => createHash('sha256').update(data).digest('hex');
const contract = JSON.parse(read('conformance/expected.json'));
const matrix=read('conformance/matrix.tsv').trimEnd().split('\n').slice(1).map(line=>line.split('\t'));
const mandatoryTests=read('conformance/required-tests.txt').trim().split('\n');
const unique = xs=>assert.equal(new Set(xs).size,xs.length);
const labels=Object.keys(contract.extra.evidence);
const match = (id,c) => {
  const [,op,,status]=id.split('/');
  const verb={'GET':'show','PUT':'put','PATCH':'patch','DELETE':'delete'};
  const actual=c.route==='/{id}'?verb[c.method]:c.route.split('/-/')[1];
  if(actual!==op) return false;
  if(!status) return c.status>=200 && c.status<300;
  if(c.status!==Number(status))return false;
  if(op==='call'&&status==='409')return c.outcome==='failure';
  return !!c.problem;
};
export function verify(data){
  const {subject:s,probe,tests}=data;
  assert.deepEqual(tests,mandatoryTests);
  assert.equal(probe.role,'bpim_app');assert.match(probe.postgres,/^16\.\d+$/);
  for(const key of ['absentDatabaseRejected','oldListenerGone','postgresReadback','realExecutable','reaped','restarted','samePin'])assert.equal(probe[key],true,key);
  assert.deepEqual(s.setup,{authenticated:200,invalidBearer:401});
  assert.deepEqual(s.identified,{ordinary:true,restricted:true,reader:true,writer:true});
  assert.deepEqual(s.documents,contract.documents);
  assert(s.extra?.evidence && Array.isArray(data.cuts));
  checkCuts(data.cuts,s.extra.evidence);
  checkParents(s);
  assert.deepEqual(s.extra,contract.extra);
  assert.equal(probe.versionChainDurable,true);
  auditStatuses(s.kits[1]);
  // Pin normalized assertion spans, including zero-row probes. A deleted or
  // moved request must not survive a still-green aggregate kit or gate.
  assert.equal(digest(JSON.stringify([s.rows.map(r=>r.requests),s.kits.map(k=>k.requests)])),contract.receipts);
  assert.deepEqual(s.controls.map(c=>c.name),['dead','wrong']);
  for(const c of s.controls){
    assert.equal(c.attempts,contract.gate.length);assert.equal(c.wirePasses,0);
    assert(c.kitExits.length===2&&c.kitExits.every(v=>Number.isInteger(v)&&v>0));
  }
  assert.deepEqual(s.rows.map(r=>({name:r.case,state:r.state,claimed:r.claimed,witnessed:r.witnessed})),contract.gate);
  for(const row of s.rows){
    assert.equal(row.verdict,'pass');assert.equal(row.requests.length===0,row.state==='static');
  }
  assert.deepEqual([...s.denominator].sort((a,b)=>a.id.localeCompare(b.id)),matrix.filter(([key])=>key.startsWith('op/')).map(([id])=>({id,cases:s.rows.filter(r=>r.witnessed.includes(id)).map(r=>r.case)})).sort((a,b)=>a.id.localeCompare(b.id)));
  assert.equal(s.denominator.length,46);
  for(const r of s.denominator){
    assert(r.cases.length,r.id);
    assert(Object.values(s.extra.evidence).some(g=>g.captures.some(c=>match(r.id,c))),r.id);
  }
  assert.deepEqual(s.kits.map(k=>({profile:k.profile,rows:k.rows.map(({id,state,required,reason})=>({id,state,required,...(reason?{reason}:{})}))})),contract.kits);
  for(const k of s.kits){
    assert.equal(k.exit,0);assert(k.eligible);
    assert.deepEqual(k.lifecycle,{provision:'pass',cleanup:'pass'});
    assert.deepEqual(k.rows.flatMap(r=>r.requests).concat(k.cleanup),k.requests);
    for(const row of k.rows.filter(r=>r.state==='pass')) {
      if(!row.requests.some(r=>!r.includes(' capabilities ')))assert(Object.hasOwn(redundant,row.id),row.id);
    }
    assert(k.rows.every(r=>r.state==='pass'||(!r.required&&r.state==='not-applicable'&&r.reason)));
    assert(k.rows.find(r=>r.id==='core.discovery').requests.includes('GET capabilities 200'));
  }
  const restart=s.kits[0].rows.find(r=>r.id==='core.restart');
  assert.equal(restart.state,'pass');
  assert(restart.requests.filter(q=>q==='GET show 200').length>=2);
}

// Direct evidence for the individual capabilities callbacks. The registration
// label fixes the scope. Its upstream verdict is retained separately.
const discovery={
  'filtered enumerate refused':['ordinary adapter can refuse before transport. Server independently returns the exact has(body.text) subset, rejects malformed where, and preserves changes',9],
  'advertises what it forwards':['ordinary signpost, all installed paths, supported arguments and unsupported options',9],
  'capability surface shape':['ordinary versioned/permanent, explicit actions, bounds and member bodies',0],
  'capabilities/rep':['anonymous intrinsic Rep, validator and revalidation; intrinsic pin refused',6],
  'every spec-required caps field is advertised':['four complete body comparisons against reviewed capability trees and registry reads',0],
};
// Each flag has its own predicate. The callback may have consumed a
// representation loaded in a previous phase. Keep that attribution intact.
const redundant={
  'core.read-only':'1-4 anonymous reader write floor, PATCH and DELETE refused, missing show',
  'core.representations':'5-9 compare each enumerated intrinsic member with its own representation by identity',
  'core.descriptors':'5-9 foreach installed operation check its descriptor name, identity, package and signature',
  'core.http':'10-12 specific q=0 overrides wildcard; unsupported Accept 406; same intrinsic body',
  'core.context':'12 exact 4096-byte context accepts opaque cause; header reflected, no transaction',
  'core.projection':'13-14 omission preserves type and id but drops body; include root returns exact complete representation',
  'core.discovery.versioned':'15 writer revision model is versioned; separate pin read after mutation',
  'core.discovery.permanent':'15 writer declares permanent identities and refuses retired targets in core.import.retired-target',
  'core.discovery.writes':'15 closed create, put, patch and delete shapes matched to the offered profile',
  'core.discovery.call':'15 empty call capabilities object followed by direct typed reflect in writer registry walk',
  'core.declared-statuses':'16-17 explicit 404 and complete read-write error register joined to upstream declared statuses',
};
function auditStatuses(writer){
  assert.equal(writer.profile,'read-write');
  const spec=declaredStatuses();
  assert.equal(spec.size,11);
  const common=crossCuttingStatuses();
  const observed=new Set();
  for(const req of writer.requests){
    const [verb,op,raw]=req.split(' ');
    const status=Number(raw);
    if(status<400)continue;
    if(op==='capabilities'){
      assert.equal(verb,'GET');assert.equal(status,400);continue;
    }
    assert(spec.has(op)&&status<500&&(spec.get(op).has(status)||common.has(status)),req);
    observed.add(op+'/'+status);
  }
  for(const sample of ['create/409','show/410','put/412','call/400','import/400'])assert(observed.has(sample),sample);
}
const supplements={
  'core.import.chunked':7,
  'core.transaction.shared':8,
};
function kitResult(k,row){
  const key=`kit/${k.profile}/${row.id}`;
  if(row.state==='not-applicable'){
    const extra=supplements[row.id];
    if(extra!==undefined)return ['supplement',labels[extra],row.reason+'; separate fixture, upstream N/A retained'];
    return ['excluded','discovery/'+k.profile,row.reason];
  }
  if(!row.requests.some(req=>!req.includes(' capabilities '))){
    assert(Object.hasOwn(redundant,row.id),key);
    const evidenceKey=labels[10];
    const basis=k.profile==='read-only'?'reader':'writer';
    const exchanges=contract.extra.evidence[evidenceKey].captures;
    assert(exchanges.some(r=>r.profile===basis&&r.route==='/sys/capabilities'&&r.status===200));
    const span=redundant[row.id].split(' ')[0];
    const [from,through=from]=span.split('-').map(Number);
    const inputs=exchanges.slice(from-1,through);
    assert.equal(inputs.length,through-from+1);
    assert(inputs.every(r=>r.profile===basis),key);
    return ['supplement',basis+' discovery + '+evidenceKey+'#'+span,redundant[row.id].slice(span.length+1)+'; upstream callback still shares its inputs'];
  }
  if(row.id==='core.restart')return ['covered','core.restart + process.json','reaped, refused old listener, same installed executable and SQL+HTTP witness'];
  return ['covered',key,'pinned assertion on this subject and its delimited HTTP observations'];
}
function trace(id,s){
  const matches=[];
  for(const [name,g] of Object.entries(s.extra.evidence)){
    g.captures.forEach((c,i)=>{if(match(id,c))matches.push(`${name}#${i+1}:${c.problem??c.outcome??c.status}`);});
  }
  return matches.join(' | ');
}
export function review(data){
  verify(data);
  const s=data.subject;
  const decisions=new Map();
  function set(id,state,proof,reason){
    assert(!decisions.has(id)&&proof&&reason,id);decisions.set(id,[state,proof,reason]);
  }
  for(const row of s.rows){
    const id='gate/'+row.case;
    if(row.state==='static')set(id,'static','source only','problem vocabulary check; zero provider credit');
    else if(row.state==='unverified'){
      const [reason,index]=discovery[row.case];
      assert.deepEqual(row.requests,['GET capabilities 200']);
      set(id,'supplement',`profiles/ordinary + ${labels[index]}`,reason);
    } else {
      assert.equal(row.state,'candidate');
      set(id,'covered',id,row.witnessed.length?'upstream assertion with observed operation; credit limited to witnessed claims':'upstream case-specific HTTP assertions only; zero operation claims');
    }
  }
  for(const k of s.kits)for(const row of k.rows)set(`kit/${k.profile}/${row.id}`,...kitResult(k,row));
  for(const item of s.denominator){
    const proof=trace(item.id,s);assert(proof,item.id);
    set(item.id,'covered',proof,'direct client response and exact problem or declared outcome; effect assertions in referenced scenario');
    if(!item.id.includes('/fault/'))set(item.id.replace('op/','route/'),'covered',proof,'independent method and route with successful representation');
  }
  // Keep credit at the named guarantee only. Paragraphs have their own keys.
  const exact={
    'show-selector-refusal-before-lookup':9,
    'show-selector-unsupported-faults':9,'delete-dry-run-preview':3,
    'patch-test-failure-precondition':1,
    'enumerate-select-unsupported-faults':2,
    'export-end-count-checked':5,'capabilities-served-as-rep':0,
    'service-descriptor-floor-routes/1':0,
  };
  for(const [id,index] of Object.entries(exact))set('core/'+id,'covered',labels[index],s.extra.evidence[labels[index]].claims.join(', '));
  for(const key of ['binding/D.2/3228','binding/D.3/3253'])
    set(key,'covered','profiles + '+labels[0],'anonymous discovery, intrinsic validator, conditional response and both pin and revisions refusals');
  set('binding/D.3/3239','covered',labels[1],'same false condition on PUT, PATCH and DELETE returns 412 and leaves head and changes intact');
  set('binding/D.3/3238','covered',labels[1],'If-None-Match star on existing id faults 409, same head and changes');
  const absent=new Set(['issue/ready-count','issue/blocked','issue/context','issue/stats','issue/claim-next','issue/heartbeat',
    'issue/advance','issue/defer','issue/reclaim','issue/comment','issue/metadata/compare-and-set','issue/sweepIssues',
    'issue/dep/add','issue/dep/remove','issue/dep/edges','issue/dep/count','issue/dep/list','issue/dep/tree','issue/dep/cycles',
    'issue/blocking-annotations','stdlib/search','stdlib/graph','stdlib/count']);
  for(const member of absent){
    assert(Object.values(s.extra.profiles).every(p=>!p.members.includes(member)));
    assert(!read('conformance/subject.json').includes('/'+member+'"'));
    set('call/'+member,'excluded','profiles/*/members','member absent from all installed registries; no package-wide qualification');
  }
  for(const [key] of matrix.filter(([id])=>id.startsWith('problem/'))){
    const code=key.slice('problem/'.length);
    const proof=[];
    for(const [name,group] of Object.entries(s.extra.evidence))group.captures.forEach((r,i)=>{
      if(r.problem===code)proof.push(name+'#'+(i+1));
    });
    if(proof.length)set(key,'covered',proof.join(' | '),'exact registered tag URI, status, problem media and code; no in-band outcome');
  }
  for(const [key] of matrix.filter(([id])=>id.startsWith('argument/')||id.startsWith('return/'))){
    const member=key.split('/').slice(1,key.startsWith('argument/')?-1:undefined).join('/');
    if(absent.has(member))set(key,'excluded','profiles/*/members','absent operation '+member+' has no active contract');
  }
  applyFindings(set,s,labels,matrix,data.tests);
  adjudicate(s,decisions,matrix,set);
  reconcile(s,decisions,matrix,set);
  const links=new Map();
  for(const name of ['resources','history','calls']){
    const entries=read(`conformance/${name}.tsv`).trimEnd().split('\n').slice(1);
    for(const entry of entries){
      const [id,test]=entry.split('\t');
      if(name!=='calls')assert(data.tests.includes('resources/'+test.replace(/^resources::/,'')),test);
      if(!links.has(id))links.set(id,new Set());
      links.get(id).add(name+'.tsv');
    }
  }
  const keys=matrix.map(m=>m[0]);unique(keys);
  for(const id of [...decisions.keys(),...links.keys()])assert(keys.includes(id),id);
  const table=matrix.map(([key,source,profile,applicability])=>{
    let value=decisions.get(key);
    if(!value&&key.startsWith('suite/'))value=['harness','upstream registration','registration or reference activity has zero provider credit'];
    if(!value)value=['open',[...(links.get(key)??[])].join(', ')||'none','independent assertion and applicability review outstanding'];
    const [state,proof,reason]=value;
    return {key,source,profile,applicability,state,proof,reason};
  });
  assert.equal(table.length,3371);
  assert.deepEqual([...decisions.keys()].filter(k=>k.startsWith('kit/')).length,106);
  const counts={};
  for(const row of table) counts[row.state]=(counts[row.state]??0)+1;
  const outstanding=table.filter(row=>!['covered','supplement','harness','excluded','static','metadata','fragment','binding-note'].includes(row.state));
  const required=outstanding.filter(row=>row.applicability==='required');
  // A profile statement, support case or algebraic declaration may narrow
  // applicability. Such a row cannot become provider evidence by itself.
  const applicability={};
  for(const row of outstanding)applicability[row.applicability]=(applicability[row.applicability]??0)+1;
  const unresolved=Object.create(null);
  for(const row of outstanding){
    const family=row.key.split('/')[0];
    unresolved[family]=(unresolved[family]??0)+1;
  }
  const conflicts=table.filter(row=>row.state==='conflict');
  return {counts,table,passed:outstanding.length===0&&conflicts.length===0,unresolved,applicability,required:required.map(row=>row.key)};
}
