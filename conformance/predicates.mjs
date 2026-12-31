// Review at the level of the *predicate*, keeping metadata and the fragments
// of an already-reviewed sentence out of the installation's behavior count.
// Indices here are one-based on the wire and zero-based for the scenario list.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
const json=path=>JSON.parse(readFileSync(path,'utf8'));
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const discovery='results.json extra.profiles + documents';
const active={
  'issue/ready':[29,27], 'issue/claim':[29,4], 'issue/unclaim':[29,8],
  'issue/close':[29,27], 'issue/reopen':[29,4], 'stdlib/query':[28,25,31],
  'stdlib/reflect':[23,12], 'native/assign':[8,14],
};
const operationReasons={
  'issue/ready':'Bound, type and negative type filters. The dependency removes a ready item, deleting the dependency restores it without rewriting the endpoints.',
  'issue/claim':'Argument binding, channel actor and exact in-progress head. Refuse duplicate owner, compare old head, terminal pair and full version set.',
  'issue/unclaim':'Wrong guard leaves the head unchanged. Supplying the actual owner clears the assignment, another release yields not-claimed.',
  'issue/close':'An open child prevents settlement as a successful close. Contrast force, timestamp and close reason, repeated close and unchanged prior version.',
  'issue/reopen':'Read back reason, cleared close time and status, repeat on the live head, check domain refusal and exact history.',
  'stdlib/query':'Every offering profile binds and refuses expressions. Compare all Boolean arms, independent order, post-limit masks, no effects, the explicitly unsupported traversal and both terminal encodings.',
};
const families=[
  ['scope-', [0,14,23], 'Compare descriptor origin, relative and absolute names, pinned and URI identities. Refuse malformed scope references.'],
  ['rev-|digest-|show-|pinned-|unpinned-|timestamp-', [1,11,16,30], 'Compare heads, exact old pins, representation validators, retirement and the immutable effect chain. Reject stale and misplaced pins before changing state.'],
  ['rep-|projected-resource-|integer-', [11,14,17,30], 'Read back author-controlled and service fields. Check semantically equal numbers with independent raw digits, one-member change, historical content, projection, tombstone and forged-field refusal.'],
  ['path-string-|authority-|type-ref-', [14,15,22,23,31], 'Reserved path and authority controls, canonical and historical reads, action fence and actual authority filters over local and foreign envelopes including preconditions.'],
  ['provenance-|principal-|identity-basis-|caller-', [11,14,24,25], 'Compare supplied principal to authenticated actor, ordering, authority and stored cause. Contrast attempted forged channel assertion and held observer.'],
  ['storage-class-', [0,5,17,23], 'Singleton and catalog reads, intrinsic validators, pinned refusal, durable transfer and history collection contrasts.'],
  ['rel-|relationship-type-', [15,20,27,29], 'Distinct ordinary links versus inherited natural key. Independent edge revisions, nested endpoints, no endpoint edits, DAG guard, restrict, cascade, dangling sibling and historical readback.'],
  ['bead-schema-|json-schema-|package-member-|bead-type-|operation-', [12,23,25], 'Walk complete installed signatures including array elements, reference arms and inline escapes. Match intrinsic reads to exact authority partitions. Refuse unbound execution and fabricated intrinsic names.'],
  ['cursor-|enumerate-|revisions-|read-request-', [2,17,21,30,31], 'Continuation pages, fixed filter and ordering through the last item, forged cursor and changed predicate refusals, current-only views and past pins.'],
  ['selector-|condition-|list-condition-|sort-key-|envelope-', [9,17,28,31], 'Exercise discovered predicates against independently chosen inclusion sets. Compare nested masks and missing keys, bad grammar, unadvertised variants and exact order over null, booleans, numbers and strings.'],
  ['call-|reply-|outcome-|problem-', [4,9,12,24,25,29], 'Reflected contracts, closed named input and path dispatch. Check terminal or pre-settlement fault, status, stream footer, replay, authenticated identity, effect and negative delta.'],
  ['create-|put-|patch-', [1,6,11,14,15,30], 'Create and conditional writes, same input replay, patch failures, protected metadata, no-change replacement and stale validators. Compare pins, events and no-effects.'],
  ['delete-', [3,15,16,20,27], 'Pair dry run, restriction and committed cascade. Check permanent name, retired read, endpoint changes, repeated operation and independent historical pins.'],
  ['changes-', [4,8,15,21,29], 'Read the ordered transaction frames and compare with committed resource events, caller frames, SQL observations, after suffixes and invalid controls.'],
  ['export-', [5,17,21,31], 'Check selection flags and actual membership, continuation against whole snapshot, final count, change ordinal, framing and invalid controls.'],
  ['import-', [5,7,13,19], 'Refused headers, bounded durable prefix, resumed absolute positions, repeated ids, complete history transfer, current-only refusal and unchanged bystander.'],
  ['service-|capabilities-|core-capabilities-|scope-capabilities-|revision-model-|id-model-', [0,10,16,17], 'Compare real signpost and capabilities to every installed profile. Exercise read-only, restricted, immutable ids, restorable history and explicit refusals.'],
  ['transport-', [0,10,17,12], 'Compare actual media, validators and Accept negotiation with a refused representation and the alternative call delivery.'],
];
const inactive={
  'alias-':['aliases','no advertised alias root or overlay, reserved write refused'],
  'id-model-reusable-':['permanent','all profiles deny identity reuse, tombstone and occupied-name contrasts'],
  'put-revive':['revive','no revival capability, denied retired write and preserved history'],
  'json-schema-source-pinned-resolution':['external','all installed escape sources inline, no external document resolution'],
  'bead-type-single-refinement':['types','empty type catalog and no descriptor registration surface'],
  'bead-type-relationship-descriptor':['types','no served type descriptors. Installed relationship behavior checked separately'],
  'envelope-body-form-spill':['spill','bodyFormSpill absent or false on every scope. Ordinary request guards remain active'],
};
const testsByPrimitive={
  show:[1,16,18,30],enumerate:[2,17,21,31],revisions:[16,21,30],
  put:[1,11,14,30,31],patch:[1,14,30],delete:[3,15,20,27],create:[1,14,18],
  changes:[4,8,21],export:[5,21,31],import:[5,7,13,19],call:[4,12,28,29],
};
const payloadOwners=[
  [/^(?:Import|Ordinal)/,[7,13,19]],
  [/^(?:Export|RelativeId)/,[5,21,31]],
  [/^(?:Change|ResourceChange|Created|Updated|Deleted|CallEnter|CallLeave)/,[4,8,21,29]],
  [/^(?:Operation|Signature|Parameter|BeadSchema|JsonSchema|Package|TypeRef|LocalName)/,[12,23,25]],
  [/^(?:Request$|Reply|Result|Outcome|CallId|Output|Idempotency|Problem|Reason)/,[4,12,24,28,29]],
  [/^(?:Service|Supported|Capabilities|CoreCapabilities|ScopeCapabilities|RevisionModel|IdModel|ConditionKind|.*Caps$)/,[0,10,17]],
  [/^(?:List|list|Filter|FieldPath|SortKey|Cursor|ResourcePage|Selector|selector|Projected)/,[17,21,28,31]],
  [/^(?:Caller|Provenance|Identity|Principal|Cause|Transaction)/,[11,14,24]],
  [/^(?:Write|Create|Requested|Patch|JsonPatch|JsonPointer|DeleteResult|Envelope)/,[1,3,14,30]],
  [/^(?:rev|Rev|Resource|Timestamp|Storage|Authority|rep|Scope|PathString|Uri|SemVer|Absolute)/,[0,11,14,23,30]],
];
const profileNames=['ordinary','restricted','reader','writer'];
const onWire=(v,name)=>{
  if(v.route.includes('/-/'))return v.route.endsWith('/-/'+name);
  return ({GET:'show',PUT:'put',PATCH:'patch',DELETE:'delete'})[v.method]===name&&v.route!=='/';
};

const schemaRoot='.h/b/specs/generated/schema/';
const definitions=Object.fromEntries(['core','issue','stdlib'].map(pkg=>[pkg,json(schemaRoot+pkg+'.schema.json').$defs]));

// Independent of the label list, require an actual installed contrast for
// every profile, both package codes, both Core producers and every route.
export function checkParents(subject){
  const {profiles,evidence,structure}=subject.extra;
  const scenarios=Object.values(evidence);
  assert.equal(scenarios.length,33);
  const offers=scenarios[32].captures;
  assert.equal(offers.length,28);
  assert.deepEqual(offers.filter(q=>q.status>=400).map(q=>q.status),[400,409,410,400,409,410]);
  const groups=[...Object.values(profiles),...scenarios];
  const all=groups.flatMap(g=>g.captures);
  const registry=structure.register;
  const pick=n=>scenarios[n].captures;
  const present=(n,method,status,problem)=>assert(pick(n).some(c=>c.method===method&&c.status===status&&(!problem||c.problem===problem)),n+' '+method+' '+status);
  assert.deepEqual(Object.keys(profiles),profileNames);
  for(const [i,group] of scenarios.entries()){
    assert(group.claims.length&&group.claims.every(Boolean),String(i));
    assert(group.captures.some(c=>c.status>=200&&c.status<300),String(i));
    assert(group.captures.some(c=>c.status>=400),String(i));
  }
  const required=new Set(Object.keys(active));
  for(const name of profileNames){
    assert(subject.documents[name]?.body?.core,name);
    const core=subject.documents[name].body.core;
    const doc=subject.documents[name].body.scope;
    const readonly=name==='reader';
    assert.deepEqual(profiles[name].operations,Object.keys(core).sort());
    assert.deepEqual(profiles[name].operations, name==='reader'?['call','changes','enumerate','export','revisions','show']:Object.keys(testsByPrimitive).sort());
    assert.deepEqual(profiles[name].members,[...required].filter(k=>!readonly||['issue/ready','stdlib/query','stdlib/reflect'].includes(k)).sort());
    assert.equal(doc.idModel,'permanent');assert.equal(doc.revisionModel,'versioned');
    assert.equal(doc.bodyFormSpill,false);assert(!Object.hasOwn(core,'aliases'));
    assert.equal(core.changes.sse,false);assert.equal(core.show.selector,['reader','writer'].includes(name));
    assert.equal(core.enumerate.selector,false);assert.equal(core.enumerate.sort,true);
    assert.equal(core.revisions.selector,false);assert.equal(core.export.selector,false);
    if(!readonly){assert.equal(core.put.revive,false);assert.equal(core.import.historyRestore,name==='writer');}
    for(const [code,status] of [['malformed-query',400],['query-capability-unsupported',422]]){
      const hit=pick(28).find(c=>c.profile===name&&c.problem===code);assert(hit,name+' '+code);
      assert.equal(hit.status,status);assert.equal(hit.media,'application/problem+json');
      assert(registry['extension/stdlib/'+code]?.includes('client#'+(all.indexOf(hit)+1)));
    }
  }
  assert.equal(Object.keys(registry).filter(k=>k.startsWith('extension/')).length,2);
  assert(!Object.keys(registry).some(k=>k.startsWith('discrepancy/')));
  const limit=pick(26);
  assert.equal(limit.length,35);
  assert.deepEqual(limit.slice(13,26).map(c=>c.problem),Array(13).fill('validation-failed'));
  assert.equal(limit.filter(c=>c.method==='PUT'&&c.status===200).length,6);
  assert(registry['schema/core/Duration']?.every(site=>{
    const row=all[Number(site.slice(7))-1];
    return limit.includes(row)&&row.route==='/effective-wait'&&row.method==='GET';
  }));
  assert.equal(registry['schema/core/Duration'].length,3);
  present(27,'POST',201);present(27,'DELETE',409,'referential-integrity');
  assert.deepEqual(pick(27).slice(12,17).map(row=>row.status),[409,409,409,400,400]);
  assert.equal(pick(27).at(-1).profile,'ordinary');assert.equal(pick(27).at(-1).status,201);
  present(28,'POST',422,'query-capability-unsupported');present(28,'POST',400,'malformed-query');
  present(29,'POST',409);present(29,'POST',200);present(29,'POST',400,'invalid-parameter');
  for(const verb of ['PUT','DELETE','PATCH'])present(30,verb,412,'revision-mismatch');
  present(31,'PUT',412,'precondition-failed');present(31,'GET',400,'invalid-parameter');
  for(const name of Object.keys(testsByPrimitive)){
    const requests=all.filter(receipt=>onWire(receipt,name));
    assert(requests.some(q=>q.status>=200&&q.status<300),name);
    assert(requests.some(q=>q.status>=400),name);
  }
  return all;
}

export function attach(subject,decisions,matrix,set){
  const all=checkParents(subject);
  const {profiles,evidence,structure}=subject.extra;
  const cases=Object.entries(evidence);
  const dictionary=new Map(matrix.map(row=>[row[0],row]));
  const signatures=new Map();
  const join=(id,state,ids,reason)=>{
    const details=ids.map(n=>{
      const [name,value]=cases[n];
      assert(value.claims.length&&value.captures.length,id);
      return name+'#1-'+value.captures.length;
    });
    if(!decisions.has(id))set(id,state,details.join(' + '),reason);
  };
  for(const [slug,ids] of Object.entries(active)){
    const names=Object.keys(profiles).filter(p=>profiles[p].members.includes(slug));
    assert(names.length,slug);
    const descriptor=subject.extra.structure.register['schema/core/Operation'];
    assert(descriptor?.length,slug);
    const proof=operationReasons[slug]??'Compare exact reflected name and package identity, minimal invocation, success contract and malformed binding. Inspect the effect bound for this operation.';
    signatures.set(slug,{names,ids,proof});
  }
  for(const [key,,pkg,,,statement] of matrix){
    if(decisions.has(key))continue;
    const [family,component,name]=key.split('/');
    if(family==='schema'){
      const schema=definitions[component][name];assert(schema,key);
      const group=payloadOwners.find(([pattern])=>pattern.test(name));
      const positions=structure.register[key]??[];
      const details=positions.length?'shape '+positions.join(','):'not encountered by the structural reader';
      set(key,'metadata',hash(JSON.stringify(schema)).slice(0,16)+' '+details+(group?' + '+group[1].map(n=>cases[n][0]).join(' + '):''),'Generated '+component+' declaration for '+name+'. Shape ledger records occurrence only. Inactive arms remain unoffered unless an owning behavior requires them.');
    }
    if(family==='core'&&key.split('/').length===2){
      const predicate=Object.entries(inactive).find(([prefix])=>component.startsWith(prefix));
      if(predicate){set(key,'excluded',discovery,predicate[1][1]);continue;}
      const familyRule=families.find(([prefix])=>new RegExp('^(?:'+prefix+')').test(component));
      if(familyRule)join(key,'covered',familyRule[1],familyRule[2]);
    }
    if(['argument','return','call'].includes(family)){
      const op=key.slice(family.length+1,family==='argument'?key.lastIndexOf('/'):undefined);
      const contract=signatures.get(op);assert(contract,key);
      const member='Installed in '+contract.names.join(', ')+'. ';
      assert(statement.length&&dictionary.has('call/'+op)&&pkg===component,key);
      join(key,family==='call'?'covered':'metadata',[12,...contract.ids],member+contract.proof);
    }
    if(family==='declaration')assert(statement.length,key);
  }
  return {all,join,signatures,scenarios:cases,rows:dictionary};
}

// Trace generated locations to the complete predicate. Parent fragments keep
// their own bytes and key. They never contribute an additional witness.
function primitiveOf(receipt){
  if(receipt.route.includes('/-/'))return receipt.route.split('/-/').at(-1);
  return {GET:'show',PUT:'put',PATCH:'patch',DELETE:'delete'}[receipt.method];
}
function inputDecision(key,clause,subject,all,set){
  const action=key.split('/')[1];
  const field=JSON.parse(clause);
  const spelling=field.name??'request body';
  const op=testsByPrimitive[action];assert(op,key);
  const options=profileNames.filter(name=>subject.extra.profiles[name].operations.includes(action));
  assert(options.length,key);
  const samples=all.flatMap((r,i)=>{
    if(primitiveOf(r)!==action)return [];
    if(field.in==='query'&&!r.params?.includes(field.name))return [];
    return [{code:r.status,proof:'client#'+(i+1)}];
  });
  const good=samples.find(r=>r.code<300),denied=samples.find(r=>r.code>=400);
  const caps=options.map(n=>subject.documents[n].body.core[action]);
  const projection=['include','omit','expand','select'].includes(spelling);
  const header=field.in==='header';
  const tests=op.map(n=>Object.keys(subject.extra.evidence)[n]).join(' + ');
  const refs=[good,denied].filter(Boolean).map(c=>c.proof+' HTTP '+c.code);
  let note='';
  if(projection&&caps.every(c=>c.selector===false)){
    assert(denied||samples.length===0,key);
    note='Selectors inactive on all offering profiles. Unsupported controls have a separate refusal check, with no positive projection credit.';
  }else if(spelling==='revive'){
    assert(caps.every(c=>c.revive===false));
    note='Permanent naming with revival disabled. Contrast retained tombstone and refused replacement.';
  }else if(header){
    note='Headers are stripped from the public capture. Conditional status and resulting head are checked by the cited HTTP guard or replay scenario.';
  }else if(!good&&field.in==='query'){
    note='No successful supplied value in the independent request index. Require a kit or supplier-side semantic assertion. Never infer an accepted control from the description.';
  }else{
    note='Use the owning operation predicate for parameter meaning, refusal and state checks. The syntax entry itself is a declaration.';
  }
  const owner='op/'+action;
  set(key,'metadata',[owner,...refs,tests].join(' + '),options.join(', ')+' '+action+' '+spelling+'. '+note);
}

const packageUse={
  'issue-blocked-facts-computed':[29,27], 'issue-annotations-not-fields':[29,14],
  'issue-closed-requires-closed-at':[29], 'issue-no-edge-fields':[29,27],
  'dependency-endpoint-revisions':[20,27,29], 'dependency-delete-tombstone':[20,27],
  'dependency-default-dangle':[27], 'ready-affecting-cascade':[27,3],
  'ready-affecting-narrows':[27,32], 'blocks-acyclic':[27], 'parent-child-acyclic':[27,32],
  'dependency-target-resource':[20,27,32],
};
const inactivePackage={
  annotation:'no annotation operations or computed annotation expansion',
  comment:'no comment operation, comment projection or annotation registry',
  label:'no label operation or label projection',
  search:'stdlib/search absent on all scopes',
  graph:'stdlib/subgraph absent on all scopes',
  subgraph:'stdlib/subgraph absent on all scopes',
  count:'stdlib/count absent on all scopes',
  kv:'no installed key/value package, configuration namespace or key-value operation',
};
const httpSeries={
  'D.1':[[0,15,22,23],'Address-space and action-segment distinctions checked on real names, system members, protected writes and forged paths.'],
  'D.2':[[0,10,17],'Anonymous root and intrinsic metadata, conditional GET, exact links, credential and read-only scope contrast.'],
  'D.3':[[1,11,17,30,31],'Check ETag, create-only guards, revision pins and typed guard comparison before and after each outcome. Distinguish request-line and nested guard.'],
  'D.4':[[9,17,31],'Compare encoded query parameters, paging, repeated guards and compact-filter refusal. Every profile denies the body-spill option.'],
  'D.5':[[1,4,14,17,24],'Create replay and call header attribution. Compare cause, accepted metadata, attempted channel forgery, bound and duplicate input failure.'],
  'D.6':[[0,1,12,14,17,21,30],'Observe ETag, Location, cause, transaction, media, validators, cursor and no-effect responses. Compare anonymous descriptor with scope-specific discovery.'],
  'D.7':[[1,4,5,9,12,17],'Check actual representation and problem media, JSON Patch, framed import/export and negotiated call. Event stream and body spill disabled.'],
  'D.8':[[1,3,4,12,16,18,24,28],'Compare primitive-specific response, domain settlement and problem status. Contrast media refusal, erased and absent identity, malformed request and authentication.'],
  'D.9':[[9,12,28],'Validate type URI and retry advice, known status and envelope against the owning code register. Stdlib uses Core.md line 1441 plus package 186 and 257, upstream runner lines 896 and 908.'],
};
const operationPackage={
  'queryexpr-wire-encoding':'Distinguish an absent field, a null, the tagged condition and an unknown tag in a disjunction.',
  'queryexpr-conditions':'Known predicates and unsupported traversal have different statuses. Every registry offering reports the package code.',
  'query-malformed':'A syntactically accepted call with an unknown predicate faults before settlement. Compare ledger and complete feed.',
  'query-checked-on-call':'An invalid remaining argument is rejected even behind a true disjunct. No query effect.',
  'query-safe':'After success, unsupported traversal, malformed conditions and mask refusal compare each complete feed to the preceding boundary.',
  'query-result':'Compare matching fixture ids and scalars before limiting and projecting. Limit zero refused. Check terminal frame.',
  'query-combinators':'Explicit all, any, not and cond over the same fixture. Contrast unsupported traversal with the registered package 422.',
  'query-order':'Independent two-key order with missing, null, booleans, numbers and Unicode, with descending primary and tied secondary keys.',
  'query-delivery':'Ordinary terminal and JSON Lines stream share values. A zero-match sequence still emits exactly the success footer.',
  'stdlib-binding':'Discover operation by intrinsic address and invoke its encoded action. Differentiate the package faults from Core binding faults.',
  'stdlib-addressed-scope':'Compare actual profile-local installations and mutation-free bounded reads on separate addresses with paired refusal and positive tests.',
  'stdlib-faults':'The two active package codes use the stdlib register only. Other actions are absent from all registries. Core status and Problem envelope still checked.',
};
function issueCase(name){
  if(name.includes('blocked')||name.includes('no-edge'))return 'Read readiness before, during and after a live blocking link. Exact head, revision and body outside the computed list are unchanged.';
  if(name.includes('closed-requires'))return 'Compare successful close timestamp and status with force refusal, repeated close and the reopened head with closedAt removed.';
  if(name.includes('annotations'))return 'Operation results and catalog offer no computed annotations. Only annotation targeting by a registered package action could activate this path.';
  if(name.includes('cascade'))return 'Ready-affecting entry: require refusal without cascade and check exactly the inherited deletion set, tombstone, transaction and surviving unrelated edge.';
  if(name.includes('acyclic'))return 'Pinned acyclic declaration, cycle and self-link controls over actual SQL-backed resources. The provider check_graph matches both concrete DAG tags.';
  return 'Compare live edge, historic pin, endpoints and event suffix, inherited natural key across categories, and the surviving resource after deletion. Check inherited constraints against the generated dependency chain.';
}
function deriveRows(subject,matrix,decisions,set,trace){
  const {all,join,rows}=trace;
  for(const [key,source,,,trigger,line] of matrix){
    if(decisions.has(key))continue;
    const [family,part,name]=key.split('/');
    if(family==='input')inputDecision(key,line,subject,all,set);
    if(family==='reply'){
      const receipts=all.flatMap((q,i)=>primitiveOf(q)===part&&q.status===Number(name)?['client#'+(i+1)]:[]);
      assert(receipts.length&&decisions.get('op/'+part)?.[0]==='covered',key);
      set(key,'metadata','op/'+part+' + '+receipts.slice(0,3).join(','),'Generated response declaration. Media and semantics are checked in the owning operation. The representation walker grants no extra operation credit.');
    }
    if(family==='legacy'){
      assert(source.includes('pre-rc6/')&&trigger.includes('reflect'));
      set(key,'excluded',discovery+' + '+source,'Historical registry only. The old package address is absent, and the installed intrinsic reflection signature is compared separately.');
    }
    if(family==='problem'){
      assert(['temporarily-unavailable','rate-limited'].includes(part));
      assert(!all.some(r=>r.problem===part));
      set(key,'excluded',discovery+' + results.json extra.evidence','Conditional on actually returning '+part+'. No such outer Problem in these runs. Embedded call faults reviewed in their Reply. No availability or quota proof credited.');
    }
    if(family==='binding'){
      if(part==='D.10'){
        set(key,'excluded',discovery+' + src/wire.rs serve','Origin sharing is conditional on serving a cross-origin web client. Only private loopback non-browser HTTP clients in this deployment. No browser policy offered.');
      }else if(['3331','3334'].includes(name)){
        set(key,'excluded',discovery+' + results.json extra.evidence','No active quota rejection or late gateway-generated HTTP error. Installed terminal faults and dead-listener controls remain distinct.');
      }else{
        const pair=httpSeries[part];assert(pair,key);
        join(key,'binding-note',pair[0],part+' line '+name+' instantiates the cited primitive controls. '+pair[1]);
      }
    }
    if(family==='suite')continue;
    if(family==='issue'&&!name){
      assert(packageUse[part],part);
      if(part.includes('annotations'))set(key,'excluded',discovery,'No annotation capability or producer. Client-controlled opaque body keys are not an offered computation.');
      else join(key,'covered',packageUse[part],issueCase(part));
    }
    if(family==='stdlib'&&!name){
      const reason=inactivePackage[part.split('-')[0]];
      if(reason)set(key,'excluded',discovery+' + '+rows.get(key)[1],reason+'. No package-wide offer inferred from two installed members.');
      else{
        assert(operationPackage[part],part);
        join(key,'covered',[28,25,31,9],operationPackage[part]);
      }
    }
    if(family==='declaration'){
      const descriptor=source.split(':').at(-1);
      assert.equal(Number(descriptor),Number(name));
      const anchor=part==='issue'?[12,26,27,29]:[12,23,25,28];
      join(key,'metadata',anchor,part+' line '+name+' declares a type, slot, or signature. Installed names, effects and actual signature consumers have separate checks. A private or unused declaration imposes no new endpoint.');
    }
  }
}
export function reconcile(subject,decisions,matrix,set){
  const trace=attach(subject,decisions,matrix,set);
  deriveRows(subject,matrix,decisions,set,trace);
  const fragments=[];
  for(const [key,,,,,clause] of matrix){
    if(decisions.has(key))continue;
    if(!/^(?:issue|core|stdlib)\/[^/]+\/\d+$/.test(key))continue;
    const parent=key.slice(0,key.lastIndexOf('/'));
    const basis=decisions.get(parent);
    assert(basis&&['covered','excluded'].includes(basis[0]),key);
    assert(clause.trim().length&&trace.rows.has(parent));
    fragments.push([key,parent,basis]);
  }
  for(const [key,parent,basis] of fragments){
    const why=basis[0]==='excluded'?'Inactive trigger of ':'Source fragment reviewed inside ';
    set(key,'fragment',parent+' + '+basis[1],why+parent+'. '+basis[2]);
  }
}
