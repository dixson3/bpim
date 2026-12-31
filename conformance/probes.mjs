// Extra public HTTP assertions. Each row is an executable comparison, not a
// citation to an unrelated kit result. Keep the scope IDs and all payloads local.
import assert from 'node:assert/strict';
import {observe,traversal} from './traverse.mjs';
import {timeoutProfile,inherited,refinements} from './lineage.mjs';
import {queries,lifecycle,fieldPolicy,selection} from './contracts.mjs';
import {catalogRules,credentials,descriptorContract} from './boundary.mjs';
import {visibility,reserved,importProfile,limits as checkWindows,relations} from './required.mjs';
import {sharedInputs, guarantees, operations, transfer, authorship, controlsAndLinks, branches, limits} from './guarantees.mjs';
import {readFileSync, renameSync, writeFileSync, existsSync, unlinkSync} from 'node:fs';
import {setTimeout as pause} from 'node:timers/promises';

// The native test owns the only SQL connection used by this independent
// observer. File handshakes contain a counter, never a connection string.
let cut=0;
async function checkpoint(){
  const next=String(cut++);
  writeFileSync('.h/cut.next',next,{flag:'wx',mode:0o600});
  renameSync('.h/cut.next','.h/cut.request');
  for(let n=0;n<800;n++){
    if(existsSync('.h/cut.ready')&&readFileSync('.h/cut.ready','utf8')===next){
      unlinkSync('.h/cut.ready');
      return Number(next);
    }
    await pause(5);
  }
  throw Error('SQL readback timeout');
}

const parse = JSON.parse;
const doc = 'application/json';
const lines = 'application/jsonl';
const patch = 'application/json-patch+json';
const credential = `Bearer ${process.env.BPIM_SECRET}`;
const pin = readFileSync('src/lib.rs','utf8').match(/BDP_REVISION: &str = "([0-9a-f]{40})"/)[1];
const responses = [];
const header = (resp,key) => resp.headers.get(key);
const row = title => ({type:'Issue',body:{title,status:'open',priority:2}});
const env = (key,args={}) => ({arguments:args,idempotencyKey:key});
const head = id => ({id});
const pkg = name => `sys/packages/${name}/-/call`;
const revision = rep => rep.id.rev;
const target = 'subject';
const route = (path) => path.split('?')[0].replace(/^(?:subject|peer|edge|retired|missing|block|echo|refusal|phantom|faulty|clash|selected|neighbor|identity|sample|x|bulk-record|new-issue|sys\/packages\/[\w/-]+?(?=\/-\/call|$))(?=\/|$)/,'{id}');

function endpoint(scope,sink) {
  return async (method,path,status,body,options={}) => {
    const url=new URL(path,scope);
    assert(url.href.startsWith(scope));
    const headers={authorization:credential,connection:'close', ...options.headers};
    if(body!==undefined) headers['Content-Type']=options.type??doc;
    if(options.anonymous) delete headers.authorization;
    const observed=scope===process.env.BPIM_PROBE_SCOPE;
    if(observed&&cut===0)await checkpoint();
    const reply=await fetch(url,{method,headers,body:body===undefined?undefined:typeof body==='string'?body:JSON.stringify(body),redirect:'error',signal:AbortSignal.timeout(6000)});
    const text=await reply.text();
    const media=header(reply,'content-type')?.split(';')[0];
    const content=media===lines ? text.trimEnd().split('\n').filter(Boolean).map(parse) : text?parse(text):null;
    const name=method+' /'+route(path);
    assert.equal(reply.status,status,`${name} got ${reply.status} ${content?.code??''}`);
    if(options.problem){
      assert.equal(media,'application/problem+json',name);
      assert.equal(content.status,status);
      assert.equal(content.code,options.problem,`${name}: ${content.code}`);
      assert.equal(content.type,'tag:bdp.dev,2026:problem/'+content.code);
      assert.equal(content.title,content.code);
      assert.equal(typeof content.detail,'string');assert(content.detail.length);
      assert(content.retry);assert(!Object.hasOwn(content,'value'));
      assert(!('result' in content||'transaction' in content||'error' in content));
      assert(!content.instance||typeof content.instance==='string');
      assert(!('outcome' in content||'callId' in content));
    } else if(status===304) assert.equal(text,'');
    else if(options.lines){
      assert.equal(media,lines); assert.equal(+header(reply,'content-length'),Buffer.byteLength(text));
      assert(!text||text.endsWith('\n'));
    } else if(media===lines){
      assert.equal(header(reply,'content-length'),String(Buffer.byteLength(text)));
      assert(!text.endsWith('\n')&&text.length>0);
    } else {assert.equal(media,doc,name);assert(content!==null,name);}
    if(options.terminal){
      assert(!reply.headers.has('location'));
      const kind=content.outcome.kind;
      const byKind={success:200,failure:409,fault:503};
      assert.equal(status,byKind[kind]);
      assert(content.callId);
      assert(!('kind' in content||'code' in content));
    }
    const profile=['ordinary','restricted','reader','writer','protected'].find(k=>process.env[k]===scope)??'assertions';
    const evidence={profile,method,route:'/'+route(path),status,media:media??'empty',
      ...(url.search?{params:[...url.searchParams.keys()].sort()}:{}),
      ...(options.problem?{problem:content.code}:{}),
      ...(options.terminal?{outcome:content.outcome?.kind}:{}),
      ...(options.check?{check:options.check}:{})};
    if(observed)evidence.cut=await checkpoint();
    if(['malformed-query','query-capability-unsupported'].includes(evidence.problem)){
      assert.equal(path,'sys/packages/stdlib/query/-/call');
      assert(Object.hasOwn(body.arguments,'where'));
    }
    observe(evidence,content,'client#'+(responses.length+1),scope,body);
    responses.push(evidence);sink.push(evidence);
    return {content,headers:reply.headers,raw:text};
  };
}
async function profile(scope,name,descriptor){
  const captures=[];
  const go=endpoint(scope,captures);
  const first=(await go('GET','',200,undefined,{anonymous:true})).content;
  assert.equal(first.version,descriptor.version);assert.equal(first.revision,pin);
  assert.equal(first.base,scope);assert.equal(first.scope,scope);
  assert.equal(new URL(first.base).protocol,'http:');assert(first.base.endsWith('/'));
  assert.equal(descriptor.body.scope.revisionModel,'versioned');
  assert.equal(descriptor.body.scope.idModel,'permanent');
  assert.deepEqual(descriptor.body.scope.storageClasses,['durable']);
  assert(!('alias' in descriptor.body.core));
  assert.equal(descriptor.body.core.changes.sse,false);
  assert.equal(first.links.serviceMeta,new URL('sys/capabilities',scope).href);
  const meta=await go('GET','sys/capabilities',200,undefined,{anonymous:true});
  assert.equal(meta.content.type,'capabilities');assert.equal(meta.content.id.id,'sys/capabilities');
  assert.equal(meta.content.storageClass,'intrinsic');
  assert.equal(meta.headers.get('etag'),JSON.stringify(revision(meta.content)));
  assert.deepEqual(meta.content.body,descriptor.body);
  const actions=Object.keys(descriptor.body.core).sort();
  const expected=['show','call','changes','enumerate','revisions','export'];
  if(name!=='reader') expected.push('create','put','patch','delete','import');
  assert.deepEqual(actions,expected.sort());
  assert.equal(descriptor.body.core.enumerate.compactFilter,false);
  assert.equal(descriptor.body.core.enumerate.sort,true);
  assert.equal(descriptor.body.core.show.selector,name==='reader'||name==='writer');
  if(name!=='reader'){
    assert.equal(descriptor.body.core.create.clientProposedId,name!=='restricted');
    assert.equal(descriptor.body.core.put.ifRevision,name!=='restricted');
    assert.equal(descriptor.body.core.import.historyRestore,name==='writer');
  }
  await go('GET','sys/capabilities',304,undefined,{headers:{'if-none-match':meta.headers.get('etag')},anonymous:true});
  const offered=(await go('POST',pkg('stdlib/reflect'),200,env(`inventory-${name}`))).content;
  assert.equal(offered.outcome.kind,'success');
  const members=[];
  for (const body of offered.outcome.value){
    const authority=body.packageAuthority;
    const slug=authority.id.split('/').at(-1).split('.')[0];
    const pack=slug==='operations'?'native':slug;
    const key=`${pack}/${body.memberName}`;
    assert(!key.includes('undefined'),String(body.packageAuthority.id)+':'+body.memberName);
    assert(['stdlib','issue','native'].includes(pack),key);
    assert(!members.includes(key));
    const rep=(await go('GET','sys/packages/'+key,200)).content;
    assert.equal(rep.type,'operation');assert.deepEqual(rep.body,body);
    members.push(key);
  }
  const installed=['stdlib/reflect','stdlib/query','issue/ready'];
  if(name!=='reader')installed.push('issue/claim','issue/unclaim','issue/close','issue/reopen','native/assign');
  assert.deepEqual(members.sort(),installed.sort());
  await go('GET','sys/packages/stdlib/count',404,undefined,{problem:'resource-not-found'});
  return {profile:name,members,captures,operations:actions};
}

export async function exercise(documents){
  const profiles={};
  for(const name of ['ordinary','restricted','reader','writer'])profiles[name]=await profile(process.env[name],name,documents[name]);
  const evidence={};
  const grant=async (label,fn)=>{
    const captures=[];
    assert(!(label in evidence));
    const F=endpoint(process.env.BPIM_PROBE_SCOPE,captures);
    const p=(method,path,status,problem,body,more={})=>F(method,path,status,body,{problem,...more});
    const get=async(path)=> (await F('GET',path,200)).content;
    const feed=async()=> (await F('GET','-/changes',200,undefined,{lines:true})).content;
    const bindings={F,p,get,feed,scope:(key)=>endpoint(process.env[key],captures),pin};
    const claims=await fn(bindings);
    assert(captures.length&&claims.length>0,label);
    evidence[label]={claims,captures};
  };
  await grant('Signpost and capabilities',async ({F,p,get,scope})=>{
    const shape=await get('sys/capabilities');
    const discover=await get('');
    assert.equal(discover.links.serviceMeta,process.env.BPIM_PROBE_SCOPE+'sys/capabilities');
    assert.deepEqual(shape.body,documents.writer.body);
    await p('GET','sys/capabilities?revision=not-current',400,'invalid-parameter');
    await p('GET','sys/capabilities/-/revisions',400,'invalid-parameter');
    const validator=JSON.stringify(shape.id.rev);
    const response=await F('GET','sys/capabilities',304,undefined,{headers:{'if-none-match':validator}});
    assert.equal(response.headers.get('etag'),validator);
    await p('GET','subject',401,'unauthenticated',undefined,{anonymous:true});
    await p('GET','subject',401,'unauthenticated',undefined,{headers:{authorization:'Bearer wrong'}});
    const floor=scope('protected');
    const protectedCore=(await floor('GET','sys/capabilities',200,undefined,{anonymous:true})).content.body.core;
    assert.deepEqual(Object.keys(protectedCore),['show']);
    await floor('GET','-/export',405,undefined,{problem:'capability-not-supported'});
    await floor('POST',pkg('issue/claim'),405,env('private',{issue:head('casefile')}),{problem:'capability-not-supported'});
    const reader=scope('reader');
    await reader('PUT','clash',405,row('refused'),{problem:'capability-not-supported'});
    await reader('GET','clash',404,undefined,{problem:'resource-not-found'});
    await reader('POST','-/create',405,row('refused'),{problem:'capability-not-supported'});
    await reader('GET','-/changes',200,undefined,{lines:true});
    const restricted=scope('restricted');
    await restricted('PUT','clash',400,row('denied'),{headers:{'if-none-match':'*'},problem:'invalid-parameter'});
    await restricted('GET','clash',404,undefined,{problem:'resource-not-found'});
    await restricted('POST','-/import?strategy=history-restore',400,'{}\n',{type:lines,problem:'invalid-parameter'});
    return ['same-base','matching-revision','anonymous-floor','real-protected-refusals','restricted-guard-no-head','current-only-refusal','read-only-refusal'];
  });
  await grant('Create, conditional reads and stable guards',async ({F,p,get,feed})=>{
    const create={...row('before'),requestedId:{kind:'exact',value:target}};
    const opts={headers:{'idempotency-key':'client-key'}};
    const original=await F('POST','-/create',201,create,opts);
    assert.equal(original.content.id,target);
    assert.equal(original.headers.get('location'),new URL(target,process.env.BPIM_PROBE_SCOPE).href);
    const tag=JSON.stringify(original.content.rev);
    assert.equal(original.headers.get('etag'),tag);
    const item=await get(target);
    assert.equal(item.body.title,'before');assert.deepEqual(item.id,original.content);
    const observer={headers:{authorization:'Bearer '+process.env.BPIM_OBSERVER}};
    assert.deepEqual((await F('GET',target,200,undefined,observer)).content,item);
    await p('PUT',target,403,'forbidden',row('no access'),observer);
    assert.deepEqual(await get(target),item);
    const before=await feed();
    assert.deepEqual((await F('POST','-/create',201,{...create,body:{title:'altered'}},opts)).content,item.id);
    await p('POST','-/create',409,'identity-taken',create);
    await p('POST','-/create',400,'malformed-request','{');
    await F('GET',target,304,undefined,{headers:{'if-none-match':tag}});
    await p('GET',target+'?revision=',400,'invalid-parameter');
    await p('GET','missing',404,'resource-not-found');
    const rejectIf=encodeURIComponent(JSON.stringify([{kind:'compare',field:['body','title'],op:'eq',value:'never'}]));
    await p('PUT',target+'?precondition='+rejectIf,412,'precondition-failed',row('guard-rejected'));
    await p('PATCH',target+'?precondition='+rejectIf,412,'precondition-failed',[],{type:patch});
    await p('DELETE',target+'?precondition='+rejectIf,412,'precondition-failed');
    await p('PUT',target,409,'identity-taken',row('wrong'),{headers:{'if-none-match':'*'}});
    await p('PUT',target,400,'invalid-parameter',row('wrong'),{headers:{'idempotency-key':'wrong'}});
    await p('PATCH',target,415,'unsupported-media-type',[]);
    await p('PATCH','missing',404,'resource-not-found',[],{type:patch});
    await p('PATCH',target,400,'malformed-request',{}, {type:patch});
    await p('DELETE','missing',404,'resource-not-found');
    await p('DELETE',target+'?cascade=bad',400,'malformed-request');
    assert.deepEqual(await get(target),item);assert.deepEqual(await feed(),before);
    const updated=await F('PUT',target,200,row('next'),{headers:{'if-match':tag}});
    assert.notEqual(updated.content.rev,item.id.rev);
    const changed=await get(target);
    await p('PATCH',target,412,'precondition-failed',[{op:'test',path:'/body/title',value:'never'}],{type:patch});
    assert.deepEqual(await get(target),changed);
    assert.equal(changed.body.title,'next');
    const check=await feed();
    for (const verb of ['PUT','PATCH','DELETE']){
      await p(verb,target,412,'revision-mismatch',verb==='PUT'?row('wrong'):verb==='PATCH'?[]:undefined,{headers:{'if-match':tag},type:verb==='PATCH'?patch:doc});
    }
    assert.deepEqual(await feed(),check);assert.deepEqual(await get(target),changed);
    assert.deepEqual(await get(`${target}?revision=${item.id.rev}`),item);
    const mutation=[{op:'replace',path:'/body/title',value:'patched'}];
    const rev=(await F('PATCH',target,200,mutation,{type:patch})).content;
    assert.notEqual(rev.rev,updated.content.rev);assert.equal((await get(target)).body.title,'patched');
    return ['create-location-etag','point-by-pin','if-none-304','key-retry','stale-all-three','rejected-writes-preserve-state-and-feed','changed-revision','patch-effect'];
  });
  await grant('Enumerate condition behavior',async ({F,get,p,feed})=>{
    const second=await F('PUT','peer',200,{...row('secondary'),body:{title:'secondary',text:'known'}});
    const before=await feed();
    const where=encodeURIComponent(JSON.stringify([{kind:'has',field:['body','text']}]));
    const result=await get(`-/enumerate?where=${where}`);
    assert.deepEqual(result.items.map(v=>v.id),[second.content]);
    await p('GET','-/enumerate?where=%5B%7B%7D%5D',400,'invalid-parameter');
    await p('GET','-/enumerate?after=garbage',400,'invalid-parameter');
    await p('GET','-/enumerate?limit=0',400,'invalid-parameter');
    await p('GET','-/enumerate?select=%7B%7D',400,'invalid-parameter');
    const page=await get('-/enumerate?limit=1');
    assert.equal(page.items.length,1);assert(page.cursor);
    const more=await get(`-/enumerate?after=${encodeURIComponent(page.cursor)}`);
    assert(more.items.every(v=>v.id.id!==page.items[0].id.id));
    assert.deepEqual(await feed(),before);
    return ['positive-has-exact-match','unsupported-selector-refusal','invalid-condition-refusal','invalid-cursor','stable-no-duplicates','no-resource-effect'];
  });
  await grant('Delete, revision guards and erased operations',async ({F,p,get,feed})=>{
    const link={type:'dependency/ready-affecting/hard-blocking/blocks',body:{source:head('subject'),target:head('peer')}};
    await F('PUT','edge',200,link);
    const before=await feed();
    await p('DELETE','peer',409,'referential-integrity');
    const preview=(await F('DELETE','peer?dryRun=true&cascade=true',200)).content;
    assert.deepEqual(preview.cascaded,[{id:'edge'}]);assert.deepEqual(before,await feed());
    const old=await get('peer');
    const erased=(await F('DELETE','peer?cascade=true',200)).content;
    assert.equal(erased.cascaded.length,1);
    const committed=(await feed()).slice(before.length);
    assert.equal(committed.length,2);
    assert.deepEqual(committed.map(v=>v.subject.id).sort(),['edge','peer']);
    assert(committed[0].cause&&committed[0].transaction);
    assert(committed.every(v=>v.kind==='deleted'&&v.cause===committed[0].cause&&v.transaction===committed[0].transaction));
    await p('GET','edge',410,'resource-erased');
    await p('GET','peer',410,'resource-erased');
    assert.deepEqual(await get('peer?revision='+encodeURIComponent(old.id.rev)),old);
    assert.deepEqual((await feed()).slice(before.length),committed);
    const history=await get('peer/-/revisions');
    assert(history.items.some(v=>v.retired===true));assert.equal(history.items.length,2);
    await p('GET','missing/-/revisions',404,'resource-not-found');
    await p('GET','peer/-/revisions?limit=0',400,'invalid-parameter');
    await p('PUT','peer',410,'resource-erased',row('refused'));
    await p('PATCH','peer',410,'resource-erased',[],{type:patch});
    const rep={type:'operation',body:{implementation:'echo'}};
    await F('PUT','retired',200,rep);await F('DELETE','retired',200);
    await p('POST','retired/-/call',410,'resource-erased',env('retired'));
    return ['integrity-no-prefix','cascade-preview','two-tombstones','historical-read','erased-invoke-refused'];
  });
  await grant('Dispatch and effects',async ({F,p,get,feed})=>{
    const typed={type:'operation',body:{implementation:'echo'}};
    await F('PUT','echo',200,typed);
    const before=await feed();
    for (const malformed of ['{"arguments":[],"idempotencyKey":"x"}', '{"arguments":{"n":1,"\\u006e":2},"idempotencyKey":"d"}'])await p('POST','echo/-/call',400,'malformed-request',malformed);
    await p('POST','echo/-/call',400,'invalid-parameter',env('not-bound',{n:false}));
    await p('POST','missing/-/call',404,'resource-not-found',env('no-target'));
    await p('POST','echo/-/call',415,'unsupported-media-type',env('media'),{type:lines});
    await p('POST','echo/-/call',406,'not-acceptable',env('refuse',{n:1}),{headers:{accept:'text/event-stream'}});
    const data={n:1,tags:['ok']};
    const echo=(await F('POST','echo/-/call',200,env('echo',data),{terminal:true})).content;
    assert.deepEqual(echo.outcome,{kind:'success',value:data});assert(!echo.transaction);
    assert.deepEqual(before,await feed());
    const args={issue:{id:'subject'}};
    const op=pkg('issue/claim');
    const first=(await F('POST',op,200,env('claim',args),{terminal:true})).content;
    assert.equal(first.outcome.value.body.assignee,'alice');
    assert.equal(first.outcome.kind,'success');
    assert.deepEqual(first.outcome.value,await get('subject'));
    const accepted=await feed();
    const frame=accepted.slice(before.length);
    assert(frame[0].cause&&frame.every(e=>e.cause===frame[0].cause));
    assert.equal(frame.at(-1).outcome.kind,'success');
    assert.equal(frame.at(-1).outcome.value.id.rev,first.outcome.value.id.rev);
    assert.deepEqual(frame.map(f=>f.kind),['call-enter','updated','call-leave']);
    assert(frame.every(e=>e.transaction===first.transaction));
    assert.deepEqual(frame[2].outcome,first.outcome);
    assert.deepEqual((await F('POST',op,200,env('claim',args))).content,first);
    assert.deepEqual(await feed(),accepted);
    const conflict=await F('POST',op,409,env('claim-again',args),{terminal:true});
    assert.equal(conflict.content.outcome.kind,'failure');
    assert.equal(conflict.content.outcome.error.kind,'already-claimed');
    assert.deepEqual(await get(target),first.outcome.value);
    assert.equal((await feed()).length,accepted.length+2);
    return ['duplicate-escapes','closed-binding','no-dispatch-on-refusal','real-claim','typed-409','one-revision','replayed-reply','empty-failure-frame'];
  });
  await grant('Transfer cuts and framed refusal',async ({F,p,feed,scope})=>{
    const before=await feed();
    const exported=(await F('GET','-/export?revisions=true',200,undefined,{lines:true})).content;
    assert.equal(exported[0].changeOrdinal,before.length);
    assert.equal(exported.at(-1).count,exported.length-2);
    const mismatch=structuredClone(exported);
    mismatch.at(-1).count++;
    await p('POST','-/import',400,'malformed-request',mismatch.map(v=>JSON.stringify(v)+'\n').join(''),{type:lines});
    await p('GET','-/export?select=%7B%7D',400,'invalid-parameter',undefined,{headers:{accept:lines}});
    await p('POST','-/import',415,'unsupported-media-type',{});
    await p('POST','-/import',400,'malformed-request','not JSON\n',{type:lines});
    assert.deepEqual(before,await feed());
    const restricted=scope('ordinary');
    for (const value of ['one','two','three']) await restricted('PUT','sample',200,row(value));
    await restricted('GET','-/changes?after=0',410,undefined,{problem:'cursor-expired',headers:{accept:lines}});
    await p('GET','-/changes?after=no',400,'invalid-parameter',undefined,{headers:{accept:lines}});
    await p('GET','-/changes',406,'not-acceptable',undefined,{headers:{accept:doc}});
    const first=await F('GET','-/changes?limit=1',200,undefined,{lines:true});
    assert.deepEqual(first.content,[before[0]]);
    assert.deepEqual((await F('GET','-/changes?after=1',200,undefined,{lines:true})).content,before.slice(1));
    return ['cut-ordinal-includes-call-frames','exact-transfer-count','header-rejection-no-effect','bad-input-no-effect','bounded-expiry','finite-feed-reconnect'];
  });
  await grant('Revision refusals and referential preflight',async ({F,p,get,feed,scope})=>{
    const before=await feed();
    await p('PUT','clash',400,'malformed-request','{');
    await p('POST','-/create',415,'unsupported-media-type',row('other'),{type:'text/plain'});
    await p('POST','-/create',413,'request-too-large',row('overflow'),{headers:{'bdp-metadata':JSON.stringify({k:'a'.repeat(16400)})}});
    await p('POST','-/create',400,'validation-failed',{type:'operation',body:{implementation:'exec-arbitrary'}});
    await p('PATCH','subject',400,'limit-exceeded',Array.from({length:1025},()=>({op:'test',path:'/type',value:'issue'})),{type:patch});
    await F('DELETE','retired',200);
    const old=await feed();
    assert.deepEqual(before,old);
    await p('PUT','sys/packages/issue/close',400,'invalid-parameter',row('no'));
    await p('POST',pkg('stdlib/reflect'),400,'invalid-parameter',env('odd',{memberType:'forged'}));
    await p('GET','sys/packages/stdlib/reflect?revision=bad',400,'invalid-parameter');
    const root=await get('sys/packages/stdlib/reflect');
    await F('GET','sys/packages/stdlib/reflect',304,undefined,{headers:{'if-none-match':JSON.stringify(root.id.rev)}});
    await p('GET','sys/packages/stdlib/reflect/-/revisions',400,'invalid-parameter');
    assert.deepEqual(old,await feed());
    const bounded=scope('ordinary');
    const seq=async()=> (await bounded('GET','sample/-/revisions?limit=1',200)).content;
    const start = await seq();
    assert(start.cursor);
    await seq();await seq();
    await bounded('GET','sample/-/revisions?after='+encodeURIComponent(start.cursor),410,undefined,{problem:'cursor-expired'});
    const saved=(await bounded('GET','-/enumerate?limit=1',200)).content;
    await seq();await seq();
    await bounded('GET','-/enumerate?after='+encodeURIComponent(saved.cursor),410,undefined,{problem:'cursor-expired'});
    return ['cap-revision-refusal','reserved-write-rejected','nested-type-rejection','oversize-context','no-prefix-on-limit','expired-revisions-and-enumeration','unchanged-tombstone'];
  });
  await grant('Windowed import and durable prefix',async ({F,p,get,feed})=>{
    const id='windowed';
    const records=[{kind:'export-begin',scope:'https://fixture.invalid/',cursor:'seed'},...Array.from({length:131},(_,i)=>({id:{id:'chunk-'+String(i).padStart(3,'0')},...row('chunk')})),{kind:'export-end',count:131}];
    const encode=rows=>rows.map(v=>JSON.stringify(v)+'\n').join('');
    const before=await feed();
    const path='-/import?importId='+id;
    const start=(await F('POST',path,200,encode(records),{type:lines})).content;
    assert.equal(start.acceptedThrough,128);assert.equal(start.credit,128);
    assert.deepEqual(start.results.slice(128),Array(5).fill('deferred'));assert(!start.complete);
    assert.equal((await feed()).length,before.length+127);
    await p('GET','chunk-130',404,'resource-not-found');
    const rest=encode(records.slice(128));
    const resume=path+'&fromOrdinal=129';
    const end=(await F('POST',resume,200,rest,{type:lines})).content;
    assert.equal(end.acceptedThrough,133);assert.equal(end.complete,true);
    assert.equal(end.tallies.imported,131);
    assert.equal((await get('chunk-130')).body.title,'chunk');
    const applied=await feed();assert.equal(applied.length,before.length+131);
    const replay=(await F('POST',resume,200,rest,{type:lines})).content;
    assert(replay.results.length>0&&replay.results.every(v=>v.kind==='deduped'));
    assert.deepEqual(await feed(),applied);
    return ['128-of-133','head-beyond-prefix-absent','131-effects','resume-ordinal-129','replay-no-effects'];
  });
  await grant('Shared ordinary transaction',async ({F,p,get,feed})=>{
    const assign=pkg('native/assign');
    const body={issues:[{id:'neighbor'},{id:'sample'}]};
    for(const k of ['neighbor','sample'])await F('PUT',k,200,row(k));
    const before=await feed();
    const a=await get('neighbor');
    await p('POST',assign,404,'resource-not-found',env('mixed',{issues:[{id:'neighbor'},{id:'does-not-exist'}]}));
    assert.deepEqual(await feed(),before);assert.deepEqual(await get('neighbor'),a);
    const sent=env('together',body);
    const result=(await F('POST',assign,200,sent,{terminal:true})).content;
    assert.equal(result.outcome.kind,'success');
    const frame=(await feed()).slice(before.length);
    assert.deepEqual(frame.map(x=>x.kind),['call-enter','updated','updated','call-leave']);
    assert(frame.every(x=>x.transaction===result.transaction));
    assert.equal(result.transaction,frame[0].transaction);
    assert(result.transaction&&frame[0].cause);
    assert(frame.every(x=>x.cause===frame[0].cause));
    assert.deepEqual(frame.at(-1).outcome,result.outcome);
    assert.deepEqual(frame.slice(1,-1).map(c=>c.subject.rev).sort(),result.outcome.value.map(r=>r.id.rev).sort());
    for(const resource of result.outcome.value){
      assert.equal(resource.body.assignee,'alice');
      assert.deepEqual(await get(resource.id.id),resource);
    }
    assert.deepEqual((await F('POST',assign,200,sent)).content,result);
    assert.deepEqual((await feed()).slice(before.length),frame);
    return ['preflight-no-prefix','both-heads-verified','single-transaction','frame-bounds','single-retry'];
  });
  await grant('Installed paths and negative diagnostics',async ({F,p,get,feed,scope})=>{
    const ordinary=scope('ordinary');
    await ordinary('GET','-/enumerate?filter=invalid',400,undefined,{problem:'malformed-request'});
    const title='proof-of-filter';
    const match=await ordinary('PUT','match-record',200,{...row(title),body:{title,text:'exact'}});
    const earlier=(await ordinary('GET','-/changes',200,undefined,{lines:true})).content;
    const where=encodeURIComponent(JSON.stringify([{kind:'has',field:['body','text']}]));
    const page=(await ordinary('GET','-/enumerate?where='+where,200)).content;
    assert.equal(page.items.filter(v=>v.id.id==='match-record').length,1);
    assert.deepEqual(page.items.find(v=>v.id.id==='match-record').id,match.content);
    assert(!page.items.some(v=>v.id.id==='sample'));
    assert(page.items.every(v=>Object.hasOwn(v.body,'text')));
    await ordinary('GET','-/enumerate?where=%5B%7B%7D%5D',400,undefined,{problem:'invalid-parameter'});
    assert.deepEqual((await ordinary('GET','-/changes',200,undefined,{lines:true})).content,earlier);
    const op=pkg('stdlib/query');
    const before=await feed();
    const search={where:{kind:'all',of:[]},limit:2};
    const raw=await F('POST',op,200,env('temporal',search),{terminal:true,headers:{accept:'application/json'}});
    assert.equal(raw.content.outcome.kind,'success');
    assert.equal(raw.content.outcome.value.length,2);
    const q=await F('POST',op,200,env('temporal-lines',search),{headers:{accept:lines}});
    assert.equal(q.headers.get('content-type'),lines);
    assert.deepEqual(q.content.slice(0,-1),raw.content.outcome.value);
    assert.deepEqual(q.content.at(-1).outcome,{kind:'success',value:null});
    await p('POST',op,422,'query-capability-unsupported',env('traverse',{where:{kind:'via',edge:'far-away'}}));
    await p('POST',op,400,'malformed-query',env('bad-term',{where:{kind:'none'}}));
    await p('POST',op,400,'invalid-parameter',env('projection',{...search,select:{include:1}}));
    const ordinaryScope=scope('ordinary');
    for(const name of ['sample','missing']) await ordinaryScope('GET',name+'?select=%7B%7D',400,undefined,{problem:'invalid-parameter'});
    const cap=await get('sys/capabilities');assert(cap.body.core.call);
    const live=await get(target);
    const trail=await feed();assert.deepEqual(trail,before);
    assert.equal(live.body.title,'patched');
    return ['compact-filter-400','server-query','terminal-jsonl','unsupported-via-problem','unknown-query','selector-before-lookup','no-head-change'];
  });
  await grant('Reused kit inputs against their own installations',s=>sharedInputs(s,documents,profiles));
  await grant('Permanent identity, durable state and actual causes',s=>guarantees(s,documents));
  await grant('Reflected contracts and terminal arms',s=>operations(s,profiles));
  await grant('Restore and current-only refusal on distinct profiles',s=>transfer(s,documents));
  await grant('Authority, attribution and closed writes',authorship);
  await grant('Identity and causal boundaries on durable ordinary scopes',controlsAndLinks);
  await grant('Visibility, tombstone restoration and profile controls',branches);
  await grant('Scope-specific limits and call-site refusals',s=>limits(s,profiles));
  await grant('Paired hidden and absent targets',visibility);
  await grant('Conditional selectors and complete inputs',importProfile);
  await grant('Relationship resources at both endpoints',relations);
  await grant('Every continuation control and serving order',checkWindows);
  await grant('Pinned namespace and closed type paths',reserved);
  await grant('Pinned identities, reflection and ordinary mutations',s=>catalogRules(s,profiles));
  await grant('Closed upstream and terminal credential',credentials);
  await grant('Public reader and reflected argument controls',s=>descriptorContract(s,profiles));
  await grant('Typed gate wait with a durable revision',timeoutProfile);
  await grant('Inherited declaration, acyclic closure and deletion contrast',inherited);
  await grant('Pinned predicates and value ordering',queries);
  await grant('Installed issue contract contrasts',s=>lifecycle(s,profiles));
  await grant('Envelope fidelity and guard order',fieldPolicy);
  await grant('Every discovered condition and shape contrast',selection);
  await grant('Pinned graph sibling and authority contrasts',refinements);
  return {profiles,evidence,structure:traversal()};
}
