// Additional assertions use the same installed endpoint client. A provider
// progress notification is never itself a receipt for a new exchange.
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';

const lines='application/jsonl';
const env=(key,args={})=>({arguments:args,idempotencyKey:key});
const op=name=>'sys/packages/'+name+'/-/call';
const anySchema={kind:'json-type',jsonSchema:{kind:'inline',text:'{}'}};
function schema(term){
  switch(term.kind){
    case 'ref':assert.deepEqual(term,{kind:'ref'});break;
    case 'scalar':assert(['bool','string','integer','number'].includes(term.of));break;
    case 'array':schema(term.element);break;
    case 'json-type':assert.equal(term.jsonSchema.kind,'inline');assert.deepEqual(JSON.parse(term.jsonSchema.text),{});break;
    default:assert.fail('unreviewed installed schema variant');
  }
}
export async function operations({F,p,get,feed,pin},profiles){
  const reflected=(await F('POST',op('stdlib/reflect'),200,env('audit-members'),{terminal:true})).content;
  assert.equal(reflected.outcome.kind,'success');
  const catalog=reflected.outcome.value;
  for (const member of catalog){
    assert(!('ref' in member||'id' in member||'rev' in member));
    assert.equal(new URL(member.packageAuthority.id).href,member.packageAuthority.id);
    assert(['https:','http:'].includes(new URL(member.packageAuthority.id).protocol));
  }
  const names=new Set();
  for(const slug of profiles.writer.members){
    const label=slug.split('/').at(-1);
    const rep=await get('sys/packages/'+slug);
    const member=rep.body;
    assert.equal(rep.type,'operation');assert.equal(rep.storageClass,'intrinsic');
    assert.equal(rep.id.id,'sys/packages/'+slug);
    assert.equal(rep.authority.scope,'uri');assert.equal(rep.authority.rev,pin);
    assert.equal(rep.authority.id,'https://github.com/gastownhall/bdp/blob/main/specs/generated/core.md');
    assert.equal(member.memberName,label);assert.equal(member.packageAuthority.scope,'uri');
    assert.equal(member.packageAuthority.rev,pin);
    const identity=member.packageAuthority.id+'#'+label;
    assert(!names.has(identity));names.add(identity);
    assert.deepEqual(catalog.filter(m=>m.packageAuthority.id===member.packageAuthority.id&&m.memberName===label),[member]);
    assert.deepEqual(Object.keys(member.packageAuthority).sort(),['id','rev','scope']);
    assert(!Object.hasOwn(member,'about')&&!Object.hasOwn(member.signature,'about'));
    assert.equal(member.atomic,true);
    assert.equal(member.safe,['stdlib/reflect','stdlib/query','issue/ready'].includes(slug));
    assert.equal(Object.hasOwn(member.signature,'failure'),!member.safe);
    assert(!('pure' in member||'idempotent' in member));
    const vector=['stdlib/reflect','stdlib/query','issue/ready','native/assign'].includes(slug);
    assert.deepEqual(member.signature.success,vector?{kind:'array',element:anySchema}:anySchema);
    if(!member.safe)assert.deepEqual(member.signature.failure,anySchema);
    assert.deepEqual(member.produces,slug==='stdlib/query'?['json','jsonl']:['json']);
    assert.equal(member.produces.length,new Set(member.produces).size);
    if(member.produces.includes('jsonl'))assert.equal(member.signature.success.kind,'array');
    const args=new Set();
    for(const arg of member.signature.parameters){
      assert(!args.has(arg.name));args.add(arg.name);
      assert.equal(typeof arg.required,'boolean');schema(arg.type);
    }
  }
  assert.equal(catalog.length,names.size);
  const before=await feed();
  const point=await get('subject');
  const claim=op('issue/claim');
  for(const [verb,path,body] of [['PUT','subject',item('blocked')],['PATCH','subject',[]],['DELETE','subject',undefined],['GET','subject/-/revisions',undefined]]){
    await p(verb,path+'?revision='+point.id.rev,400,'invalid-parameter',body,verb==='PATCH'?{type:'application/json-patch+json'}:{});
  }
  await p('POST',claim,400,'invalid-parameter',env('empty-name',{'':9}));
  await p('POST',claim,400,'invalid-parameter',env('missing-required'));
  assert.deepEqual(await feed(),before);
  assert.deepEqual(await get('subject'),point);
  for(const [name,implementation,code,kind] of [['refusal','always-refuses',409,'failure'],['faulty','always-faults',503,'fault']]){
    await F('PUT',name,200,{type:'operation',body:{implementation}});
    const result=await F('POST',name+'/-/call',code,env('terminal-'+name),{terminal:true});
    assert.equal(result.headers.get('content-type').split(';')[0],'application/json');
    const arm=result.content.outcome;
    assert.equal(arm.kind,kind);
    assert(!('value' in arm));
    if(kind==='failure')assert.deepEqual(arm,{kind,error:{kind:'refused'}});
    else {assert.equal(arm.problem.status,code);assert.equal(arm.problem.code,'temporarily-unavailable');assert.equal(arm.problem.retry,'after-delay');}
  }
  const records=await feed();
  const empty=await F('POST',op('stdlib/query'),200,env('query-terminal',{where:{kind:'cond',condition:{kind:'compare',field:['type'],op:'eq',value:'no-such-type'}}}),{headers:{accept:lines}});
  assert.equal(empty.content.length,1);
  assert.deepEqual(empty.content[0].outcome,{kind:'success',value:null});
  assert.deepEqual(await feed(),records);
  return ['one-name-per-authority','all-reflected-signatures','effect-markers','array-lowering','empty-stream-terminal','unexpected-revision-query-refused','binding-precedes-effects','declared-failure-and-fault'];
}
export async function transfer({scope,get}){
  const send=scope('writer');
  const restricted=scope('restricted');
  const encode=items=>items.map(v=>JSON.stringify(v)+'\n').join('');
  const current=await get('subject');
  const history=scope('BPIM_PROBE_SCOPE');
  const data=(await history('GET','-/export?revisions=true',200,undefined,{lines:true})).content;
  const versions=data.slice(1,-1).filter(v=>v.id.id==='subject');
  assert(versions.length>=2);assert.equal(versions.at(-1).id.rev,current.id.rev);
  const [origin,last]=versions.slice(0,2);
  const archive=encode([data[0],origin,last,{kind:'export-end',count:2}]);
  const audit=async client=>(await client('GET','-/changes',200,undefined,{lines:true})).content;
  const initial=await audit(restricted);
  const url='-/import?strategy=history-restore&importId=recovery-branch';
  await restricted('POST',url,400,archive,{type:lines,problem:'invalid-parameter'});
  assert.deepEqual(await audit(restricted),initial);
  await restricted('GET','subject',404,undefined,fault('resource-not-found'));
  const prior=await audit(send);
  const ack=(await send('POST',url,200,archive,{type:lines})).content;
  assert.equal(ack.tallies.imported,2,JSON.stringify(ack.tallies));assert(ack.complete);
  assert.equal((await audit(send)).length,prior.length+2);
  for(const source of [origin,last]){
    const rep=(await send('GET','subject?revision='+source.id.rev,200)).content;
    assert.equal(rep.id.rev,source.id.rev);
    assert.deepEqual(rep.body,source.body);
  }
  const after=await audit(send);
  const replay=(await send('POST',url,200,archive,{type:lines})).content;
  assert(replay.complete);
  assert.deepEqual(replay.results.map(v=>v.kind),Array(4).fill('deduped'));
  assert.deepEqual(replay.results.map(v=>v.ordinal),[1,2,3,4]);
  assert.equal(replay.acceptedThrough,4);
  assert.deepEqual(await audit(send),after);
  return ['same-complete-input','current-only-no-head','both-pins-read-back','history-replay-no-change'];
}

export async function authorship({F,p,get,feed,scope}){
  const id='authority-sample';
  const me=process.env.BPIM_PROBE_SCOPE;
  const outsider=scope('restricted');
  const actor={headers:{authorization:'Bearer '+process.env.BPIM_OBSERVER},problem:'resource-not-found'};
  const ref={scope:'uri',id:'https://example.invalid/types',rev:'urn:sha256:'+'ab'.repeat(32)};
  const rep={type:'note',authority:ref,body:{nested:{nullValue:null,tuple:[1,true,'nonempty']}},metadata:{intake:{displayName:'client'}}};
  const principal={id:'https://example.invalid/principals/review',displayName:'alice',roles:['owner']};
  const cause='independent-create';
  const headers={'bdp-cause':cause,'bdp-provenance':JSON.stringify({principals:[principal],message:'on file'})};
  const before=await feed();
  await p('POST','-/create',400,'invalid-parameter',{...rep,id:{id:'spoofed'}});
  await p('POST','-/create',400,'invalid-parameter',{...rep,createdAt:'2022-01-01T00:00:00Z'});
  await p('POST','-/create',400,'invalid-parameter',{...rep,unknown:1});
  await p('POST','-/create',400,'invalid-parameter',{...rep,retired:false});
  await p('PUT',id,400,'invalid-parameter',rep,{headers:{'bdp-provenance':JSON.stringify({principals:[{...principal,basis:'channel-authenticated'}]})}});
  await p('GET',id,404,'resource-not-found');
  assert.deepEqual(await feed(),before);
  const born=await F('PUT',id,200,rep,{headers});
  assert.equal(born.headers.get('bdp-cause'),cause);
  const old=await get(id);envelope(old,me);
  assert.deepEqual(old.authority,ref);
  assert.deepEqual(old.body,rep.body);assert.deepEqual(old.metadata,rep.metadata);
  assert.deepEqual(old.provenance.principals[0],{...principal,basis:'writer-supplied'});
  assert.equal(old.provenance.principals.length,2);
  const last=old.provenance.principals.at(-1);
  assert.equal(last.basis,'channel-authenticated');assert.notEqual(principal.id,last.id);
  assert.equal(last.authority,new URL(me).origin);
  assert.equal(last.id,new URL('/bpim/v1/principals/alice',me).href);
  assert.equal(old.provenance.message,'on file');
  assert.equal(old.createdAt,old.provenance.committedAt);
  assert.equal(old.storageClass,'durable');
  const abandoned=await feed();
  assert.equal(abandoned.length,before.length+1);
  assert.equal(abandoned.at(-1).cause,cause);
  assert.equal(abandoned.at(-1).transaction,born.headers.get('bdp-transaction'));
  await p('PUT',id,400,'validation-failed',{...rep,type:'issue'});
  await p('PUT',id,400,'validation-failed',{...rep,authority:{...ref,rev:'changed'}});
  await p('PUT','reserved-type',400,'invalid-parameter',{type:'note',authority:{...ref,id:old.authority.id,scope:'bad'},body:{}});
  await p('PUT','sys/aliases/name/segment',400,'invalid-parameter',rep);
  await p('PUT','reserved-type',400,'invalid-parameter',{type:'alias',body:{target:{id}}});
  await p('GET','sys/aliases/name/segment',404,'resource-not-found');
  for(const name of ['confidential','not-created']){
    if(name==='confidential')await outsider('PUT',name,200,item('secret'));
    const error=(await outsider('GET',name,404,undefined,actor)).content;
    assert.equal(error.code,'resource-not-found');
  }
  assert.deepEqual(await get(id),old);assert.deepEqual(await feed(),abandoned);
  const update=await F('PUT',id,200,{...rep,body:{state:'second'}});
  const next=await get(id);
  assert.equal(next.id.rev,update.content.rev);
  assert.deepEqual(next.authority,ref);assert.equal(next.type,rep.type);
  assert.equal(next.createdAt,old.createdAt);
  assert.deepEqual(next.body,{state:'second'});assert.equal(next.provenance.previousRevision,old.id.rev);
  assert.equal(next.provenance.principals.length,1);assert(!('message' in next.provenance));
  assert.deepEqual(await get(id+'?revision='+encodeURIComponent(old.id.rev)),old);
  const exported=(await F('GET','-/export?revisions=true',200,undefined,{lines:true})).content;
  assert(exported.length>3);
  const records=exported.slice(1,-1);
  assert(records.every(record=>record.storageClass==='durable'&&!record.id.id.startsWith('sys/')));
  assert.deepEqual(records.filter(v=>v.id.id===id),[old,next]);
  return ['closed-create','credential-role-not-forgeable','channel-principal-last','absolute-authority-pin','immutable-type-and-authority','permanent-name','hidden-pair','intrinsic-not-exported','read-after-replacement'];
}

export async function controlsAndLinks({F,p,feed,get,scope,pin}){
  const three=['anchor/a','anchor/b','anchor/c'];
  const [a,b]=three;
  const cause=randomUUID();
  const start=await feed();
  for(const id of three)await F('PUT',id,200,item(id));
  const left=await get(a), right=await get(b);
  const link=(s,t)=>({type:'dependency/ready-affecting/hard-blocking/blocks',body:{source:{id:s},target:{id:t}}});
  const linkName='anchor/path/blocked';
  const born=await F('PUT',linkName,200,link(a,b),{headers:{'bdp-cause':cause}});
  assert.equal(born.headers.get('bdp-cause'),cause);
  const first=await get(linkName);
  assert.deepEqual(first.id,born.content);
  assert.equal(first.type,link(a,b).type);
  assert.deepEqual(first.body,link(a,b).body);
  const chain=(await feed()).slice(start.length);
  assert.equal(chain.length,4);assert.equal(chain.at(-1).cause,cause);
  assert.deepEqual(await get(a),left);assert.deepEqual(await get(b),right);
  const modified=await F('PUT',linkName,200,{...link(a,b),metadata:{note:'amend'}});
  assert.notEqual(modified.content.rev,first.id.rev);
  assert.deepEqual(await get(a),left);assert.deepEqual(await get(b),right);
  const preview=await feed();
  // Independent link identity: a second record may point to the same pair.
  await F('PUT','anchor/path/parallel',200,link(a,b));
  const both=await feed();
  assert.equal(both.length,preview.length+1);
  await p('DELETE',a,409,'referential-integrity');
  assert.deepEqual(await feed(),both);
  const unresolved=link(a,'unborn');
  await F('PUT','anchor/path/absent',200,unresolved);
  assert.deepEqual((await get('anchor/path/absent')).body,unresolved.body);
  await p('GET','unborn',404,'resource-not-found');
  assert.deepEqual(await get(a),left);
  await F('DELETE','anchor/path/parallel',200);
  await F('DELETE',linkName,200);
  assert.deepEqual(await get(a),left);assert.deepEqual(await get(b),right);
  const state=(await get(linkName+'/-/revisions')).items;
  assert.equal(state.length,3);assert.equal(state.filter(v=>v.retired===true).length,1);
  const root=await get('sys/capabilities');
  assert.equal(root.authority.scope,'uri');
  assert.equal(root.authority.rev,pin);
  const absolute=await get('sys/packages/issue/claim');
  assert.deepEqual(absolute.authority,root.authority);
  const assigned=await get('subject');
  const pinned=JSON.stringify(assigned.id.rev);
  const stable=await feed();
  for(const mismatch of ['"sha256:0000000000000000000000000000000000000000000000000000000000000000"','"nonnumeric:Z_0"']){
    await p('PUT','subject',412,'revision-mismatch',item('wrong'),{headers:{'if-match':mismatch}});
  }
  const show=await F('GET','subject',200,undefined,{headers:{'if-match':pinned}});
  assert.deepEqual(show.content,assigned);
  const stamp=await F('GET','subject',304,undefined,{headers:{'if-none-match':pinned}});
  assert.equal(stamp.headers.get('etag'),pinned);
  assert.deepEqual(await feed(),stable);
  assert(!('alias' in root.body.core));
  assert(!('aliases' in root.body.core));
  assert(!root.body.core.changes.sse);
  await p('GET','-/changes',406,'not-acceptable',undefined,{headers:{accept:'text/event-stream'}});
  const who=scope('BPIM_PROBE_SCOPE');
  await who('GET','anchor/a',401,undefined,{anonymous:true,problem:'unauthenticated'});
  // Retirement is distinct from absence and from an authorization-hidden id.
  const t=(await get(linkName+'/-/revisions')).items.find(v=>v.retired===true);
  const dead=await get(linkName+'?revision='+encodeURIComponent(t.id.rev));
  assert.equal(dead.body,null);assert(dead.retired);
  await p('GET',linkName,410,'resource-erased');
  await p('POST','-/create',409,'identity-taken',{...item('replacement'),requestedId:{kind:'exact',value:linkName}});
  assert.deepEqual(await feed(),stable);
  return ['path-identity-exact','relationship-independent-head','neither-endpoint-bumped','missing-endpoint-no-implicit-creation','no-prefix-again','revision-equality-only','removed-name-held','intrinsic-authority-pinned','revalidation-bodyless'];
}

// Profile-local checks use the actual kit scopes. These calls contribute no
// SQL observations on the unrelated assertion scope.
export async function branches({scope}){
  const writer=scope('writer');
  const audit=scope('BPIM_PROBE_SCOPE');
  const show=async(reader,path)=>(await reader('GET',path,200)).content;
  const id='authority-sample';
  const observer={headers:{authorization:'Bearer '+process.env.BPIM_OBSERVER},problem:'resource-not-found'};
  const bounded=scope('restricted');
  const patch={...observer,type:'application/json-patch+json'};
  const seen=await show(bounded,'confidential');
  const feed=async f=>(await f('GET','-/changes',200,undefined,{lines:true})).content;
  const saved=await feed(bounded);
  for(const name of ['confidential','never-provisioned']){
    for(const [verb,ext,body,flags] of [['GET','',undefined,observer],['GET','/-/revisions',undefined,observer],['PATCH','',[],patch],['DELETE','',undefined,observer]]){
      await bounded(verb,name+ext,404,body,flags);
    }
  }
  assert.deepEqual(await show(bounded,'confidential'),seen);
  assert.deepEqual(await feed(bounded),saved);
  const current=await show(audit,id);
  const when=current.provenance.committedAt;
  assert.match(when,/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/);
  const ledger=(await audit('GET','-/export?revisions=true',200,undefined,{lines:true})).content;
  const subset=ledger.slice(1,-1).filter(v=>v.id.id==='durability-check');
  assert.equal(subset.length,3);assert.equal(subset.at(-1).retired,true);
  const begin=ledger[0];
  const packet=items=>[begin,...items,{kind:'export-end',count:items.length}].map(v=>JSON.stringify(v)+'\n').join('');
  const prior=await feed(writer);
  const preserved=await show(writer,'subject');
  const send=(request,strategy='history-restore')=>writer('POST','-/import?strategy='+strategy,200,request,{type:lines});
  const ack=(await send(packet(subset))).content;
  assert(ack.complete);assert.equal(ack.tallies.imported,3);
  const tail=(await feed(writer)).slice(prior.length);
  assert.equal(tail.length,3);
  assert.deepEqual(tail.map(e=>e.subject.rev),subset.map(s=>s.id.rev));
  assert.equal(tail.at(-1).kind,'deleted');
  const retired=await show(writer,'durability-check?revision='+encodeURIComponent(subset.at(-1).id.rev));
  assert.equal(retired.retired,true);assert.equal(retired.body,null);
  assert.equal(retired.provenance.inception,'import');
  await writer('GET','durability-check',410,undefined,fault('resource-erased'));
  assert.deepEqual(await show(writer,'subject'),preserved);
  const currentOnly=scope('ordinary');
  const sample=await show(currentOnly,'sample');
  await currentOnly('POST','-/import',200,packet([subset.at(-1)]),{type:lines});
  await currentOnly('GET','durability-check',410,undefined,fault('resource-erased'));
  assert.deepEqual(await show(currentOnly,'sample'),sample);
  const edge=await show(audit,'anchor/path/absent');
  const principalLink=await show(audit,'sys/packages/stdlib/reflect');
  const issuer=principalLink.authority;
  const foreign='owner-check';
  const neutral={type:'rel',authority:{scope:'uri',id:'https://other.invalid/op',rev:'opaque'},body:{notEndpoints:true}};
  await writer('PUT',foreign,200,neutral);
  assert.deepEqual((await show(writer,foreign)).body,neutral.body);
  assert.equal(edge.body.source.id,'anchor/a');
  const reserved='core-type-name';
  await writer('PUT',reserved,400,{type:'rel',authority:issuer,body:neutral.body},fault('invalid-parameter'));
  await writer('GET',reserved,404,undefined,fault('resource-not-found'));
  const where=encodeURIComponent(JSON.stringify([{kind:'has',field:['body','a.b']}]));
  const who=scope('writer');
  await who('PUT','one-segment',200,{...item('single'),body:{'a.b':1}});
  await who('PUT','two-segments',200,{...item('split'),body:{a:{b:2}}});
  const filter=async expression=> (await show(who,'-/enumerate?where='+expression)).items;
  assert.deepEqual((await filter(where)).map(v=>v.id.id),['one-segment']);
  const nested=encodeURIComponent(JSON.stringify([{kind:'has',field:['body','a','b']}]));
  assert.deepEqual((await filter(nested)).map(v=>v.id.id),['two-segments']);
  const pattern=encodeURIComponent(JSON.stringify([{kind:'has',field:'body.a.b'}]));
  await who('GET','-/enumerate?where='+pattern,400,undefined,fault('invalid-parameter'));
  const raw=await show(who,'two-segments');
  for(const [selector,expected] of [[{include:['/body/a/b']},{a:{b:2}}],[{omit:['/body']},undefined]]){
    const part=await show(who,'two-segments?'+query('select',selector));
    assert.deepEqual(part.id,raw.id);assert.equal(part.type,raw.type);assert.deepEqual(part.body,expected);
  }
  assert.deepEqual(await show(who,'two-segments'),raw);
  const guarded='fence-test';
  const name='fence-test/-/ordinal';
  const until=await feed(who);
  await who('PUT',name,404,item('blocked'),fault('resource-not-found'));
  assert.deepEqual(await feed(who),until);
  const encoded='fence-test/%2D/ordinal';
  const point=(await who('PUT',encoded,200,item('literal'))).content;
  const routed=await show(who,encoded);
  assert.deepEqual(routed.id,point);assert.equal(point.id,name);
  assert.equal((await show(who,encoded+'/-/revisions')).items.length,1);
  await who('GET',name,404,undefined,fault('resource-not-found'));
  await who('GET',guarded,404,undefined,fault('resource-not-found'));
  assert.deepEqual((await feed(who)).slice(until.length).map(v=>v.subject.rev),[point.rev]);
  return ['paired-hidden-resolvers','real-archive-positive-retired','permanent-replay-tombstone','same-panel-authority-distinction','server-stamp-shape','literal-dot-key','writer-project-read','reserved-fence-controls'];
}

export async function limits({scope},profiles){
  const writer=scope('writer');
  const read=async p=>(await writer('GET',p,200)).content;
  const pages=['-/enumerate','one-segment/-/revisions'];
  for(const route of pages){
    await writer('GET',route+'?after=garbage',400,undefined,fault('invalid-parameter'));
    await writer('GET',route+'?limit=0',400,undefined,fault('invalid-parameter'));
    const page=await read(route+'?limit=1');
    assert.equal(page.items.length,1);
    if(page.cursor){
      const next=await read(route+'?after='+encodeURIComponent(page.cursor)+'&limit=1');
      assert.equal(next.items.length,1);
      assert.notDeepEqual(next.items[0].id,page.items[0].id);
    }
  }
  const count=async(route,opts={})=>(await writer('GET',route,200,undefined,{lines:true,...opts})).content;
  const whole=await count('-/export');
  const prefix=await count('-/export?limit=1');
  assert.deepEqual(prefix[1],whole[1]);assert.equal(prefix.length,2);
  assert.equal(whole.at(-1).count,whole.length-2);
  await writer('GET','-/export?limit=0',400,undefined,fault('invalid-parameter',{accept:lines}));
  await writer('GET','-/export?after=bogus',400,undefined,fault('invalid-parameter',{accept:lines}));
  assert((await count('-/changes?limit=1')).length===1);
  await writer('GET','-/changes?after=broken',400,undefined,fault('invalid-parameter',{accept:lines}));
  const test=await read('one-segment');
  const fields=['id','createdAt','storageClass','provenance'];
  const served={type:test.type,body:test.body,metadata:test.metadata};
  const attempts=await count('-/changes');
  for(const field of fields){
    const next=await writer('PUT','one-segment',200,{...served,[field]:test[field]});
    assert.deepEqual(next.content,test.id);
    assert(!next.headers.has('bdp-transaction'));
    await writer('POST','-/create',400,{...served,[field]:test[field]},fault('invalid-parameter'));
  }
  assert.deepEqual(await read('one-segment'),test);
  assert.deepEqual(await count('-/changes'),attempts);
  const key='callees/sealed';
  await writer('PUT',key,200,{type:'operation',body:{implementation:'echo'}});
  const stored=await read(key);
  assert.equal(stored.type,'operation');assert.equal(stored.storageClass,'durable');
  const pre=await count('-/changes');
  const opPath=key+'/-/call';
  const request=env('echo-input',{n:5,tags:[]});
  const output=(await writer('POST',opPath,200,request,{terminal:true})).content;
  assert.deepEqual(output.outcome,{kind:'success',value:request.arguments});
  const altered={...stored.body,implementation:'shell'};
  await writer('PUT',key,400,{type:'operation',body:altered},fault('validation-failed'));
  const contradictory={...stored.body,safe:false,pure:true};
  await writer('PUT',key,400,{type:'operation',body:contradictory},fault('invalid-parameter'));
  await writer('PUT','sys/packages/issue/claim',400,{type:'operation',body:stored.body},fault('invalid-parameter'));
  await writer('GET','sys/packages/issue/abstract',404,undefined,fault('resource-not-found'));
  assert.deepEqual(await read(key),stored);
  assert.deepEqual(await count('-/changes'),pre);
  assert(profiles.writer.members.includes('issue/claim'));
  const body=await read('sys/packages/issue/claim');
  assert.equal(body.body.memberName,'claim');
  const paths=body.body.signature.parameters;
  assert.deepEqual(paths,[{name:'issue',type:{kind:'ref'},required:true}]);
  assert.deepEqual(body.body.signature.failure,anySchema);
  assert.equal(body.body.safe,false);
  const url='-/enumerate?'+query('where',[{kind:'has',field:['body','a']}]);
  const mask={include:['/body/a/b'],omit:['/body/a/b']};
  await writer('GET',url+'&'+query('select',mask),400,undefined,fault('invalid-parameter'));
  const selection=await read(url);
  assert.equal(selection.items.length,1);
  assert.equal(selection.items[0].id.id,'two-segments');assert.equal(selection.items[0].type,'issue');
  assert.deepEqual(selection.items[0].body,{a:{b:2}});
  const hidden=await read('two-segments?'+query('select',mask));
  assert.deepEqual(hidden.id,selection.items[0].id);
  assert(!Object.hasOwn(hidden.body?.a??{},'b'));
  return ['all-bounded-reads','validator-versus-path','service-fields-roundtrip','create-service-refusals','stored-member-readable','dynamic-effect-spoof-refused','member-signature-and-failure','precedence-under-array-filter'];
}

const caps='sys/capabilities';
const query=(key,value)=>key+'='+encodeURIComponent(JSON.stringify(value));
const etag=rep=>JSON.stringify(rep.id.rev);
const item=n=>({type:'issue',body:{title:'ledger-'+n,status:'open',priority:2}});
const fault=(problem,headers={})=>({problem,headers});

function envelope(rep,scope){
  assert.equal(typeof rep.id.id,'string');
  assert(rep.id.id.length>0 && typeof rep.id.rev==='string' && rep.id.rev.length>0);
  if(rep.id.scope)assert.equal(rep.id.scope,scope);
  assert.equal(typeof rep.type,'string');
  assert(rep.provenance.principals.length>0);
  const when=rep.provenance.committedAt;
  assert.match(when,/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/);
  assert(Number.isFinite(Date.parse(when)));
}

export async function sharedInputs({scope},documents,profiles){
  const read=scope('reader');
  const headers=(headers)=>({headers});
  const meta=await read('GET',caps,200);
  const rep=meta.content;
  assert.deepEqual(rep.body,documents.reader.body);
  assert.equal(rep.id.id,caps);
  assert.equal(meta.headers.get('etag'),etag(rep));
  for(const action of ['create','put','patch','delete','import']){
    assert(!Object.hasOwn(rep.body.core,action));
  }
  await read('PATCH','denied',405,[],{type:'application/json-patch+json',problem:'capability-not-supported'});
  await read('DELETE','denied',405,undefined,fault('capability-not-supported'));
  await read('GET','denied',404,undefined,fault('resource-not-found'));
  const inventory=(await read('GET','-/enumerate',200)).content.items;
  assert(inventory.length>=profiles.reader.members.length);
  for(const entry of inventory){
    assert(entry.id.id&&entry.id.rev&&entry.type);
    const actual=(await read('GET',entry.id.id,200)).content;
    assert.deepEqual(entry,actual);
    if(entry.type==='operation'){
      assert(entry.body.signature&&entry.body.packageAuthority&&entry.body.memberName);
      assert.equal(entry.id.id.split('/').at(-1),entry.body.memberName);
    }
  }
  await read('GET',caps,406,undefined,fault('not-acceptable',{accept:'text/html'}));
  await read('GET',caps,406,undefined,fault('not-acceptable',{accept:'application/json;q=0, */*;q=1'}));
  const cause=randomUUID();
  const metadata={opaque:'',nested:{array:[true,null,1]}};
  metadata.opaque='a'.repeat(4096-Buffer.byteLength(cause)-Buffer.byteLength(JSON.stringify(metadata)));
  const safe=await read('GET',caps,200,undefined,headers({'bdp-cause':cause,'bdp-metadata':JSON.stringify(metadata)}));
  assert.deepEqual(safe.content,rep);
  assert.equal(safe.headers.get('bdp-cause'),cause);
  assert(!safe.headers.has('bdp-transaction'));
  const redacted=await read('GET',caps+'?'+query('select',{omit:['/body','/id','/type']}),200);
  assert.deepEqual(redacted.content.id,rep.id);
  assert.equal(redacted.content.type,rep.type);
  assert(!Object.hasOwn(redacted.content,'body'));
  const full=await read('GET',caps+'?'+query('select',{include:['']}),200);
  assert.deepEqual(full.content,rep);
  const writer=scope('writer');
  const stored=(await writer('GET',caps,200)).content;
  assert.deepEqual(stored.body,documents.writer.body);
  assert.equal(stored.body.scope.revisionModel,'versioned');
  assert.equal(stored.body.scope.idModel,'permanent');
  const ops=stored.body.core;
  assert.deepEqual(ops.call,{});
  assert.deepEqual(ops.put,{ifAbsent:true,ifRevision:true,precondition:true,revive:false});
  assert.deepEqual(ops.patch,{ifRevision:true,precondition:true});
  assert.deepEqual(ops.create,{serverAllocatesId:true,clientProposedId:true,idempotencyKey:true});
  assert.deepEqual(ops.delete,{cascade:true,dryRun:true,ifRevision:true,precondition:true,referentialIntegrity:true});
  assert.deepEqual((await writer('GET','sys/packages/stdlib/reflect',200)).content.body.signature.parameters.map(v=>v.name),['memberType','authority']);
  await writer('GET','absent-status',404,undefined,fault('resource-not-found'));
  return ['reader-action-refusals','reader-inventory-roundtrip','http-406-specificity','context-4096-cause','projection-retains-identity','descriptor-name-signature','writer-versioned','writer-permanent','four-closed-write-records','closed-call-record','writer-status-register'];
}

export async function guarantees({F,p,get,feed}){
  const path='durability-check';
  const original={...item('one'),metadata:{nested:[false,null,'kept']},body:{...item('one').body,values:[1,null,true,{a:'x'}]}};
  const snapshot=await feed();
  const seed=await F('PUT',path,200,original);
  const a=await get(path);
  envelope(a,process.env.BPIM_PROBE_SCOPE);
  assert.deepEqual(a.id,seed.content);
  assert.equal(a.id.id,path);
  assert.deepEqual(a.body,original.body);
  assert.deepEqual(a.metadata,original.metadata);
  assert.equal(a.storageClass,'durable');
  const at=()=>get(path+'?revision='+encodeURIComponent(a.id.rev));
  const noChange={metadata:original.metadata,body:{values:original.body.values,priority:2,status:'open',title:'ledger-one'},type:original.type};
  const echo=await F('PUT',path,200,noChange);
  assert.deepEqual(echo.content,a.id);
  assert(!echo.headers.has('bdp-transaction'));
  assert.deepEqual(await get(path),a);
  const seen=await feed();
  assert.equal(seen.length,snapshot.length+1);
  await p('PUT',path,400,'invalid-parameter',{...original,opaqueUnknown:1});
  const attempted={...original,id:{id:'forged',rev:'fake'},createdAt:'2000-01-01T00:00:00Z',storageClass:'intrinsic',retired:true};
  assert.deepEqual((await F('PUT',path,200,attempted)).content,a.id);
  await p('PUT',path,400,'invalid-parameter',{...original,requestedId:{kind:'exact',value:path}});
  const echoed=await F('PUT',path,200,{...original,provenance:a.provenance});
  assert.deepEqual(echoed.content,a.id);
  assert(!echoed.headers.has('bdp-transaction'));
  await p('GET',path+'?revision=bogus',404,'resource-not-found');
  assert.deepEqual(await get(path),a);
  assert.deepEqual(await feed(),seen);
  const written=await F('PUT',path,200,item('two'));
  const b=await get(path);
  assert.deepEqual(b.id,written.content);assert.notEqual(b.id.rev,a.id.rev);
  assert.equal(b.id.id,a.id.id);assert.deepEqual(b.body,item('two').body);
  assert.deepEqual(b.metadata,{});
  assert.deepEqual(await at(),a);
  assert.equal(b.provenance.previousRevision,a.id.rev);
  const outcome=await F('DELETE',path,200);
  const t=(await get(path+'?revision='+encodeURIComponent(outcome.content.rev)));
  assert(t.retired);assert.equal(t.body,null);assert.equal(t.id.id,a.id.id);
  assert.equal(t.provenance.previousRevision,b.id.rev);
  await p('PUT',path,410,'resource-erased',original);
  assert.deepEqual(await at(),a);
  const records=(await feed()).slice(snapshot.length);
  assert.equal(records.length,3);
  assert.equal(new Set(records.map(record=>record.transaction)).size,3);
  assert.equal(new Set(records.map(record=>record.cause)).size,3);
  for(const [i,v] of [a,b,t].entries()){
    const e=records[i];
    assert(e.cause&&e.transaction);
    assert.equal(e.subject.rev,v.id.rev);
    assert.equal(e.at,v.provenance.committedAt);
    if(v.retired)assert.deepEqual(e.provenance,v.provenance);
    const saved=await get(path+'?revision='+encodeURIComponent(e.subject.rev));
    assert.deepEqual(saved,v);
    assert.equal(v.provenance.principals.at(-1).basis,'channel-authenticated');
    assert.equal(v.provenance.principals.at(-1).id,new URL('/bpim/v1/principals/alice',process.env.BPIM_PROBE_SCOPE).href);
  }
  const old=seen.length-1;
  const maybeGone=await get('peer/-/revisions');
  const erased=maybeGone.items.find(r=>r.retired);
  assert.equal(erased.body,null);
  assert.equal(erased.id.id,'peer');
  for(const entry of [a,b,t]){
    assert.match(entry.createdAt,/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/);
    assert(entry.provenance.committedAt.endsWith('Z'));
  }
  const one=await F('GET',`-/changes?after=${old}&limit=1`,200,undefined,{lines:true});
  assert.deepEqual(one.content,[records[0]]);
  const next=await F('GET',`-/changes?after=${old+1}&limit=1`,200,undefined,{lines:true});
  assert.deepEqual(next.content,[records[1]]);
  for(const route of ['-/enumerate',path+'/-/revisions','-/changes','-/export']){
    for(const option of ['after=bad','limit=0','limit=bad']){
      await p('GET',route+'?'+option,400,'invalid-parameter');
    }
  }
  assert.deepEqual((await feed()).slice(snapshot.length),records);
  return ['echo-exact-head','closed-fields-no-new-commit','same-json-no-marker','permanent-id-after-delete','prior-rep-immutable','tombstone-body-null','stored-actor-and-time','chain-of-three','one-effect-per-request','floor-controls'];
}
