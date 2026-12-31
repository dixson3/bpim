// Contrasts for the installed package boundary. The catalog, replies and role
// labels come from the daemon; generated examples have a separate evidence tag.
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {randomUUID} from 'node:crypto';
import {inspectDescriptor,readerControls} from './traverse.mjs';
const doc='application/json';
const env=(key,args={})=>({arguments:args,idempotencyKey:key});
const reflect='sys/packages/stdlib/reflect/-/call';
const fault=problem=>({problem});
const keys=record=>Object.keys(record).sort();
const shape=(object,...members)=>assert.deepEqual(keys(object),members.sort());

export async function catalogRules({scope,pin},profiles){
  const writer=scope('writer');
  const display=async path=>(await writer('GET',path,200)).content;
  const inspect=async filter=>(await writer('POST',reflect,200,env('catalog-'+randomUUID(),filter),{terminal:true})).content.outcome.value;
  const registry=await inspect({});
  const ops=await inspect({memberType:'operation'});
  const types=await inspect({memberType:'type'});
  assert.deepEqual(ops,registry);assert.deepEqual(types,[]);
  assert.equal(registry.length,profiles.writer.members.length);
  assert.equal((await inspect({authority:'https://unoffered.invalid/member'})).length,0);
  const cause=(await display('sys/capabilities')).authority;
  const byAuthority=new Map();
  for(const [i,member] of registry.entries()){
    inspectDescriptor(member,pin,'installed-'+(i+1));
    const authority=member.packageAuthority.id;
    const group=byAuthority.get(authority)??[];
    group.push(member);byAuthority.set(authority,group);
    assert(!('type' in member||'bodySchema' in member||'supertypes' in member));
    assert(member.signature && member.memberName.length>0);
    assert(!Object.hasOwn(member,'metadata'));
    for(const part of member.signature.parameters){
      assert(!Object.hasOwn(part,'metadata')&&!Object.hasOwn(part,'about'));
    }
  }
  for(const [id,values] of byAuthority){
    assert.deepEqual(await inspect({authority:id}),values);
    assert.deepEqual(await inspect({authority:id,memberType:'type'}),[]);
  }
  assert.equal(byAuthority.size,3);
  const unknown='fake-base-'+randomUUID();
  const events=(await writer('GET','-/changes',200,undefined,{lines:true})).content;
  const candidate='audit-core-name';
  for(const type of ['beadtype','beadtype/relationship-type','operation','content','rel','alias','capabilities']){
    const doc={authority:cause,type,body:{memberName:'fabricated',packageAuthority:cause}};
    await writer('PUT',candidate,400,doc,fault('invalid-parameter'));
  }
  const claim={type:'note',body:{reference:{id:'unknown'}}};
  for(const key of ['sys/packages/stdlib/reflect','sys/packages/issue','sys/packages/fake/other']){
    await writer('PUT',key,400,claim,fault('invalid-parameter'));
  }
  const rel='typed-link/moving';
  const local='catalog-anchor';
  const relative={id:'sealed-type',rev:'first'};
  const resource={type:'foreign-note',authority:relative,body:{tag:'external'}};
  const pinRef=(await writer('PUT',local,200,resource)).content;
  const canonical={...relative,scope:process.env.writer};
  const pick=rows=>rows.find(rep=>rep.id?.id===local);
  assert.deepEqual((await display(local)).authority,canonical);
  assert.deepEqual(pick((await display('-/enumerate')).items).authority,canonical);
  assert.deepEqual(pick((await display(local+'/-/revisions')).items).authority,canonical);
  const inventory=(await writer('GET','-/export',200,undefined,{lines:true})).content;
  assert.deepEqual(pick(inventory).authority,canonical);
  const history=(await writer('GET','-/changes',200,undefined,{lines:true})).content;
  assert.deepEqual(history.slice(0,-1),events);
  assert.deepEqual(history.at(-1).subject,{...pinRef,scope:canonical.scope});
  assert.deepEqual(history.at(-1).representation.authority,canonical);
  assert.deepEqual(history.at(-1).subjectAuthority,canonical);
  const ids=['identity-proof','other-proof'];
  for(const id of ids)await writer('PUT',id,200,claim);
  const edge=(a,b)=>({type:'rel/attached',body:{source:{id:a},target:{id:b},role:'cross-link'}});
  const readHeads=async()=>[await display(ids[0]),await display(ids[1])];
  const heads=await readHeads();
  const result=await writer('PUT',rel,200,edge(...ids));
  const old=await display(rel);
  assert.deepEqual(old.id,result.content);
  assert.deepEqual(old.body,edge(...ids).body);
  const replacement={...edge(...ids),body:{...edge(...ids).body,role:'revised'}};
  const changed=await writer('PUT',rel,200,replacement);
  assert.notEqual(changed.content.rev,result.content.rev);
  assert.deepEqual((await display(rel)).body,replacement.body);
  assert.deepEqual(await display(rel+'?revision='+encodeURIComponent(result.content.rev)),old);
  assert.deepEqual(await readHeads(),heads);
  await writer('GET',candidate,404,undefined,fault('resource-not-found'));
  const edges=(await writer('GET','-/changes',200,undefined,{lines:true})).content.slice(history.length);
  assert.deepEqual(edges.map(v=>v.subject.id),[...ids,rel,rel]);
  assert.deepEqual(edges.at(-1).content.representation.body,replacement.body);
  assert.equal(edges.at(-1).subject.rev,changed.content.rev);
  const tail=(await writer('GET','-/export?revisions=true',200,undefined,{lines:true})).content;
  const capEntry=tail.slice(1,-1).find(v=>v.id.id==='owner-check');
  assert.deepEqual(capEntry.authority,(await display('owner-check')).authority);
  assert.equal(capEntry.authority.scope,'uri');
  const malformed=await writer('POST',reflect,400,env('type-qualification',{memberType:'abstract'}),fault('invalid-parameter'));
  assert(!('outcome' in malformed.content));
  await writer('POST',reflect,400,env('unresolved-package',{authority:unknown}),fault('invalid-parameter'));
  return ['type-inventory-explicitly-empty','exact-registered-package-partitions','all-relative-discovery-sites-reviewed','inactive-supertype-descriptors','no-system-prefix-side-effect','actual-edge-body-revision','zero-endpoint-advances','historical-absolute-foreign-ref','local-authority-resolved-five-surfaces'];
}

// The ordinary operation profile is closed and has no upstream connection.
// Try to add an endpoint to the registry, then dispatch each allowed local
// implementation. A socket hit fails the check without retaining any headers.
export async function credentials({scope}){
  let hits=0;
  const sink=createServer((_,reply)=>{hits++;reply.writeHead(403).end();});
  await new Promise((ok,no)=>{
    sink.once('error',no);
    sink.listen(0,'127.0.0.1',ok);
  });
  const writer=scope('writer');
  const test=(name,method='GET',code=200,value,options)=>writer(method,name,code,value,options);
  const readFeed=async()=> (await writer('GET','-/changes',200,undefined,{lines:true})).content;
  const token=process.env.BPIM_SECRET;
  const absent=v=>{
    const encoded=JSON.stringify(v);
    assert(!encoded.includes(token)&&!encoded.includes(process.env.BPIM_OBSERVER));
    assert(!/authorization|proxy-authorization|cookie|bearer /i.test(encoded));
  };
  try{
    const url='http://127.0.0.1:'+sink.address().port+'/proxy';
    const base='sealed-credential';
    const installed={type:'operation',body:{implementation:'echo'}};
    await test(base,'PUT',200,installed);
    const before=(await test(base)).content;
    const cut=await readFeed();
    const path=base+'/-/call';
    for(const field of ['url','endpoint','headers','authorization','upstream']){
      await test(base,'PUT',400,{...installed,body:{...installed.body,[field]:url}},fault('invalid-parameter'));
    }
    await test(base,'PUT',400,{...installed,body:{implementation:url}},fault('validation-failed'));
    await test(path,'POST',401,env('bad-bearer',{n:1}),{problem:'unauthenticated',headers:{authorization:'Bearer invalid'}});
    await test(path,'POST',400,{...env('auth-injection',{n:2}),credentials:{origin:url}},fault('malformed-request'));
    const args={n:342,tags:['opaque']};
    const settled=(await test(path,'POST',200,env('trusted',args),{terminal:true,headers:{'x-opaque-id':'untrusted'}})).content;
    assert.deepEqual(settled.outcome,{kind:'success',value:args});
    assert(!('transaction' in settled));absent(settled);
    const local=(await test('sys/packages/stdlib/query/-/call','POST',200,env('wire-scan',{where:{kind:'all',of:[]},limit:1}),{terminal:true})).content;
    absent(local);
    const ref=(await test(reflect,'POST',200,env('credential-reflect'),{terminal:true})).content;
    absent(ref);assert.equal(ref.outcome.kind,'success');
    const current=await readFeed();assert.deepEqual(current,cut);
    assert.deepEqual((await test(base)).content,before);
    absent(before);absent(current);
    assert.equal(hits,0);
  }finally{
    await new Promise((ok,no)=>sink.close(err=>err?no(err):ok()));
  }
  assert.equal(hits,0);
  return ['service-validates-bearer','transport-no-executable-endpoint','five-forwarding-attempts-refused','no-relay-listener-traffic','no-token-in-feed-or-result','safe-dispatch-no-commit','same-descriptor'];
}

export async function descriptorContract({scope},profiles){
  const address=scope('writer');
  const slug='sys/packages/stdlib/reflect';
  const rep=(await address('GET',slug,200)).content;
  const catalog=(await address('POST',reflect,200,env('profile-links'),{terminal:true})).content.outcome.value;
  shape(rep.body.packageAuthority,'scope','id','rev');
  assert.equal(catalog.length,profiles.writer.members.length);
  const query=await address('GET','sys/packages/stdlib/query',200);
  const signature=query.content.body.signature;
  const optional=new Set(signature.parameters.filter(a=>!a.required).map(a=>a.name));
  assert(optional.has('limit'));assert(optional.has('select'));
  const args={where:{kind:'all',of:[]},limit:1};
  const wrong=await address('POST','sys/packages/stdlib/query/-/call',400,env('rejected-bind',{...args,select:{include:3}}),fault('invalid-parameter'));
  assert(!('outcome' in wrong.content));
  const answered=(await address('POST','sys/packages/stdlib/query/-/call',200,env('bounded-read',args),{terminal:true,headers:{accept:doc}})).content;
  assert.equal(answered.outcome.kind,'success');assert.equal(answered.outcome.value.length,1);
  const chosen=scope('writer');
  const call='sys/packages/stdlib/query/-/call';
  const rule={where:{kind:'all',of:[]},limit:2};
  const ask=async (id,inputs)=>(await chosen('POST',call,200,env(id,inputs),{terminal:true})).content.outcome.value;
  const full=await ask('unmasked',rule);
  assert.equal(full.length,2);assert(full.every(v=>v.body&&v.provenance));
  const filtered=await ask('masked',{...rule,select:{include:['/type']}});
  assert.deepEqual(filtered,full.map(({id,type})=>({id,type})));
  const unknown=structuredClone(answered);
  unknown.outcome={kind:'revision-future-extension',opaque:{source:'consumer-roundtrip'}};
  const model=(await address('GET','owner-check',200)).content;
  const unrecognized=structuredClone(model.provenance.principals.at(-1));
  unrecognized.basis='future-attestation-2029';
  assert(!JSON.stringify(model).includes(process.env.BPIM_SECRET));
  readerControls(unknown,unrecognized);
  return ['actual-credential-opaque','malformed-selector-rejected','projection-after-bound','declared-sequence-return','consume-future-basis','preserve-future-outcome-arm','malformed-known-arm-does-not-escape'];
}
