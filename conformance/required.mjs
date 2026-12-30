// Additional client checks for the previously unresolved mandatory rules.
// The workload uses dedicated ordinary addresses, so cut expiry and retirement
// on one fixture cannot mask an omitted operation on the others.
import assert from 'node:assert/strict';
const lines='application/jsonl';
const failed=problem=>({problem});
const item=title=>({type:'note',body:{title}});
const enc=encodeURIComponent;
const object=(id,body,rev)=>({id:{id,...(rev?{rev}:{})},...item(body)});
const patch='application/json-patch+json';
const coreId='https://github.com/gastownhall/bdp/blob/main/specs/generated/core.md';
const archive=rows=>rows.map(v=>JSON.stringify(v)+'\n').join('');
const stream={lines:true};
const source=items=>archive([{kind:'export-begin',scope:'https://origin.invalid/scopes/proposed/',cursor:'cut'},...items,{kind:'export-end',count:items.length}]);

export async function visibility({scope}){
  const reader=scope('restricted');
  const secret='confidential';
  const miss='never-provisioned';
  const token={authorization:'Bearer '+process.env.BPIM_OBSERVER};
  const show=async id=>(await reader('GET',id,200)).content;
  const feed=async()=> (await reader('GET','-/changes',200,undefined,stream)).content;
  const live=await show(secret);
  const pin='?revision='+enc(live.id.rev);
  const prior=await feed();
  const bad=(name,method,tail,body,headers={})=>reader(method,name+tail,404,body,{problem:'resource-not-found',headers:{...token,...headers},type:method==='PATCH'?patch:undefined});
  for(const [verb,suffix,body,guard] of [['GET','',undefined,{}],['GET',pin,undefined,{}],['GET','/-/revisions?limit=1',undefined,{}],['GET','?select=%7B%7D',undefined,{}],['PATCH','',[],{}],['DELETE','',undefined,{}],['PATCH','',[],{'if-match':JSON.stringify(live.id.rev)}],['DELETE','',undefined,{'if-match':'*'}]]){
    const a=await bad(secret,verb,suffix,body,guard);
    const b=await bad(miss,verb,suffix,body,guard);
    assert.deepEqual(a.content,b.content);
    for(const name of ['etag','location','content-location','last-modified','bdp-transaction'])assert(!a.headers.has(name)&&!b.headers.has(name));
  }
  for(const route of ['-/enumerate','-/changes','-/export']){
    const options={headers:token,...failed('resource-not-found')};
    if(route!=='-/enumerate')options.headers={...token,accept:lines};
    await reader('GET',route,404,undefined,options);
  }
  const claimant=scope('writer');
  const existing='visibility-key';
  const before=async()=> (await claimant('GET','-/changes',200,undefined,stream)).content;
  const ordinary=async name=>(await claimant('GET',name,200)).content;
  await claimant('PUT',existing,200,item('original'));
  const head=await ordinary(existing);
  const snapshot=await before();
  for(const authority of [undefined,token]){
    await claimant('POST','-/create',409,{...item('forged'),requestedId:{kind:'exact',value:existing}},{headers:authority,problem:'identity-taken'});
  }
  await claimant('PUT',existing,409,item('forged'),{headers:token,problem:'identity-taken'});
  await claimant('PUT',miss,403,item('forged'),{headers:token,problem:'forbidden'});
  await claimant('GET',existing,404,undefined,{headers:token,problem:'resource-not-found'});
  assert.deepEqual(await ordinary(existing),head);assert.deepEqual(await before(),snapshot);
  assert.deepEqual(await show(secret),live);assert.deepEqual(await feed(),prior);
  return ['current-and-revision-pair','patch-and-delete-hidden','safe-list-and-stream-floor','same-authenticated-collision','no-hidden-overwrite','reader-no-oracle'];
}

export async function reserved({scope,pin}){
  const client=scope('writer');
  const get=async name=>(await client('GET',name,200)).content;
  const changes=async()=> (await client('GET','-/changes',200,undefined,stream)).content;
  const metarep=await get('sys/capabilities');
  const issuer={scope:'uri',id:coreId,rev:pin};
  assert.deepEqual(metarep.authority,issuer);
  const other={...issuer,id:'https://authority.example.invalid/meaning',rev:'foreign-record'};
  const initial=await changes();
  const types=['rel','beadtype','beadtype/relationship-type','alias','capabilities','content'];
  for(const [j,type] of types.entries()){
    const key='review-reserved-'+j;
    const body={type,body:{marker:'ordinary'}};
    for(const auth of [undefined,issuer]){
      const doc={...body,authority:auth};
      await client('PUT',key,400,doc,failed('invalid-parameter'));
      await client('POST','-/create',400,{...doc,requestedId:{kind:'exact',value:key}},failed('invalid-parameter'));
    }
    await client('GET',key,404,undefined,failed('resource-not-found'));
  }
  assert.deepEqual(await changes(),initial);
  for(const [i,type] of [...types,'operation'].entries()){
    const id='review-foreign-'+i;
    const document={authority:other,type,body:{sample:'ordinary'}};
    await client('PUT',id,200,document);
    const actual=await get(id);
    assert.equal(actual.type,type);assert.deepEqual(actual.authority,other);
    assert.deepEqual(actual.body,document.body);assert.equal(actual.storageClass,'durable');
    if(type==='operation')await client('POST',id+'/-/call',404,{arguments:{},idempotencyKey:'unbound-operation'},failed('resource-not-found'));
  }
  const record=await changes();
  assert.equal(record.length,initial.length+7);
  for(const event of record.slice(initial.length)){
    assert.deepEqual(event.subjectAuthority,other);
    assert.deepEqual(event.representation.authority,other);
  }
  for(const id of ['sys/capabilities','sys/packages/stdlib/reflect','sys/aliases/claimed']){
    await client('PUT',id,400,item('forged'),failed('invalid-parameter'));
    await client('POST','-/create',400,{...item('attempted'),requestedId:{kind:'exact',value:id}},failed('invalid-parameter'));
  }
  assert.deepEqual(await get('sys/capabilities'),metarep);
  assert.deepEqual(await changes(),record);
  return ['six-reserved-implicit-and-pinned','two-mint-primitives','same-spelling-independent-authority','intrinsic-descriptors-only','reserved-root-and-alias-refusals','no-commits-on-refusal'];
}

export async function importProfile({scope}){
  const receiver=scope('writer');
  const show=async key=>(await receiver('GET',key,200)).content;
  const state=async()=> (await receiver('GET','-/changes',200,undefined,stream)).content;
  await receiver('PUT','preserve-neighbor',200,item('neighbor'));
  const old=await show('subject');
  const untouched=await show('preserve-neighbor');
  const ordinal=await state();
  const values=[object('transfer-extra','absent-at-start'),object('transfer-second','other')];
  const rows=source(values).trim().split('\n').map(x=>JSON.parse(x));
  const packet=hdr=>archive([{...rows[0],...hdr},...rows.slice(1)]);
  for(const header of [{projected:true},{filtered:true,projected:true}]){
    await receiver('POST','-/import?importId=projection-proof',400,packet(header),{type:lines,problem:'invalid-parameter'});
    assert.deepEqual(await state(),ordinal);
    await receiver('GET','transfer-second',404,undefined,failed('resource-not-found'));
    await receiver('GET','transfer-extra',404,undefined,failed('resource-not-found'));
    assert.deepEqual(await show('subject'),old);
  }
  const response=(await receiver('POST','-/import?importId=projection-proof',200,packet({filtered:true}),{type:lines})).content;
  assert(response.complete);assert.equal(response.acceptedThrough,4);
  assert.equal(response.tallies.imported,2);
  const effects=(await state()).slice(ordinal.length);
  assert.equal(effects.length,2);
  for(const [i,rec] of values.entries()){
    const saved=await show(rec.id.id);
    assert.deepEqual(saved.body,rec.body);assert.equal(saved.id.rev,effects[i].subject.rev);
  }
  assert.deepEqual(await show('preserve-neighbor'),untouched);
  assert.deepEqual(await show('subject'),old);
  return ['begin-projected-400','filtered-and-projected-400','old-head-unchanged','no-new-version-or-effect','filtered-whole-accepted','both-targets-read','neighbor-still-present'];
}

export async function limits({scope}){
  const f=scope('writer');
  const key='read-ceiling';
  const names=[key,'read-ceiling-b','read-ceiling-c'];
  for(const name of names)await f('PUT',name,200,item('seed'));
  for(let n=0;n<4;n++)await f('PUT',key,200,item('change-'+n));
  const pages=async route=>(await f('GET',route,200)).content;
  const linesAt=async route=>(await f('GET',route,200,undefined,stream)).content;
  const before=await linesAt('-/changes');
  for(const route of ['-/enumerate',key+'/-/revisions']){
    const complete=(await pages(route)).items;
    assert(complete.length>=5);
    for(const requested of [1,2,3]){
      let cursor='',total=0;
      do {
        const path=route+'?limit='+requested+(cursor?'&after='+enc(cursor):'');
        const page=await pages(path);
        const chunk=complete.slice(total,total+requested);
        assert.deepEqual(page.items,chunk);
        total+=chunk.length;
        if(total<complete.length){assert(page.cursor&&page.cursor!==cursor);assert(chunk.length);}
        else assert(!page.cursor);
        cursor=page.cursor;
      }while(cursor);
      assert.equal(total,complete.length);
    }
    for(const invalid of ['limit=0','limit=xyz','after=not-a-number','limit=1&limit=3']){
      await f('GET',route+'?'+invalid,400,undefined,failed('invalid-parameter'));
    }
  }
  for(const ceiling of [1,3,8]){
    for(const offset of [0,2,before.length-1,before.length]){
      const chunk=await linesAt('-/changes?after='+offset+'&limit='+ceiling);
      assert.deepEqual(chunk,before.slice(offset,offset+ceiling));
    }
  }
  const full=await linesAt('-/export');
  for(const size of [1,2,3]){
    let at=1;
    const first=await f('GET','-/export?limit='+size,200,undefined,stream);
    assert.deepEqual(first.content.slice(1),full.slice(1,1+size));
    assert.equal(first.content[0].changeOrdinal,before.length);
    at+=size;
    let token=first.headers.get('bdp-cursor');
    while(token){
      const next=await f('GET','-/export?after='+enc(token)+'&limit='+size,200,undefined,stream);
      // The final ExportEnd is framing and consumes no resource credit.
      const end=Math.min(at+size,full.length-1);
      assert.deepEqual(next.content,full.slice(at,end===full.length-1?full.length:end));
      at+=next.content.length;
      assert(next.content.length>0&&at<=full.length);
      token=next.headers.get('bdp-cursor');
    }
    assert.equal(at,full.length);
  }
  assert.deepEqual(await linesAt('-/changes'),before);
  return ['server-order-baseline','every-page-bound-distinct','all-revisions-not-restarted','enumeration-delta-exact','malformed-and-duplicate','before-at-cut-after','export-offset-not-reframed','no-resource-effects'];
}

export async function relations({scope}){
  const f=scope('writer');
  const show=async name=>(await f('GET',name,200)).content;
  const put=async (name,value)=>(await f('PUT',name,200,value)).content;
  const [a,b,c]=['rel-check/a','rel-check/b','rel-check/c'];
  for(const name of [a,b,c])await put(name,item(name));
  const target='rel-check/first';
  const second='rel-check/second';
  const edge=(s,t)=>({type:'dependency/ready-affecting/hard-blocking/blocks',body:{source:{id:s},target:{id:t}}});
  const oldA=await show(a),oldB=await show(b);
  const created=await put(target,edge(a,b));
  const first=await show(target);
  assert.deepEqual(first.id,created);assert(first.provenance.committedAt);
  const marker=await put(second,edge(target,c));
  const nested=await show(second);
  assert.deepEqual(nested.id,marker);assert.deepEqual(nested.body,edge(target,c).body);
  assert.deepEqual(await show(target),first);
  const third='rel-check/third';
  await put(third,edge(second,target));
  assert.deepEqual((await show(third)).body,edge(second,target).body);
  const edges=(await f('GET','-/changes',200,undefined,stream)).content;
  await f('DELETE',target,409,undefined,failed('referential-integrity'));
  assert.deepEqual((await f('GET','-/changes',200,undefined,stream)).content,edges);
  assert.deepEqual(await show(target),first);assert.deepEqual(await show(second),nested);
  for(const id of [third,second,target])await f('DELETE',id,200);
  assert.deepEqual(await show(a),oldA);assert.deepEqual(await show(b),oldB);
  assert.deepEqual(await show(target+'?revision='+enc(created.rev)),first);
  return ['edge-owns-provenance','edge-source-and-edge-target','preflight-no-transaction','both-endpoints-frozen','exact-pinned-edge-history'];
}
