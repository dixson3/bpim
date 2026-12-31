import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
const path=name=>'sys/packages/'+name+'/-/call';
const invoke=(client,member,args,status=200,problem)=>client('POST',path(member),status,
  {arguments:args,idempotencyKey:'contract-'+randomUUID()},problem?{problem}:{terminal:true});
const cond=(field,value)=>({kind:'cond',condition:{kind:'compare',field,op:'eq',value}});
const issue=title=>({type:'issue/task',body:{status:'open',title,priority:1}});
const feed=async client=>(await client('GET','-/changes',200,undefined,{lines:true})).content;
const report=async(client,member,args)=>{
  const terminal=(await invoke(client,member,args)).content;
  assert.equal(terminal.outcome.kind,'success');
  return terminal.outcome.value;
};
export async function queries({scope}){
  const query='stdlib/query';
  for(const role of ['ordinary','restricted','reader','writer']){
    const client=scope(role);
    const start=await feed(client);
    const wrong={where:{kind:'any',of:[{kind:'all',of:[]},{kind:'unregistered'}]}};
    await invoke(client,query,wrong,400,'malformed-query');
    await invoke(client,query,{where:{kind:'via',edge:'unregistered'}},422,'query-capability-unsupported');
    await invoke(client,query,{where:{kind:'all',of:[]},limit:0},400,'invalid-parameter');
    const args={where:{kind:'all',of:[]},limit:2};
    const rows=await report(client,query,args);
    assert.equal(rows.length,2);
    const select={include:['/type']};
    if(['reader','writer'].includes(role)){
      assert.deepEqual(await report(client,query,{...args,select}),rows.map(({id,type})=>({id,type})));
    }else{
      await invoke(client,query,{...args,select},422,'query-capability-unsupported');
    }
    assert.deepEqual(await feed(client),start);
  }
  const f=scope('writer');
  const values=[undefined,null,false,true,12,2,'9','é','🔎','é'];
  const names=[];
  for(const [n,value] of values.entries()){
    const id='ordering-'+n;
    const body={sample:'qualified',rank:n};if(value!==undefined)body.value=value;
    await f('PUT',id,200,{type:'rank-check',body});names.push(id);
  }
  const cut=await feed(f);
  const chosen=cond(['body','sample'],'qualified');
  const where={kind:'all',of:[chosen,{kind:'any',of:[{kind:'not',expr:cond(['type'],'dropped')},cond(['type'],'omitted')]}]};
  const sort=[{field:['body','value']},{field:['body','rank'],direction:'desc'}];
  const sequence=[0,1,2,3,5,4,6,9,7,8].map(i=>names[i]);
  const baseline=await report(f,query,{where,sort});
  assert.deepEqual(baseline.map(v=>v.id.id),sequence);
  const subset=await report(f,query,{where,sort,limit:5,select:{include:['/type']}});
  assert.deepEqual(subset,baseline.slice(0,5).map(({id,type})=>({id,type})));
  const reversed=await report(f,query,{where,sort:[{...sort[0],direction:'desc'},sort[1]]});
  assert.deepEqual(reversed.map(v=>v.id.id),[8,9,7,6,4,5,3,2,1,0].map(i=>names[i]));
  await invoke(f,query,{where,sort:[{field:['body'],direction:'other'}]},400,'invalid-parameter');
  assert.deepEqual(await feed(f),cut);
  return ['four-advertisements','all-boolean-arms','checked-even-after-match','registered-extension-faults','mask-policy-per-scope','absence-null-bool-number-text-order','unicode-and-secondary-key','projection-after-limit','no-query-effects'];
}

export async function lifecycle({scope},profiles){
  const f=scope('writer');
  const key='lifecycle-witness';
  const read=async()=> (await f('GET',key,200)).content;
  await f('PUT',key,200,issue(key));
  const before=await read();
  const ref={issue:{id:key}};
  const op=(name,args)=>report(f,'issue/'+name,{...ref,...args});
  const refuse=async(name,args,domain)=>{
    const initial=await read(),events=await feed(f);
    const reply=await invoke(f,'issue/'+name,{...ref,...args},409);
    assert.equal(reply.content.outcome.kind,'failure');
    assert.equal(reply.content.outcome.error.kind,domain);
    assert.deepEqual(await read(),initial);
    const delta=(await feed(f)).slice(events.length);
    assert.deepEqual(delta.map(v=>v.kind),['call-enter','call-leave']);
    assert.deepEqual(delta.at(-1).outcome,reply.content.outcome);
    assert(delta.every(v=>v.callId===reply.content.callId));
  };
  for(const profile of ['ordinary','restricted','reader','writer']){
    const client=scope(profile);
    const ready=await report(client,'issue/ready',{type:'issue/task',excludeType:'issue/bug',limit:1});
    assert(ready.length<=1&&ready.every(row=>row.type==='issue/task'));
    if(profile==='writer')assert(ready.length);
    for(const slug of profiles[profile].members.filter(x=>x.startsWith('issue/'))){
      const absent=slug==='issue/ready'?{limit:'zero'}:{};
      await invoke(client,slug,absent,400,'invalid-parameter');
    }
  }
  const claimed=await op('claim');
  const owned=await read();assert.deepEqual(owned,claimed);
  assert.equal(owned.body.status,'in_progress');assert(owned.body.assignee&&owned.body.startedAt);
  assert.notEqual(owned.id.rev,before.id.rev);
  const actor=owned.body.assignee;
  const list=await report(f,'issue/ready',{assignee:actor,type:'issue/task',excludeType:'issue/bug',limit:1});
  assert.deepEqual(list,[]);
  const filtered=await report(f,'issue/ready',{type:'issue/task',excludeType:'issue/task',limit:1});
  assert.deepEqual(filtered,[]);
  const graph={type:'dependency/ready-affecting/hard-blocking/blocks',body:{source:{id:'issue-anchor'},target:{id:'issue-blocker'}}};
  for(const id of ['issue-anchor','issue-blocker'])await f('PUT',id,200,issue(id));
  const anchor=async()=> (await f('GET','issue-anchor',200)).content;
  const free=await anchor();
  const ready=async()=> (await report(f,'issue/ready',{type:'issue/task'})).some(v=>v.id.id==='issue-anchor');
  assert(await ready());
  await f('PUT','issue-live-block',200,graph);
  assert(!(await ready()));assert.deepEqual(await anchor(),free);
  await f('DELETE','issue-live-block',200);
  assert(await ready());assert.deepEqual(await anchor(),free);
  await refuse('claim',{},'already-claimed');
  await refuse('unclaim',{ifAssignee:'another-actor'},'not-owner');
  const released=await op('unclaim',{ifAssignee:actor});
  assert.deepEqual(await read(),released);assert(!('assignee' in released.body));
  await refuse('unclaim',{},'not-claimed');
  const member={type:'issue/task',body:{title:'child',status:'open',priority:2}};
  await f('PUT','force-child',200,member);
  await f('PUT','force-link',200,{type:'dependency/ready-affecting/parent-child',body:{source:{id:key},target:{id:'force-child'}}});
  await refuse('close',{force:false},'not-closable');
  const closed=await op('close',{closeReason:'done',force:true});
  assert.deepEqual(await read(),closed);assert.equal(closed.body.status,'closed');
  assert.equal(closed.body.closeReason,'done');assert(closed.body.closedAt);
  await refuse('close',{},'already-closed');
  const opened=await op('reopen',{reason:'again'});
  assert.deepEqual(await read(),opened);assert.equal(opened.body.reopenReason,'again');
  assert.equal(opened.body.status,'open');assert(!('closedAt' in opened.body));
  await refuse('reopen',{},'not-closed');
  const history=(await f('GET',key+'/-/revisions',200)).content.items;
  assert.equal(history.length,5);
  for(const version of [before,owned,released,closed,opened]){
    assert.deepEqual(history.find(r=>r.id.rev===version.id.rev),version);
  }
  return ['advertised-members-each-scope','issue-reference-required','closed-failure-dispatch','read-back-every-command','conditional-release','reason-propagation','negative-head-and-terminal-pair','five-historical-versions'];
}

export async function fieldPolicy({scope}){
  const f=scope('writer');
  const label=encodeURIComponent('route-key:with-action');
  const pin=async suffix=>f('GET',label+suffix,200);
  const cuts=async()=> (await f('GET','-/changes',200,undefined,{lines:true})).content;
  const huge='92183372036854775809123456789';
  const raw='{"type":"plain","body":{"precise":'+huge+',"emoji":"🔎","empty":[],"order":[1,true,null]},"metadata":{"cell":{"empty":{}}}}';
  const born=await f('PUT',label,200,raw);
  const base=await pin('');
  assert(base.raw.includes('"precise":'+huge));
  assert.deepEqual(base.content.body.order,[1,true,null]);assert.deepEqual(base.content.metadata.cell.empty,{});
  const validator=JSON.stringify(born.content.rev);
  assert.equal(base.headers.get('etag'),validator);
  const stable=await cuts();
  const equivalent=raw.replace(huge,huge+'0e-1');
  const same=await f('PUT',label,200,equivalent);
  assert.deepEqual(same.content,born.content);assert(!same.headers.has('bdp-transaction'));
  const stale='"stale:unrelated"';
  const patch=[{op:'replace',path:'/body/emoji',value:'updated'}];
  const jsonPatch={type:'application/json-patch+json'};
  for(const [verb,payload,extra] of [['PUT',raw,{}],['PATCH',patch,jsonPatch],['DELETE',undefined,{}]]){
    await f(verb,label,412,payload,{...extra,headers:{'if-match':stale},problem:'revision-mismatch'});
  }
  await f('PUT',label,409,raw,{headers:{'if-none-match':'*'},problem:'identity-taken'});
  await f('GET',label+'?revision='+encodeURIComponent(born.content.rev),200);
  assert.deepEqual(await cuts(),stable);
  const update=await f('PATCH',label,200,patch,{...jsonPatch,headers:{'if-match':validator}});
  assert.notEqual(update.content.rev,born.content.rev);
  const changed=await pin('');
  assert.equal(changed.content.body.emoji,'updated');
  assert.equal(changed.headers.get('etag'),JSON.stringify(update.content.rev));
  assert(changed.raw.includes('"precise":'+huge));
  const older=await pin('?revision='+encodeURIComponent(born.content.rev));
  assert.deepEqual(older.content,base.content);
  const page=(await pin('/-/revisions?limit=1')).content;
  assert(page.cursor);assert.equal(page.items.length,1);
  const invalid=encodeURIComponent(page.cursor.slice(0,-2)+'__');
  await f('GET',label+'/-/revisions?after='+invalid,400,undefined,{problem:'invalid-parameter'});
  const tail=(await pin('/-/revisions?after='+encodeURIComponent(page.cursor))).content;
  assert.deepEqual([page.items[0].id.rev,tail.items[0].id.rev].sort(),[born.content.rev,update.content.rev].sort());
  const changes=(await cuts()).slice(stable.length);
  assert.equal(changes.length,1);assert.equal(changes[0].subject.rev,update.content.rev);
  return ['exact-unbounded-json-token','ordinary-payload-and-metadata','semantic-number-noop','header-guards-three-methods','stale-and-occupied-no-event','one-character-patch-untouched-number','one-new-pin','past-and-current-revision-cursor'];
}

export async function selection({scope}){
  const f=scope('writer');
  const tag='filter-lab';
  const keys=['feature-j','feature-l','feature-n','feature-p'];
  const values=[{value:5,flags:['abc','def'],title:'salt'},{value:10,flags:['abc'],title:'malt'},{value:null,flags:[],title:'peat'},{title:'x'}];
  for(const [i,id] of keys.entries())await f('PUT',id,200,{type:tag,body:values[i]});
  const boundary=await feed(f);
  const encode=value=>encodeURIComponent(JSON.stringify(value));
  const is={kind:'is-type',type:{type:tag},match:'exact'};
  const filters=pair=>'where='+encode([is,...pair]);
  const query=async suffix=>(await f('GET','-/enumerate?'+suffix,200)).content;
  const list=async suffix=>(await query(suffix)).items.map(r=>r.id.id);
  const field=['body','value'];
  const absent={kind:'missing',field};
  const order=[{field}];
  const exercised=new Set();
  const check=async(test,indexes)=>{
    const expr=filters([test]);
    const ids=indexes.map(n=>keys[n]);
    assert.deepEqual(await list(expr),ids);
    const packet=(await f('GET','-/export?'+expr,200,undefined,{lines:true})).content;
    assert.equal(packet[0].filtered,true);assert(!packet[0].projected);
    assert.equal(packet.at(-1).count,ids.length);
    assert.deepEqual(packet.slice(1,-1).map(v=>v.id.id),ids);
    exercised.add(test.kind);
  };
  await check(absent,[3]);await check({kind:'has',field},[0,1,2]);
  await check({kind:'not',condition:absent},[0,1,2]);
  await check({kind:'compare',op:'eq',field,value:null},[2]);
  await check({kind:'compare',op:'ne',field,value:5},[1,2]);
  await check({kind:'compare',op:'gt',field,value:5},[1]);
  const tags=['body','flags'];
  await check({kind:'contains',field:tags,value:'abc'},[0,1]);
  await check({kind:'contains-any',field:tags,values:['xyz','def']},[0]);
  await check({kind:'excludes',field:tags,value:'abc'},[2]);
  for(const [using,pattern] of [['substring','alt'],['glob','?alt'],['regex','^[ms]alt$']]){
    await check({kind:'matches',field:['body','title'],using,pattern},[0,1]);
  }
  const hint=filters([])+'&sort='+encode(order);
  assert.deepEqual(await list(hint),[3,2,0,1].map(i=>keys[i]));
  const first=await query(hint+'&limit=1');assert(first.cursor);
  const after='after='+encodeURIComponent(first.cursor);
  const rest=await list(after+'&limit=3');assert.deepEqual(rest,[2,0,1].map(i=>keys[i]));
  const invalid=async path=>f('GET',path,400,undefined,{problem:'invalid-parameter'});
  await invalid('-/enumerate?'+after+'&'+filters([absent]));
  await invalid('-/enumerate?sort='+encode([{field,direction:'unregistered'}]));
  await invalid('-/enumerate?where='+encode([{kind:'compare',field,op:'eq'}]));
  await invalid('-/enumerate?where='+encode([{kind:'matches',field,pattern:'[',using:'regex'}]));
  const body=(await f('GET','sys/capabilities',200)).content.body;
  exercised.add(is.kind);assert.deepEqual([...exercised].sort(),body.core.enumerate.conditions.toSorted());
  for(const route of ['-/enumerate',keys[0]+'/-/revisions']){
    for(const name of ['include','omit','expand'])await invalid(route+'?'+name+'=x');
  }
  await f('GET','-/export?where='+encode([is])+'&revisions=true',400,undefined,{lines:true,problem:'invalid-parameter'});
  const local={id:'filter-authority',rev:'r1'};
  const item={type:'lab/special',authority:local,body:{authority:local}};
  const id='provable-authority';
  await f('PUT',id,200,item);
  const remote={scope:'uri',id:'urn:bdp:fixture:Policy',rev:'r1'};
  await f('PUT','remote-bound',200,{...item,authority:remote});
  const fresh=await feed(f);
  assert.deepEqual(fresh.slice(0,boundary.length),boundary);
  const served={...local,scope:process.env.writer};
  const where=expr=>'where='+encode([expr]);
  const guard=authority=>({kind:'compare',field:['authority'],op:'eq',value:authority});
  const foreign='remote-bound';
  for(const [value,ids] of [[local,[id]],[served,[id]],[remote,[foreign]],[{...remote,id:remote.id.toLowerCase()},[]]]){
    const parameter=where(guard(value));
    assert.deepEqual(await list(parameter),ids);
    const exportRows=(await f('GET','-/export?'+parameter,200,undefined,{lines:true})).content;
    assert.deepEqual(exportRows.slice(1,-1).map(v=>v.id.id),ids);
    if(ids.length)assert.deepEqual(exportRows[1].authority,ids[0]===id?served:remote);
  }
  assert.deepEqual(await list(where({kind:'is-type',type:{type:'lab',authority:local}})),[id]);
  const compare=v=>'precondition='+encode([guard(v)]);
  await f('PUT',id+'?'+compare(local),200,item);
  await f('PUT',id+'?'+compare(remote),412,item,{problem:'precondition-failed'});
  assert.deepEqual((await f('GET',id,200)).content.body,item.body);
  assert.deepEqual(await feed(f),fresh);
  return ['all-advertised-conditions','absence-versus-null','where-on-enumerate-and-export','exact-predicate-membership','all-match-engines','cursor-retains-order-and-filter','selection-mismatch-refused','unsupported-query-sugar','archive-cannot-slice-filter','no-selection-effects','served-authority-three-primitives','urn-case-preserved','ordinary-body-not-resolved'];
}
