// Separate replication of the operator's installation check. No token,
// daemon origin, revision id, client data or response body appears in output.
import assert from 'node:assert/strict';

const [scope,mode]=process.argv.slice(2);
assert(['first','after-restart'].includes(mode),'expected a scope URL and first or after-restart');
const base=new URL(scope);
assert.equal(base.origin,process.env.BPIM_BASE_URL);
assert(['localhost','127.0.0.1','[::1]'].includes(base.hostname));
assert(!base.username&&!base.password&&!base.hash&&!base.search&&base.pathname.endsWith('/'));
const token=process.env.BPIM_TOKEN;
assert(token,'provide the locally configured fixture owner through BPIM_TOKEN');
let count=0;
const json='application/json';
async function send(method,route,status,body,media=json){
  const url=new URL(route,base);
  assert(url.href.startsWith(base.href));
  const headers={authorization:'Bearer '+token};
  if(body!==undefined)headers['content-type']=media;
  const response=await fetch(url,{method,headers,body:body===undefined?undefined:JSON.stringify(body),
    redirect:'error',signal:AbortSignal.timeout(10000)});
  const bytes=await response.text();
  assert.equal(response.status,status,method+' request '+(count+1));
  count++;
  if(response.headers.get('content-type')?.startsWith('application/jsonl')){
    return bytes.trim().split('\n').filter(Boolean).map(l=>JSON.parse(l));
  }
  return bytes?JSON.parse(bytes):undefined;
}
const get=(path,status=200)=>send('GET',path,status);
const feed=()=>get('-/changes');
const guard=value=>'?precondition='+encodeURIComponent(JSON.stringify([{kind:'compare',field:['body','title'],op:'eq',value}]));
const put=(id,title)=>send('PUT',id,200,{type:'lab/task',body:{title,sub:{a:1,b:2}}});
const change=(title,from,status)=>send('PATCH','scratch'+guard(from),status,
  [{op:'replace',path:'/body/title',value:title}],'application/json-patch+json');
async function initial(){
  const caps=(await get('sys/capabilities')).body.core;
  for(const [op,field] of [['show','selector'],['patch','precondition'],['delete','precondition']]){
    assert.equal(caps[op][field],true,op+' '+field);
  }
  await put('first','Alpha');await put('second','Beta');
  const original=await get('first');
  const projected=await get('first?include=/body/sub,/body/title&omit=/body/sub/b');
  assert.deepEqual(projected.body,{title:'Alpha',sub:{a:1}});assert.deepEqual(projected.id,original.id);
  assert.deepEqual((await get('first?include=/body/sub/a')).body,{sub:{a:1}});
  assert.deepEqual((await get('first?omit=/body/title')).body,{sub:{a:1,b:2}});
  await send('PUT','link',200,{type:'rel/cascade/parallel',body:{source:{id:'first'},target:{id:'second'}}});
  const expanded=await get('link?expand=source,target');
  assert.deepEqual(expanded.body.source,original);
  assert.deepEqual(expanded.body.target,await get('second'));
  assert.equal((await get('link?expand=unknown',400)).code,'invalid-parameter');
  assert.equal((await get('first?include=/body&select=%7B%7D',400)).code,'invalid-parameter');
  await put('scratch','One');
  const before=await feed();
  assert.equal((await change('Two','old',412)).code,'precondition-failed');
  assert.equal((await send('DELETE','scratch'+guard('old'),412)).code,'precondition-failed');
  assert.deepEqual(await feed(),before);
  await change('Two','One',200);
  assert.equal((await get('scratch')).body.title,'Two');
  assert.equal((await send('DELETE','scratch'+guard('One'),412)).code,'precondition-failed');
  assert.equal((await feed()).length,before.length+1);
  await send('DELETE','scratch'+guard('Two'),200);
  assert.equal((await feed()).length,before.length+2);
}
async function durable(){
  assert.equal((await get('first')).body.title,'Alpha');
  assert.equal((await get('link?expand=source')).body.source.body.title,'Alpha');
  assert.equal((await get('scratch',410)).code,'resource-erased');
}
try{
  if(mode==='first')await initial();
  await durable();
  assert.equal(count,mode==='first'?26:3);
  console.log(mode,count,'requests verified');
}catch{
  console.error('Supplementary client stopped in '+mode+' after '+count+' checked responses. Use a new empty scope for a fresh initial pass.');
  process.exitCode=1;
}
