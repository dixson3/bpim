import assert from 'node:assert/strict';
const [,,base,phase]=process.argv;
const local=new URL(base);
assert(!local.search&&!local.hash&&!local.username&&!local.password&&local.pathname.endsWith('/'));
assert(['127.0.0.1','localhost','[::1]'].includes(local.hostname));
assert(['first','after-restart'].includes(phase));
assert(process.env.BPIM_TOKEN);
let count=0;
async function check(){
assert.equal(new URL(base).origin,process.env.BPIM_BASE_URL);
const req=async(path,status=200,records)=>{
  const headers={authorization:`Bearer ${process.env.BPIM_TOKEN}`};
  const options={headers,redirect:'error'};
  if(records){
    const all=[{kind:'export-begin',scope:'https://fixture.invalid/transfer/',cursor:'stable'},...records,{kind:'export-end',count:records.length}];
    headers['content-type']='application/jsonl';options.method='POST';options.body=all.map(r=>JSON.stringify(r)+'\n').join('');
  }
  const url=new URL(path,base);assert(url.href.startsWith(base));
  const reply=await fetch(url,{...options,signal:AbortSignal.timeout(10000)});
  count++;
  const text=await reply.text();assert.equal(reply.status,status,'unexpected transfer response');
  return path==='-/changes'?text:JSON.parse(text);
};
const upload=(query,records)=>req('-/import?'+query,200,records);
if(phase==='first') {
  const feed=await req('-/changes');
  const rows=['ape','bear'].map(id=>({id:{id},type:'issue/task',body:{title:id,status:'open',priority:2}}));
  const dry=await upload('idRoot=review&dryRun=true',rows);
  assert.equal(dry.complete,true);assert.equal(dry.tallies.imported,2);assert.equal(await req('-/changes'),feed);
  assert.equal((await req('review/ape',404)).code,'resource-not-found');
  assert.equal((await upload('idRoot=review',rows)).tallies.imported,2);
  const head=await req('review/ape');assert.equal(head.body.title,'ape');assert.equal((await req('review/bear')).body.title,'bear');
  assert.equal((await req('ape',404)).code,'resource-not-found');
  const boundary=await req('-/changes');assert.notEqual(boundary,feed);
  assert.equal((await upload('idRoot=review&dedup=true',rows)).tallies.skipped,2);
  assert.equal(await req('-/changes'),boundary);
  const stale=structuredClone(head);stale.id.rev='stale';stale.body.title='updated';
  const conflict=await upload('',[stale]);assert.equal(conflict.tallies.conflicts[0].ordinal,2);
  assert.deepEqual(await req('review/ape'),head);assert.equal(await req('-/changes'),boundary);
  const changed=await upload('allowStale=true',[stale]);assert.equal(changed.tallies.imported,1);
  assert.notEqual(await req('-/changes'),boundary);
}
assert.equal((await req('review/ape')).body.title,'updated');
assert.equal((await req('review/ape/-/revisions')).items.length,2);
console.log('Import controls verified',phase,count,'requests');
}
try{await check();}catch{
  console.error('Import comparison failed. Rerun first only in a fresh qualification scope.');
  process.exitCode=1;
}
