// From a report checkout, verify both installed exports and the earlier ledger.
// Reads only sanitized files. No package runner, server or database is started.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('.',import.meta.url));
const read=p=>fs.readFileSync(root+p,'utf8');
const data=p=>JSON.parse(read(p+'.json'));
const rows=p=>read(p+'.tsv').trimEnd().split('\n').slice(1).map(v=>v.split('\t'));
const sha=content=>createHash('sha256').update(content).digest('hex');
const compare=data('installed-comparison');
const prior=new Map(rows('release-a/review').map(([key,,,,state])=>[key,state]));
const tracked=(...args)=>execFileSync('git',args,{cwd:root,encoding:'utf8'}).trim();
const inventory=rows('../../matrix');
const keys=inventory.map(row=>row[0]);
const subjects=new Map(inventory.map(r=>[r[0],r[5]]));
assert.equal(keys.length,3371);assert.equal(new Set(keys).size,3371);
assert.equal(compare.assessments.length,2);
assert.equal(compare.command,'scripts/check --qualification');
assert.equal(compare.release,true);
assert.equal(compare.tree,tracked('rev-parse',compare.source+'^{tree}'));
assert(compare.assessments[0].end<=compare.assessments[1].start);
const files=['checksums.json','identity.json','process.json','receipts.json','results.json','review.tsv','states.tsv','summary.json','tests.txt'];
const histogram=values=>{
  const map={};for(const k of values)map[k]=(map[k]??0)+1;
  return Object.fromEntries(Object.entries(map).sort());
};
function checkRun(tag,claim){
  const dir='installed-'+tag+'/';
  assert.equal(claim.status,0);assert.equal(claim.verdict,'passed');
  assert.deepEqual(Object.keys(claim.payload).sort(),files);
  for(const name of files){
    assert.equal(sha(fs.readFileSync(root+dir+name)),claim.payload[name],name);
  }
  const identity=data(dir+'identity');
  for(const k of ['tree','source','command'])assert.equal(identity[k],compare[k]);
  for(const [file,expected] of Object.entries(identity.inputs)){
    if(file.startsWith('.h/'))continue;
    const input=execFileSync('git',['show',compare.source+':'+file],{cwd:root+'../../../',maxBuffer:20_000_000});
    assert.equal(sha(input),expected,file);
  }
  const load=suffix=>data(dir+suffix);
  const results=load('results'),summary=load('summary');
  const assessment=rows(dir+'review');
  assert.deepEqual(assessment.map(l=>l[0]),keys);
  assert.deepEqual(histogram(assessment.map(l=>l[4])),summary.counts);
  assert.equal(summary.passed,true);assert.equal(summary.controls.length,69);
  assert.equal(summary.required.length,0);assert.equal(summary.section4Outstanding.length,0);
  assert.deepEqual(summary.unresolved,{});assert.equal(summary.total,3371);
  const byKey=new Map(assessment.map(r=>[r[0],r]));
  const rowsWithScope=[];
  const receipts=[...Object.values(results.extra.profiles),...Object.values(results.extra.evidence)].flatMap(g=>g.captures);
  const status=histogram(receipts.map(r=>Number(r.status)));
  assert.equal(receipts.length,summary.clientRequests);
  assert.equal(summary.clientRequests,1096);
  for(const [key,where] of Object.entries(results.extra.structure.register)){
    assert(where.length,key);
    for(const location of where){
      const i=Number(location.split('#')[1]);assert(location==='client#'+i&&receipts[i-1]);
      if(key.startsWith('extension/stdlib/')){
        const code=key.split('/').at(-1);
        assert.equal(receipts[i-1].problem,code);
        assert.equal(receipts[i-1].status,{'malformed-query':400,'query-capability-unsupported':422}[code]);
      }else assert(byKey.has(key),key);
    }
  }
  for(const [i,[key,src,profile,trigger,decision,proof,reason]] of assessment.entries()){
    assert.deepEqual([key,src,profile,trigger],inventory[i].slice(0,4));
    assert(prior.has(key)&&proof&&proof!=='none'&&reason,key);
    assert(!['open','conflict','failed'].includes(decision),key);
    const parent=decision==='fragment'?proof.split(' + ')[0]:key;
    assert(byKey.has(parent),parent);
    if(decision==='fragment'){
      assert.equal(key.slice(0,key.lastIndexOf('/')),parent);
      assert(['covered','excluded'].includes(byKey.get(parent)[4]));
    }
    if(decision==='metadata')assert(!/^(?:core|route|op|section4)\//.test(key),key);
    if(decision==='covered'&&key.startsWith('schema/'))assert((proof.includes('#')||proof.includes('exact problem'))&&reason.length>22,key);
    rowsWithScope.push([key,prior.get(key),decision,parent,byKey.get(parent)[4],inventory[i][4],subjects.get(key).length,proof]);
  }
  assert.equal(results.rows.length,78);assert(results.rows.every(r=>r.verdict==='pass'));
  assert.equal(results.kits.length,2);assert.equal(results.denominator.length,46);
  assert.equal(load('checksums').length,289);
  assert.equal(results.controls.length,2);
  const ids=results.kits.map(k=>[k.profile,k.rows.length,k.rows.filter(v=>v.state==='pass').length,k.exit]);
  assert.deepEqual(ids,[['read-only',34,26,0],['read-write',72,65,0]]);
  assert.deepEqual(results.extra,JSON.parse(fs.readFileSync(root+'../../expected.json')).extra);
  return {rowsWithScope,status,identity,summary};
}
const [a,b]=compare.assessments.map((result,i)=>checkRun(['a','b'][i],result));
assert.deepEqual(a.rowsWithScope,b.rowsWithScope);assert.deepEqual(a.status,b.status);
assert.deepEqual(a.summary,b.summary);
assert.deepEqual(a.identity.inputs,b.identity.inputs);
const different=files.filter(k=>compare.assessments[0].payload[k]!==compare.assessments[1].payload[k]);
assert.deepEqual(compare.filesDiffering,different);
const changed=Object.keys(a.identity.binaries).filter(k=>a.identity.binaries[k]!==b.identity.binaries[k]);
assert.deepEqual(compare.binaryHashesDiffering,changed);
for(const name of Object.keys(a.identity.binaries))assert(!['daemon','gate'].includes(name)||!changed.includes(name),name);
const index=[['key','previousDecision','decision','predicateKey','predicateDecision','trigger','sourceTextLength','proof'],...a.rowsWithScope];
const text=index.map(row=>row.join('\t')).join('\n')+'\n';
if(process.argv.includes('--write'))fs.writeFileSync(root+'installed-index.tsv',text,{flag:'wx'});
assert.equal(read('installed-index.tsv'),text);
const transitions=histogram(a.rowsWithScope.filter(t=>t[1]!==t[2]).map(t=>t[1]+' → '+t[2]));
console.log({checked:keys.length,producerCredit:a.summary.counts.covered,transitions,status:a.status,different,changed});
