// Called only after the installed, unrestricted run and the upstream controls.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdirSync,realpathSync} from 'node:fs';
import {review,verify,digest,read} from './evidence.mjs';

const run=(file,...args)=>execFileSync(file,args,{encoding:'utf8'}).trim();
const hash=file=>digest(readFileSync(file));
const work=process.env.BPIM_QUALIFICATION_DIR;
assert(work && realpathSync(work).startsWith(process.cwd()+'/.h/q-'));
const source=run('git','rev-parse','HEAD');
const tracked=()=>run('git','status','--porcelain','--untracked-files=all');
assert.equal(tracked(),'','qualification requires committed inputs');
assert.equal(read(work+'/source').trim(),source);
const tests=[];
for(const suite of ['resources','restore']){
  const log=read(`${work}/${suite}.log`);
  // The retirement test launches child harnesses between its label and ok.
  // Require every name plus the unfiltered parent summary and command exit.
  const successes=[...log.matchAll(/^test (\S+) \.\.\. /gm)].map(m=>m[1]);
  assert(log.includes(`test result: ok. ${successes.length} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;`));
  tests.push(...successes.map(test=>suite+'/'+test));
}
const json=path=>JSON.parse(read(path));
const subject=json('.h/results.json');
const data={subject,probe:json('.h/process.json'),cuts:json('.h/cuts.json'),tests:tests.sort()};
const {counts,table,passed,unresolved,applicability,required}=review(data);
const checks={
  'missing case':d=>d.subject.rows.pop(),
  'missing explicit DAG fixture':d=>Object.values(d.subject.extra.evidence)[32].captures.pop(),
  'changed sibling contrast':d=>Object.values(d.subject.extra.evidence)[32].captures.find(r=>r.status===409).status=200,
  'missing modifier declaration witness':d=>Object.values(d.subject.extra.evidence)[27].claims.splice(0,1),
  'lost natural identity refusal':d=>Object.values(d.subject.extra.evidence)[27].captures[13].status=200,
  'dropped semantic owner':d=>Object.values(d.subject.extra.evidence)[27].captures[26].status=200,
  'lost alias refusal':d=>Object.values(d.subject.extra.evidence)[22].captures.pop(),
  'inverted phase floor':d=>d.subject.documents.ordinary.body.core.show.selector=true,
  'lost authority normalization':d=>Object.values(d.subject.extra.evidence)[31].captures.at(-3).status=200,
  'wrong profile owner':d=>Object.values(d.subject.extra.evidence)[28].captures[1].profile='writer',
  'undeclared private reader method':d=>d.subject.extra.profiles.reader.members.push('issue/claim'),
  'removed conditional operation fixture':d=>d.subject.extra.profiles.writer.members.splice(0,1),
  'false conditional collapse':d=>d.subject.documents.ordinary.body.core.import.historyRestore=true,
  'missing six producer values':d=>Object.values(d.subject.extra.evidence)[26].captures.splice(0,12),
  'missing envelope field':d=>delete d.subject.extra.structure.register['schema/core/Signature/success'],
  'unsupported graph evidence':d=>Object.values(d.subject.extra.evidence)[27].captures.splice(15,2),
  'dropped projection order':d=>Object.values(d.subject.extra.evidence)[28].captures.pop(),
  'changed query status':d=>Object.values(d.subject.extra.evidence)[28].captures[1].status=422,
  'lost ready contrast':d=>Object.values(d.subject.extra.evidence)[29].captures.splice(30,1),
  'missing number preservation':d=>Object.values(d.subject.extra.evidence)[30].claims.shift(),
  'unexecuted check':d=>d.subject.rows[0].requests=[],
  'duplicate kit':d=>d.subject.kits[1]=d.subject.kits[0],
  'lost capability callback':d=>d.subject.rows.find(r=>r.state==='unverified').requests=[],
  'missing kit obligation':d=>d.subject.kits[0].rows.pop(),
  'missing guard':d=>d.tests.pop(),
  'removed representation':d=>delete d.subject.extra.structure.register['schema/core/Operation'],
  'missing package code':d=>delete d.subject.extra.structure.register['extension/stdlib/malformed-query'],
  'substituted owner':d=>d.subject.extra.structure.register['extension/stdlib/unknown']=['client#219'],
  'missing typed wait':d=>delete d.subject.extra.structure.register['schema/core/Duration'],
  'altered duration refusal':d=>Object.values(d.subject.extra.evidence)[26].captures[13].status=200,
  'missing inherited relationship':d=>Object.values(d.subject.extra.evidence)[27].captures.splice(13,1),
  'omitted inherited effect':d=>Object.values(d.subject.extra.evidence)[27].claims.pop(),
  'cycle accepted':d=>Object.values(d.subject.extra.evidence)[27].captures[16].status=200,
  'lost reader control':d=>d.subject.extra.structure.readerChecks.pop(),
  'lost installed guard':d=>Object.values(d.subject.extra.evidence)[24].captures.splice(9,1),
  'lost projection refusal':d=>Object.values(d.subject.extra.evidence)[19].captures[4].status=200,
  'lost reflection partition':d=>Object.values(d.subject.extra.evidence)[23].claims.pop(),
  'stale profile':d=>d.subject.documents.writer.body.core.import.historyRestore=false,
  'unoffered feature':d=>d.subject.documents.reader.body.core.alias={},
  'unsupported operation':d=>d.subject.extra.profiles.writer.members.push('stdlib/count'),
  'missing fault':d=>Object.values(d.subject.extra.evidence)[1].captures.splice(4,1),
  'failed assertion':d=>d.subject.rows[1].verdict='fail',
  'missing effects':d=>Object.values(d.subject.extra.evidence)[8].claims.pop(),
  'missing invocation':d=>d.subject.kits[1].rows.find(r=>r.id==='core.create.server-id').requests=[],
  'mutated status':d=>d.subject.rows[0].requests[0]='PUT put 202',
  'wrong status association':d=>d.subject.kits[0].requests[0]='GET show 404',
  'missing query proof':d=>Object.values(d.subject.extra.evidence)[9].captures.pop(),
  'failed provision':d=>d.subject.kits[0].lifecycle.provision='fail',
  'failed cleanup':d=>d.subject.kits[1].lifecycle.cleanup='fail',
  'restart skipped':d=>d.subject.kits[0].rows.find(r=>r.id==='core.restart').state='not-applicable',
  'listener survived':d=>d.probe.oldListenerGone=false,
  'wrong executable':d=>d.probe.realExecutable=false,
  'missing database':d=>d.probe.absentDatabaseRejected=false,
  'lost commit':d=>d.probe.postgresReadback=false,
  'process leaked':d=>d.probe.reaped=false,
  'wrong service credited':d=>d.subject.controls[1].wirePasses++,
  'old run':d=>d.subject.extra=null,
  'missing immutable-version proof':d=>d.probe.versionChainDurable=false,
  'unreconciled error register':d=>d.subject.kits[1].requests.push('POST call 503'),
  'discarded history toggle':d=>d.subject.documents.writer.body.core.import.historyRestore=false,
  'false alias overlay':d=>d.subject.documents.reader.body.core.aliases={},
  'missing application-role snapshot':d=>d.cuts.pop(),
  'counterfeit rollback':d=>d.cuts.find(s=>s.changed).changed=false,
  'effect after refusal':d=>d.cuts[1].changed=true,
  'same count but mutated ledger':d=>d.cuts[3].changed=true,
  'head without durable effect':d=>d.cuts.at(-1).counts[3]--,
  'moved probe receipt':d=>Object.values(d.subject.extra.evidence)[1].captures[0].cut++,
  'incomplete shared predicate':d=>Object.values(d.subject.extra.evidence)[10].claims.pop(),
  'missing restored history':d=>Object.values(d.subject.extra.evidence)[13].captures.pop(),
};
for(const [name,mutate] of Object.entries(checks)){
  const copy=structuredClone(data);
  mutate(copy);
  assert.throws(()=>verify(copy),{name:'AssertionError'},name);
}
const archive=read('conformance/stage').match(/revision=([0-9a-f]{40})/)[1];
assert(read('src/lib.rs').includes(`BDP_REVISION: &str = "${archive}"`));
const inputs=['Cargo.lock','Cargo.toml','conformance/subject.json','conformance/inputs.sha256','conformance/adapter.sha256',
  'conformance/matrix.tsv','conformance/expected.json','conformance/adapt.mjs','conformance/drive.mjs',
  'conformance/contracts.mjs','conformance/lineage.mjs','conformance/predicates.mjs','conformance/required.mjs','conformance/boundary.mjs','conformance/traverse.mjs','conformance/rulings.mjs',
  'conformance/kit.mjs','conformance/provider.mjs','conformance/guarantees.mjs','conformance/effects.mjs','conformance/findings.mjs',
  'tests/conformance/main.rs','tests/conformance/ledger.rs','conformance/required-tests.txt','conformance/probes.mjs','conformance/evidence.mjs','conformance/qualify.mjs',
  '.h/pin.tar','.h/node.tar.xz','.h/node','.h/b/conformance/Cargo.lock','.h/b/conformance/gate/tests/gate.rs'];
const binaries={};
for(const [name,file] of Object.entries({daemon:`${work}/installed/bin/bpimd`,client:process.env.BPIM_EXTERNAL_CONSUMER,gate:read('.h/executable').trim()}))binaries[name]=hash(file);
const identity={source,tree:run('git','rev-parse','HEAD^{tree}'),revision:archive,
  provider:read('Cargo.toml').match(/^version = "([^"]+)"/m)[1],
  os:run('uname','-srm'),rust:run('rustc','-Vv'),cargo:run('cargo','--version'),node:process.version,
  postgres:data.probe.postgres,image:run('podman','image','inspect','--format','{{.Id}}','postgres:16-alpine'),
  binaries,inputs:Object.fromEntries(inputs.map(file=>[file,hash(file)])),command:'scripts/check --qualification'};
const receipts=[];
for(const row of subject.rows)receipts.push({id:'gate/'+row.case,observations:row.requests});
for(const k of subject.kits){
  for(const row of k.rows)receipts.push({id:`kit/${k.profile}/${row.id}`,observations:row.requests});
  receipts.push({id:`cleanup/${k.profile}`,observations:k.cleanup});
}
const structure=subject.extra.structure;
const reconcileCounts={'covered':491,fragment:1019,excluded:303,'binding-note':79,metadata:1388,harness:72,supplement:18,static:1};
assert.equal(Object.values(counts).reduce((a,b)=>a+b,0),3371);
assert.equal(new Set(table.map(row=>row.key)).size,3371);
if(passed){
  assert.deepEqual(counts,reconcileCounts);
  assert.equal(required.length,0);
  assert.equal(Object.keys(unresolved).length,0);
  for(const entry of table){
    assert(entry.proof&&entry.proof!=='none'&&!entry.reason.includes('outstanding'),entry.key);
  }
}
const summary={passed,counts,structuralSites:Object.keys(structure.register).filter(k=>k.startsWith('schema/')).length,
  packageProblems:Object.keys(structure.register).filter(k=>k.startsWith('extension/')),
  clientRequests:[...Object.values(subject.extra.profiles),...Object.values(subject.extra.evidence)].reduce((n,g)=>n+g.captures.length,0),unresolved,applicability,required,total:table.length,tests:tests.length,gate:subject.rows.length,
  effectsCompared:data.cuts.length-1,authenticatedLedgerReadback:data.probe.versionChainDurable,
  section4Outstanding:table.filter(row=>row.key.startsWith('section4/')&&row.state==='open').map(row=>row.key),
  operations:subject.denominator.length,kits:subject.kits.map(k=>({profile:k.profile,exit:k.exit,pass:k.rows.filter(r=>r.state==='pass').length,excluded:k.rows.filter(r=>r.state==='not-applicable').length})),
  controls:Object.keys(checks),prerequisites:['fmt','locked Clippy','workspace tests','release','package','clean install','PostgreSQL script','external consumer','distribution twice','inventory comparison','live controls']};
assert.equal(tracked(),'');
const dest=work+'/evidence';mkdirSync(dest);
function save(name,contents){
  assert(!/127\.0\.0\.1|localhost:|Bearer |\/home\/|postgres(?:ql)?:\/\/|\.momotron|[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12}/i.test(contents),name);
  writeFileSync(dest+'/'+name,contents);
}
for(const [file,value] of Object.entries({identity,summary,receipts,process:data.probe,checksums:data.cuts,results:subject}))save(file+'.json',JSON.stringify(value,null,2)+'\n');
save('tests.txt',tests.join('\n')+'\n');
save('review.tsv',['key\tsource\tprofile\tapplicability\tstatus\tproof\treason',...table.map(row=>Object.values(row).join('\t'))].join('\n')+'\n');
save('states.tsv',read('.h/states.tsv'));
console.log(JSON.stringify(summary));
if(!passed){
  console.error('Qualification withheld. Inspect review.tsv for outstanding evidence.');
  process.exitCode=1;
}
