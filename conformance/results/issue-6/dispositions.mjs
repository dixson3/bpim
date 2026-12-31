// Read-only reconciliation. Run with Node from the root of the report commit.
// This secondary index cannot modify a qualification decision or rerun a suite.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const root='conformance/results/issue-6/';
const parse=path=>JSON.parse(fs.readFileSync(path,'utf8'));
const lines=path=>fs.readFileSync(path,'utf8').trimEnd().split('\n').slice(1).map(line=>line.split('\t'));
const matrix=lines('conformance/matrix.tsv');
const comparison=parse(root+'release-comparison.json');
const catalog=matrix.map(row=>row[0]);
assert.equal(new Set(catalog).size,3371);
assert.equal(comparison.release,false);
assert.equal(comparison.command,'scripts/check --qualification');
assert.equal(comparison.assessments.length,2);
assert(comparison.assessments[0].end<=comparison.assessments[1].start);
const payloads=['checksums.json','identity.json','process.json','receipts.json','results.json',
  'review.tsv','states.tsv','summary.json','tests.txt'];
const different=payloads.filter(key=>comparison.assessments[0].payload[key]!==comparison.assessments[1].payload[key]);
assert.deepEqual(different,['identity.json']);
assert.deepEqual(comparison.filesDiffering,different);
const specific=new Map([
  ['core/duration-iso8601','No typed duration exchange. Capture an installed producer and contrast uppercase, mixed units, bad digits and a lowercase rejection. Check all positions referencing Duration before restricting its applicability.'],
  ['core/relationship-type-inherited-modifiers','Reflection returns no type descriptor. Provide a real refined relationship type, name its immediate parent, reject incompatible narrowing and test inherited graph and uniqueness restrictions against counterexamples.'],
  ['core/type-ref-served-absolute','Check an installed descriptor with a nested relative destination carried under a different authority and resolve at the recipient.'],
  ['core/bead-schema-wire-form','For each remaining signature form compare authored descriptor, encoded structural term, reflection and consumer behavior, including rejected terms.'],
  ['core/alias','Check the binding predicate against the active registry, then contrast a resource name with a target name if a binding is present.'],
  ['core/call-stream-settlement','Exercise an already-started stream, induce late failure, check exactly one final settlement and read back effects after disconnect.'],
  ['core/changes-position','Compare event ordinals to the SQL ledger across truncation, after, cursor expiration and a reconnect beyond a live tail.'],
  ['core/changes-delivery','Capture a complete stream and its boundaries. Interrupt, reconnect and compare every subsequent position and record to the retained ledger.'],
  ['core/authority-reserved-core-types','Contrast this exact path and authority with a foreign package, pin, creation request, refused attempt and post-request registry.'],
  ['core/show-hidden-reads-as-missing','Use one credential on hidden and absent targets across the named route. Compare status, field presence, validators, response and no effects.'],
  ['core/relationship-is-resource','Verify the named edge identity, pinned representation and both endpoint heads across the exact mutation.'],
]);
const contrast={
  'issue/ready':'Build a dependency blocker and an unblocked twin. Compare exact membership and stable ordering before and after retirement.',
  'issue/claim':'Race two channel principals. Check one winning assignee and one declared loser with one resource advance.',
  'issue/unclaim':'Set a different live assignee and compare guarded refusal with an exact owner match and the cleared head.',
  'issue/close':'Contrast an unresolved prerequisite with an allowed force choice. Check closed timestamp, reason and edge versions.',
  'issue/reopen':'Contrast an active head with a closed one. Check timestamp removal and the independent history of the former state.',
  'stdlib/query':'Intersect predicates over three known records. Sort on a field removed by projection. Prove exact order, requested bound and no effects.',
};
const responseCheck={
  show:'Compare the requested historical pin and served body to an independently saved version.',
  put:'Compare returned identity with the new head and event. Repeat an equivalent body and count commits.',
  patch:'Reapply the patch to the baseline locally and compare the named revision and change record.',
  delete:'Compare affected identities and dry-run output with the committed tombstone set.',
  changes:'Join each frame to the immutable revision ledger and verify ordinal continuity at reconnect.',
  call:'Compare the terminal arm to reflected return and transaction state in both response encodings.',
  create:'Resolve Location and compare requested identity and allocated head with the creation event.',
  enumerate:'Compare filtered heads in order to a separately constructed fixture and exhaust the cursor.',
  revisions:'Match each returned pin to a historical read and check the terminal cursor.',
  export:'Compare every streamed frame against pinned reads at the ordinal, including footer and count.',
  import:'Match every record outcome, absolute ordinal and tally to a destination head and replay.',
};
function dispositions(rootDir){
  const results=parse(rootDir+'results.json');
  const active=new Set(Object.values(results.extra.profiles).flatMap(p=>p.members));
  const sites=results.extra.structure.register;
  const report=lines(rootDir+'review.tsv');
  assert.deepEqual(report.map(r=>r[0]),catalog);
  const summary=parse(rootDir+'summary.json');
  const props=Object.keys(sites).filter(k=>k.startsWith('discrepancy/'));
  assert.deepEqual(summary.packageDiscrepancies,props);
  const client=[...Object.values(results.extra.profiles),...Object.values(results.extra.evidence)].flatMap(g=>g.captures);
  assert.equal(client.length,802);
  for(const [key,sitesForKey] of Object.entries(sites)){
    for(const site of sitesForKey){
      const i=Number(site.slice(7));
      const request=client[i-1];
      assert(request&&site==='client#'+i,site);
      if(key.startsWith('discrepancy/'))assert.equal(request.problem,key.slice('discrepancy/'.length));
    }
  }
  const audit=[];
  const prior=new Map(lines(root+'retry-a/review.tsv').map(r=>[r[0],r[4]]));
  const tally={};
  const cooked=report.map(([key,source,profile,applicability,state,proof,reason],i)=>{
    assert(prior.has(key));
    const [family,part,name,field]=key.split('/');
    const predicate=matrix[i][4];
    const clause=matrix[i][5];
    let kind=state;
    let next=reason;
    const evidence=(text,tag='evidence')=>{kind=tag;next=text;};
    if(state==='open'){
      const parent=key.replace(/\/\d+$/,'');
      const code=props.find(label=>clause.includes(label.slice(label.indexOf('/')+1)));
      if(code&&family==='stdlib'&&!key.startsWith('stdlib/count-')){
        evidence(code+' '+sites[code].join(',')+' refused by the pinned Core ProblemCode. Resolve the package/Core vocabulary conflict with a reviewed binding and replay the corresponding 400 or 422. Keep this source assertion open.','observed-contract-conflict');
      }else if(specific.has(parent)){
        evidence(specific.get(parent));
      }else if(family==='schema'){
        const wire=[name,field].filter(Boolean).join('.');
        if(sites[key]){
          evidence('Observed '+wire+' at '+sites[key].join(',')+'. Compare its value against independent request, discovery or ledger state. Remove or corrupt that field and verify the expected refusal or fallback.','shape-only');
        }else if(part==='issue'||part==='stdlib'){
          evidence('Check '+wire+' against the types and arguments actually reachable through '+part+' members. Require a served instance and a contrasting invalid value if active. Inventory absence alone cannot exclude a stored value.','predicate-review');
        }else{
          evidence('Find a real producer for '+wire+' in an active fixture. Capture a populated instance, boundary contrast and semantic comparison. If unavailable, document the exact triggering branch and demonstrate that it cannot run.','no-structural-witness');
        }
      }else if(family==='input'){
        const param=JSON.parse(clause);
        evidence('Exercise '+part+' '+(param.name??'body')+' with valid, malformed and omitted inputs. Compare parsed result or exact fault and read back the head and feed. Check the relevant profile advertises the control.');
      }else if(family==='reply'){
        assert(responseCheck[part]);
        evidence('Bind '+part+' '+name+' to its declared status, media, and framing. '+responseCheck[part]);
      }else if(family==='binding'){
        evidence('For '+part+' line '+name+' retain the exact method, encoded path and header or frame named by this binding, compare valid and refused exchanges, and link effects where mutable.');
      }else if(family==='argument'||family==='return'||family==='call'){
        const op=key.slice(family.length+1,family==='argument'?key.lastIndexOf('/'):undefined);
        assert(active.has(op)&&contrast[op],key);
        const activity=family==='argument'?'Bind '+key.split('/').at(-1)+' by name and compare omission, wrong kind and a meaningful value':'Compare declared domain, concrete result and refusal against the target state before and after invocation';
        evidence(op+' is installed. '+activity+' on every offering profile, retaining the exact terminal arm. '+contrast[op]);
      }else if(family==='declaration'){
        evidence('Resolve '+part+' source line '+name+' against reflected members and shared type usages. Exercise each installed use with an invalid field or type contrast. Record a negative registry match if all consumers are absent.','predicate-review');
      }else if(family==='issue'){
        evidence('Determine whether the installed Issue mutations and persisted type can trigger '+part+'. Check the computed view and raw heads with a contrary fixture for the exact clause.','predicate-review');
      }else if(family==='stdlib'){
        const installed=part.startsWith('query')?'Active query. Check this exact expression against an independently computed result and a refusal.':'Resolve this clause against query and reflection or another installed consumer before requiring package semantics. Contrast one applicable case with a refused one.';
        evidence(installed,part.startsWith('query')?'evidence':'predicate-review');
      }else if(family==='legacy'){
        evidence('Trace the older reflection registration to a current descriptor and concrete argument or returned member. Establish whether the old surface still binds at this pin.','pin-history');
      }else if(family==='problem'){
        evidence('Trigger '+part+' under the exact active predicate and verify Problem status, type, code and absence of effects. Show the predicate is unreachable if no supported trigger exists.');
      }else if(family==='core'){
        const slice=key===parent?'entire named rule':'fragment '+key.slice(parent.length+1)+' of '+parent;
        const missing=proof!=='none'?'Replay the cited tests and isolate the assertion and contrary observation for ':'Add a focused positive and a contrary wire case for ';
        const note=' Compare the exact response or refusal and any durable delta on each triggering profile.';
        if(['alias','relationship-type','duration','json-schema','selector','type-ref','bead-type','storage-class','unpinned','show-pinned','put-revive'].some(k=>part.startsWith(k))){
          evidence('Resolve '+part+' against the installed scope model, reflected type and feature switch. Document inactive trigger or test the '+slice+' with its exact refusal and state readback.','predicate-review');
        }else{
          evidence(missing+slice+' ('+part+').'+note);
        }
      }else assert.fail(key);
      tally[kind]=(tally[kind]??0)+1;
    }
    if(state!==prior.get(key))audit.push([key,prior.get(key),state]);
    return [key,source,profile,applicability,predicate,prior.get(key),state,kind,proof,next];
  });
  assert.equal(Object.values(tally).reduce((a,b)=>a+b,0),summary.counts.open);
  const tsv=[['key','source','profile','applicability','predicate','prior','decision','disposition','proof','nextCheckOrRationale'],...cooked];
  for(const row of tsv)assert(row.length===10&&row.every(v=>v&&!/[\n\r\t]/.test(v)),row[0]);
  return {text:tsv.map(row=>row.join('\t')).join('\n')+'\n',tally,changed:audit.length};
}
const results=[];
for(const [i,run] of comparison.assessments.entries()){
  const dir=root+'release-'+['a','b'][i]+'/';
  assert.equal(run.status,1);
  assert.deepEqual(Object.keys(run.payload).sort(),payloads);
  const identity=parse(dir+'identity.json');
  assert.equal(identity.source,comparison.source);
  assert.equal(identity.tree,comparison.tree);
  assert.equal(identity.command,comparison.command);
  assert.equal(parse(dir+'summary.json').passed,false);
  for(const [key,hash] of Object.entries(run.payload)){
    const bytes=fs.readFileSync(dir+key);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),hash,key);
  }
  results.push(dispositions(dir));
}
assert.equal(results.length,2);assert.deepEqual(results[0],results[1]);
const a=parse(root+'release-a/identity.json');
const b=parse(root+'release-b/identity.json');
assert.notEqual(a.binaries.client,b.binaries.client);
assert.deepEqual({...a,binaries:{...a.binaries,client:b.binaries.client}},b);
const {text,tally,changed}=results[0];
if(process.argv.includes('--write'))fs.writeFileSync(root+'dispositions.tsv',text,{flag:'wx'});
assert.equal(fs.readFileSync(root+'dispositions.tsv','utf8'),text);
console.log({tally,changed});
