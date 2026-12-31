// Effective constraints for the ordinary fixture. Consume the upstream
// declarations independently of the Rust validators and their registry.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const issue=readFileSync('.h/b/specs/generated/packages/issue.lumen','utf8');
const core=readFileSync('.h/b/specs/generated/core.lumen','utf8');
const stream={lines:true};
const reject=problem=>({problem});
const task=title=>({type:'issue/task',body:{title,status:'open',priority:1}});
const relation=(type,source,target)=>({type,body:{source:{id:source},target:{id:target}}});
const hard='dependency/ready-affecting/hard-blocking/';
const blocks=hard+'blocks';

export function declarations(input){
  assert(input.includes('type Gate is Issue {'));
  assert(/type Gate is Issue \{[^}]*timeout\?:\s*Duration,/.test(input));
  const rules=new Map([['resource',{scope:'resource'}],['Issue',{scope:'Issue'}]]);
  const root={lineage:['rel'],integrity:'dangle',source:'resource',target:'resource',unique:null,acyclic:false,symmetric:false,reflexive:false};
  const types=new Map([['rel',root]]);
  const definition=/^(?:abstract )?type (\w+) is (.+?) \{/gm;
  for(const [,label,base] of input.matchAll(definition)){
    const ancestor=label==='Dependency'?'rel':base.split(/[ ,]/)[0];
    if(!types.has(ancestor))continue;
    const parent=types.get(ancestor);
    const current={...parent,lineage:[...parent.lineage,label]};
    if(base.includes('unique'))current.unique??=label;
    if(base.includes('acyclic'))current.acyclic=true;
    const ends=/rel<(\w+), (\w+)>/.exec(base);
    if(ends){
      for(const [side,name] of [['source',ends[1]],['target',ends[2]]]){
        assert(rules.has(name)&&['resource',name].includes(parent[side]));
        current[side]=name;
      }
    }
    const annotation=input.slice(0,input.indexOf('type '+label+' is ')).split('\n').at(-2);
    if(label==='ReadyAffecting'){
      assert.equal(annotation,'/// referential-integrity: cascade');
      current.integrity='cascade';
    }
    types.set(label,current);
  }
  assert.deepEqual(types.get('Blocks'),{lineage:['rel','Dependency','ReadyAffecting','HardBlocking','Blocks'],source:'Issue',target:'Issue',integrity:'cascade',unique:'Dependency',acyclic:true,reflexive:false,symmetric:false});
  assert.deepEqual(types.get('WaitsFor'),{...types.get('Blocks'),lineage:['rel','Dependency','ReadyAffecting','HardBlocking','WaitsFor'],acyclic:false});
  assert.equal(types.get('Related').integrity,'dangle');
  assert.equal(types.get('Related').target,'resource');
  assert.equal(types.get('Related').unique,'Dependency');
  return types;
}
export async function timeoutProfile({scope}){
  declarations(issue);
  const original=readFileSync('.h/b/specs/generated/packages/issue.lumen','utf8');
  for(const token of ['timeout?:','unique rel<Issue, resource>','referential-integrity: cascade','type HardBlocking is ReadyAffecting','acyclic rel<Issue, Issue>']){
    assert(original.includes(token));
    assert.throws(()=>declarations(original.replace(token,'altered')),{name:'AssertionError'},token);
  }
  assert(core.includes('type Duration is string'));
  const client=scope('writer');
  const key='effective-wait';
  const row=timeout=>({...task('waiting'),type:'issue/gate',body:{...task('waiting').body,timeout}});
  const get=async id=>(await client('GET',id,200)).content;
  const feed=async()=> (await client('GET','-/changes',200,undefined,stream)).content;
  const pins=[];
  const good=['P30D','PT15M','P1DT12H','P2W','P1Y2M3DT4H5M6S','PT0S'];
  for(const value of good){
    const pin=(await client('PUT',key,200,row(value))).content;
    assert.equal(pin.id,key);assert(!pins.includes(pin.rev));pins.push(pin.rev);
    const actual=await get(key);
    assert.deepEqual(actual.id,pin);assert.deepEqual(actual.body,row(value).body);
    assert.equal(actual.type,'issue/gate');
  }
  const baseline=await feed();
  assert.deepEqual(baseline.slice(-good.length).map(e=>(e.representation??e.content.representation).body.timeout),good);
  for(const invalid of ['PT','P','pt15m','P1d','P1S','P2W1D','P1DT','PT3M2H','P0.1D','p5D',1,null]){
    await client('PUT',key,400,row(invalid),reject('validation-failed'));
  }
  const bad=[{op:'replace',path:'/body/timeout',value:'pt1s'}];
  await client('PATCH',key,400,bad,{type:'application/json-patch+json',...reject('validation-failed')});
  assert.deepEqual(await feed(),baseline);
  const versions=(await get(key+'/-/revisions')).items;
  assert.equal(versions.length,pins.length);
  for(const [i,pin] of pins.entries()){
    const served=await get(key+'?revision='+encodeURIComponent(pin));
    assert.equal(served.body.timeout,good[i]);
    assert.equal(versions.find(r=>r.id.rev===pin).body.timeout,good[i]);
  }
  assert.equal((await get(key)).id.rev,pins.at(-1));
  return ['typed-issue-gate','six-distinct-typed-revisions','uppercase-grammar','thirteen-rejections-no-feed','all-revisions-and-records'];
}
export async function inherited({scope}){
  const types=declarations(issue);
  assert.equal(types.get('Blocks').unique,types.get('Related').unique);
  const client=scope('writer');
  const save=async(id,value)=>(await client('PUT',id,200,value)).content;
  const read=async id=>(await client('GET',id,200)).content;
  const feed=async()=> (await client('GET','-/changes',200,undefined,stream)).content;
  const ids=['mod-a','mod-b','mod-c','mod-d'];
  for(const id of ids)await save(id,task(id));
  const [a,b,c,d]=ids;
  const heads=async()=>{
    const rows=[];
    for(const id of ids)rows.push(await read(id));
    return rows;
  };
  const before=await heads();
  const edge=relation(blocks,a,b);
  const first=(await client('POST','-/create',201,edge)).content;
  assert.match(first.id,/^dependency-[0-9a-f]{64}$/);
  assert.deepEqual((await read(first.id)).body,edge.body);
  const second=await save('ordered-edge',relation(blocks,b,c));
  const root=await feed();
  const inheritedKey=relation('dependency/related',a,b);
  await client('PUT','duplicate-kind',409,edge,reject('identity-taken'));
  await client('PUT','sibling-kind',409,inheritedKey,reject('identity-taken'));
  await client('PUT','alias-of-pair',409,{...edge,body:{...edge.body,source:{id:a,scope:process.env.writer}}},reject('identity-taken'));
  await client('PUT','self-edge',400,relation(blocks,d,d),reject('validation-failed'));
  await client('PUT','closing-edge',400,relation(blocks,c,a),reject('validation-failed'));
  assert.deepEqual(await feed(),root);
  assert.deepEqual((await read('ordered-edge')).id,second);
  assert.deepEqual(await heads(),before);
  const child=hard+'waits-for';
  await save('inherited-edge',relation(child,c,d));
  await save('dangling-edge',relation('dependency/related',b,d));
  const stable=await feed();
  await client('DELETE',d,409,undefined,reject('referential-integrity'));
  assert.deepEqual(await feed(),stable);
  const removed=(await client('DELETE',d+'?cascade=true',200)).content;
  assert.equal(removed.cascaded.length,1);
  assert.equal(removed.cascaded[0].id,'inherited-edge');assert(removed.cascaded[0].rev);
  await client('GET','inherited-edge',410,undefined,reject('resource-erased'));
  assert.deepEqual((await read('dangling-edge')).body,relation('dependency/related',b,d).body);
  assert.deepEqual((await feed()).slice(stable.length).map(v=>v.subject.id).sort(),[d,'inherited-edge'].sort());
  const secondScope=scope('ordinary');
  for(const id of [a,b])await secondScope('PUT',id,200,task(id));
  const again=(await secondScope('POST','-/create',201,inheritedKey)).content;
  assert.equal(first.id,again.id);
  return ['pinned-parent-chain','pair-across-subtypes','canonical-local-pair','same-key-two-scopes','self-and-three-node-cycle-refused','inherited-restrict-before-commit','child-reaped-sibling-dangles','typed-heads-unchanged'];
}

export async function refinements({scope}){
  const rules=declarations(issue);
  const client=scope('writer');
  const ledger=async()=> (await client('GET','-/changes',200,undefined,stream)).content;
  const get=async name=>(await client('GET',name,200)).content;
  const put=async(name,model)=>client('PUT',name,200,model);
  const ids=['typed-rel-x','typed-rel-y','typed-rel-z'];
  const [x,y,z]=ids;
  for(const name of ids)await put(name,task(name));
  for(const [index,[name,kind]] of [['ParentChild','dependency/ready-affecting/parent-child'],['ConditionalBlocks',hard+'conditional-blocks']].entries()){
    const spec=rules.get(name);
    assert(spec.acyclic&&spec.unique==='Dependency'&&spec.integrity==='cascade');
    const first='refinement-first-'+index,second='refinement-second-'+index;
    await put(first,relation(kind,x,y));await put(second,relation(kind,y,z));
    const prior=await ledger();
    await client('PUT','refinement-last-'+index,400,relation(kind,z,x),reject('validation-failed'));
    await client('PUT','refinement-cross-'+index,409,relation('dependency/related',y,z),reject('identity-taken'));
    assert.deepEqual(await ledger(),prior);
    await client('DELETE',first,200);await client('DELETE',second,200);
    await client('GET',first,410,undefined,reject('resource-erased'));
  }
  const members=await get('sys/packages/issue/ready');
  const samePair=relation('dependency/related',x,members.id.id);
  const ordinary=await put('intrinsic-reference',samePair);
  assert.deepEqual((await get('intrinsic-reference')).id,ordinary.content);
  const point=await ledger();
  const remote={scope:'uri',id:'https://independent.invalid/features',rev:'v1'};
  const mirror={...samePair,authority:remote};
  await put('isolated-package',mirror);
  assert.deepEqual((await get('isolated-package')).authority,remote);
  const appended=(await ledger()).slice(point.length);
  assert.equal(appended.length,1);assert.equal(appended[0].subject.id,'isolated-package');
  return ['two-declared-dags','two-acyclic-refusals','two-sibling-collisions','both-effects-absent','parent-resource-endpoint','unrelated-provider-has-own-key'];
}
