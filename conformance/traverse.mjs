// Validate replies before discarding the transport representation. Only the
// successful branch of a union may contribute locations to the public index.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const load=path=>JSON.parse(readFileSync(path,'utf8'));
const root='.h/b/specs/generated/';
const api=load(root+'openapi/core.openapi.json');
const schema=load(root+'schema/core.schema.json').$defs;
// Core.md:1441 delegates only the code slot to its owning extension.
const coreText=readFileSync(root+'core.md','utf8');
const stdlib=readFileSync('.h/b/specs/src/packages/stdlib/stdlib.lumen.md','utf8');
const kit=readFileSync('.h/b/scripts/v02-provider-kit/runner.mjs','utf8');
export function faultOwners(sources){
  assert(sources.core.split('\n')[1440].includes('whichever register owns its code'));
  const codes=new Map([['malformed-query',400],['query-capability-unsupported',422]]);
  for(const [name,status] of codes){
    assert(sources.package.includes('`'+name+'`'),name);
    assert(sources.kit.includes('['+status+'], "'+name+'"'),name);
    assert(!walk(schema.ProblemCode,name,new Set()));
  }
  assert(sources.package.includes('faults `malformed-query`'));
  assert(sources.package.includes('| `query-capability-unsupported` |'));
  return codes;
}
const issueSchema=load(root+'schema/issue.schema.json').$defs;
assert.equal(issueSchema.Gate.properties.timeout.$ref,'core.schema.json#/$defs/Duration');
const methods=new Map();
for(const [template,group] of Object.entries(api.paths)){
  for(const [verb,operation] of Object.entries(group)){
    if(operation.operationId)methods.set(operation.operationId,{template,verb:verb.toUpperCase(),operation});
  }
}
assert.equal(methods.size,11);
function refOf(ptr){
  const seg=ptr.split('/');
  assert(['#/$defs/'+seg.at(-1),'#/components/schemas/'+seg.at(-1)].includes(ptr));
  const name=seg.at(-1);
  assert(Object.hasOwn(schema,name),name);
  return name;
}
const types={
  string:x=>typeof x==='string',number:Number.isFinite,integer:Number.isInteger,
  boolean:x=>typeof x==='boolean',null:x=>x===null,array:Array.isArray,
  object:x=>x!==null&&typeof x==='object'&&!Array.isArray(x),
};
const formats={
  uri:v=>URL.canParse(v)&&new URL(v).protocol.length>1,
  'date-time':v=>/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(v)&&Number.isFinite(Date.parse(v)),
  duration:v=>/^P(?:\d+W|(?=\d|T\d)(?:\d+Y)?(?:\d+M)?(?:\d+D)?(?:T(?=\d)(?:\d+H)?(?:\d+M)?(?:\d+S)?)?)$/.test(v),
};
function walk(node,value,record,depth=0){
  assert(depth<128,'contract recursion');
  if(node===false)return false;
  if(node===true)return true;
  if(node.$ref){
    const key=refOf(node.$ref);
    if(!walk(schema[key],value,record,depth+1))return false;
    record.add('schema/core/'+key);
    for(const name of Object.keys(schema[key].properties??{})){
      if(Object.hasOwn(value,name))record.add('schema/core/'+key+'/'+name);
    }
  }
  if(node.type&&!types[node.type](value))return false;
  if(Object.hasOwn(node,'const')&&node.const!==value)return false;
  if(node.enum&&!node.enum.includes(value))return false;
  if(node.format&&!formats[node.format](value))return false;
  if(node.pattern&&!new RegExp(node.pattern,'u').test(value))return false;
  if(node.not&&walk(node.not,value,new Set(),depth+1))return false;
  if(node.oneOf){
    const matches=[];
    for(const option of node.oneOf){
      const sub=new Set();
      if(walk(option,value,sub,depth+1))matches.push(sub);
    }
    if(matches.length!==1)return false;
    for(const path of matches[0])record.add(path);
  }
  if(Array.isArray(value)){
    if(node.minItems&&value.length<node.minItems)return false;
    if(node.uniqueItems&&new Set(value.map(x=>JSON.stringify(x))).size!==value.length)return false;
    if(node.items&&!value.every(v=>walk(node.items,v,record,depth+1)))return false;
  }
  if(types.object(value)){
    if(node.required?.some(name=>!Object.hasOwn(value,name)))return false;
    for(const [key,child] of Object.entries(value)){
      const desc=Object.hasOwn(node.properties??{},key)?node.properties[key]:node.additionalProperties;
      if(desc!==undefined&&!walk(desc,child,record,depth+1))return false;
    }
  }
  return true;
}
const record=Object.create(null);
const transmitted=new Set();
function check(category,input,label,base,wire=true){
  const keys=new Set();
  const approved=walk({$ref:'#/$defs/'+category},input,keys);
  assert(approved,`${label}: ${category} violates its generated representation`);
  if(!wire)return;
  for(const key of keys){
    const links=(record[key]??=[]);
    if(links.length<3&&!links.includes(label))links.push(label);
  }
  if(base)for(const t of [input?.authority,input?.packageAuthority]){
    if(t)absoluteAuthority(t);
  }
}
function absoluteAuthority(owner){
  assert(owner.rev&&owner.id);
  if(owner.scope==='uri'){
    assert(new URL(owner.id).protocol);
  }else{
    const address=new URL(owner.scope);
    assert(['http:','https:'].includes(address.protocol));
    assert(!address.search&&!address.hash&&!address.username&&!address.password);
  }
}
function representation(rep,label,base){
  if(!rep?.id?.id||!Object.hasOwn(rep,'body')||rep.retired)return;
  const name={operation:'Operation',capabilities:'Capabilities'}[rep.type];
  // Core tag spelling alone cannot attach the generated schema to foreign data.
  if(name&&rep.storageClass==='intrinsic')check(name,rep.body,label,base);
  if(rep.type==='issue/gate'&&!rep.authority&&rep.body?.timeout!==undefined){
    check('Duration',rep.body.timeout,label,base);
  }
}
function primitive(req){
  if(req.route==='/')return 'signpost';
  const op=req.route.split('/-/').at(-1);
  if(req.route.includes('/-/')&&methods.has(op))return op;
  return {GET:'show',PUT:'put',DELETE:'delete',PATCH:'patch'}[req.method];
}
const owners=faultOwners({core:coreText,package:stdlib,kit});
export function observe(receipt,data,site,base,request){
  const key=primitive(receipt);
  if(receipt.status===304)return;
  if(methods.has(key))transmitted.add(key);
  if(key==='signpost'){check('ServiceDescriptor',data,site,base);return;}
  const slot=methods.get(key);
  assert(slot&&slot.verb===receipt.method,site);
  if(receipt.status<300&&['put','create','call'].includes(key)){
    const declared=slot.operation.requestBody.content['application/json'].schema;
    check(refOf(declared.$ref),typeof request==='string'?JSON.parse(request):request,site,null);
  }
  if(receipt.problem){
    if(owners.has(data.code)){
      assert.equal(key,'call');
      assert.equal(receipt.route,'/{id}/-/call');
      assert(base&&receipt.media==='application/problem+json');
      assert.equal(receipt.status,owners.get(data.code));
      assert.equal(data.status,receipt.status);
      const definition={...schema.Problem,properties:{...schema.Problem.properties,code:{const:data.code}}};
      assert(walk(definition,data,new Set()),site+' package problem envelope');
      (record['extension/stdlib/'+data.code]??=[]).push(site);
      return;
    }
    check('Problem',data,site,base);return;
  }
  const ok=slot.operation.responses[receipt.status];
  if(receipt.outcome&&receipt.status>=400){check('Reply',data,site,base);return;}
  const entry=ok?.content?.[receipt.media];
  if(receipt.status===201&&!entry){check('ResourceRef',data,site,base);return;}
  assert(entry,site+' '+key+' '+receipt.media);
  const path='reply/'+key+'/'+receipt.status;
  (record[path]??=[]).push(site);
  if(receipt.media==='application/jsonl'){
    for(const [i,value] of data.entries()){
      if(key==='call'){
        if(i===data.length-1)check('Reply',value,site,base);
        continue;
      }
      check(key==='changes'?'ChangeEvent':'ExportRecord',value,site,base);
      if(key==='export')representation(value,site,base);
      if(key==='changes'){
        if(value.subjectAuthority)absoluteAuthority(value.subjectAuthority);
        if(value.representation?.authority)absoluteAuthority(value.representation.authority);
      }
    }
    return;
  }
  const kind=refOf(entry.schema.$ref);
  check(kind,data,site,base);
  if(key==='show')representation(data,site,base);
  if(['enumerate','revisions'].includes(key))for(const rep of data.items)representation(rep,site,base);
  if(key==='call'&&data.outcome.kind==='success'&&receipt.route.includes('/-/call')&&Array.isArray(data.outcome.value)){
    for(const elem of data.outcome.value)if(elem?.signature&&elem.packageAuthority)check('Operation',elem,site,base);
  }
}
// A descriptor reader traverses only installed, served schema positions. A
// type spelling in a user's arbitrary data has no descriptor semantics.
const installedKinds=new Set();
export function inspectDescriptor(body,revision,site){
  assert.equal(body.packageAuthority.scope,'uri');
  assert.equal(body.packageAuthority.rev,revision);
  assert.equal(new URL(body.packageAuthority.id).href,body.packageAuthority.id);
  const visit=value=>{
    if(!types.object(value))return;
    if(value.kind==='ref'&&value.to){
      check('TypeRef',value.to,site,null);
      const owner=value.to.authority;
      assert(owner.scope==='uri'||new URL(owner.scope).href===owner.scope);
      assert(owner.id&&owner.rev);
    }
    for(const child of Object.values(value)){
      if(Array.isArray(child))child.forEach(visit);
      else visit(child);
    }
  };
  const signature=body.signature;
  for(const value of [...signature.parameters.map(p=>p.type),signature.success,...(signature.failure?[signature.failure]:[])]){
    check('BeadSchema',value,site,null);
    const traverse=term=>{
      installedKinds.add(term.kind);
      if(['array','set'].includes(term.kind))traverse(term.element);
      if(term.kind==='ref')assert.equal(Object.keys(term).length,1);
      if(term.kind==='json-type'){
        assert.equal(term.jsonSchema.kind,'inline');
        assert.deepEqual(JSON.parse(term.jsonSchema.text),{});
      }
    };
    visit(value);traverse(value);
  }
}
export function readerControls(reply,principal){
  // Overlay one future tag on each REAL received envelope. Validate the
  // response before classifying; never coerce a future arm into success.
  const accept=(kind,x)=>check(kind,x,'reader mutation',undefined,false);
  const decode=encoded=>{
    const value=JSON.parse(encoded);
    accept('Reply',value);
    if(!['success','failure','fault','canceled'].includes(value.outcome.kind)){
      return {settled:true,unknown:value.outcome};
    }
    return {settled:true,known:value.outcome};
  };
  assert.deepEqual(decode(JSON.stringify(reply)),{settled:true,unknown:reply.outcome});
  const principalInput=JSON.parse(JSON.stringify(principal));
  accept('Principal',principalInput);
  const unknown={...principalInput,trusted:false};
  assert.equal(unknown.basis,'future-attestation-2029');
  for(const arm of ['success','failure','fault']){
    assert.throws(()=>decode(JSON.stringify({...reply,outcome:{kind:arm}})),{name:'AssertionError'});
  }
  assert.throws(()=>accept('Principal',{...principal,basis:{id:'forged'}}),{name:'AssertionError'});
  assert.deepEqual([...installedKinds].sort(),['array','json-type','ref','scalar']);
}

export function traversal(){
  const negative=(name,value)=>assert(!walk(schema[name],value,new Set()),'expected rejection of '+name);
  const accept=(name,value)=>check(name,value,'generated reader',null,false);
  accept('IdentityBasis','future-attestation');
  negative('IdentityBasis',1);
  const future={kind:'future-fate',details:[{unknown:42}]};
  accept('Outcome',future);
  negative('Outcome',{kind:'success'});negative('Outcome',{kind:'failure'});
  negative('Outcome',{kind:'fault'});negative('Outcome',{});
  const readOutcome=encoded=>{
    const arm=JSON.parse(encoded);
    accept('Outcome',arm);
    if(['success','failure'].includes(arm.kind))return arm;
    return {kind:'unrecognized',input:arm};
  };
  assert.deepEqual(readOutcome(JSON.stringify(future)),{kind:'unrecognized',input:future});
  for(const t of ['PT5M','P3W','P9Y','P3DT2H','PT1S'])accept('Duration',t);
  for(const t of ['30D','pt3m','PT','P','P3DT','P1S'])negative('Duration',t);
  for(const code of owners.keys())assert(record['extension/stdlib/'+code]?.length>=5,code);
  const ownerSources={core:coreText,package:stdlib,kit};
  for(const [name,files] of [
    ['missing package register',{package:stdlib.replaceAll('query-capability-unsupported','unregistered')}],
    ['wrong extension status',{kit:kit.replace('[400], "malformed-query"','[403], "malformed-query"')}],
    ['missing ownership',{core:coreText.replace('whichever register owns its code','unknown')}],
  ])assert.throws(()=>faultOwners({...ownerSources,...files}),{name:'AssertionError'},name);
  assert.equal(issueSchema.Gate.properties.timeout.$ref,'core.schema.json#/$defs/Duration');
  assert(record['schema/core/Duration']?.length,'missing typed gate response');
  const known=new Map(readFileSync('conformance/matrix.tsv','utf8').split('\n').slice(1).map(l=>[l.split('\t')[0],l]));
  for(const key of Object.keys(record))if(!key.startsWith('extension/stdlib/'))assert(known.has(key),key);
  return {register:record,media:[...transmitted].sort(),installedKinds:[...installedKinds].sort(),readerChecks:['identity-basis-extension','outcome-extension','missing-known-fields','duration-profile']};
}
