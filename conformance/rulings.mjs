// Issue 6 release. Independent rulings consume the frozen request and claim
// contract only after verify(). Shape observations never entail a rule.
import assert from 'node:assert/strict';

export function adjudicate(subject,decisions,matrix,set){
  const {evidence,profiles,structure}=subject.extra;
  const labels=Object.keys(evidence);
  const rows=new Map(matrix.map(row=>[row[0],row]));
  const groups=[...Object.values(profiles),...Object.values(evidence)];
  const client=groups.flatMap(group=>group.captures);
  const hits=structure.register;
  const anchors=key=>{
    const sites=hits[key];assert(sites?.length,key);
    for(const site of sites){
      const ordinal=Number(site.split('#')[1]);
      assert(Number.isSafeInteger(ordinal)&&client[ordinal-1],site);
      assert.equal(site,'client#'+ordinal);
    }
    return sites.join(',');
  };
  const bind=(key,proof,why)=>{
    assert(rows.has(key),key);
    set(key,'covered',proof,why);
  };
  function group(index){
    assert(evidence[labels[index]]?.captures.length);
    return labels[index]+'#1-'+evidence[labels[index]].captures.length;
  }
  function core(id,sources,why){
    bind('core/'+id,sources.map(group).join(' + '),why);
  }
  core('show-hidden-reads-as-missing',[18,16],'Paired same-reader hidden and absent lookups, revision, page, masks, patch, delete and guards compare exact problem documents and missing validators. Existing id conflicts both roles, absent write forbidden. Owner head and entire feed unchanged.');
  core('authority-reserved-core-types',[22,23,12],'Two mint methods, six fixed paths including nested relationship type, default and explicit Core, core operation, system roots, intrinsic catalog, foreign namespace names and exact event authorities. No installed alias binding.');
  core('rel-relationship-is-resource',[20,23],'Read and update a link, re-read its old revision, compare endpoint heads and the exact subjects of the delta. A second link names the first at either end. Refuse deletion while referenced.');
  core('read-request-floor-controls-honored',[21,7],'Compare every continuation to the corresponding unlimited slice for enumeration, revisions, export and the ordered event suffix. Check the terminal frame separately, plus invalid, duplicate and beyond-end controls.');
  core('import-refuses-projected',[19,13],'Two projected starts, including filtered, get 400 before any prefix. Read the feed and both absent names after each. Filtered whole-resource stream succeeds with same import identity. Compare both records and prior neighbor.');
  core('package-member-abstract',[12,23],'Reflection partitions the installed names by authority and kind, has no type members, refuses abstract kind. Each concrete intrinsic uses operation at its direct path. No base layer in the served path.');
  core('call-credential-terminates',[24,11],'Invalid channel token denied, credential envelope and attempted forwarding handlers refused. Local listener receives zero connections at dispatch. Caller id and channel attestation on the feed, no token in returned documents. Provider proof in src/wire_calls.rs invoke passes parsed arguments and provenance to closed execute, with SQL actor only. No outbound adapter installed.');
  core('bead-schema-wire-form',[12,23,25],'Compare signatures with descriptor reads and execute reflected argument and reply controls. Every installed scalar, array, unconstrained ref and inline schema parsed as the generated tagged arm. No active out-of-subset descriptor or external JSON Schema registration.');
  for(const [id,wire,reason] of [
    ['identity-basis-open-union','IdentityBasis','Read channel-authenticated and writer-supplied principals on the wire. Reserialize an actual principal with an unknown string. Decode without trusting it and reject non-string basis.'],
    ['outcome-open-non-domain-arms','Outcome','Independent reader handles success, failure and 503 fault and preserves the complete added non-domain tag on a received reply. Reject incomplete known arms. Unknown tags introduced by the reader control only.'],
  ]){
    const origin=group(25)+' + '+group(12)+' + '+group(11)+' + '+anchors('schema/core/'+wire);
    bind('core/'+id,origin,reason);
    bind('core/'+id+'/2',origin,reason);
    bind('core/'+id+'/3',origin,'Pinned generated reader accepts the extension on the live envelope mutation with known-arm refusals.');
  }
  // Preserve open predicates for checks without a provider-side trigger.
  assert.deepEqual(hits['schema/core/Duration'].length,3);
  core('type-ref-filter-served-form',[31,23],'Compare local omitted and served absolute authority matches on enumeration and transfer. Contrast a case-sensitive remote URI. Accept the local guard, reject the foreign one, and prove the untyped body and feed invariant.');
  core('duration-iso8601',[26],'Gate.timeout declared by the pinned Issue package. Compare six distinct HTTP heads, their change values and historical pins. Refuse bad units, lowercase, invalid ordering, empty designators, nonstrings and invalid patch without a head or event.');
  assert(!hits['schema/core/TypeRef']);
  core('type-ref-served-absolute',[23,22,12],'Exercise actual relative authority on input. Require absolute address, exact name and pin on returned resource, listing, history, export and both change fields. Foreign URI served unchanged. Read each reflected signature recursively and check no named destination or installed type member. Nested descriptor inheritance is inactive on these profiles.');
  core('type-ref-served-absolute/8',[23,22],'Same local authority resolves on all five surfaces. Foreign authority read, event and export retain the independent URI.');
  core('relationship-type-inherited-modifiers',[27,20,23,32],'Read pinned declarations from Dependency through ReadyAffecting and HardBlocking. Force inherited pair uniqueness across siblings and across scopes, transitive cycle rejection and self-edge rejection. WaitsFor inherits cascade, Related retains dangle. No installed writable descriptor refinement.');
  core('rel-unique-natural-key',[27,15],'Two generated ids from different concrete subtypes on an identical ordered pair agree across scopes. Reject duplicate natural keys under three spellings, preserve both endpoints. Two ordinary non-unique records coexist over the same pair.');
  const members=new Set();
  for(const [name,profile] of Object.entries(profiles)){
    assert.deepEqual(profile.members,subject.extra.profiles[name].members);
    profile.members.forEach(member=>members.add(member));
    const caps=subject.documents[name].body;
    assert.deepEqual(caps.scope.storageClasses,['durable']);
    assert.equal(caps.scope.revisionModel,'versioned');
    assert.equal(caps.scope.idModel,'permanent');
    assert(caps.core.changes&&caps.core.export&&!caps.core.aliases);
  }
  const reason='Verified discovery in all four profiles and targeted refusals. This inactive predicate adds no positive operation credit.';
  const absent=(key,description)=>set(key,'excluded',group(0)+' + '+group(23),description+' '+reason);
  const floor=(number,scenes,detail)=>bind('section4/'+number,scenes.map(group).join(' + '),detail);
  floor('4/1',[0,11,22],'Created heads have durable class and served intrinsic metadata has distinct intrinsic class. No ephemeral class advertised.');
  absent('section4/5/2','Every served scope is versioned.');
  floor('5',[11,1,20],'Versioned profiles only. Body replacement and edge mutation advance the named head. Reordered equivalent bodies retain it, feed cut unchanged. No unversioned scope.');
  floor('11/1',[21,16,7],'Exact visible suffixes and complete ordered feed joined against immutable assertion-scope rows in checksums.json. Includes restoration, operation settlement and rollback contrasts.');
  absent('section4/11/2','All installed scopes expose changes.');
  absent('section4/11/3','The branch requiring internal history in the absence of changes is inactive.');
  floor('11',[21,16,7],'Every discovery document advertises changes. Read back complete bounded feed, transferred revisions and SQL effects, including no commit for refusals. No feedless profile.');
  bind('section4/12',group(21)+' + resources/history::concurrent_export_and_import_restore_authority_and_prefix_integrity','Compare complete records to every continuation and opening change ordinal. Installed race uses exported newest pin and subsequent feed to cover either side of a concurrent update.');
  absent('section4/14/5','Continuation of the reusable identity clause. All profiles have permanent ids.');
  floor('14',[11,15,16],'Permanent deletion retains name, tombstone, historic content and relationship reference. Re-creation conflicts. No reusable scope.');
  core('export-honors-after-and-limit',[21,17],'Traverse each supplied continuation with limits one, two and three, compare item-for-item and bound each window. Invalid bounds rejected.');
  core('import-resumable-ordinals',[7,13],'Stop at 128, next head absent, resume at absolute ordinal 129, full tally, replay has no effect. Complete import replay compared independently.');
  bind('argument/stdlib/query/select',group(25)+' + '+group(17),'Reflected optional select. Refuse invalid include shape. For two limited ordered matches compare only id and type with the same full results. No effects.');
  bind('declaration/stdlib/43',group(25),'Installed optional named parameter accepts a mask and strips stored body and provenance. Malformed mask refused.');
  bind('stdlib/query-result/270',group(25)+' + '+group(17),'Positive bound two on actual ordered results, compare projected and full identities. JSON and framed stream agree.');
  for(const [key,scene,statement] of [
    ['show-hidden-reads-as-missing/2',18,'Eight pairs of existing-resource routes with the same authenticated observer, including both mutation verbs.'],
    ['show-hidden-reads-as-missing/3',18,'Compare each status and complete typed problem, also require 404 before any stream begins.'],
    ['show-hidden-reads-as-missing/5',18,'Compare two create collisions and an attempted upsert as the observer, then reread live head and feed as owner.'],
    ['show-hidden-reads-as-missing/6',18,'Hidden and owner-visible create both produce identity-taken 409, matching visible collisions.'],
    ['authority-reserved-core-types/7',22,'Two write primitives with omitted and explicit pinned authority, exact invalid-parameter and no events.'],
    ['authority-reserved-core-types/9',22,'Each same-spelled path saved with an independent URI and version, then verified by read and event.'],
    ['rel-relationship-is-resource/6',23,'Only the relationship advances when its role changes. Old pinned value is re-read and current event carries new pin and role.'],
    ['rel-relationship-is-resource/7',20,'Read endpoint heads before edge creation and after every retirement. Exact feed subjects exclude endpoint replacement.'],
    ['rel-relationship-is-resource/8',20,'A second edge names the first as source and the third names an edge at both ends. Read back exact bodies and guard delete.'],
    ['read-request-floor-controls-honored/1',21,'Complete ordered slices for four operations and several ceiling values.'],
    ['read-request-floor-controls-honored/2',21,'400 invalid-parameter on malformed continuation, duplicate limit, zero and nonnumeric requests. Additional stream controls in '+group(17)],
    ['read-request-floor-controls-honored/3',21,'Compare each page to its offset and guard exhaustion, token advance and framing explicitly.'],
    ['import-refuses-projected/1',19,'Projection alone and filtered plus projection both refused with exact status and code.'],
    ['import-refuses-projected/2',19,'Filtered whole input with the same two records completes. Compare both readbacks and complete receipt.'],
    ['import-refuses-projected/3',19,'Repeat the same import identity on both refusals and the complete stream. Feed comparison, two absence checks and stable prior version after each refusal.'],
  ])core(key,[scene],statement);
  function field(path,scene,why){
    const key='schema/core/'+path;
    bind(key,group(scene)+' + '+anchors(key),why);
  }
  field('ParameterDeclaration/name',12,'Each reflected argument has a unique name. Invoke by name and contrast missing or empty name before settlement.');
  field('ParameterDeclaration/type',23,'Walk every installed formal, with exact kinds, element and inline JSON checks, then refuse a malformed supplied projection in '+group(25));
  field('ParameterDeclaration/required',12,'Every parameter has an explicit Boolean. Compare mandatory issue argument refusal with optional query omission and acceptance.');
  field('Signature/parameters',25,'Address optional select and limit by the reflected names. Wrong selector shape faults and projected response identities match.');
  field('Signature/success',12,'Every registered scalar and sequence descriptor has its exact declared arm and actual bounded list returned for query.');
  field('Signature/failure',12,'Failure presence agrees with safety across the registry. Compare the declared escape and distinguish a domain refusal from a runtime fault.');
  field('Principal/basis',11,'Stored proposal and channel identity are distinct, ordered and checked individually against an attempted forged channel claim.');
  field('Principal/id',11,'Compare scope-resolved account with the authenticated channel and independently compare submitted id.');
  field('Principal/authority',11,'Compare final channel principal authority with the live service origin.');
  field('ExportBegin/changeOrdinal',21,'Compare the advertised ordinal on every first page to the complete feed length and re-read the feed at the end.');
  field('ExportEnd/count',17,'Check full stream count against records between header and footer, then resume across a final uncharged footer in '+group(21));
  field('Request/arguments',24,'Echo equality over the exact transmitted arguments. Reject credential injection outside the argument map, validate authentication separately.');
  field('Reply/outcome',12,'Require terminal arm, exact correlated status and payload. Non-domain refusal carries its declared code and no successful value.');
  field('ResourceId/rev',20,'Check real current and historic edge pins, read old after deletion, compare heads of both endpoints.');
  field('ResourceId/id',22,'Compare served exact path against each requested foreign-namespace name, then compare absolute event identity.');
  field('ProjectedResource/body',25,'Selector removes the body on exactly the same two identities that return full bodies without the selector.');
  for(const member of ['identity-basis-open-union','outcome-open-non-domain-arms']){
    const samples=group(25)+' + conformance/traverse.mjs readerControls';
    bind('core/'+member+'/4',samples,'Read the pinned generated representation containing an unknown value in a real returned envelope. Confirm known invalid values still fail.');
  }
  const schemaReasons={
    Operation:'point reads agree with reflected member contracts, type, authority and expected closed fields',
    IdentityBasis:'authored versus channel principal checked by identifier, basis, ordering and generated future-tag control',
    Outcome:'wire success, refusal and terminal fault compared by exact arm, code and status with unknown-arm reader contrast',
    BeadSchema:'each installed signature node read and independently consumed, with unexpected variants rejected',
  };
  for(const [name,why] of Object.entries(schemaReasons)){
    const id='schema/core/'+name;
    if(!decisions.has(id))bind(id,anchors(id)+' + '+group(12)+' + '+group(name==='IdentityBasis'?11:25),why);
  }
  // Re-read each declaration block at a signature boundary. Stop on the next
  // declaration, even for private functions or an unrelated type declaration.
  const commands=new Map(Object.entries({
    listReadyWork:'ready',countReadyWork:'ready-count',listBlockedIssues:'blocked',getContext:'context',getStats:'stats',
    claimIssue:'claim',claimNextIssue:'claim-next',releaseIssue:'unclaim',heartbeatIssue:'heartbeat',closeIssue:'close',
    reopenIssue:'reopen',advanceMolecule:'advance',deferIssue:'defer',reclaimIssues:'reclaim',addComment:'comment',
    compareAndSetMetadata:'metadata/compare-and-set',sweepIssues:'sweepIssues',addDependency:'dep/add',removeDependency:'dep/remove',
    listDependencies:'dep/edges',countDependencyEdges:'dep/count',listRelatedIssues:'dep/list',getDependencyTree:'dep/tree',
    listDependencyCycles:'dep/cycles',listBlockingAnnotations:'blocking-annotations',
  }));
  let operation;
  for(const [id,,,,,line] of matrix){
    if(id.startsWith('core/alias-')&&id.split('/').length===3&&!decisions.has(id)){
      assert.equal(decisions.get(id.slice(0,id.lastIndexOf('/')))?.[0],'excluded');
      absent(id,'No alias capability, binding, name resolution or target enumeration. Reserved paths still tested independently.');
    }
    if(['schema/core/Alias','schema/core/Alias/target','schema/core/AliasCaps'].includes(id)){
      assert(!hits[id]);absent(id,'No alias instance or capability payload.');
    }
    if(!id.startsWith('declaration/'))continue;
    const pkg=id.split('/')[1];
    if(!line.startsWith(' ')){
      const symbol=/^(?:readonly operation|fn|command) (\w+)\(/.exec(line)?.[1];
      operation=undefined;
      if(symbol){
        const slug=pkg==='issue'?commands.get(symbol):symbol;
        assert(slug,symbol);operation=pkg+'/'+slug;
        assert(rows.has('call/'+operation),operation);
      }
    }
    if(operation&&!members.has(operation)){
      assert.equal(decisions.get('call/'+operation)?.[0],'excluded');
      absent(id,'Declaration belongs to '+operation+', absent from each registry and the fixture manifest.');
    }
  }
}
