// A finding addresses a particular matrix key. Child keys never inherit their
// parent's result. Evidence numbers are one-based within the named scenario.
import assert from 'node:assert/strict';

export function applyFindings(set,subject,labels,matrix,tests){
  const scenarios=Object.values(subject.extra.evidence);
  const available=new Map(matrix.map(([id,...row])=>[id,row]));
  function rule(key,inputs,reason){
    const proof=[];
    for(const [scene,start,end] of inputs){
      const observed=scenarios[scene];
      assert(observed&&start>=1&&end<=observed.captures.length&&start<=end,key);
      const hits=observed.captures.slice(start-1,end);
      proof.push(`${labels[scene]}#${start}-${end}`);
      const cuts=hits.flatMap(r=>r.cut?[r.cut]:[]);
      if(cuts.length)proof.push(`checksums.json[${cuts[0]}..${cuts.at(-1)}]`);
    }
    assert(available.has(key),key);
    set(key,'covered',proof.join(' + '),reason);
  }
  const core=(name,sources,reason)=>rule('core/'+name,sources,reason);
  const floor=(number,sources,reason)=>rule('section4/'+number,sources,reason);
  const identity=[11,1,26],closed=[14,1,26],link=[15,1,44],shared=[8,1,13];
  const traffic=[4,1,18],terminals=[12,1,26],history=[13,1,14];
  const reload=[10,1,17],window=[7,1,9],boundary=[5,1,15];
  const profile=[0,1,17],guards=[1,1,37],cascade=[3,1,20];
  const sql='Restricted SQL, tests/conformance/ledger.rs, checks old rows remain byte-equivalent, all predecessor and head joins and exact ordered feed references. ';
  floor('1',[identity,link],'Versioned permanent profile. Public id unchanged through replacement and nested path addressing, no reallocation of erased name. Private SQL keys are never used as the local id.');
  floor('2',[closed],'A real content-authority pin survives a full replacement. Attempts to change type and pin each fault 400 with the same head, ledger and feed.');
  floor('3',[closed,identity],'Nested metadata, arrays, booleans and nulls round-trip, client-chosen fields remain data and omitted body members disappear independently on replacement.');
  floor('4',[identity,profile,terminals],'Discovery enumerates durable storage and scope-wide revisions. Ordinary readback is durable, intrinsic operations and capabilities stay outside durable export and refuse revisions.');
  floor('6',[identity,history,reload],'Both kits discover revisions. Local prior head and two restored revisions read by exact pin, empty revision and intrinsic revisions rejected.');
  floor('7',[shared,cascade],sql+'Both updated ids and both retirements share a single marker per action, with both heads observed and one durable commit per action.');
  floor('8',[shared,link,closed],'Feed checks incoming and minted causes, one per change set, including all effects in the operation and cascade. Repeated operation replays without a second frame.');
  floor('9',[identity,shared,guards],sql+'The no-op, same-key replay, stale writes and rejected prefix have zero ledger change. Each committed effect has a distinct persisted version.');
  floor('10',[identity,closed],sql+'Server timestamp, authentic channel principal and client attribution match the original revision. After edit and erase the historical representation is unchanged.');
  floor('13',[[14,18,22]],'Observer receives the same 404 code for an actual inaccessible head and an absent id. Scope controller sees the committed head.');
  floor('1/1',[identity],'Stable path and exact requested id observed on create and subsequent replacement.');
  floor('1/2',[identity],'Same public id on both changed heads and tombstone despite distinct revisions.');
  floor('1/3',[identity],'After successful delete the identical path cannot be reallocated, and the old pinned read still works.');
  floor('4/2',[reload,identity],'Scope declares versioning, durable records retain their prior pins, intrinsic packages reject revision history.');
  floor('5/1',[identity,guards],'Equal JSON with reordered properties keeps its original pin and produces no commit. Changed body and deletion both advance the pin.');
  floor('6/1',[identity,history],'Read original and restored prior revisions after later commits.');
  floor('6/2',[reload],'Capabilities include revisions on reader and writer.');
  floor('14/1',[identity,cascade],'Successful retirement preserves the prior revision, the tombstone and a nonreassignable id.');
  floor('14/2',[identity],'Recreate using the retired id returns identity-taken and leaves the historic input intact.');
  floor('14/3',[identity,link],'Actual retired revision is addressable, untyped and body-null.');

  core('revision-model-versioned-or-unversioned',[reload,identity],'Every provisioned profile declares versioned, a head and its prior pinned state have differing tokens and addressable representations.');
  core('id-model-permanent-or-reusable',[identity,profile],'Permanent is declared and exercised by PUT, CREATE and DELETE on an erased location.');
  core('id-model-declared-not-inferred',[reload],'The anonymous reader and installed writer both provide explicit scope.idModel beside revisionModel.');
  core('scope-capabilities-versioned-requires-permanent',[reload,identity],'Each live scope explicitly pairs versioned with permanent. Reallocation after a tombstone is refused.');
  core('storage-class-revisions-scope-wide',[identity,terminals],'Scope reports versioned. Durable records have distinct retained revisions. Intrinsic members have validation tags only.');
  core('rev-opaque',[identity,link],'Round-trip identifiers without parsing. Two unequal nonnumeric validators produce 412, the server-issued value revalidates.');
  core('rev-changes-with-state',[identity,guards],'Reordered object and full echo keep the same rev without an effect. Substantive replacement and retirement each mint a distinct rev.');
  core('pinned-local-or-digest',[closed,link],'External authority carries an opaque digest-shaped pin and a local resource an opaque server token. Both survive full reads.');
  core('digest-is-rev',[closed],'Absolute authority with digest in Rev is accepted and returned byte-for-byte on the two distinct durable heads.');
  core('unpinned-positions',[terminals],'Core PUT, PATCH, DELETE and revisions take the path id and reject a supplied revision query. No deleteMany in the closed registry.');
  core('show-hidden-reads-as-missing/1',[[14,18,20]],'Paired reads by observer of seeded hidden and unallocated paths return the same missing code.');
  core('show-safe-no-declared-failure',[identity,closed],'Current, conditional, historical and inaccessible point reads have no durable effect. Missing or malformed targets yield only HTTP Problems.');
  core('rep-tombstone-untyped',[link,identity],'Follow the retired revision, require retired=true and body null. Unpinned point reads return 410.');
  core('put-closed-input',[identity,closed],'Refuse an unknown envelope field and requestedId. Ignore forged server fields and echoed provenance. Preserve exact prior version and no transaction. Full replacement drops omitted authored data.');
  core('authority-pin-freezes-type',[closed],'Same absolute authority accepts a new body. A changed authority revision and a changed type are each refused without effects.');
  core('authority-core-authority-value',[terminals,link],'All eight catalog members and intrinsic capabilities use uri, the exact generated Core document and the embedded revision.');
  core('provenance-data-not-evidence',[closed,identity],'Declared label and claimed role keep writer-supplied basis. Forged channel rejected, real actor last, only stable inception carried forward.');
  core('principal-display-name-not-identity',[closed],'A caller-supplied namesake remains distinct from the authenticated URI. Reading the two claimed identities never grants the observer a write.');
  core('timestamp-rfc3339',[identity,closed],'Strict UTC T/Z shape and parseability of created and committed timestamps are checked across create, replacement and retirement.');
  core('package-member-identity-not-ref',[terminals],'Operation body uses pinned uri packageAuthority plus memberName, never a resource id or reference for the member itself.');
  core('package-member-one-namespace',[terminals],'Registry round-trip by package and name, with no facet in path and no duplicate installed member of either kind.');
  core('operation-is-resource',[terminals,[6,8,12]],'Each installed callable resolves at its own path, carries an intrinsic representation and typed signature. A reserved write, intrinsic revision and intrinsic history attempt fault.');
  core('reply-outcome-from-signature',[traffic,terminals,shared],'Scalar and array successes checked against installed descriptors. Declared refusal carries the typed error while a runtime fault carries a Problem. No async descriptor in this fixture.');
  core('outcome-internally-tagged',[terminals,traffic],'Match the actual success, failure and fault tags on their values with the declared payload keys. Echo and claim cover separate operation surfaces.');
  core('problem-rfc9457-members',[profile,guards,traffic],'Every negative probe parses the exact tag URI, media, registered code and retry, requires title/detail and exact HTTP status, and rejects a call reply on a primitive fault.');
  core('problem-http-status-governs',[traffic,terminals],'Status read from fetch before interpreting the code. 400 binding fault, 409 declared refusal and 500 in-band fault are separately asserted.');
  core('problem-fault-out-of-band',[traffic,terminals],'Immediate failure has problem media and no outcome. Dispatched errors carry only the settled terminal arm on the call channel.');
  core('call-addressed-by-path',[traffic,terminals],'Point-read operations and dispatch by the same path. Erased and missing targets refuse before dispatch.');
  core('call-named-arguments',[traffic,terminals],'Typed required issue and optional tags, escaped duplicate names, nonobject arguments, extra, empty and missing names. Refusals preserve feed and head.');
  core('call-dispatch-rule',[traffic,terminals],'No feed on primitive binding failures, explicit domain reply and terminal internal fault after dispatch.');
  core('call-success-always-200',[traffic,terminals,[9,7,9]],'Declared successes and sequence terminal use HTTP 200, no Location. Branch by explicit outcome and separate fault media.');
  core('call-sequence-signature',[terminals,[9,7,9]],'Each installed sequence return is an array. Query emits JSON and JSONL, no duplicate formats, no sequence format on a scalar. Empty stream has one terminal.');
  core('call-stream-retry',[[9,7,9],terminals],'Only read-only query offers a stream. Reissuing the same search in two media preserves order and values without durable effects.');
  core('put-no-change-no-revision',[identity],'Reordered keys and exact representation echo leave head, provenance, transaction, version, feed and SQL effects identical.');
  core('put-full-state-replace',[identity,closed],'After replacing the head, nested omitted properties and omitted metadata disappear and the prior pin remains unchanged.');
  core('change-event-one-per-resource-commit',[shared,cascade,identity],sql+'SQL every ordinary version has one matching effect. Refused and no-change requests leave the same ledger.');
  core('change-event-call-frames-unsafe-only',[traffic,shared,terminals],'Echo, query and reflection leave the stream unchanged. Claim and multi-assignment yield exactly bounded frames, including a no-change declared refusal.');
  core('import-bulk-write',[window,history],'Apply permanent state in two durable prefixes and restore two historical revisions in source order. Read back by both exact pins.');
  core('import-caller-driven',[window,history],'Client sends a prefix, checks the deferred portion absent, resumes from the accepted position, and replays exact ordinals without new effects.');
  core('export-history-unfiltered',[boundary,closed],'Projection refused on revision output, complete durable history includes both revisions and immutable metadata.');
  core('import-backpressure-not-error',[window],'200 acknowledgement assigns 128 ordinals, reports the next deferred, admits it on resumption, and replay adds no changes.');
  core('storage-class-export-durable-only',[closed,terminals],'All exported records durable. Intrinsic typed operation point reads exist independently, but no intrinsic id reaches the stream.');
  core('scope-three-forms',[closed,shared,link],'Anonymous descriptor has an absolute scope, ordinary local references omit scope, emitted subjects carry scope, and intrinsic definitions carry uri authority.');
  for(const [id,field] of [['type','type'],['status','status'],['code','code'],['title','title'],['detail','detail'],['retry','retry']]){
    assert(scenarios[1].captures.some(r=>r.problem&&r.status===412));
    set('schema/core/Problem/'+id,'covered','probes.mjs endpoint + exact problem receipts','fault validation reads '+field+' and checks the actual wire representation');
  }
  // Observations of absence do not establish a positive alias implementation.
  for(const item of ['alias-stored-bead','alias-name-is-id','alias-overlay-resolves-target','alias-single-hop','alias-name-uniqueness']){
    const parent='core/'+item;
    assert(available.has(parent));
    for(const v of Object.values(subject.documents))assert(!('aliases' in v.body.core));
    assert(scenarios[14].captures.some(r=>r.route==='/sys/aliases/name/segment'&&r.problem==='invalid-parameter'));
    set(parent,'excluded','installed registries + protected namespace #15-17','Alias overlay absent on every observed profile. Reserved nested writes and forged alias type rejected; positive overlay laws outside the fixture.');
  }
  for(const id of ['core/id-model-reusable-delete-precondition','section4/1/5','section4/14/4']){
    assert([...Object.values(subject.documents)].every(v=>v.body.scope.idModel==='permanent'));
    set(id,'excluded','discovery and erasure','Reusable-id rule has no instance on any permanent fixture. Deleted name stays unavailable, older pin still reads.');
  }
  const controls=[16,1,49],bounds=[17,1,39];
  core('rev-unchanged-by-json-equality',[identity],'Equal body with reordered fields and echo of server data keep the same id, head, marker, commit count and effect ledger.');
  core('projected-resource-partial-members',[controls,reload],'Writer selects nested body with exclusion taking precedence. Reader omits body and attempts to hide id and type. Identity is retained, full read returns all data and full validator remains unchanged.');
  core('path-string-action-fence',[controls],'Bare fence followed by unknown action returns 404 and no effect. Encoded fence mints the slash-bearing name. A trailing real fence reaches revisions. Only one creation reaches changes.');
  core('authority-follows-revision-model',[closed,link,profile],'Every fixture is versioned. Mutable ordinary body keeps its authority pin, intrinsic authority uses scope uri plus fixed spec revision. An attempted change fails with no new version.');
  core('authority-ad-hoc-never-core-subtype',[controls,link],'A foreign rel with ordinary data persists without endpoint semantics. The same body under the Core authority is refused with no head. A real unqualified relationship protects its endpoint.');
  core('list-condition-field-path-array',[controls],'Nested and literal dotted body keys yield opposite exact one-element result sets. Supplying a scalar path instead of segments returns 400.');
  core('import-never-deletes-absent',[controls,history],'Compare the entire unrelated head before and after applying both historical and current-only imports with a disjoint record set.');
  core('import-tombstone-record-minted',[controls,history,window],'Mint record last in the three-revision destination feed with a null body at its own pin. The single-record ordinary import yields 410. Transfer boundaries and prefix counts verified separately.');
  core('operation-effect-markers',[terminals,bounds],'Installed operations expose safe and atomic, no assumed pure or idempotent. Reject forged pure:true with safe:false and preserve representation and changes.');
  core('operation-is-resource/1',[terminals,bounds],'Each catalog path and an authored local operation have their own revision, type, representation and address.');
  core('operation-is-resource/2',[terminals],'Intrinsic id is exactly the full registry path. Location read back independently for every member.');
  core('operation-is-resource/3',[terminals,bounds],'Read the reflected signature and installed markers by point address. The durable implementation is also readable on the resource path.');
  core('package-member-about-single-place',[terminals],'Catalog and descriptor match member-for-member. Installed members have no duplicate about field on either the member or its signature. No installed extern namespace in this profile.');
  core('rep-non-settable-members',[identity,closed,bounds],'Attempt a forged id and service provenance, round-trip server-set fields unchanged, reject these on create. No installed computed authoring fields. Actual creation proposal uses requestedId only.');
  core('outcome-present-means-settled',[terminals,traffic],'Explicit success, domain refusal, terminal stream and runtime fault settle. Duplicate receipt returns prior settled outcome. No transient state accepted by installed terminal assertions.');
  rule('binding/D.2/3223',[profile],'anonymous base, scope, absolute service metadata URL and exact version at the root');
  rule('binding/D.2/3224',[profile],'intrinsic typed metadata envelope at path and 200 response without a token');
  rule('binding/D.2/3226',[profile],'direct route gives the same complete active capability document as the signpost');
  for(const [property,why] of [['memberName','read by last path segment and distinct per authority'],['packageAuthority','absolute package authority with generated spec pin'],['signature','ordered named parameters, required flags, argument references, success and failure'],['produces','explicit formats, no duplicates and a sequence only for a top-level array'],['safe','safe marker compared against the installed registry and incremental feed effects'],['atomic','visible Boolean, protected by two-head SQL and feed readback']]){
    rule('schema/core/Operation/'+property,[terminals,shared],why);
  }
  for(const [key,why] of [['1/4','Body client uses path ids by exact comparison without looking inside the name. Encoded action fence stays local.'],['1/6','Read path and emitted id agree including nested local ids.'],['1/7','Public id and public revisions are consistent with ledger heads and foreign-key joins.'],['6/2','All provisioned scopes advertise revisions explicitly.']]) {
    if(!['6/2'].includes(key))floor(key,[link],why);
  }

  assert(tests.includes('resources/calls::ordinary_http_lifecycle_and_recovery'));
}
