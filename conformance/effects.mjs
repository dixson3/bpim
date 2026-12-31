// Independent before/after accounting. The ordinal is local to the scenario,
// not a global receipt order. Every unspecified step is an exact no-change
// comparison of whole rows, including unchanged counts with modified contents.
import assert from 'node:assert/strict';
const single=[1,1,1,1,0];
const update=[1,1,0,1,0];
const settled=[1,0,0,0,1];
// Commit, version, head, effect and receipt deltas, in that order.
const plan={
  'Scope-specific limits and call-site refusals':{},
  'Visibility, tombstone restoration and profile controls':{},
  'Identity and causal boundaries on durable ordinary scopes':{2:single,3:single,4:single,7:single,12:update,16:single,20:single,24:update,25:update},
  'Authority, attribution and closed writes':{9:single,23:update},
  'Signpost and capabilities':{},
  'Create, conditional reads and stable guards':{1:[1,1,1,1,1],25:update,36:update},
  'Enumerate condition behavior':{1:single,8:[0,0,0,0,1]},
  'Delete, revision guards and erased operations':{1:single,7:[1,2,0,2,0],18:single,19:update},
  'Dispatch and effects':{1:single,11:[1,1,0,1,1],16:settled},
  'Transfer cuts and framed refusal':{},
  'Revision refusals and referential preflight':{},
  'Windowed import and durable prefix':{2:[127,127,127,127,1],5:[4,4,4,4,1]},
  'Shared ordinary transaction':{1:single,2:single,8:[1,2,0,2,1]},
  'Installed paths and negative diagnostics':{},
  'Permanent identity, durable state and actual causes':{2:single,14:update,17:update},
  'Reflected contracts and terminal arms':{20:single,21:settled,22:single,23:settled},
  'Restore and current-only refusal on distinct profiles':{},
};
export function checkCuts(cuts,evidence){
  assert.equal(cuts.length,289);
  assert.deepEqual(cuts[0],{changed:false,counts:[0,0,0,0,0]});
  const used=[];
  for(const [label,group] of Object.entries(evidence)){
    group.captures.forEach((response,idx)=>{
      if(response.profile!=='assertions'){
        assert(!Object.hasOwn(response,'cut'));
        return;
      }
      const ordinal=response.cut;
      assert.equal(ordinal,used.length+1,label);
      const before=cuts[ordinal-1];
      const after=cuts[ordinal];
      const expected=plan[label][idx+1];
      assert.equal(after.changed,Boolean(expected),label+' #'+(idx+1));
      if(expected){
        assert(!response.problem);
        if(response.method==='GET')assert.equal(expected[0],0);
      }
      assert.deepEqual(after.counts,before.counts.map((v,i)=>v+(expected?.[i]??0)),label+' #'+(idx+1));
      used.push(ordinal);
    });
  }
  assert.equal(used.length,cuts.length-1);
}
