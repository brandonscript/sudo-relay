import test from 'node:test';
import assert from 'node:assert/strict';
import { nativeStatus } from '../src/native-status.js';
const statusView = (data: Record<string, unknown>) => nativeStatus({machine_name:'Office', ...data});
const command={kind:'argv',argv:['/usr/bin/printf','<script>hello</script>']};
test('native card tracks completion without exposing withheld output',()=>{
  const pending=statusView({envelope:{id:'id',spec:{command}}});
  assert.equal(pending.title,'Approve sudo on Office');assert.equal(pending.command,'');
  assert.equal(statusView({id:'id',state:'consumed'}).title,'sudo on Office: queued');
  const running=statusView({id:'id',state:'running',status:{command},output_shared:true});
  assert.equal(running.title,'sudo on Office: running');assert.match(running.command,/printf/);
  const outcome={exit_code:0,stdout:'private',stderr:'private stderr',error:'private error'};
  const hidden=statusView({id:'id',state:'complete',status:{command},output_shared:false,outcome});
  assert.equal(hidden.output,'');assert.equal(hidden.errors,'');assert.match(hidden.outputStatus,/off/);
  const shown=statusView({id:'id',state:'complete',status:{command},output_shared:true,outcome:{...outcome,error:null}});
  assert.equal(shown.title,'sudo on Office: completed');assert.match(shown.output,/private stderr/);
});
test('missing results, failure, cancellation, and expiry never claim success',()=>{
  for(const state of ['complete','uncertain'])assert.equal(statusView({id:'id',state}).title,'sudo on Office: outcome unconfirmed');
  assert.equal(statusView({id:'id',state:'expired'}).title,'sudo on Office: expired');
  assert.equal(statusView({id:'id',state:'cancelled'}).title,'sudo on Office: cancelled');
  for(const state of ['cancelled','denied','expired'])for(const shared of [false,true]) {
    const view=statusView({id:'id',state,status:{command},output_shared:shared});
    assert.equal(view.message,'');assert.equal(view.outputStatus,'');assert.equal(view.output,'');
    assert.match(view.command,/printf/);
  }
  assert.equal(statusView({id:'id',state:'complete',outcome:{exit_code:1}}).title,'sudo on Office: failed');
  assert.equal(statusView({id:'id',state:'denied'}).title,'sudo on Office: denied');
  assert.equal(statusView({id:'id',state:'complete',outcome:{exit_code:null,timed_out:true}}).title,'sudo on Office: timed out');
  assert.throws(()=>statusView({}));
});

test('reject mixed references and suppress contradictory output', () => {
  assert.throws(() => statusView({id:'first', state:'complete', status:{execution_id:'other'}}));
  assert.throws(() => statusView({envelope:{id:'id',machine_id:'first'},status:{target_id:'other'}}));
  assert.throws(() => statusView({id:'id',state:'bogus'}));
  const outcome = {stdout:'private', error:'private', exit_code:0};
  for (const state of ['pending','running','consumed','expired','cancelled','denied','uncertain']) {
    const view = statusView({id:'id',state,output_shared:true,outcome});
    assert.equal(view.output+view.errors, '');
    assert.doesNotMatch(view.message, /Exit code/);
  }
  const view = statusView({id:'id',state:'complete',output_shared:true,outcome,
    status:{selected_options:{share_output:false}}});
  assert.equal(view.output+view.errors, '');
});
