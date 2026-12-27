import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import ts from 'typescript';

test('native review card initializes the Apps bridge without an approval route', async () => {
  let connected = 0;
  let mode: unknown;
  let theme: unknown;
  const source = readFileSync(new URL('../src/native-review.ts', import.meta.url), 'utf8');
  const html = readFileSync(new URL('../native-review.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /<(?:button|input|form)\b/);
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText, {
    exports: {},
    require: () => ({
      App: class {
        constructor(_identity: unknown, options: unknown) { mode = options; }
        connect() { connected++; return Promise.resolve(); }
        getHostContext() { return { theme: 'dark' }; }
      },
      applyDocumentTheme: (value: unknown) => { theme = value; },
      applyHostStyleVariables: () => {},
    }),
    document: { querySelector: () => { throw new Error('unexpected failure'); } },
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(connected, 1);
  assert.equal(JSON.stringify(mode), JSON.stringify({ availableDisplayModes: ['inline'] }));
  assert.equal(theme, 'dark');
});

test('native card polls only status and renders completion with text nodes', async () => {
  const { nativeStatus } = await import('../src/native-status.js');
  type Element = { textContent: string; hidden: boolean };
  const elements = new Map<string, Element>();
  const get = (id: string) => { let e = elements.get(id); if (!e) { e = { textContent: '', hidden: false }; elements.set(id, e); } return e; };
  let instance: { ontoolresult?: (params: unknown) => void } | undefined;
  let calls = 0;
  const command = { kind: 'argv', argv: ['/usr/bin/printf', '<img src=x onerror=alert(1)>'] };
  const source = readFileSync(new URL('../src/native-review.ts', import.meta.url), 'utf8');
  vm.runInNewContext(ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText, {
    exports: {}, setTimeout, clearTimeout,
    require: (name: string) => name.includes('native-status') ? { nativeStatus } : {
      App: class {
        constructor() { instance = this; }
        ontoolresult?: (params: unknown) => void;
        connect() { return Promise.resolve(); }
        getHostContext() { return {}; }
        async callServerTool(request: { name: string; arguments: { id: string } }) {
          calls++; assert.equal(JSON.stringify(request), JSON.stringify({ name: 'execution_status', arguments: { id: 'fixture' } }));
          return { structuredContent: { id: 'fixture', state: 'complete', status: { command, machine_name: 'Office' }, output_shared: false, outcome: { exit_code: 0, stdout: 'secret' } } };
        }
      }, applyDocumentTheme() {}, applyHostStyleVariables() {},
    }, document: { getElementById: get },
  });
  instance!.ontoolresult!({ structuredContent: { envelope: { id: 'fixture', spec: { command } } } });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls, 1); assert.equal(get('title').textContent, 'sudo on Office: completed');
  assert.match(get('command').textContent, /<img/); assert.equal(get('output').textContent, '');
  assert.equal(get('output').hidden, true); assert.match(get('output-status').textContent, /off/);
  instance!.ontoolresult!({ structuredContent: { envelope: { id: 'fixture', spec: { command } } } });
  assert.equal(get('title').textContent, 'sudo on Office: completed');
});

test('recovery reads only the original status, never accepts another target, and stops on completion or exhaustion', async () => {
  const { nativeStatus } = await import('../src/native-status.js');
  const source = readFileSync(new URL('../src/native-review.ts', import.meta.url), 'utf8');
  const script = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS } }).outputText;
  for (const recover of [true, false]) {
    const elements: Record<string, {textContent:string, hidden:boolean}> = {};
    const timers: Array<{delay:number, run:()=>void}> = [];
    const requests: string[] = [];
    const get = (id:string) => elements[id] ??= {textContent:'', hidden:false};
    let receive!: (result: unknown) => void;
    const report = (state:string, target = 'paired') => ({
      id:'same', state, status:{target_id:target, machine_name:'Server'},
      output_shared:true, outcome:state === 'complete' ? {exit_code:0,stdout:target} : null,
    });
    vm.runInNewContext(script, {
      exports:{}, document:{getElementById:get},
      setTimeout(run:()=>void, delay:number) { timers.push({run,delay}); return timers.length; },
      clearTimeout() { timers.length = 0; },
      require: (name:string) => name.includes('native-status') ? { nativeStatus } : {
        App:class {
          set ontoolresult(handler:(result:unknown)=>void) { receive = handler; }
          async connect() {}
          getHostContext() { return {}; }
          async callServerTool(request:unknown) {
            requests.push(JSON.stringify(request));
            if (!recover || requests.length === 1) throw Error('offline');
            if (requests.length === 2) return {structuredContent:report('complete','other')};
            if (requests.length === 3) return {structuredContent:report('running')};
            return {structuredContent:report('complete')};
          }
        },
      },
    });
    const initial = {structuredContent:{envelope:{id:'same',machine_id:'paired'}}};
    receive(initial);
    await new Promise(resolve => setImmediate(resolve));
    const delays = [];
    while (timers.length) {
      assert.ok(requests.length < 7);
      const timer = timers.shift()!;
      delays.push(timer.delay);
      timer.run();
      await new Promise(resolve => setImmediate(resolve));
      assert.doesNotMatch(get('output').textContent, /other/);
      if (recover && requests.length === 3) {
        receive(initial);
        assert.equal(get('title').textContent, 'sudo on Server: running');
      }
    }
    assert.deepEqual(delays, recover ? [1000,2000,2000] : [1000,2000,4000,8000,16000]);
    assert.deepEqual([...new Set(requests)], [JSON.stringify({name:'execution_status',arguments:{id:'same'}})]);
    if (recover) {
      assert.equal(get('title').textContent,'sudo on Server: completed');
      assert.equal(get('output').textContent,'paired');
    } else {
      assert.match(get('status').textContent,/Status unavailable/);
    }
  }
});
