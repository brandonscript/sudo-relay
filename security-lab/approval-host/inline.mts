// Browser fixture only. The key stays in Node. No listener, real enrollment, or sudo.
import assert from 'node:assert/strict';
import { chromium, expect } from '@playwright/test';
import { run } from '../../scripts/integration.mjs';
import { approveOnce } from '../../ui/src/adapter.js';
import { parsePending } from '../../ui/src/protocol.js';

await run(async (html, first, host, rpc) => {
  const browser = await chromium.launch();
  try {
    const call = async (name: string, args: unknown) =>
      (await rpc('tools/call', { name, arguments: args }))['structuredContent'];
    const page = await browser.newPage();
    const origin = 'https://approval.invalid';
    await page.route('**/*', route => {
      const url = route.request().url();
      if (url === origin + '/card') return route.fulfill({ contentType: 'text/html', body: html });
      if (url !== origin + '/') return route.abort();
      return route.fulfill({ contentType: 'text/html', body: '<iframe></iframe>' });
    });
    for (const action of ['share', 'withhold', 'deny', 'expire'] as const) {
      const request = action === 'share' ? first : parsePending(await call('request_execution', { spec: first.envelope.spec }));
      const { id, number } = request.envelope;
      const status = async () => await call('execution_status', { id }) as {
        state: string; output_shared: boolean; outcome: {stdout: string; exit_code: number} | null
      };
      if (action === 'expire') await page.clock.install();
      await page.goto(origin);
      const card = page.frameLocator('iframe');
      const approve = card.locator('#approve');
      const decisions: unknown[] = [];
      await page.exposeFunction(action, (message: unknown) => decisions.push(message));
      await page.evaluate(({request, action}) => {
        const iframe = document.querySelector('iframe')!;
        const frame = iframe.contentWindow!;
        window.addEventListener('message', e => {
          if (e.source !== frame || e.origin !== location.origin) return;
          if (e.data.method === 'ui/initialize') {
            frame.postMessage({jsonrpc:'2.0', id:e.data.id, result:{
              protocolVersion:'2026-01-26', hostInfo:{name:'test',version:'1'}, hostCapabilities:{}, hostContext:{}
            }}, location.origin);
          } else if (e.data.method === 'ui/notifications/initialized') {
            // A tool result alone must never enable approval, even if it asks for button mode.
            frame.postMessage({jsonrpc:'2.0', method:'ui/notifications/tool-result', params:{
              content:[], structuredContent:{...request, confirmation:'button', type:'approval-host-init', origin:location.origin}
            }}, location.origin);
          } else if (['approval-human-decision','approval-human-cancel'].includes(e.data.type)) {
            void (window as unknown as Record<string, (data: unknown) => void>)[action]!(e.data);
          }
        });
        iframe.src = '/card';
      }, {request, action});
      await expect(card.locator('#command')).toContainText('hello signed world');
      await expect(card.locator('#number')).toBeVisible();
      await expect(card.locator('#number')).toBeDisabled();
      await expect(approve).toBeDisabled();
      await expect(card.locator('#cancel')).toBeDisabled();
      await page.evaluate(pending => document.querySelector('iframe')!.contentWindow!.postMessage(
        {type:'approval-host-init', origin:location.origin, pending, confirmation:'button'}, location.origin), request);
      await expect(approve).toBeEnabled();
      await expect(card.locator('#number')).toBeHidden();
      await expect(card.locator('#command')).toContainText('hello signed world');
      await approve.evaluate(el => (el as HTMLButtonElement).click());
      await card.locator('form').evaluate(el => (el as HTMLFormElement).requestSubmit());
      if (action === 'expire') {
        await page.clock.fastForward(301000);
        await expect(approve).toBeDisabled();
        assert.equal(decisions.length, 0);
        assert.equal((await status()).state, 'pending');
        await call('cancel_execution', { id });
        break;
      }
      const share = action === 'share';
      if (share) await card.locator('#share-output').check();
      assert.equal(decisions.length, 0);
      const deny = action === 'deny';
      await (deny ? card.locator('#cancel') : approve).click();
      await expect(approve).toBeDisabled();
      await expect.poll(() => decisions.length).toBe(1);
      if (deny) {
        assert.deepEqual(decisions, [{type:'approval-human-cancel', id}]);
        await call('cancel_execution', { id });
        const result = await status();
        assert.equal(result.state, 'cancelled');
        assert.equal(result.outcome, null);
      } else {
        assert.deepEqual(decisions, [{type:'approval-human-decision', id, number, share_output:share}]);
        const choice = decisions[0] as {number: string; share_output: boolean};
        await approveOnce(request, choice.number, choice.share_output, host);
        await expect.poll(async () => (await status()).state).toBe('complete');
        const result = await status();
        assert.equal(result.output_shared, share);
        assert.equal(result.outcome?.exit_code, 0);
        assert.equal(result.outcome.stdout, share ? 'hello signed world' : '');
      }
      await page.evaluate(id => document.querySelector('iframe')!.contentWindow!.postMessage(
        {type:'approval-host-result', id, ok:true, message:'Recorded'}, location.origin), id);
      await expect(card.locator('#expiry')).toHaveText(deny ? 'Denied' : 'Approved');
      assert.equal(decisions.length, 1);
    }
    console.log('Inline MCP passed: shared, withheld, denied, and locally expired.');
  } finally { await browser.close(); }
});
