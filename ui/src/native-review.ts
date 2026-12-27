import { App, applyDocumentTheme, applyHostStyleVariables, type McpUiHostContext } from '@modelcontextprotocol/ext-apps';
import { nativeStatus } from './native-status.js';
const app = new App({ name: 'sudo-relay', version: '0.1.0' }, { availableDisplayModes: ['inline'] });
let current: string | undefined;
let timer: ReturnType<typeof setTimeout> | undefined;
let terminal = false;
let target: string | undefined;
let device = 'this device';
let progress = 0;
let failures = 0;
const retryDelays = [1000, 2000, 4000, 8000, 16000];
function element(id: string): HTMLElement {
  const value = document.getElementById(id);
  if (!value) throw Error(`Missing card element: ${id}`);
  return value;
}
function show(value: unknown): void {
  if (terminal) return;
  const view = nativeStatus(value);
  if ((current && view.id !== current) || (target && view.target !== target)) throw Error('Different request');
  const next = ['pending', 'consumed', 'running'].indexOf(view.state);
  if (!view.terminal && next < progress) return;
  progress = next;
  target ??= view.target;
  device = view.device;
  current = view.id; terminal = view.terminal;
  element('title').textContent = view.title;
  element('status').textContent = view.message; element('status').hidden = !view.message;
  element('command').textContent = view.command; element('command').hidden = !view.command;
  element('output-status').textContent = view.outputStatus; element('output-status').hidden = !view.outputStatus;
  element('output').textContent = [view.output, view.errors].filter(Boolean).join('\n');
  element('output').hidden = !view.output && !view.errors;
  if (terminal && timer) clearTimeout(timer);
}
async function poll(): Promise<void> {
  if (!current || terminal) return;
  try {
    const result = await app.callServerTool({ name: 'execution_status', arguments: { id: current } });
    if (result.isError) throw Error('Status unavailable');
    show(result.structuredContent);
    failures = 0;
    if (!terminal) timer = setTimeout(() => { void poll(); }, 2000);
  } catch {
    if (terminal) return;
    const delay = retryDelays[failures++];
    element('title').textContent = `sudo on ${device}: status unavailable`;
    element('output-status').hidden = true;
    element('status').hidden = false;
    element('status').textContent = delay === undefined
      ? 'Status unavailable. Check execution status in chat before trying again.'
      : 'Connection interrupted. Checking status again…';
    if (delay !== undefined) timer = setTimeout(() => { void poll(); }, delay);
  }
}
function applyContext(context: McpUiHostContext): void {
  if (context.theme) applyDocumentTheme(context.theme);
  if (context.styles?.variables) applyHostStyleVariables(context.styles.variables);
}
app.onhostcontextchanged = applyContext;
app.ontoolresult = params => {
  const first = !current;
  try { show(params.structuredContent); if (first && current && !terminal) void poll(); }
  catch { element('status').textContent = 'Execution status unavailable. Check the result in chat.'; }
};
void app.connect().then(() => {
  const context = app.getHostContext(); if (context) applyContext(context);
}).catch(() => { element('status').textContent = 'Chat display unavailable. Check execution status; do not assume approval or retry the command.'; });
