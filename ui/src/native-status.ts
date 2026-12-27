import { commandPreview, deviceName } from './presentation.js';
import type { Command } from './protocol.js';
type ObjectValue = Record<string, unknown>;
function object(value: unknown): ObjectValue {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw Error('Invalid status');
  return value as ObjectValue;
}
export function nativeStatus(value: unknown) {
  const data = object(value), envelope = data.envelope ? object(data.envelope) : undefined;
  const id = envelope?.id ?? data.id;
  if (typeof id !== 'string' || !id) throw Error('Missing execution ID');
  const report = data.status ? object(data.status) : undefined;
  const target = envelope?.machine_id ?? report?.target_id;
  if ((data.id !== undefined && data.id !== id) ||
      (report?.execution_id !== undefined && report.execution_id !== id) ||
      (target !== undefined && (typeof target !== 'string' || !target)) ||
      (report?.target_id !== undefined && report.target_id !== target)) throw Error('Mismatched execution status');
  const raw = report?.command ?? (envelope?.spec ? object(envelope.spec).command : undefined);
  let command = '';
  if (raw) {
    const cmd = object(raw);
    if ((cmd.kind === 'argv' && Array.isArray(cmd.argv) && cmd.argv.every(v => typeof v === 'string')) || (cmd.kind === 'script' && typeof cmd.script === 'string' && typeof cmd.interpreter === 'string')) command = commandPreview(cmd as unknown as Command);
  }
  const state = data.state ?? (envelope ? 'pending' : undefined);
  if (typeof state !== 'string' || !['pending', 'consumed', 'running', 'complete', 'denied', 'cancelled', 'expired', 'uncertain'].includes(state)) throw Error('Invalid execution state');
  const outcome = state === 'complete' && data.outcome ? object(data.outcome) : undefined;
  const terminal = !['pending', 'consumed', 'running'].includes(state);
  const failed = !!outcome && (outcome.exit_code !== 0 || outcome.error != null || outcome.cleanup_error != null || outcome.timed_out === true);
  const device = deviceName(data.machine_name ?? report?.machine_name, typeof envelope?.machine_id === 'string' ? envelope.machine_id : typeof report?.target_id === 'string' ? report.target_id : 'this device');
  const phase = state === 'consumed' ? 'queued' : state === 'running' ? 'running' : state === 'complete' && outcome ? outcome.timed_out === true ? 'timed out' : failed ? 'failed' : 'completed' : state === 'denied' ? 'denied' : state === 'expired' ? 'expired' : state === 'cancelled' ? 'cancelled' : 'outcome unconfirmed';
  const title = state === 'pending' ? `Approve sudo on ${device}` : `sudo on ${device}: ${phase}`;
  const message = state === 'pending' ? 'Review the request in the Sudo Relay window on your Mac.' : state === 'consumed' ? 'Approved. Waiting for execution to start.' : state === 'running' ? 'Approved. Waiting for the command to finish.' : outcome ? `Exit code: ${String(outcome.exit_code ?? 'unavailable')}${outcome.timed_out ? ' · Timed out' : ''}` : terminal && !['cancelled', 'denied', 'expired'].includes(state) ? 'Check execution status before trying again.' : '';
  const choices = report?.selected_options === undefined ? undefined : object(report.selected_options);
  const shared = data.output_shared === true && (!choices || choices.share_output === true);
  const output = shared && outcome ? [typeof outcome.stdout === 'string' ? outcome.stdout : '', typeof outcome.stderr === 'string' && outcome.stderr ? `stderr:\n${outcome.stderr}` : ''].filter(Boolean).join('\n') : '';
  const outputStatus = ['pending', 'cancelled', 'denied', 'expired'].includes(state) ? '' : !shared ? 'Output sharing is off.' : !outcome ? terminal ? 'Output is unavailable.' : 'Output sharing is on; output appears when the command finishes.' : output ? outcome.truncated ? 'Output shared · truncated' : 'Output shared' : 'Output shared · no output';
  const errors = shared && outcome ? [outcome.error, outcome.cleanup_error].filter(v => typeof v === 'string' && v).join('\n') : '';
  return { id, target, device, state, title, message, command: state === 'pending' ? '' : command, output, outputStatus, errors, terminal };
}
