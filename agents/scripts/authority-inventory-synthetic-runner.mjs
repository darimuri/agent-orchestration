// A pure model for synthetic traces. It has no execution or admission authority.
import { parsePreflightJSON } from './authority-inventory-preflight.mjs';
import { matchesCpuDomainPlan, validCpuSnapshots, settledCpuUsec } from './authority-inventory-cpu-accounting.mjs';
import { QUALIFICATION_PLAN } from './authority-inventory-qualification-packet.mjs';

const { budget, observations } = QUALIFICATION_PLAN;
const requiredProofs = [
  'runnerClosure', 'watchdog', 'resourceDomain', 'accounting',
  'originalAnchor', 'attemptCustody', 'evidenceCustody',
];
const faults = new Set(['WATCHDOG_LOST', 'ACCOUNTING_LOST', 'RUNNER_LOST']);
const bindings = ['boot', 'session', 'attempt'];
const common = ['type', 'atMs', ...bindings];
const anchorKeys = [...bindings, 'issuedMs', 'deadlineMs', 'attemptsUsed'];
const own = (value, keys) =>
  value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const uint = value => Number.isSafeInteger(value) && value >= 0;
const syntheticId = value => typeof value === 'string' && /^[a-z0-9_-]{1,64}$/.test(value);

// The original anchor is a separate synthetic input. Matching it does not
// authenticate it or provide persistent storage for used attempts.
export function modelQualificationRun(traceJSON, originalAnchorJSON) {
  let started = 0;
  let completed = 0;
  let outputBytes = 0;
  const result = (status, reason = null) => Object.freeze({
    status, reason, started, completed, outputBytes, verdict: 'BLOCKED', executionAuthorized: false,
  });
  const block = reason => result('BLOCKED', reason);

  let trace;
  let originalAnchor;
  try {
    trace = parsePreflightJSON(traceJSON);
    originalAnchor = parsePreflightJSON(originalAnchorJSON);
  } catch {
    return block('INVALID_TRACE');
  }
  if (!own(trace, ['version', 'kind', 'anchor', 'proofs', 'events']) ||
      trace.version !== 3 || trace.kind !== 'synthetic_qualification_trace' ||
      !Array.isArray(trace.events) || trace.events.length > 2 * observations.length + 1) {
    return block('INVALID_TRACE');
  }
  const { anchor, proofs, events } = trace;
  const fullAnchorKeys = [...anchorKeys, 'cpuDomains'];
  if (!own(anchor, fullAnchorKeys) || !own(originalAnchor, fullAnchorKeys) ||
      !anchorKeys.every(key => anchor[key] === originalAnchor[key]) ||
      !bindings.every(key => syntheticId(anchor[key])) ||
      !uint(anchor.issuedMs) || !uint(anchor.deadlineMs) ||
      anchor.deadlineMs - anchor.issuedMs !== budget.wall_ms_total ||
      anchor.attemptsUsed !== 0 ||
      !own(anchor.cpuDomains, observations.map(({ id }) => id)) ||
      !own(originalAnchor.cpuDomains, observations.map(({ id }) => id)) ||
      !observations.every(({ id }) =>
        matchesCpuDomainPlan(anchor.cpuDomains[id], originalAnchor.cpuDomains[id]))) {
    return block('INVALID_OR_CONSUMED_ANCHOR');
  }
  if (!own(proofs, requiredProofs) || !requiredProofs.every(key => proofs[key] === true)) {
    return block('MISSING_SYNTHETIC_PROOF');
  }

  let previousMs = anchor.issuedMs;
  let startedAt = null;
  let cpuBaseline = null;
  for (const event of events) {
    if (!event || !uint(event.atMs) || !bindings.every(key => event[key] === anchor[key])) {
      return block('INVALID_EVENT_BINDING');
    }
    if (event.atMs < previousMs) return block('CLOCK_REGRESSION');
    if (event.atMs >= anchor.deadlineMs) return block('PACKET_DEADLINE');
    previousMs = event.atMs;

    if (event.type === 'fault' && own(event, [...common, 'reason']) && faults.has(event.reason)) {
      return block(event.reason);
    }

    const observation = observations[completed];
    if (!observation || event.id !== observation.id) return block('UNEXPECTED_OBSERVATION');
    if (event.type === 'start') {
      if (!own(event, [...common, 'id', 'cpuBaseline'])) return block('INVALID_START');
      if (startedAt !== null) return block('ALREADY_STARTED');
      if (!validCpuSnapshots(originalAnchor.cpuDomains[event.id], event.cpuBaseline, event.atMs)) {
        return block('CPU_ACCOUNTING_UNKNOWN');
      }
      cpuBaseline = event.cpuBaseline;
      startedAt = event.atMs;
      started++;
      continue;
    }
    if (event.type !== 'settle' || startedAt === null || !own(event, [
      ...common, 'id', 'stdoutBytes', 'stderrBytes', 'exitCode', 'signal', 'truncated',
      'cpuFinal', 'cpuAttributionContinuous', 'peakMemoryBytes', 'peakTasks', 'domainEmpty',
    ])) return block('INVALID_SETTLEMENT');

    if (event.atMs - startedAt >= budget.wall_ms_per_command) return block('COMMAND_DEADLINE');
    if (![event.peakMemoryBytes, event.peakTasks].every(uint) ||
        event.peakMemoryBytes > budget.memory_bytes ||
        event.peakTasks < 1 || event.peakTasks > budget.processes_total) return block('RESOURCE_LIMIT_OR_UNKNOWN');
    if (event.domainEmpty !== true) return block('DOMAIN_NOT_CONFIRMED_EMPTY');
    // These assertions are synthetic inputs, not runtime proof of containment.
    if (event.cpuAttributionContinuous !== true ||
        !validCpuSnapshots(originalAnchor.cpuDomains[event.id], event.cpuFinal, event.atMs)) {
      return block('CPU_ACCOUNTING_UNKNOWN');
    }
    const cpuUsec = settledCpuUsec(cpuBaseline, event.cpuFinal);
    if (cpuUsec === null) return block('CPU_ACCOUNTING_UNKNOWN');
    if (cpuUsec > budget.cpu_seconds_per_command * 1_000_000) return block('CPU_SETTLEMENT_LIMIT');
    if (event.exitCode !== 0 || event.signal !== null || event.truncated !== false) {
      return block('FAILED_OR_TRUNCATED_OUTPUT');
    }
    if (!uint(event.stdoutBytes) || !uint(event.stderrBytes)) return block('INVALID_OUTPUT_LENGTH');
    const bytes = event.stdoutBytes + event.stderrBytes;
    if (bytes > Math.min(observation.maxBytes, budget.output_bytes_per_command) ||
        outputBytes + bytes > budget.output_bytes_total) return block('OUTPUT_LIMIT');

    outputBytes += bytes;
    completed++;
    startedAt = null;
    cpuBaseline = null;
  }
  if (completed !== observations.length) return block('INCOMPLETE_TRACE');
  return result('SYNTHETIC_COMPLETE');
}
