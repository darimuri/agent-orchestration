import assert from 'node:assert/strict';
import test from 'node:test';
import { QUALIFICATION_PLAN } from './authority-inventory-qualification-packet.mjs';
import { modelQualificationRun } from './authority-inventory-synthetic-runner.mjs';

const binding = { boot: 'test-boot', session: 'test-session', attempt: 'test-attempt' };
function trace() {
  const cpuDomains = Object.fromEntries(QUALIFICATION_PLAN.observations.map(({ id }) => [
    id, Object.fromEntries(['workload', 'supervision', 'evidence'].map(role => [
      role, { path: `/fixture/${id}/${role}`, instance: `${id}-${role}` },
    ])),
  ]));
  const snapshots = (id, usageUsec, atMs) => Object.fromEntries(
    Object.entries(cpuDomains[id]).map(([role, domain]) => [role, { ...domain, usageUsec, empty: true, atMs }]),
  );
  return {
    version: 3,
    kind: 'synthetic_qualification_trace',
    anchor: { ...binding, issuedMs: 100, deadlineMs: 60100, attemptsUsed: 0, cpuDomains },
    proofs: {
      runnerClosure: true, watchdog: true, resourceDomain: true, accounting: true,
      originalAnchor: true, attemptCustody: true, evidenceCustody: true,
    },
    events: QUALIFICATION_PLAN.observations.flatMap(({ id }, i) => {
      const start = 110 + i * 100;
      return [
        { ...binding, type: 'start', id, atMs: start, cpuBaseline: snapshots(id, 100_000, start) },
        {
          ...binding, type: 'settle', id, atMs: start + 50,
          stdoutBytes: 10, stderrBytes: 1, exitCode: 0, signal: null, truncated: false,
          cpuFinal: snapshots(id, 120_000, start + 50), cpuAttributionContinuous: true, peakMemoryBytes: 4096, peakTasks: 1, domainEmpty: true,
        },
      ];
    }),
  };
}
const originalAnchor = JSON.stringify(trace().anchor);
const run = input => modelQualificationRun(JSON.stringify(input), originalAnchor);

function blocked(input, reason, started, completed) {
  const output = run(input);
  assert.deepEqual(
    { status: output.status, reason: output.reason, started: output.started,
      completed: output.completed, verdict: output.verdict, executionAuthorized: output.executionAuthorized },
    { status: 'BLOCKED', reason, started, completed, verdict: 'BLOCKED', executionAuthorized: false },
  );
}

test('all six fixed observations complete once with no execution authorization', () => {
  const input = trace();
  assert.deepEqual(run(input), {
    status: 'SYNTHETIC_COMPLETE', reason: null, started: 6, completed: 6,
    outputBytes: 66, verdict: 'BLOCKED', executionAuthorized: false,
  });
  const last = input.events.at(-1);
  input.events.push({ ...last, type: 'start' });
  blocked(input, 'UNEXPECTED_OBSERVATION', 6, 6);
});

test('rejects caller-supplied command, wrong order, and duplicate starts', () => {
  const extra = trace();
  extra.events[0].argv = ['/bin/true'];
  blocked(extra, 'INVALID_START', 0, 0);
  const reordered = trace();
  reordered.events[0].id = QUALIFICATION_PLAN.observations[1].id;
  blocked(reordered, 'UNEXPECTED_OBSERVATION', 0, 0);
  const duplicate = trace();
  duplicate.events[1] = { ...duplicate.events[0] };
  blocked(duplicate, 'ALREADY_STARTED', 1, 0);
});

test('each missing synthetic proof and prior attempt stops before any start', () => {
  for (const key of Object.keys(trace().proofs)) {
    const input = trace();
    delete input.proofs[key];
    blocked(input, 'MISSING_SYNTHETIC_PROOF', 0, 0);
  }
  const used = trace();
  used.anchor.attemptsUsed = 1;
  blocked(used, 'INVALID_OR_CONSUMED_ANCHOR', 0, 0);
});

test('rejects changed boot, session, or attempt and clock regression', () => {
  for (const field of Object.keys(binding)) {
    const input = trace();
    input.events[2][field] = 'different';
    blocked(input, 'INVALID_EVENT_BINDING', 1, 1);
  }
  const regressed = trace();
  regressed.events[1].atMs = 109;
  blocked(regressed, 'CLOCK_REGRESSION', 1, 0);
});

test('does not renew the original 60s deadline and treats equality as expired', () => {
  const input = trace();
  input.events[0].atMs = 60099;
  for (const row of Object.values(input.events[0].cpuBaseline)) row.atMs = 60099;
  input.events[1].atMs = 60100;
  blocked(input, 'PACKET_DEADLINE', 1, 0);
  input.anchor.issuedMs++;
  input.anchor.deadlineMs++;
  blocked(input, 'INVALID_OR_CONSUMED_ANCHOR', 0, 0);
});

test('treats the exact command deadline as expired', () => {
  const input = trace();
  input.events[1].atMs = input.events[0].atMs + 5000;
  blocked(input, 'COMMAND_DEADLINE', 1, 0);
});

test('accepts exact output and resource caps but rejects one unit over', () => {
  const input = trace();
  Object.assign(input.events[1], {
    stdoutBytes: 255, stderrBytes: 1, peakMemoryBytes: 67108864, peakTasks: 8,
  });
  assert.equal(run(input).status, 'SYNTHETIC_COMPLETE');
  input.events[1].stderrBytes++;
  blocked(input, 'OUTPUT_LIMIT', 1, 0);
  for (const field of ['peakMemoryBytes', 'peakTasks']) {
    const excess = trace();
    excess.events[1][field] = input.events[1][field] + 1;
    blocked(excess, 'RESOURCE_LIMIT_OR_UNKNOWN', 1, 0);
  }
  const mountInfo = trace();
  mountInfo.events[7].stdoutBytes = 16384;
  blocked(mountInfo, 'OUTPUT_LIMIT', 4, 3);
});

test('CPU is a settled per-command delta with an inclusive two-second criterion', () => {
  const input = trace();
  const settled = input.events[1];
  settled.cpuFinal.workload.usageUsec = 2_060_000;
  assert.equal(run(input).status, 'SYNTHETIC_COMPLETE');
  settled.cpuFinal.evidence.usageUsec++;
  blocked(input, 'CPU_SETTLEMENT_LIMIT', 1, 0);
  settled.domainEmpty = false;
  blocked(input, 'DOMAIN_NOT_CONFIRMED_EMPTY', 1, 0);
});

test('missing, invalid, or regressing CPU accounting prevents the next observation', () => {
  for (const value of [null, -1, 99_999, 120_000.5]) {
    const input = trace();
    input.events[1].cpuFinal.evidence.usageUsec = value;
    blocked(input, 'CPU_ACCOUNTING_UNKNOWN', 1, 0);
  }
  const missing = trace();
  delete missing.events[1].cpuFinal.evidence;
  blocked(missing, 'CPU_ACCOUNTING_UNKNOWN', 1, 0);
  const legacy = trace();
  legacy.version = 2;
  blocked(legacy, 'INVALID_TRACE', 0, 0);
});

test('rejects failed exits, signals, truncation, and unconfirmed tree settlement', () => {
  for (const change of [{ exitCode: 1 }, { signal: 'SIGTERM' }, { truncated: true }]) {
    const input = trace();
    Object.assign(input.events[1], change);
    blocked(input, 'FAILED_OR_TRUNCATED_OUTPUT', 1, 0);
  }
  const input = trace();
  input.events[1].domainEmpty = false;
  blocked(input, 'DOMAIN_NOT_CONFIRMED_EMPTY', 1, 0);
});

test('watchdog, runner, or accounting loss wins over a later success at the same time', () => {
  for (const reason of ['WATCHDOG_LOST', 'RUNNER_LOST', 'ACCOUNTING_LOST']) {
    const input = trace();
    input.events.splice(1, 0, { ...binding, type: 'fault', atMs: input.events[1].atMs, reason });
    blocked(input, reason, 1, 0);
  }
});

test('missing settlement remains incomplete and rejects unsafe JSON input', () => {
  const input = trace();
  input.events.splice(1);
  blocked(input, 'INCOMPLETE_TRACE', 1, 0);
  assert.equal(modelQualificationRun('{"version":1,"version":2}').reason, 'INVALID_TRACE');
  assert.equal(modelQualificationRun(new Proxy({}, { get() { throw Error('must not read'); } })).reason,
    'INVALID_TRACE');
});


test('a populated or replaced external domain cannot count as settled', () => {
  for (const change of [{ empty: false }, { instance: 'replacement' }, { path: '/wrong' }, { atMs: 159 }]) {
    const input = trace();
    Object.assign(input.events[1].cpuFinal.supervision, change);
    blocked(input, 'CPU_ACCOUNTING_UNKNOWN', 1, 0);
  }
  const moved = trace();
  moved.events[1].cpuAttributionContinuous = false;
  blocked(moved, 'CPU_ACCOUNTING_UNKNOWN', 1, 0);
  const input = trace();
  input.events[0].cpuBaseline.evidence.empty = false;
  blocked(input, 'CPU_ACCOUNTING_UNKNOWN', 0, 0);
});

test('the pinned accounting plan rejects overlapping paths and duplicate domain identities', () => {
  for (const change of [
    { path: '/fixture/hostname/workload' },
    { path: '/fixture/hostname/workload/child' },
    { path: '/fixture/hostname' },
    { path: '/fixture/hostname/../hostname/workload' },
    { instance: 'hostname-workload' },
  ]) {
    const input = trace();
    Object.assign(input.anchor.cpuDomains.hostname.evidence, change);
    const modifiedAnchor = JSON.stringify(input.anchor);
    const result = modelQualificationRun(JSON.stringify(input), modifiedAnchor);
    assert.equal(result.reason, 'INVALID_OR_CONSUMED_ANCHOR');
    assert.equal(result.started, 0);
  }

  const changed = trace();
  changed.anchor.cpuDomains.hostname.evidence.instance = 'unanchored';
  blocked(changed, 'INVALID_OR_CONSUMED_ANCHOR', 0, 0);
});

test('overflow across disjoint domains fails closed', () => {
  const input = trace();
  input.events[1].cpuFinal.workload.usageUsec = Number.MAX_SAFE_INTEGER;
  input.events[1].cpuFinal.evidence.usageUsec = Number.MAX_SAFE_INTEGER;
  blocked(input, 'CPU_ACCOUNTING_UNKNOWN', 1, 0);
});
