// Whole-report comparison only. No revision receipt, authority or qualification.
import { parseReport, validateReport } from './custodian-existing-evidence.mjs';
import { validateCollectorAttemptEnvelope } from './collector-integration-contract.mjs';

export function validateCollectorResult(descriptor, grant, context, envelope) {
  const attempt = validateCollectorAttemptEnvelope(descriptor, grant, context, envelope);
  const e = attempt.envelope;
  let reportSyntax = 'UNAVAILABLE', reportBinding = 'UNAVAILABLE';
  if (e.stdout.eof && !e.stdout.truncated) {
    try {
      const bytes = Buffer.from(e.stdout.dataHex, 'hex'), text = bytes.toString('utf8');
      if (!Buffer.from(text).equals(bytes)) throw Error('invalid_utf8');
      const report = validateReport(parseReport(text));
      reportSyntax = 'VALID';
      reportBinding = report.requestEvent === attempt.request.requestEvent
        && Object.keys(attempt.request).filter(k => k !== 'requestEvent')
          .every(k => report.collector[k] === attempt.request[k])
        && report.records.every(r => r.provenanceRef === attempt.request.upstreamPremiseRef)
        && report.collector.uid === attempt.collectorIdentity.uid && report.collector.gid === attempt.collectorIdentity.gid ? 'MATCH' : 'MISMATCH';
    } catch { reportSyntax = 'INVALID'; }
  }
  const incompleteEvidence = reportSyntax === 'VALID' && reportBinding === 'MATCH'
    && attempt.transport === 'COMPLETE' && attempt.settlement === 'SETTLED'
    && e.status.exitCode === 1 && e.status.signal === null && e.custody.receiptRef !== null;
  return Object.freeze({ schema: 'age30-collector-result-comparison-v1', reportSyntax, reportBinding,
    transport: attempt.transport, settlement: attempt.settlement,
    evidence: incompleteEvidence ? 'INCOMPLETE' : 'UNKNOWN_BLOCKED',
    authority: 'NOT_ESTABLISHED', custody: 'NOT_ESTABLISHED', qualification: 'NOT_ESTABLISHED', grant: null });
}
