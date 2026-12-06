// Disconnected public signature attribution only. Never admission or dispatch.
import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { schnorr } from '@noble/curves/secp256k1.js';
import { validateCollectorDescriptor } from './collector-integration-contract.mjs';

const denied = () => {
  const error = Error('collector_owner_grant_denied');
  error.code = 'collector_owner_grant_denied';
  error.stack = 'collector_owner_grant_denied';
  throw error;
};
const check = value => { if (!value) denied(); };
const hash = value => createHash('sha256').update(value).digest('hex');
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const integer = value => Number.isSafeInteger(value) && value >= 0;
const exact = (value, names) => check(value && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).length === names.length && names.every(k => Object.hasOwn(value, k)));

// Policy is data, never callbacks, defaults or discovery. Do not invoke caller
// getters/toJSON/proxy traps. The unchanged descriptor has its own lower caps.
function policySnapshot(input) {
  let nodes = 0, bytes = 0;
  function copy(value, depth) {
    check(++nodes <= 512 && depth <= 10);
    if (typeof value === 'string') {
      bytes += Buffer.byteLength(value); check(bytes <= 1100000 && value.isWellFormed()); return value;
    }
    if (value === null || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) return value;
    check(value && typeof value === 'object' && !types.isProxy(value)
      && Object.getPrototypeOf(value) === Object.prototype);
    const props = Object.getOwnPropertyDescriptors(value), keys = Reflect.ownKeys(props);
    check(keys.length <= 32 && keys.every(k => typeof k === 'string' && props[k].enumerable
      && Object.hasOwn(props[k], 'value')));
    return Object.fromEntries(keys.sort().map(k => [k, copy(props[k].value, depth + 1)]));
  }
  return copy(input, 0);
}
function rawText(input) {
  if (typeof input === 'string') {
    check(Buffer.byteLength(input) <= 16384 && input.isWellFormed()); return input;
  }
  check(input && typeof input === 'object' && !types.isProxy(input) && Buffer.isBuffer(input)
    && Object.getPrototypeOf(input) === Buffer.prototype);
  const typed = Object.getPrototypeOf(Uint8Array.prototype);
  const length = Object.getOwnPropertyDescriptor(typed, 'byteLength').get.call(input);
  const backing = Object.getOwnPropertyDescriptor(typed, 'buffer').get.call(input);
  check(length <= 16384 && !types.isSharedArrayBuffer(backing));
  const props = Object.getOwnPropertyDescriptors(input), keys = Reflect.ownKeys(props);
  check(keys.length === length && keys.every((k, i) => k === String(i) && Object.hasOwn(props[k], 'value')));
  const bytes = Buffer.from(keys.map(k => props[k].value));
  // Preserve BOM so the decoder below refuses it rather than stripping it.
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

// Scan before whole-document JSON.parse: decoded duplicate keys (even escaped),
// depth, node and key limits cannot be hidden by normalization. Keys themselves
// are not value nodes; root depth is zero. Each document gets its own budget.
function decode(text, byteLimit) {
  check(typeof text === 'string' && Buffer.byteLength(text) <= byteLimit
    && text.isWellFormed() && !text.startsWith('\ufeff'));
  let i = 0, nodes = 0;
  const space = () => { while (i < text.length && /[\x20\t\r\n]/.test(text[i])) i++; };
  function string() {
    const start = i++;
    while (i < text.length) {
      const c = text[i++];
      if (c === '\\') i++;
      else if (c === '"') {
        const value = JSON.parse(text.slice(start, i));
        check(value.isWellFormed()); return value;
      }
    }
    denied();
  }
  function value(depth) {
    check(depth <= 10 && ++nodes <= 512); space();
    const c = text[i];
    if (c === '"') { string(); return; }
    if (c === '{' || c === '[') {
      i++; space(); const end = c === '{' ? '}' : ']', keys = new Set();
      if (text[i] === end) { i++; return; }
      while (i < text.length) {
        if (c === '{') {
          check(text[i] === '"'); const key = string();
          check(!keys.has(key) && keys.size < 32); keys.add(key);
          space(); check(text[i++] === ':');
        }
        value(depth + 1); space();
        if (text[i] === end) { i++; return; }
        check(text[i++] === ','); space();
      }
      denied();
    }
    const token = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(text.slice(i));
    check(token);
    if (/^[-0-9]/.test(token[0])) check(Number.isFinite(Number(token[0])));
    i += token[0].length;
  }
  value(0); space(); check(i === text.length);
  return JSON.parse(text);
}
function normalize(value) {
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(k => [k, normalize(value[k])]));
  }
  return value;
}
function freeze(value) {
  if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); }
  return value;
}

export function verifyCollectorOwnerGrant(rawEvent, policy) {
  try {
    check(arguments.length === 2);
    // Detach all untrusted data before verification. No caller code is invoked.
    const text = rawText(rawEvent), p = policySnapshot(policy);
    exact(p, ['ownerPubkey', 'targetPubkey', 'channelId', 'threadId', 'descriptor', 'nowMs', 'maxEventAgeMs', 'maxGrantTtlMs']);
    for (const k of ['ownerPubkey', 'targetPubkey', 'threadId']) check(hex(p[k]));
    check(typeof p.channelId === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(p.channelId));
    check(integer(p.nowMs));
    for (const k of ['maxEventAgeMs', 'maxGrantTtlMs']) check(integer(p[k]) && p[k] >= 1 && p[k] <= 600000);
    const d = validateCollectorDescriptor(p.descriptor), descriptorDigest = hash(JSON.stringify(d));
    const event = decode(text, 16384);
    exact(event, ['id', 'pubkey', 'created_at', 'kind', 'tags', 'content', 'sig']);
    check(hex(event.id) && hex(event.pubkey) && event.pubkey === p.ownerPubkey && event.kind === 9
      && typeof event.sig === 'string' && /^[a-f0-9]{128}$/.test(event.sig) && integer(event.created_at));
    const issuedAtMs = event.created_at * 1000;
    check(integer(issuedAtMs) && typeof event.content === 'string' && Buffer.byteLength(event.content) <= 8192);
    check(Array.isArray(event.tags) && event.tags.length === 3);
    for (const tag of event.tags) check(Array.isArray(tag) && tag.length <= 4
      && tag.every(s => typeof s === 'string' && Buffer.byteLength(s) <= 256));
    check(JSON.stringify(event.tags) === JSON.stringify([
      ['h', p.channelId], ['p', p.targetPubkey], ['e', p.threadId, '', 'root'],
    ]));
    const envelope = decode(event.content, 8192);
    exact(envelope, ['type', 'version', 'grant']);
    check(envelope.type === 'age30.collector-owner-grant' && envelope.version === 1);
    const g = envelope.grant;
    exact(g, ['schema', 'version', 'operation', 'descriptorDigest', 'taskId', 'jobId', 'repository', 'baseSha',
      'references', 'issuedAtMs', 'expiresAtMs', 'attempts']);
    check(g.schema === 'age30-collector-grant-v1' && g.version === 1 && g.operation === 'collect.existing-evidence'
      && g.descriptorDigest === descriptorDigest && g.attempts === 1);
    for (const k of ['taskId', 'jobId', 'repository', 'baseSha']) check(g[k] === d[k]);
    exact(g.references, Object.keys(d.references));
    for (const k of Object.keys(d.references)) check(g.references[k] === d.references[k]);
    check(integer(g.issuedAtMs) && integer(g.expiresAtMs) && g.issuedAtMs === issuedAtMs
      && issuedAtMs <= p.nowMs && p.nowMs < g.expiresAtMs);
    const age = p.nowMs - issuedAtMs, ttl = g.expiresAtMs - issuedAtMs;
    check(integer(age) && integer(ttl) && ttl > 0 && age <= p.maxEventAgeMs && ttl <= p.maxGrantTtlMs);
    // Hash original Nostr content spelling, never a normalized/re-emitted string.
    const eventId = hash(JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content]));
    check(eventId === event.id && schnorr.verify(Buffer.from(event.sig, 'hex'), Buffer.from(eventId, 'hex'),
      Buffer.from(event.pubkey, 'hex')));
    const verifiedGrant = normalize(g);
    return freeze({ schema: 'age30-collector-owner-attribution-v1', eventId, signerPubkey: event.pubkey,
      descriptorDigest, grantDigest: hash(JSON.stringify(verifiedGrant)), verifiedGrant,
      signatureAttribution: 'VERIFIED', binding: 'MATCH', currentAssignment: 'NOT_ESTABLISHED',
      revocation: 'NOT_ESTABLISHED', reservation: 'NOT_ESTABLISHED', admission: 'NOT_ESTABLISHED',
      grant: null, execution: 'DISABLED' });
  } catch { denied(); }
}
