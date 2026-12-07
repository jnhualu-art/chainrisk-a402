// Hash-chained audit log anchored in Concordium testnet transaction memos.
// Zero dependencies. Tangible purpose: prove WHICH address got WHICH risk
// report, for WHICH payment, without putting personal data on-chain.
//
// Integrity model: every entry commits to its predecessor (prevHash), and the
// chain head is anchored on-chain as `ch-audit:v1:<first 32 hex of head hash>`.
// verifyAuditChain re-validates structure AND recomputes every hash;
// verifyAnchor ties the result to the on-chain memo. See AUDIT.md.
import { createHash } from 'node:crypto';

export const CCD_EXPLORER_TESTNET = 'https://ccdexplorer.io/testnet';
export const CCDSCAN_TESTNET = 'https://testnet.ccdscan.io';
export const SCHEMA = 'chainrisk.concordium.audit.v1';
const HEX64 = /^[0-9a-f]{64}$/;
const TXHASH = /^[0-9a-f]{64}$/;
const ZERO64 = '0'.repeat(64);
const ADDRESS_RE = /^0x[0-9a-f]{40}$/;
const ACTION_RE = /^[a-z0-9_.-]{1,64}$/;
// ISO 8601 UTC with milliseconds, e.g. 2026-12-07T07:00:00.000Z
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export function explorerLinks(txHash) {
  if (!TXHASH.test(txHash || '')) throw new Error('invalid tx hash: expected 64 lowercase hex chars');
  return {
    ccdexplorer: `${CCD_EXPLORER_TESTNET}/transaction/${txHash}`,
    ccdscan: `${CCDSCAN_TESTNET}/?dcount=1&dentity=transaction&dhash=${txHash}`,
  };
}

// Canonical payload: fixed key order via explicit construction, so the same
// input always produces the same hash regardless of JS object insertion order.
// Every field that matters is read from the entry (including schema), so a
// structural edit cannot slip past recomputation.
function canonicalPayload(e) {
  return JSON.stringify({
    schema: e.schema,
    timestamp: e.timestamp,
    agentTokenId: e.agentTokenId,
    agentCardSha256: e.agentCardSha256,
    action: e.action,
    requestedAddress: e.requestedAddress,
    reportDigest: e.reportDigest,
    payment: {
      network: e.payment.network,
      txHash: e.payment.txHash,
      sponsored: e.payment.sponsored,
      amountMicroCCD: e.payment.amountMicroCCD,
    },
    prevHash: e.prevHash,
  });
}

// Shared validator. Used on creation AND on verification: an entry that would
// never be created must also never be accepted as evidence.
function validateEntry(e) {
  if (!e || typeof e !== 'object' || Array.isArray(e)) throw new Error('entry must be an object');
  if (e.schema !== SCHEMA) throw new Error('schema mismatch');
  if (typeof e.timestamp !== 'string' || !TIMESTAMP_RE.test(e.timestamp) || Number.isNaN(Date.parse(e.timestamp))) {
    throw new Error('timestamp must be ISO 8601 UTC with milliseconds');
  }
  if (e.agentTokenId !== null && (!Number.isSafeInteger(e.agentTokenId) || e.agentTokenId < 0)) {
    throw new Error('agentTokenId must be a non-negative safe integer or null');
  }
  if (!HEX64.test(e.agentCardSha256 || '')) throw new Error('agentCardSha256 must be 64 lowercase hex chars');
  if (typeof e.action !== 'string' || !ACTION_RE.test(e.action)) throw new Error('action must be <=64 chars of [a-z0-9_.-]');
  if (!ADDRESS_RE.test(e.requestedAddress || '')) throw new Error('requestedAddress must be 0x + 40 lowercase hex');
  if (!HEX64.test(e.reportDigest || '')) throw new Error('reportDigest must be 64 lowercase hex chars');
  if (!e.payment || typeof e.payment !== 'object') throw new Error('payment must be an object');
  if (e.payment.network !== 'ccd:testnet') throw new Error('payment.network must be ccd:testnet');
  if (e.payment.txHash !== null && !HEX64.test(e.payment.txHash || '')) throw new Error('payment.txHash must be 64 hex chars or null');
  if (typeof e.payment.sponsored !== 'boolean') throw new Error('payment.sponsored must be boolean');
  const amt = e.payment.amountMicroCCD;
  if (amt !== null && (!Number.isSafeInteger(amt) || amt < 0)) throw new Error('amountMicroCCD must be a non-negative safe integer or null');
  if (!HEX64.test(e.prevHash || '')) throw new Error('prevHash must be 64 lowercase hex chars');
  if (!HEX64.test(e.entryHash || '')) throw new Error('entryHash must be 64 lowercase hex chars');
  const expectedMemo = `ch-audit:v1:${e.entryHash.slice(0, 32)}`;
  if (e.onChainMemo !== expectedMemo) throw new Error('onChainMemo mismatch');
}

export function createAuditEntry({
  agentTokenId = null,
  agentCardSha256,
  action,
  requestedAddress,
  reportDigest,
  paymentTxHash = null,
  amountMicroCCD = null,
  sponsored = true,
  prevHash = ZERO64,
  timestamp = new Date().toISOString(),
} = {}) {
  const entry = {
    schema: SCHEMA,
    timestamp,
    agentTokenId,
    agentCardSha256,
    action,
    requestedAddress,
    reportDigest,
    payment: {
      network: 'ccd:testnet',
      txHash: paymentTxHash,
      sponsored,
      amountMicroCCD,
    },
    prevHash,
  };
  // Validate all fields BEFORE hashing, so a malformed entry can never be
  // presented as a valid signed record.
  const probe = { ...entry, entryHash: '0'.repeat(64), onChainMemo: 'ch-audit:v1:' + '0'.repeat(32) };
  validateEntry(probe);
  if (paymentTxHash !== null && typeof explorerLinks === 'function') explorerLinks(paymentTxHash);
  const entryHash = createHash('sha256').update(canonicalPayload(entry), 'utf8').digest('hex');
  return {
    ...entry,
    entryHash,
    onChainMemo: `ch-audit:v1:${entryHash.slice(0, 32)}`,
    explorer: paymentTxHash ? explorerLinks(paymentTxHash) : null,
  };
}

export function verifyAuditChain(entries) {
  if (!Array.isArray(entries) || entries.length === 0) return { valid: false, reason: 'empty chain' };
  let expected = ZERO64;
  for (let i = 0; i < entries.length; i += 1) {
    const e = entries[i];
    try { validateEntry(e); }
    catch (err) { return { valid: false, index: i, reason: err.message }; }
    if (e.prevHash !== expected) return { valid: false, index: i, reason: 'prevHash mismatch' };
    const recomputed = createHash('sha256').update(canonicalPayload(e), 'utf8').digest('hex');
    if (recomputed !== e.entryHash) return { valid: false, index: i, reason: 'entryHash mismatch' };
    expected = e.entryHash;
  }
  return { valid: true, count: entries.length, headHash: expected, headMemo: `ch-audit:v1:${expected.slice(0, 32)}` };
}

// Tie a verified chain to the memo actually stored on Concordium testnet.
export function verifyAnchor(entries, anchoredMemo) {
  const chain = verifyAuditChain(entries);
  if (!chain.valid) return { valid: false, reason: chain.reason };
  if (typeof anchoredMemo !== 'string' || !/^ch-audit:v1:[0-9a-f]{32}$/.test(anchoredMemo)) {
    return { valid: false, reason: 'invalid anchored memo format' };
  }
  if (anchoredMemo !== chain.headMemo) return { valid: false, reason: 'anchored memo does not match chain head' };
  return { valid: true, count: chain.count, headHash: chain.headHash, headMemo: chain.headMemo };
}

function demo() {
  const cardHash = 'ae9ff9cd1de11796a416055d4e83593a21a55060fc393eb56ca835bd8d31b9c7';
  const tx1 = 'e83fa1c56be7115bfb2c07d04484255599603698192d33f2d08a7b6199faf0f6';
  const e1 = createAuditEntry({
    agentTokenId: null, agentCardSha256: cardHash, action: 'risk_scan',
    requestedAddress: '0x2bb82504fd8435c98dd4df2be09047f4b77e193e',
    reportDigest: createHash('sha256').update('demo report v1').digest('hex'),
    paymentTxHash: tx1, amountMicroCCD: 100000, sponsored: true,
    timestamp: '2026-12-07T07:00:00.000Z',
  });
  const e2 = createAuditEntry({
    agentTokenId: null, agentCardSha256: cardHash, action: 'risk_scan',
    requestedAddress: '0x2bb82504fd8435c98dd4df2be09047f4b77e193e',
    reportDigest: createHash('sha256').update('demo report v2').digest('hex'),
    paymentTxHash: tx1, amountMicroCCD: 100000, sponsored: true,
    prevHash: e1.entryHash, timestamp: '2026-12-07T07:05:00.000Z',
  });
  const chain = [e1, e2];
  const good = verifyAuditChain(chain);
  const tampered = verifyAuditChain([e1, { ...e2, requestedAddress: '0x0000000000000000000000000000000000000001' }]);
  const schemaTampered = verifyAuditChain([e1, { ...e2, schema: 'evil.schema' }]);
  const anchoredGood = verifyAnchor(chain, good.headMemo);
  const anchoredBad = verifyAnchor(chain, 'ch-audit:v1:' + '0'.repeat(32));
  console.log(JSON.stringify({
    entries: chain, verifyGood: good, verifyTampered: tampered,
    verifySchemaTampered: schemaTampered, anchorGood: anchoredGood, anchorBad: anchoredBad,
  }, null, 2));
  if (!good.valid || tampered.valid || schemaTampered.valid || !anchoredGood.valid || anchoredBad.valid) process.exitCode = 1;
}

if (process.argv[2] === 'demo') demo();
