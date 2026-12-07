// Hash-chained audit log anchored in Concordium testnet transaction memos.
// Zero dependencies. Tangible purpose: prove WHICH address got WHICH risk
// report, for WHICH payment, without putting personal data on-chain.
import { createHash } from 'node:crypto';

export const CCD_EXPLORER_TESTNET = 'https://ccdexplorer.io/testnet';
export const CCDSCAN_TESTNET = 'https://testnet.ccdscan.io';
const HEX64 = /^[0-9a-f]{64}$/;
const TXHASH = /^[0-9a-f]{64}$/;
const ZERO64 = '0'.repeat(64);

export function explorerLinks(txHash) {
  if (!TXHASH.test(txHash || '')) throw new Error('invalid tx hash: expected 64 lowercase hex chars');
  return {
    ccdexplorer: `${CCD_EXPLORER_TESTNET}/transaction/${txHash}`,
    ccdscan: `${CCDSCAN_TESTNET}/?dcount=1&dentity=transaction&dhash=${txHash}`,
  };
}

// Canonical payload: fixed key order via explicit construction, so the same
// input always produces the same hash regardless of JS object insertion order.
function canonicalPayload(e) {
  return JSON.stringify({
    schema: 'chainrisk.concordium.audit.v1',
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
  if (!HEX64.test(agentCardSha256 || '')) throw new Error('agentCardSha256 must be 64 lowercase hex chars');
  if (!HEX64.test(reportDigest || '')) throw new Error('reportDigest must be 64 lowercase hex chars');
  if (!/^0x[0-9a-f]{40}$/.test(requestedAddress || '')) throw new Error('requestedAddress must be 0x + 40 hex');
  if (agentTokenId !== null && !Number.isInteger(agentTokenId)) throw new Error('agentTokenId must be an integer or null');
  if (!HEX64.test(prevHash)) throw new Error('prevHash must be 64 lowercase hex chars');
  if (paymentTxHash !== null && !HEX64.test(paymentTxHash)) throw new Error('paymentTxHash must be 64 hex chars or null');
  if (amountMicroCCD !== null && (!Number.isInteger(amountMicroCCD) || amountMicroCCD < 0)) {
    throw new Error('amountMicroCCD must be a non-negative integer or null');
  }
  if (typeof action !== 'string' || action.length > 64 || !/^[a-z0-9_.-]+$/.test(action)) {
    throw new Error('action must be <=64 chars of [a-z0-9_.-]');
  }

  const entry = {
    schema: 'chainrisk.concordium.audit.v1',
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
    if (e.prevHash !== expected) return { valid: false, index: i, reason: 'prevHash mismatch' };
    const recomputed = createHash('sha256').update(canonicalPayload(e), 'utf8').digest('hex');
    if (recomputed !== e.entryHash) return { valid: false, index: i, reason: 'entryHash mismatch' };
    const expectedMemo = `ch-audit:v1:${e.entryHash.slice(0, 32)}`;
    if (e.onChainMemo !== expectedMemo) return { valid: false, index: i, reason: 'memo mismatch' };
    expected = e.entryHash;
  }
  return { valid: true, count: entries.length, headHash: expected };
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
  console.log(JSON.stringify({ entries: chain, verifyGood: good, verifyTampered: tampered }, null, 2));
  if (!good.valid || tampered.valid) process.exitCode = 1;
}

if (process.argv[2] === 'demo') demo();
