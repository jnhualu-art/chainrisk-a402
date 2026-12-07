// Unified self-test: every assertion runs locally, no network required.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createAuditEntry, verifyAuditChain, verifyAnchor, explorerLinks } from './audit.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CARD = path.join(ROOT, 'agent-card.json');
const EXEC_TIMEOUT = 15000; // no child process may hang the suite forever

function run(name, args = [], env = {}) {
  return execFileSync(process.execPath, [path.join(ROOT, 'tools', name), ...args], {
    encoding: 'utf8', timeout: EXEC_TIMEOUT,
    env: { ...process.env, ...env },
  });
}
function expectFail(fn) {
  try { fn(); return false; } catch { return true; }
}

const tests = [];
function t(name, fn) {
  try { fn(); tests.push([name, 'PASS']); }
  catch (e) { tests.push([name, `FAIL: ${e.message}`]); process.exitCode = 1; }
}

const cardHash = () => createHash('sha256').update(readFileSync(CARD)).digest('hex');

t('card-verify passes on shipped card', () => {
  assert.match(run('card-verify.mjs'), /card-verify: PASS/);
});

t('card SHA-256 is the raw-file hash', () => {
  assert.ok(run('card-verify.mjs').includes(cardHash()));
});

t('card-verify sanitizes control chars in CARD_URL', () => {
  const out = run('card-verify.mjs', [], { CARD_URL: 'https://x.test/a\u0001\u001b[31m' });
  assert.ok(!out.includes('\u001b'), 'ANSI escape must be stripped from output');
});

t('registry rejects bad sender without network', () => {
  assert.ok(expectFail(() => run('registry.mjs', ['register:dry-run'], {
    REGISTRY_SENDER: 'not-an-address', CARD_URL: 'https://example.com/a.json',
    NODE_TLS_REJECT_UNAUTHORIZED: '',
  })));
});

t('registry fails closed when TLS verification is disabled', () => {
  let err = '';
  try { run('registry.mjs', ['status'], { NODE_TLS_REJECT_UNAUTHORIZED: '0' }); }
  catch (e) { err = String(e.stderr || ''); }
  assert.match(err, /TLS certificate verification is disabled/);
});

t('registry rejects oversized token id', () => {
  assert.ok(expectFail(() => run('registry.mjs', ['verify'], {
    AGENT_TOKEN_ID: '999999999999999999999', NODE_TLS_REJECT_UNAUTHORIZED: '',
  })));
});

t('x402 rejects malformed address', () => {
  assert.ok(expectFail(() => run('x402.mjs', ['challenge', '0xdeadbeef'])));
});

t('x402 fails closed on placeholder pay-to', () => {
  let err = '';
  try { run('x402.mjs', ['challenge', '0x2bb82504fd8435c98dd4df2be09047f4b77e193e']); }
  catch (e) { err = String(e.stderr || ''); }
  assert.match(err, /X402_PAY_TO/);
  assert.ok(!err.includes('(set X402_PAY_TO'));
});

t('x402 emits challenge with valid addresses', () => {
  const acct = '4'.repeat(50);
  const out = JSON.parse(run('x402.mjs', ['challenge', '0x2bb82504fd8435c98dd4df2be09047f4b77e193e'], {
    X402_PAY_TO: acct, X402_SPONSOR: acct,
  }));
  assert.equal(out.accepts[0].payTo, acct);
  assert.equal(out.accepts[0].amount, '100000');
  assert.equal(out.accepts[0].sponsored, true);
});

t('audit chain verifies and rejects tampering', () => {
  const base = {
    agentCardSha256: cardHash(), action: 'risk_scan',
    requestedAddress: '0x2bb82504fd8435c98dd4df2be09047f4b77e193e',
    reportDigest: createHash('sha256').update('r').digest('hex'),
    amountMicroCCD: 100000,
  };
  const e1 = createAuditEntry({ ...base, timestamp: '2026-12-07T00:00:00.000Z' });
  const e2 = createAuditEntry({ ...base, prevHash: e1.entryHash, timestamp: '2026-12-07T00:01:00.000Z' });
  assert.equal(verifyAuditChain([e1, e2]).valid, true);
  assert.equal(verifyAuditChain([e1, { ...e2, reportDigest: '0'.repeat(64) }]).valid, false);
  assert.equal(verifyAuditChain([e2, e1]).valid, false);
});

t('audit rejects schema tampering and malformed entries', () => {
  const base = {
    agentCardSha256: cardHash(), action: 'risk_scan',
    requestedAddress: '0x2bb82504fd8435c98dd4df2be09047f4b77e193e',
    reportDigest: '0'.repeat(64), timestamp: '2026-12-07T00:00:00.000Z',
  };
  const e1 = createAuditEntry(base);
  const e2 = createAuditEntry({ ...base, prevHash: e1.entryHash, timestamp: '2026-12-07T00:01:00.000Z' });
  assert.equal(verifyAuditChain([e1, { ...e2, schema: 'evil.schema' }]).valid, false);
  assert.equal(verifyAuditChain([e1, { ...e2, timestamp: 'not-a-date' }]).valid, false);
  assert.equal(verifyAuditChain([e1, { ...e2, payment: { ...e2.payment, sponsored: 'yes' } }]).valid, false);
});

t('audit anchor binds chain head to on-chain memo', () => {
  const e1 = createAuditEntry({
    agentCardSha256: cardHash(), action: 'risk_scan',
    requestedAddress: '0x2bb82504fd8435c98dd4df2be09047f4b77e193e',
    reportDigest: '0'.repeat(64), timestamp: '2026-12-07T00:00:00.000Z',
  });
  const chain = [e1];
  assert.equal(verifyAnchor(chain, e1.onChainMemo).valid, true);
  assert.equal(verifyAnchor(chain, 'ch-audit:v1:' + '0'.repeat(32)).valid, false);
  assert.equal(verifyAnchor(chain, 'garbage').valid, false);
});

t('audit rejects over-long action', () => {
  assert.ok(expectFail(() => createAuditEntry({
    agentCardSha256: '0'.repeat(64), action: 'x'.repeat(200),
    requestedAddress: '0x2bb82504fd8435c98dd4df2be09047f4b77e193e',
    reportDigest: '0'.repeat(64),
  })));
});

t('explorer links use testnet and reject bad hash', () => {
  const links = explorerLinks('a'.repeat(64));
  assert.ok(links.ccdexplorer.includes('/testnet/transaction/'));
  assert.ok(links.ccdscan.includes('testnet.ccdscan.io'));
  assert.ok(expectFail(() => explorerLinks('xyz')));
});

for (const [name, result] of tests) console.log(`${result.padEnd(4)}  ${name}`);
const failed = tests.filter(([, r]) => r.startsWith('FAIL')).length;
console.log(`\n${tests.length - failed}/${tests.length} passed`);
if (failed) process.exitCode = 1;
