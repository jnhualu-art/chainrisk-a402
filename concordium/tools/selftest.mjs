// Unified self-test: every assertion runs locally, no network required.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createAuditEntry, verifyAuditChain, explorerLinks } from './audit.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const run = (name, args = []) => execFileSync(process.execPath, [path.join(ROOT, 'tools', name), ...args], { encoding: 'utf8' });

const tests = [];
function t(name, fn) {
  try { fn(); tests.push([name, 'PASS']); }
  catch (e) { tests.push([name, `FAIL: ${e.message}`]); process.exitCode = 1; }
}

t('card-verify passes on shipped card', () => {
  const out = run('card-verify.mjs');
  assert.match(out, /card-verify: PASS/);
});

t('card SHA-256 is the raw-file hash', () => {
  const raw = readFileSync(path.join(ROOT, 'agent-card.json'));
  const hash = createHash('sha256').update(raw).digest('hex');
  const out = run('card-verify.mjs');
  assert.ok(out.includes(hash), 'verify output must contain the raw-file sha256');
});

t('registry rejects bad sender without network', () => {
  let threw = false;
  try {
    execFileSync(process.execPath, [path.join(ROOT, 'tools', 'registry.mjs'), 'register:dry-run'], {
      env: { ...process.env, REGISTRY_SENDER: 'not-an-address', CARD_URL: 'https://example.com/a.json' },
      encoding: 'utf8', stdio: 'pipe',
    });
  } catch (e) { threw = true; assert.match(String(e.stderr), /REGISTRY_SENDER/); }
  assert.ok(threw, 'bad sender must fail closed');
});

t('x402 rejects malformed address', () => {
  let threw = false;
  try { run('x402.mjs', ['challenge', '0xdeadbeef']); }
  catch (e) { threw = true; assert.match(String(e.stderr), /x402: usage/); }
  assert.ok(threw, 'malformed address must be rejected');
});

t('x402 challenge carries sponsor and 0.1 CCD price', () => {
  const out = JSON.parse(run('x402.mjs', ['challenge', '0x2bb82504fd8435c98dd4df2be09047f4b77e193e']));
  assert.equal(out.x402Version, 2);
  assert.equal(out.accepts[0].amount, '100000');
  assert.equal(out.accepts[0].sponsored, true);
  assert.equal(out.accepts[0].network, 'ccd:testnet');
});

t('audit chain verifies and rejects tampering', () => {
  const cardHash = createHash('sha256').update(readFileSync(path.join(ROOT, 'agent-card.json'))).digest('hex');
  const base = {
    agentCardSha256: cardHash, action: 'risk_scan',
    requestedAddress: '0x2bb82504fd8435c98dd4df2be09047f4b77e193e',
    reportDigest: createHash('sha256').update('r').digest('hex'), amountMicroCCD: 100000,
  };
  const e1 = createAuditEntry({ ...base, timestamp: '2026-12-07T00:00:00.000Z' });
  const e2 = createAuditEntry({ ...base, prevHash: e1.entryHash, timestamp: '2026-12-07T00:01:00.000Z' });
  assert.equal(verifyAuditChain([e1, e2]).valid, true);
  assert.equal(verifyAuditChain([e1, { ...e2, reportDigest: '0'.repeat(64) }]).valid, false);
  assert.equal(verifyAuditChain([e2, e1]).valid, false);
});

t('audit rejects an over-long on-chain memo input', () => {
  let threw = false;
  try {
    createAuditEntry({
      agentCardSha256: '0'.repeat(64), action: 'x'.repeat(200),
      requestedAddress: '0x2bb82504fd8435c98dd4df2be09047f4b77e193e',
      reportDigest: '0'.repeat(64),
    });
  } catch (e) { threw = true; }
  assert.ok(threw, 'over-long action must be rejected');
});

t('explorer links use testnet and reject bad hash', () => {
  const h = 'a'.repeat(64);
  const links = explorerLinks(h);
  assert.ok(links.ccdexplorer.includes('/testnet/transaction/'));
  assert.ok(links.ccdscan.includes('testnet.ccdscan.io'));
  assert.throws(() => explorerLinks('xyz'));
});

for (const [name, result] of tests) console.log(`${result.padEnd(4)}  ${name}`);
const failed = tests.filter(([, r]) => r.startsWith('FAIL')).length;
console.log(`\n${tests.length - failed}/${tests.length} passed`);
if (failed) process.exitCode = 1;
