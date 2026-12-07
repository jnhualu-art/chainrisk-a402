// HTTP 402 payment challenge for ChainRisk, expressed in Concordium x402 shape.
// This generates the discovery document + challenge that a paying agent sees.
// It does NOT sign or broadcast a transaction.
//
// SECURITY: refuses to emit a challenge with placeholder pay-to/sponsor values.
// A fake address in a live challenge is a payment-misdirection risk. See AUDIT.md.
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CARD_PATH = path.join(ROOT, 'agent-card.json');
const PRICE_MICRO_CCD = 100000; // 0.1 CCD, matches the reference implementation's testnet pilot
const NETWORK = 'ccd:testnet';
const ACCOUNT_RE = /^[1-9A-HJ-NP-Za-km-z]{49,50}$/;

function requireAccount(name, value) {
  const v = (value || '').trim();
  if (!ACCOUNT_RE.test(v)) {
    throw new Error(`${name} must be a valid Concordium Base58 account address (49-50 chars); refusing to emit a challenge with a placeholder`);
  }
  return v;
}

function challenge(requestedAddress, { payTo, sponsor }) {
  return {
    x402Version: 2,
    error: 'X402_PAYMENT_REQUIRED',
    resource: {
      url: '/v1/liquidation-risk',
      description: 'Aave V3 liquidation risk report for one address',
      address: requestedAddress,
    },
    accepts: [{
      scheme: 'exact',
      network: NETWORK,
      amount: String(PRICE_MICRO_CCD),
      asset: 'CCD',
      payTo,
      sponsored: true,
      sponsor,
      memoPrefix: 'ch-audit:v1:',
      maxTimeoutSeconds: 300,
    }],
  };
}

async function main() {
  const cmd = process.argv[2] || 'discovery';
  if (cmd === 'discovery') {
    const raw = await readFile(CARD_PATH);
    const cardHash = createHash('sha256').update(raw).digest('hex');
    console.log(JSON.stringify({
      x402Version: 2,
      service: 'ChainRisk Scan',
      network: NETWORK,
      priceMicroCCD: PRICE_MICRO_CCD,
      cardSha256: cardHash,
      endpoints: {
        quote: '/v1/quote',
        risk: '/v1/liquidation-risk?address=0x...',
      },
      settlement: 'Protocol 10 sponsored transfer with ch-audit:v1 memo',
    }, null, 2));
    return;
  }
  if (cmd === 'challenge') {
    const addr = (process.argv[3] || '').trim();
    if (!/^0x[0-9a-f]{40}$/.test(addr)) {
      console.error('x402: usage: node tools/x402.mjs challenge 0x<40 hex>');
      process.exitCode = 1; return;
    }
    // Fail closed on missing payment routing. Never print a placeholder address.
    const payTo = requireAccount('X402_PAY_TO', process.env.X402_PAY_TO);
    const sponsor = requireAccount('X402_SPONSOR', process.env.X402_SPONSOR);
    console.log(JSON.stringify(challenge(addr, { payTo, sponsor }), null, 2));
    return;
  }
  console.error('x402: unknown command. Use: discovery | challenge');
  process.exitCode = 1;
}

main().catch((e) => { console.error(`x402: ${String(e.message).slice(0, 200)}`); process.exitCode = 1; });
