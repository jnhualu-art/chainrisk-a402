import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CARD_PATH = path.join(ROOT, 'agent-card.json');

const REQUIRED = ['type', 'name', 'description', 'version', 'active', 'url', 'provider', 'services', 'supportedTrust', 'capabilities'];

function fail(msg) {
  console.error(`card-verify: FAIL - ${msg}`);
  process.exitCode = 1;
  return false;
}

async function main() {
  const raw = await readFile(CARD_PATH);
  let card;
  try {
    card = JSON.parse(raw.toString('utf8'));
  } catch (e) {
    return fail(`agent-card.json is not valid JSON: ${e.message}`);
  }

  let ok = true;
  // Object.hasOwn, not `in`: prototype properties must not satisfy a check.
  if (typeof card !== 'object' || card === null || Array.isArray(card)) {
    return fail('agent-card.json must be a JSON object');
  }
  for (const k of REQUIRED) {
    if (!Object.hasOwn(card, k)) ok = fail(`missing required field: ${k}`) && ok;
  }
  if (card.type !== 'agent') ok = fail(`type must be "agent", got ${JSON.stringify(card.type)}`) && ok;
  if (typeof card.active !== 'boolean') ok = fail('active must be boolean') && ok;
  if (!/^https:\/\//.test(card.url || '')) ok = fail('url must be an https URL') && ok;
  if (!Array.isArray(card.services) || card.services.length === 0) ok = fail('services must be a non-empty array') && ok;
  if (card.services.some((s) => typeof s?.endpoint !== 'string' || !s.endpoint.startsWith('https://'))) {
    ok = fail('every service.endpoint must be an https URL') && ok;
  }
  // Fail closed: a card with a real badge claim but no on-chain proof is misleading.
  const badge = (card.capabilities?.extensions || []).find((e) => String(e?.uri || '').includes('concordium-badge'));
  if (badge && badge.required === true) {
    ok = fail('concordium-badge extension must not be required pre-registration') && ok;
  }
  // Refuse to publish a card that still carries a placeholder registration id.
  if (Array.isArray(card.registrations) && card.registrations.some((r) => typeof r?.agentId !== 'number')) {
    ok = fail('registrations[].agentId must be a number') && ok;
  }

  const sha256 = createHash('sha256').update(raw).digest('hex');
  console.log(`file: ${CARD_PATH}`);
  console.log(`bytes: ${raw.length}`);
  console.log(`sha256_hex: ${sha256}`);
  console.log(`metadata_hash_hex (for build_register): ${sha256}`);
  // Sanitize env output: strip control chars to prevent terminal/log injection.
  const envURL = String(process.env.CARD_URL || '').replace(/[\x00-\x1f\x7f]/g, '').slice(0, 512);
  console.log(`card_url_for_agent_uri: ${envURL || '(set CARD_URL to the exact public URL you will pin on-chain)'}`);
  console.log(ok ? 'card-verify: PASS' : 'card-verify: FAILED');
  if (!ok) process.exitCode = 1;
}

main().catch((e) => {
  fail(e.message);
});
