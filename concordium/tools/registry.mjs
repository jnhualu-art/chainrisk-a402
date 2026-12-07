// Zero-dependency JSON-RPC client for Concordium's hosted Agent Registry MCP.
// Read-only by default. The build_register tool returns a sign-ready payload on
// the server; this script never holds a private key and never broadcasts.
//
// SECURITY: this client refuses to run when TLS certificate verification is
// disabled, and cross-checks every sign-ready payload against the locally
// computed card hash before printing it. See AUDIT.md.
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CARD_PATH = path.join(ROOT, 'agent-card.json');
const MCP_URL = 'https://agent-registry-mcp.concordium.com/mcp';
const NETWORK = 'testnet';
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB is far above any real MCP reply
const EXPECTED_CONTRACT = { index: 12802, subindex: 0 };

// Concordium Base58 account address on testnet: 49-50 chars, no 0/O/I/l.
const ACCOUNT_RE = /^[1-9A-HJ-NP-Za-km-z]{49,50}$/;
const HEX64 = /^[0-9a-f]{64}$/;

// Fail closed: an operator must explicitly opt in to a TLS-disabled runtime.
// Some sandboxed environments inject NODE_TLS_REJECT_UNAUTHORIZED=0 to traverse
// a transparent proxy; signing a payload fetched in that state is unsafe.
function assertTLS() {
  const raw = (process.env.NODE_TLS_REJECT_UNAUTHORIZED || '').trim();
  if (raw === '' || raw === '1' || raw === 'true') return;
  const optedIn = /^(1|true|yes)$/i.test((process.env.ALLOW_INSECURE_TLS || '').trim());
  if (!optedIn) {
    throw new Error(
      'TLS certificate verification is disabled (NODE_TLS_REJECT_UNAUTHORIZED=' + raw + '). ' +
      'Refusing to fetch a sign-ready payload over an unverified channel. ' +
      'Run this in a clean Node environment, or set ALLOW_INSECURE_TLS=1 only if you accept MITM risk.'
    );
  }
  console.error('WARNING: ALLOW_INSECURE_TLS=1 - payload integrity is NOT guaranteed. Verify the printed hash by hand.');
}

class RegistryClient {
  constructor() { this.id = 0; }

  async call(name, args = {}) {
    this.id += 1;
    const body = {
      jsonrpc: '2.0', id: this.id, method: 'tools/call',
      params: { name, arguments: { network: NETWORK, ...args } },
    };
    const res = await fetch(MCP_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(25000),
    });
    if (!res.ok) throw new Error(`MCP HTTP ${res.status} calling ${name}`);

    // Bound the response before parsing: prevents memory exhaustion from a
    // hostile or malfunctioning endpoint.
    const declared = Number(res.headers.get('content-length') || '0');
    if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) {
      throw new Error(`MCP response too large (${declared} bytes)`);
    }
    const buf = await res.arrayBuffer();
    if (buf.byteLength > MAX_RESPONSE_BYTES) {
      throw new Error(`MCP response too large (${buf.byteLength} bytes)`);
    }

    let rpc;
    try { rpc = JSON.parse(Buffer.from(buf).toString('utf8')); }
    catch { throw new Error('MCP returned invalid JSON'); }
    if (!rpc || rpc.jsonrpc !== '2.0' || rpc.id !== this.id) {
      throw new Error('MCP response id/version mismatch');
    }
    if (rpc.error) throw new Error(`MCP error ${rpc.error.code}: ${safeStr(rpc.error.message)}`);
    const text = rpc.result?.content?.[0]?.text;
    if (rpc.result?.isError) throw new Error(`MCP tool error ${name}: ${safeStr(text || 'unknown')}`);
    if (typeof text !== 'string') return rpc.result;
    if (text.length > MAX_RESPONSE_BYTES) throw new Error('MCP tool text too large');
    try { return JSON.parse(text); } catch { return text; }
  }
}

function safeStr(v) {
  return String(v).replace(/[\x00-\x1f\x7f]/g, '?').slice(0, 200);
}

// Verify the server-built payload really matches what we asked for. This is
// the last line of defence before a user signs with a real wallet.
function validateRegisterPayload(payload, { sender, cardURL, metadataHashHex }) {
  if (!payload || typeof payload !== 'object') throw new Error('empty register payload');
  if (payload.network !== NETWORK) throw new Error(`payload network mismatch: ${safeStr(payload.network)}`);
  const ca = payload.contract_address;
  if (!ca || ca.index !== EXPECTED_CONTRACT.index || ca.subindex !== EXPECTED_CONTRACT.subindex) {
    throw new Error('payload contract address mismatch');
  }
  if (payload.receive_name !== 'CIS-8004.register') throw new Error('payload receive_name mismatch');

  const p = payload.parameter_json || {};
  const uri = p.agent_uri?.Some?.[0];
  if (uri !== cardURL) throw new Error('payload agent_uri mismatch - DO NOT SIGN');

  const mh = p.metadata_hash?.Some?.[0];
  if (!Array.isArray(mh) || mh.length !== 32 || mh.some((b) => !Number.isInteger(b) || b < 0 || b > 255)) {
    throw new Error('payload metadata_hash is not 32 bytes - DO NOT SIGN');
  }
  const gotHash = Buffer.from(mh).toString('hex');
  if (gotHash !== metadataHashHex) throw new Error('payload metadata_hash mismatch - DO NOT SIGN');

  const ext = p.external_reference;
  if (ext && !Object.hasOwn(ext, 'None') && !Object.hasOwn(ext, 'Some')) {
    throw new Error('unexpected external_reference shape - DO NOT SIGN');
  }
  return { contract: `${ca.index}.${ca.subindex}`, uri, hash: gotHash, sender };
}

async function main() {
  const cmd = process.argv[2] || 'status';
  assertTLS();
  const client = new RegistryClient();

  if (cmd === 'status') {
    console.log(JSON.stringify(await client.call('network_status'), null, 2));
    return;
  }
  if (cmd === 'contract') {
    console.log(JSON.stringify(await client.call('contract_info'), null, 2));
    return;
  }
  if (cmd === 'agents') {
    console.log(JSON.stringify(await client.call('recent_registrations', { limit: 5 }), null, 2));
    return;
  }
  if (cmd === 'register:dry-run') {
    const sender = (process.env.REGISTRY_SENDER || '').trim();
    const cardURL = (process.env.CARD_URL || '').trim();
    if (!ACCOUNT_RE.test(sender)) {
      console.error('registry: REGISTRY_SENDER must be a valid Concordium Base58 account address (49-50 chars)');
      process.exitCode = 1; return;
    }
    // Require an exact pinned URL: a mutable branch URL would let an attacker
    // swap the card after the hash was anchored on-chain.
    if (!/^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9._~!#$&'()*+,;=:@/-]+$/.test(cardURL) || /\s/.test(cardURL)) {
      console.error('registry: CARD_URL must be a clean https URL, preferably pinned to a git commit SHA');
      process.exitCode = 1; return;
    }
    const raw = await readFile(CARD_PATH);
    const metadataHashHex = createHash('sha256').update(raw).digest('hex');
    if (!HEX64.test(metadataHashHex)) throw new Error('internal: bad card hash');

    // Build payload only. No signing, no broadcast.
    const payload = await client.call('build_register', {
      sender,
      agent_uri: cardURL,
      metadata_hash_hex: metadataHashHex,
    });
    const checked = validateRegisterPayload(payload, { sender, cardURL, metadataHashHex });
    console.log(JSON.stringify({
      warning: 'DRY RUN ONLY - not signed, not broadcast. Payload cross-checked against local card hash. Review before signing.',
      ...checked,
      payload,
    }, null, 2));
    return;
  }
  if (cmd === 'verify') {
    const tokenId = (process.env.AGENT_TOKEN_ID || '').trim();
    if (!/^\d{1,15}$/.test(tokenId)) {
      console.error('registry: AGENT_TOKEN_ID must be 1-15 decimal digits');
      process.exitCode = 1; return;
    }
    const id = Number(tokenId);
    if (!Number.isSafeInteger(id)) {
      console.error('registry: AGENT_TOKEN_ID exceeds safe integer range');
      process.exitCode = 1; return;
    }
    console.log(JSON.stringify(await client.call('verify_agent_card', { token_id: id, fetch: true }), null, 2));
    return;
  }

  console.error(`registry: unknown command "${cmd}". Use: status | contract | agents | register:dry-run | verify`);
  process.exitCode = 1;
}

main().catch((e) => { console.error(`registry: ${safeStr(e.message)}`); process.exitCode = 1; });
