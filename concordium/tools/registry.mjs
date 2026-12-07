// Zero-dependency JSON-RPC client for Concordium's hosted Agent Registry MCP.
// Read-only by default. The build_register tool returns a sign-ready payload on
// the server; this script never holds a private key and never broadcasts.
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CARD_PATH = path.join(ROOT, 'agent-card.json');
const MCP_URL = 'https://agent-registry-mcp.concordium.com/mcp';
const NETWORK = 'testnet';

// Concordium Base58 account address on testnet: 49-50 chars, no 0/O/I/l.
const ACCOUNT_RE = /^[1-9A-HJ-NP-Za-km-z]{49,50}$/;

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
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(25000),
    });
    if (!res.ok) throw new Error(`MCP HTTP ${res.status} calling ${name}`);
    const rpc = await res.json();
    if (rpc.error) throw new Error(`MCP error ${rpc.error.code}: ${rpc.error.message}`);
    const text = rpc.result?.content?.[0]?.text;
    if (rpc.result?.isError) throw new Error(`MCP tool error ${name}: ${text || 'unknown'}`);
    if (typeof text !== 'string') return rpc.result;
    try { return JSON.parse(text); } catch { return text; }
  }
}

async function main() {
  const cmd = process.argv[2] || 'status';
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
    if (!/^https:\/\//.test(cardURL)) {
      console.error('registry: CARD_URL must be the exact https URL where agent-card.json will be served');
      process.exitCode = 1; return;
    }
    const raw = await readFile(CARD_PATH);
    const metadataHashHex = createHash('sha256').update(raw).digest('hex');
    // Build payload only. No signing, no broadcast.
    const payload = await client.call('build_register', {
      sender,
      agent_uri: cardURL,
      metadata_hash_hex: metadataHashHex,
    });
    console.log(JSON.stringify({
      warning: 'DRY RUN ONLY - not signed, not broadcast. Review before submitting with your wallet.',
      sender,
      agent_uri: cardURL,
      metadata_hash_hex: metadataHashHex,
      payload,
    }, null, 2));
    return;
  }
  if (cmd === 'verify') {
    const tokenId = (process.env.AGENT_TOKEN_ID || '').trim();
    if (!/^\d+$/.test(tokenId)) {
      console.error('registry: set AGENT_TOKEN_ID to the numeric token id returned after registration');
      process.exitCode = 1; return;
    }
    console.log(JSON.stringify(await client.call('verify_agent_card', { token_id: Number(tokenId), fetch: true }), null, 2));
    return;
  }

  console.error(`registry: unknown command "${cmd}". Use: status | contract | agents | register:dry-run | verify`);
  process.exitCode = 1;
}

main().catch((e) => { console.error(`registry: ${e.message}`); process.exitCode = 1; });
