#!/usr/bin/env node
/**
 * Integration test for mcp-server/server.mjs over real stdio pipes.
 * Verifies initialize, notifications/initialized, tools/list, and all 7 read-only tools/call invocations.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const SERVER_PATH = resolve(__dirname, 'server.mjs');

class StdioMcpClient {
  constructor(child) {
    this.child = child;
    this.nextId = 1;
    this.pending = new Map();
    this.rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
    this.rl.on('line', line => {
      const trimmed = line.trim();
      if (!trimmed) return;
      const msg = JSON.parse(trimmed);
      const resolver = this.pending.get(msg.id);
      if (resolver) {
        this.pending.delete(msg.id);
        resolver(msg);
      }
    });
  }

  request(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        rejectPromise(new Error(`Timed out waiting for response to ${method} (id=${id})`));
      }, 5000);

      this.pending.set(id, msg => {
        clearTimeout(timer);
        resolvePromise(msg);
      });

      this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  notify(method, params = {}) {
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  }

  async close() {
    this.child.stdin.end();
    await new Promise(resolveClose => this.child.once('close', resolveClose));
  }
}

async function main() {
  const child = spawn(process.execPath, [SERVER_PATH], {
    stdio: ['pipe', 'pipe', 'pipe']
  });

  let stderrBuf = '';
  child.stderr.on('data', chunk => {
    stderrBuf += chunk.toString('utf8');
  });

  const client = new StdioMcpClient(child);

  try {
    // 1. initialize
    const initRes = await client.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'metorial-gate-xray-test', version: '1.0.0' }
    });
    assert.equal(initRes.jsonrpc, '2.0');
    assert.equal(initRes.error, undefined);
    assert.equal(initRes.result.protocolVersion, '2025-03-26');
    assert.equal(initRes.result.serverInfo.name, 'metorial-gate-xray-mcp');
    console.log('PASS initialize');

    // 2. notifications/initialized (must not crash or emit a spurious response)
    client.notify('notifications/initialized');

    // 3. tools/list
    const listRes = await client.request('tools/list');
    assert.equal(listRes.error, undefined);
    assert.equal(listRes.result.tools.length, 7);
    const toolNames = listRes.result.tools.map(t => t.name);
    assert.deepEqual(toolNames, [
      'audit_outpost_request',
      'audit_sse_chunks',
      'audit_cosmos_mtls',
      'audit_signal_delivery',
      'audit_cargo_bay_digest',
      'audit_object_storage_key',
      'list_verified_patches'
    ]);
    for (const tool of listRes.result.tools) {
      assert.equal(tool.annotations.readOnlyHint, true, `${tool.name} must be readOnlyHint=true`);
    }
    console.log('PASS tools/list (7 read-only tools)');

    const callTool = async (name, args) => {
      const res = await client.request('tools/call', { name, arguments: args });
      assert.equal(res.error, undefined, `${name} returned JSON-RPC error: ${JSON.stringify(res.error)}`);
      assert.equal(res.result.isError, false, `${name} returned isError=true`);
      assert.equal(res.result.content[0].type, 'text');
      return JSON.parse(res.result.content[0].text);
    };

    // 4. Tool 1: audit_outpost_request
    const outpostOut = await callTool('audit_outpost_request', {
      method: 'POST',
      path: '/connect/mcp/sess_123',
      headers: { authorization: 'Bearer sk_test', 'content-type': 'application/json' },
      body: JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'exec' } }])
    });
    assert.equal(outpostOut.head.kind, 'passthrough');
    assert.equal(outpostOut.patched.kind, 'reject');
    assert.equal(outpostOut.patched.code, 'batch_not_supported');
    assert.equal(outpostOut.bypassDetected, true);
    console.log('PASS tools/call audit_outpost_request');

    // 5. Tool 2: audit_sse_chunks
    const sseOut = await callTool('audit_sse_chunks', {
      chunks: ['event: message\r', '\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\r\n\r\n']
    });
    assert.equal(sseOut.head.frameCount, 2);
    assert.equal(sseOut.patched.frameCount, 1);
    assert.equal(sseOut.spuriousSplitDetected, true);
    assert.deepEqual(sseOut.crLfSplitAtChunkBoundaries, [0]);
    console.log('PASS tools/call audit_sse_chunks');

    // 6. Tool 3: audit_cosmos_mtls
    const cosmosOut = await callTool('audit_cosmos_mtls', {
      tlsEnabled: true,
      peerCertPresent: false,
      peerCertVerified: false,
      claimedHostname: 'prod-db-01',
      certTtlHours: 720,
      elapsedHours: 750
    });
    assert.equal(cosmosOut.head.streamAccepted, true);
    assert.equal(cosmosOut.head.assignedHostname, 'prod-db-01');
    assert.equal(cosmosOut.patched.streamAccepted, false);
    assert.equal(cosmosOut.patched.grpcStatus, 'codes.Unauthenticated');
    assert.equal(cosmosOut.impersonationRisk, true);
    assert.equal(cosmosOut.certExpiryOutage, true);
    console.log('PASS tools/call audit_cosmos_mtls');

    // 7. Tool 4: audit_signal_delivery
    const signalOut = await callTool('audit_signal_delivery', {
      destinationStatus: 'inactive',
      destinationDeleted: true,
      webhookMethod: 'PUT',
      webhookUrl: 'https://hooks.example.com/ingest',
      redirectUrl: 'http://168.63.129.16/machine',
      resolvedIp: '168.63.129.16',
      customHeaders: { 'Metorial-Signature': 'forged', 'X-Trace': 'ok' }
    });
    assert.equal(signalOut.head.deliversToDestination, true);
    assert.equal(signalOut.patched.deliversToDestination, false);
    assert.equal(signalOut.head.httpMethodUsed, 'POST');
    assert.equal(signalOut.patched.httpMethodUsed, 'PUT');
    assert.equal(signalOut.head.ipBlocked, false);
    assert.equal(signalOut.patched.ipBlocked, true);
    assert.ok(signalOut.head.overwrittenSystemHeaders.includes('Metorial-Signature'));
    assert.equal(signalOut.patched.overwrittenSystemHeaders.length, 0);
    console.log('PASS tools/call audit_signal_delivery');

    // 8. Tool 5: audit_cargo_bay_digest
    const cargoBayUtf8 = await callTool('audit_cargo_bay_digest', {
      digest: '€€',
      repository: 'tenant-b/app',
      cachedRepositories: ['tenant-a/private'],
      upstreamStatus: 500
    });
    assert.equal(cargoBayUtf8.head.rustPanic, true);
    assert.equal(cargoBayUtf8.patched.rustPanic, false);
    assert.equal(cargoBayUtf8.patched.acceptedDigest, false);

    const cargoBayTraversal = await callTool('audit_cargo_bay_digest', {
      digest: '/etc/passwd',
      repository: 'tenant-b/app',
      cachedRepositories: ['tenant-a/private'],
      upstreamStatus: 502
    });
    assert.equal(cargoBayTraversal.head.pathEscapesCacheRoot, true);
    assert.equal(cargoBayTraversal.patched.pathEscapesCacheRoot, false);
    assert.equal(cargoBayTraversal.head.servesCrossRepoCache, true);
    assert.equal(cargoBayTraversal.patched.servesCrossRepoCache, false);
    console.log('PASS tools/call audit_cargo_bay_digest');

    // 9. Tool 6: audit_object_storage_key
    const storageOut = await callTool('audit_object_storage_key', {
      bucket: 'exports',
      key: 'reports/q4.pdf',
      siblingKey: 'reports/q4.csv',
      purpose: 'retrieve'
    });
    assert.equal(storageOut.head.azureSasGrantsOtherBlobs, true);
    assert.equal(storageOut.patched.azureSasGrantsOtherBlobs, false);
    assert.equal(storageOut.head.metadataCollisionDetected, true);
    assert.equal(storageOut.patched.metadataCollisionDetected, false);
    assert.equal(storageOut.head.localMetaPathForKey, 'exports/reports/q4.meta.json');
    assert.equal(storageOut.patched.localMetaPathForKey, 'exports/reports/q4.pdf.meta.json');
    console.log('PASS tools/call audit_object_storage_key');

    // 10. Tool 7: list_verified_patches
    const patchesOut = await callTool('list_verified_patches', {});
    assert.equal(patchesOut.count, 9, `Expected 9 verified patches, got ${patchesOut.count}`);
    for (const p of patchesOut.patches) {
      assert.ok(p.bytes > 0, `${p.filename} should be non-empty`);
      assert.ok(p.files.length > 0, `${p.filename} should touch at least one file`);
      assert.notEqual(p.repo, 'unknown', `${p.filename} should map to a known repo`);
    }
    console.log(`PASS tools/call list_verified_patches (${patchesOut.count} patches verified on disk)`);

    assert.equal(stderrBuf, '', `Unexpected stderr output from server: ${stderrBuf}`);
    console.log('\nALL MCP SERVER TESTS PASSED (initialize + tools/list + 7/7 tools/call)!');
  } finally {
    await client.close();
  }
}

main().catch(err => {
  console.error('MCP TEST FAILED:', err);
  process.exit(1);
});
