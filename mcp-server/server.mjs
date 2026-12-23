#!/usr/bin/env node
/**
 * Metorial Gate X-Ray — Read-Only MCP Audit Server (stdio JSON-RPC 2.0)
 *
 * Pure Node 22 ESM, zero external dependencies.
 * Implements MCP lifecycle (`initialize`, `notifications/initialized`, `ping`,
 * `tools/list`, `tools/call`) over newline-delimited JSON-RPC 2.0 on stdin/stdout.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const PATCHES_DIR = resolve(__dirname, '..', 'patches');

const SERVER_INFO = {
  name: 'metorial-gate-xray-mcp',
  version: '1.0.0'
};

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-03-26', '2024-11-05'];

const PATCH_REPO_MAP = {
  '01-outpost-mcp-security-sse-and-parent-adapter.patch': { repo: 'outpost', commit: 'a664c95' },
  '02-cosmos-mtls-vault-reload-and-stream-safety.patch': { repo: 'cosmos', commit: '251381f' },
  '03-signal-webhook-lifecycle-headers-ssrf-and-idempotency.patch': { repo: 'signal', commit: 'b90112b' },
  '04-cargo-bay-digest-validation-and-scoped-cache.patch': { repo: 'cargo-bay', commit: '2c6591e' },
  '05-object-storage-azure-blob-sas-local-meta-and-cas-locks.patch': { repo: 'object-storage', commit: '60d5ff3' },
  '06-cargo-hold-tenant-id-and-atomic-delete.patch': { repo: 'cargo-hold', commit: 'cda36b7' },
  '07-metorial-go-sandbox-redirect-and-management-instance.patch': { repo: 'metorial-go', commit: '661f1b4' },
  '08-cli-browser-open-validation.patch': { repo: 'cli', commit: '945cb4e' },
  '09-metorial-proto-null-guard-and-webhook-get.patch': { repo: 'metorial', commit: '019eeb8' }
};

// ============================================================================
// Tool 1: audit_outpost_request
// ============================================================================
const MCP_PATH_PREFIXES = ['/connect/mcp', '/connect/magic', '/connect/portal', '/connect/plugin'];

function normalizeHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v !== undefined && v !== null) {
      out[k.toLowerCase()] = String(v);
    }
  }
  return out;
}

function isMcpPath(pathStr) {
  const pathname = new URL(pathStr || '/', 'http://outpost.local').pathname;
  return MCP_PATH_PREFIXES.some(prefix => pathname === prefix || pathname.startsWith(`${prefix}/`));
}

function acceptsEventStream(accept) {
  return (
    !!accept &&
    accept
      .split(',')
      .some(part => part.split(';')[0].trim().toLowerCase() === 'text/event-stream')
  );
}

function hasUnsupportedContentEncoding(contentEncoding) {
  if (!contentEncoding) return false;
  return contentEncoding.split(',').some(enc => {
    const token = enc.trim().toLowerCase();
    return token !== '' && token !== 'identity';
  });
}

function auditOutpostRequest(args = {}) {
  const method = String(args.method || 'POST').toUpperCase();
  const path = String(args.path || '/connect/mcp/sess_1');
  const headers = normalizeHeaders(args.headers || {});
  const body = typeof args.body === 'string' ? args.body : '';
  const mcpPath = isMcpPath(path);

  // HEAD (outpost@a664c95) behavior
  let headClassification;
  if (!headers['authorization']) {
    headClassification = { kind: 'passthrough', reason: 'Missing Authorization header' };
  } else if (method === 'GET') {
    headClassification = { kind: 'mcp_get', reason: 'GET with Authorization unconditionally classified as mcp_get' };
  } else if (method !== 'POST') {
    headClassification = { kind: 'passthrough', reason: `Method ${method} is not GET/POST` };
  } else {
    let parsed = null;
    if (body.length > 0 && !hasUnsupportedContentEncoding(headers['content-encoding'])) {
      try {
        const candidate = JSON.parse(body);
        if (candidate && typeof candidate === 'object' && !Array.isArray(candidate) && candidate.jsonrpc === '2.0') {
          parsed = candidate;
        }
      } catch {}
    }
    if (parsed) {
      headClassification = { kind: 'mcp_post', method: parsed.method ?? null };
    } else {
      headClassification = {
        kind: 'passthrough',
        reason: 'Non-single-JSON-RPC or compressed/unparseable POST silently fell back to passthrough'
      };
    }
  }

  // PATCHED behavior
  let patchedClassification;
  if (!mcpPath) {
    patchedClassification = { kind: 'passthrough', reason: 'Non-MCP path' };
  } else if (method === 'GET') {
    patchedClassification = acceptsEventStream(headers['accept'])
      ? { kind: 'mcp_get', reason: 'MCP GET with Accept: text/event-stream' }
      : { kind: 'passthrough', reason: 'MCP GET without Accept: text/event-stream' };
  } else if (method !== 'POST') {
    patchedClassification = { kind: 'passthrough', reason: `Method ${method} passthrough` };
  } else if (hasUnsupportedContentEncoding(headers['content-encoding'])) {
    patchedClassification = {
      kind: 'reject',
      status: 415,
      code: 'unsupported_content_encoding',
      message: 'Compressed Content-Encoding is not supported on MCP endpoints'
    };
  } else {
    let parsedKind = 'invalid';
    let parsedObj = null;
    if (body.length > 0) {
      try {
        const candidate = JSON.parse(body);
        if (Array.isArray(candidate)) {
          parsedKind = 'batch';
        } else if (candidate && typeof candidate === 'object' && candidate.jsonrpc === '2.0') {
          parsedKind = 'message';
          parsedObj = candidate;
        }
      } catch {}
    }

    if (parsedKind === 'batch') {
      patchedClassification = {
        kind: 'reject',
        status: 400,
        code: 'batch_not_supported',
        message: 'JSON-RPC batch arrays are not supported on MCP endpoints'
      };
    } else if (parsedKind === 'invalid') {
      patchedClassification = {
        kind: 'reject',
        status: 400,
        code: 'invalid_jsonrpc',
        message: 'MCP POST requests must contain a valid JSON-RPC 2.0 object'
      };
    } else {
      patchedClassification = { kind: 'mcp_post', method: parsedObj.method ?? null };
    }
  }

  const findings = [];
  if (mcpPath && headClassification.kind === 'passthrough' && patchedClassification.kind !== 'passthrough') {
    if (!headers['authorization']) {
      findings.push('AS_DESIGNED: No Authorization header, so HEAD forwards the request with no middleware. Outpost tests assert this and expect upstream to answer 401.');
    }
    if (hasUnsupportedContentEncoding(headers['content-encoding'])) {
      findings.push(`MIDDLEWARE_BYPASS: Content-Encoding "${headers['content-encoding']}" caused JSON.parse failure and fell back to passthrough on HEAD.`);
    }
    try {
      if (body && Array.isArray(JSON.parse(body))) {
        findings.push('MIDDLEWARE_BYPASS: JSON-RPC 2.0 batch array bypassed MCP middleware on HEAD via passthrough.');
      }
    } catch {}
    if (patchedClassification.kind === 'reject' && patchedClassification.code === 'invalid_jsonrpc') {
      findings.push('FAIL_OPEN: Unparseable/empty MCP POST passed straight to upstream on HEAD instead of failing closed.');
    }
  }

  if (method === 'GET' && mcpPath && headClassification.kind === 'mcp_get' && patchedClassification.kind !== 'mcp_get') {
    findings.push('OVER_INTERCEPTION: Non-SSE GET request (missing Accept: text/event-stream) was misclassified as mcp_get on HEAD.');
  }

  return {
    repo: 'outpost',
    commit: 'a664c95',
    request: { method, path, mcpPath, headers },
    head: headClassification,
    patched: patchedClassification,
    bypassDetected: findings.some(f => f.startsWith('MIDDLEWARE_BYPASS') || f.startsWith('FAIL_OPEN')),
    findings
  };
}

// ============================================================================
// Tool 2: audit_sse_chunks
// ============================================================================
function parseSseFrame(raw) {
  const lines = raw.split('\n');
  let id;
  let event;
  const dataLines = [];
  let sawField = false;

  for (const line of lines) {
    if (line === '' || line.startsWith(':')) continue;
    const colonIndex = line.indexOf(':');
    const field = colonIndex === -1 ? line : line.slice(0, colonIndex);
    const value = colonIndex === -1 ? '' : line.slice(colonIndex + 1).replace(/^ /, '');
    if (field === 'id') {
      id = value;
      sawField = true;
    } else if (field === 'event') {
      event = value;
      sawField = true;
    } else if (field === 'data') {
      dataLines.push(value);
      sawField = true;
    }
  }
  if (!sawField) return null;
  return { id, event, data: dataLines.join('\n') };
}

function runHeadSseParser(chunks) {
  let buffer = '';
  const frames = [];
  for (const chunk of chunks) {
    buffer += chunk.replace(/\r\n|\r/g, '\n');
    let boundary;
    while ((boundary = buffer.indexOf('\n\n')) !== -1) {
      const raw = buffer.slice(0, boundary + 2);
      buffer = buffer.slice(boundary + 2);
      const frame = parseSseFrame(raw);
      if (frame) frames.push(frame);
    }
  }
  const trailing = buffer.trim();
  if (trailing.length > 0) {
    const frame = parseSseFrame(trailing + '\n\n');
    if (frame) frames.push(frame);
  }
  return frames;
}

function runPatchedSseParser(chunks) {
  let buffer = '';
  let pendingCR = false;
  const frames = [];

  for (const chunk of chunks) {
    if (chunk.length > 0) {
      const input = pendingCR && chunk.startsWith('\n') ? chunk.slice(1) : chunk;
      pendingCR = input.endsWith('\r');
      buffer += input.replace(/\r\n|\r/g, '\n');
    }

    let boundary;
    while ((boundary = buffer.indexOf('\n\n')) !== -1) {
      const raw = buffer.slice(0, boundary + 2);
      buffer = buffer.slice(boundary + 2);
      const frame = parseSseFrame(raw);
      if (frame) frames.push(frame);
    }
  }
  const trailing = buffer.trim();
  if (trailing.length > 0) {
    const frame = parseSseFrame(trailing + '\n\n');
    if (frame) frames.push(frame);
  }
  return frames;
}

function auditSseChunks(args = {}) {
  const rawChunks = Array.isArray(args.chunks)
    ? args.chunks.map(c => String(c))
    : ['event: message\r', '\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\r\n\r\n'];

  const crLfSplitIndices = [];
  for (let i = 0; i < rawChunks.length - 1; i++) {
    if (rawChunks[i].endsWith('\r') && rawChunks[i + 1].startsWith('\n')) {
      crLfSplitIndices.push(i);
    }
  }

  const headFrames = runHeadSseParser(rawChunks);
  const patchedFrames = runPatchedSseParser(rawChunks);
  const spuriousSplitDetected = JSON.stringify(headFrames) !== JSON.stringify(patchedFrames);

  return {
    repo: 'outpost',
    commit: 'a664c95',
    chunkCount: rawChunks.length,
    crLfSplitAtChunkBoundaries: crLfSplitIndices,
    head: { frameCount: headFrames.length, frames: headFrames },
    patched: { frameCount: patchedFrames.length, frames: patchedFrames },
    spuriousSplitDetected,
    summary: spuriousSplitDetected
      ? `HEAD fabricated spurious \\n\\n boundary across CR|LF chunk split (${headFrames.length} frames vs ${patchedFrames.length} expected).`
      : 'No frame divergence observed for the supplied chunk split.'
  };
}

// ============================================================================
// Tool 3: audit_cosmos_mtls
// ============================================================================
function auditCosmosMtls(args = {}) {
  const tlsEnabled = args.tlsEnabled !== undefined ? Boolean(args.tlsEnabled) : true;
  const peerCertPresent = args.peerCertPresent !== undefined ? Boolean(args.peerCertPresent) : false;
  const peerCertVerified = args.peerCertVerified !== undefined ? Boolean(args.peerCertVerified) : false;
  const peerCertCN = typeof args.peerCertCN === 'string' ? args.peerCertCN : '';
  const claimedHostname = typeof args.claimedHostname === 'string' ? args.claimedHostname : 'prod-node-01';
  const certTtlHours = typeof args.certTtlHours === 'number' ? args.certTtlHours : 720;
  const elapsedHours = typeof args.elapsedHours === 'number' ? args.elapsedHours : 730;
  const renewBeforeHours = typeof args.renewBeforeHours === 'number' ? args.renewBeforeHours : 168;

  const certRenewedOnDisk = elapsedHours >= Math.max(0, certTtlHours - renewBeforeHours);
  const startupCertExpired = elapsedHours >= certTtlHours;

  // HEAD (cosmos@251381f)
  const headClientAuth = tlsEnabled ? 'tls.NoClientCert (default zero value)' : 'disabled';
  const headAccepted = true;
  const headIdentity =
    tlsEnabled && peerCertPresent && peerCertCN
      ? peerCertCN
      : claimedHostname || '(empty)';
  const headImpersonation =
    tlsEnabled && (!peerCertPresent || !peerCertVerified || !peerCertCN) && Boolean(claimedHostname);
  const headHandshakeHealthy = !tlsEnabled || !startupCertExpired;

  // PATCHED
  const patchedClientAuth = tlsEnabled ? 'tls.RequireAndVerifyClientCert' : 'disabled';
  const patchedAuthenticated = !tlsEnabled || (peerCertPresent && peerCertVerified && peerCertCN.length > 0);
  const patchedStatus = patchedAuthenticated ? 'OK' : 'codes.Unauthenticated';
  const patchedIdentity = !tlsEnabled
    ? claimedHostname || '(empty)'
    : patchedAuthenticated
      ? peerCertCN
      : null;
  const patchedHandshakeHealthy = true; // atomic.Pointer GetCertificate / GetClientCertificate hot-reloaded on RenewCertificate

  const findings = [];
  if (tlsEnabled) {
    findings.push('MTLS_UNENFORCED_ON_HEAD: LoadTLSConfig/LoadTLSConfigFromFiles omitted ClientAuth, defaulting to tls.NoClientCert.');
  }
  if (headImpersonation) {
    findings.push(`AGENT_IMPERSONATION: HEAD accepted unauthenticated agent claiming hostname "${claimedHostname}" via heartbeat fallback.`);
  }
  if (tlsEnabled && startupCertExpired) {
    findings.push(
      `STALE_MEMORY_CERT: After ${elapsedHours}h (TTL ${certTtlHours}h), Vault renewed cert on disk (${certRenewedOnDisk}), but HEAD still serves the expired startup tls.Config.Certificates slice.`
    );
  }

  return {
    repo: 'cosmos',
    commit: '251381f',
    input: {
      tlsEnabled,
      peerCertPresent,
      peerCertVerified,
      peerCertCN,
      claimedHostname,
      certTtlHours,
      elapsedHours,
      renewBeforeHours
    },
    head: {
      clientAuth: headClientAuth,
      streamAccepted: headAccepted,
      assignedHostname: headIdentity,
      certReloadMode: 'static startup tls.Config.Certificates (never reloaded)',
      certRenewedOnDisk,
      handshakeHealthy: headHandshakeHealthy
    },
    patched: {
      clientAuth: patchedClientAuth,
      streamAccepted: patchedAuthenticated,
      grpcStatus: patchedStatus,
      assignedHostname: patchedIdentity,
      certReloadMode: 'dynamic GetCertificate/GetClientCertificate via atomic.Pointer[tls.Certificate]',
      certRenewedOnDisk,
      handshakeHealthy: patchedHandshakeHealthy
    },
    impersonationRisk: headImpersonation,
    certExpiryOutage: tlsEnabled && startupCertExpired,
    findings
  };
}

// ============================================================================
// Tool 4: audit_signal_delivery
// ============================================================================
function isPrivateOrMetadataIp(ip) {
  if (!ip) return { blockedHead: false, blockedPatched: false, reason: 'no IP supplied' };
  const normalized = ip.replace(/^::ffff:/i, '');
  if (normalized === '168.63.129.16') {
    return {
      blockedHead: false,
      blockedPatched: true,
      reason: 'Azure WireServer 168.63.129.16 is classified as unicast by ipaddr.js (allowed on HEAD, explicitly blocked on PATCHED)'
    };
  }
  const privatePrefixes = ['10.', '127.', '169.254.', '192.168.', '0.'];
  const is172Private = /^172\.(1[6-9]|2\d|3[01])\./.test(normalized);
  const isIpv6Private = normalized === '::1' || normalized.toLowerCase().startsWith('fe80:') || normalized.toLowerCase().startsWith('fc') || normalized.toLowerCase().startsWith('fd');
  const isIpv4Mapped = ip.toLowerCase().startsWith('::ffff:');
  if (privatePrefixes.some(p => normalized.startsWith(p)) || is172Private || isIpv6Private) {
    return {
      blockedHead: !isIpv4Mapped, // ipaddr.js range() returns 'ipv4Mapped' -> non-unicast, blocked, but check both
      blockedPatched: true,
      reason: 'Non-unicast / private / link-local IP range'
    };
  }
  return { blockedHead: false, blockedPatched: false, reason: 'Public unicast IP' };
}

function auditSignalDelivery(args = {}) {
  const destinationStatus = args.destinationStatus === 'inactive' ? 'inactive' : 'active';
  const destinationDeleted = Boolean(args.destinationDeleted || destinationStatus === 'inactive');
  const webhookMethod = String(args.webhookMethod || 'POST').toUpperCase();
  const webhookUrl = String(args.webhookUrl || 'https://hooks.example.com/ingest');
  const redirectUrl = typeof args.redirectUrl === 'string' ? args.redirectUrl : '';
  const resolvedIp = typeof args.resolvedIp === 'string' ? args.resolvedIp : '';
  const customHeaders = args.customHeaders && typeof args.customHeaders === 'object' ? args.customHeaders : {};

  const initialProto = new URL(webhookUrl).protocol;
  const redirectProto = redirectUrl ? new URL(redirectUrl).protocol : null;
  const crossProtocolRedirect = Boolean(redirectProto && redirectProto !== initialProto);

  const reservedOverrides = Object.keys(customHeaders).filter(h => {
    const lower = h.toLowerCase();
    return (
      lower.startsWith('metorial-') ||
      ['content-type', 'user-agent', 'host', 'content-length', 'transfer-encoding', 'connection'].includes(lower)
    );
  });

  const ipCheck = isPrivateOrMetadataIp(resolvedIp);

  const findings = [];
  if (destinationDeleted) {
    findings.push('SOFT_DELETE_BYPASS: HEAD init.ts queries eventDestination without status="active" / deletedAt=null, delivering to deleted endpoints.');
  }
  if (webhookMethod !== 'POST') {
    findings.push(`METHOD_IGNORED: Destination configured for ${webhookMethod}, but HEAD delivery.ts hardcodes axios.post().`);
  }
  if (reservedOverrides.length > 0) {
    findings.push(`HEADER_OVERWRITE: Custom event headers [${reservedOverrides.join(', ')}] overwrite Metorial system/signature headers on HEAD.`);
  }
  if (crossProtocolRedirect) {
    findings.push(`SSRF_AGENT_MISMATCH: Cross-protocol redirect (${initialProto} -> ${redirectProto}) hits mismatched httpAgent/httpsAgent on HEAD because getAxiosSsrfFilter reused ${initialProto} agent for both.`);
  }
  if (ipCheck.blockedPatched && !ipCheck.blockedHead) {
    findings.push(`METADATA_SSRF_BYPASS: ${ipCheck.reason}.`);
  }

  return {
    repo: 'signal',
    commit: 'b90112b',
    head: {
      deliversToDestination: true,
      httpMethodUsed: 'POST',
      overwrittenSystemHeaders: reservedOverrides,
      httpAgentProtocol: initialProto,
      httpsAgentProtocol: initialProto,
      crossProtocolRedirectSafe: !crossProtocolRedirect,
      ipBlocked: ipCheck.blockedHead
    },
    patched: {
      deliversToDestination: !destinationDeleted,
      httpMethodUsed: webhookMethod,
      overwrittenSystemHeaders: [],
      strippedCustomHeaders: reservedOverrides,
      httpAgentProtocol: 'http:',
      httpsAgentProtocol: 'https:',
      crossProtocolRedirectSafe: true,
      ipBlocked: ipCheck.blockedPatched
    },
    vulnerabilityCount: findings.length,
    findings
  };
}

// ============================================================================
// Tool 5: audit_cargo_bay_digest
// ============================================================================
function hasUtf8SlicePanicAtByte2(str) {
  const buf = Buffer.from(str, 'utf8');
  if (buf.length < 2) return false;
  // A UTF-8 continuation byte has top two bits 10xxxxxx (0x80..0xbf).
  // In Rust, &s[..2] panics iff byte at index 2 is a UTF-8 continuation byte!
  return buf.length > 2 && (buf[2] & 0xc0) === 0x80;
}

function auditCargoBayDigest(args = {}) {
  const digest = String(args.digest || '');
  const repository = String(args.repository || 'tenant-b/app');
  const cachedRepositories = Array.isArray(args.cachedRepositories)
    ? args.cachedRepositories.map(String)
    : ['tenant-a/private'];
  const upstreamStatus = typeof args.upstreamStatus === 'number' ? args.upstreamStatus : 200;
  const actualPayloadSha256 = typeof args.actualPayloadSha256 === 'string' ? args.actualPayloadSha256 : null;

  const validGrammar = /^sha256:[0-9a-f]{64}$/.test(digest);
  const digestClean = digest.replace(/:/g, '_');
  const utf8PanicOnHead = hasUtf8SlicePanicAtByte2(digestClean);
  const pathEscapeOnHead =
    digestClean.startsWith('/') ||
    digestClean.startsWith('\\') ||
    digestClean.includes('..') ||
    digestClean.includes('/') ||
    digestClean.includes('\\');

  const headPrefix = utf8PanicOnHead ? '<RUST_PANIC_UTF8_BOUNDARY>' : digestClean.slice(0, Math.min(2, digestClean.length));
  const headPath = digestClean.startsWith('/')
    ? digestClean // Rust PathBuf::join("/abs") replaces base path completely
    : `cache/blobs/${headPrefix}/${digestClean}`;

  const patchedPath = validGrammar
    ? `cache/blobs/${digest.slice(7, 9)}/sha256_${digest.slice(7)}`
    : null;

  const headCachesNon2xx = upstreamStatus !== 404 && (upstreamStatus < 200 || upstreamStatus >= 300);
  const digestMismatch = Boolean(actualPayloadSha256 && validGrammar && actualPayloadSha256 !== digest);
  const crossRepoLeakOnHead = cachedRepositories.length > 0 && !cachedRepositories.includes(repository);

  const findings = [];
  if (utf8PanicOnHead) {
    findings.push('DOS_UTF8_PANIC: HEAD blob_path slices &digest_clean[..2] on byte index 2 inside a multi-byte UTF-8 character, panicking the handler thread.');
  }
  if (pathEscapeOnHead) {
    findings.push(`PATH_TRAVERSAL: HEAD PathBuf::join with unsanitized digest "${digest}" resolves to "${headPath}" outside cache/blobs/.`);
  }
  if (!validGrammar) {
    findings.push('INVALID_DIGEST_ACCEPTED: HEAD does not validate ^sha256:[0-9a-f]{64}$ before disk/upstream access.');
  }
  if (headCachesNon2xx) {
    findings.push(`CACHE_POISONING_NON_2XX: HEAD UpstreamClient.get_blob only rejects 404; upstream HTTP ${upstreamStatus} body is treated as valid blob bytes and cached.`);
  }
  if (digestMismatch) {
    findings.push(`INTEGRITY_BYPASS: Downloaded payload digest ${actualPayloadSha256} does not match requested ${digest}; HEAD caches unverified bytes.`);
  }
  if (crossRepoLeakOnHead) {
    findings.push(`CROSS_REPO_CACHE_LEAK: Cache entry owned by [${cachedRepositories.join(', ')}] is served to unauthorized repository "${repository}" on HEAD.`);
  }

  return {
    repo: 'cargo-bay',
    commit: '2c6591e',
    input: { digest, repository, cachedRepositories, upstreamStatus, actualPayloadSha256 },
    head: {
      acceptedDigest: !utf8PanicOnHead,
      rustPanic: utf8PanicOnHead,
      resolvedBlobPath: headPath,
      pathEscapesCacheRoot: pathEscapeOnHead,
      servesCrossRepoCache: crossRepoLeakOnHead,
      cachesUpstreamResponse: !utf8PanicOnHead && upstreamStatus !== 404
    },
    patched: {
      acceptedDigest: validGrammar,
      rustPanic: false,
      resolvedBlobPath: patchedPath,
      pathEscapesCacheRoot: false,
      servesCrossRepoCache: false,
      cachesUpstreamResponse: validGrammar && upstreamStatus >= 200 && upstreamStatus < 300 && !digestMismatch
    },
    findings
  };
}

// ============================================================================
// Tool 6: audit_object_storage_key
// ============================================================================
function rustWithExtension(filePath, newExt) {
  const lastSlash = Math.max(filePath.lastIndexOf('/'), filePath.lastIndexOf('\\'));
  const dir = lastSlash === -1 ? '' : filePath.slice(0, lastSlash + 1);
  const fileName = lastSlash === -1 ? filePath : filePath.slice(lastSlash + 1);
  if (!fileName || fileName === '.' || fileName === '..') return filePath;
  const lastDot = fileName.lastIndexOf('.');
  // Rust Path::with_extension treats leading-dot filenames like ".bashrc" as having no extension
  if (lastDot <= 0) {
    return `${dir}${fileName}.${newExt}`;
  }
  return `${dir}${fileName.slice(0, lastDot)}.${newExt}`;
}

function defaultSiblingKey(key) {
  const lastDot = key.lastIndexOf('.');
  const lastSlash = key.lastIndexOf('/');
  if (lastDot > lastSlash + 1) {
    const ext = key.slice(lastDot + 1);
    const altExt = ext === 'pdf' ? 'csv' : 'pdf';
    return `${key.slice(0, lastDot)}.${altExt}`;
  }
  return `${key}.json`;
}

function auditObjectStorageKey(args = {}) {
  const bucket = String(args.bucket || 'tenant-bucket');
  const key = String(args.key || 'reports/q4.pdf');
  const siblingKey = typeof args.siblingKey === 'string' && args.siblingKey.length > 0
    ? args.siblingKey
    : defaultSiblingKey(key);
  const purpose = args.purpose === 'upload' ? 'upload' : 'retrieve';

  const fullKey = `${bucket}/${key}`;
  const fullSibling = `${bucket}/${siblingKey}`;

  const headMetaKey = rustWithExtension(fullKey, 'meta.json');
  const headMetaSibling = rustWithExtension(fullSibling, 'meta.json');
  const patchedMetaKey = `${fullKey}.meta.json`;
  const patchedMetaSibling = `${fullSibling}.meta.json`;

  const headCollision = headMetaKey === headMetaSibling && key !== siblingKey;
  const patchedCollision = patchedMetaKey === patchedMetaSibling && key !== siblingKey;

  const permissions = purpose === 'upload' ? 'cw' : 'r';

  const findings = [
    `AZURE_CONTAINER_SAS_OVERGRANT: HEAD calls self.client.shared_access_signature(...) on ContainerClient, issuing sr=c (sp=${permissions}) valid for ALL blobs in the container instead of sr=b for "${key}".`
  ];
  if (headCollision) {
    findings.push(
      `LOCAL_META_COLLISION: HEAD Path::with_extension("meta.json") maps both "${key}" and "${siblingKey}" to "${headMetaKey}". Deleting or overwriting one corrupts/orphans the other.`
    );
  }

  return {
    repo: 'object-storage',
    commit: '60d5ff3',
    input: { bucket, key, siblingKey, purpose },
    head: {
      azureSasResourceScope: 'sr=c (entire container)',
      azureSasPermissions: permissions,
      azureSasGrantsOtherBlobs: true,
      localMetaPathForKey: headMetaKey,
      localMetaPathForSibling: headMetaSibling,
      metadataCollisionDetected: headCollision
    },
    patched: {
      azureSasResourceScope: 'sr=b (single blob only)',
      azureSasPermissions: permissions,
      azureSasGrantsOtherBlobs: false,
      localMetaPathForKey: patchedMetaKey,
      localMetaPathForSibling: patchedMetaSibling,
      metadataCollisionDetected: patchedCollision
    },
    findings
  };
}

// ============================================================================
// Tool 7: list_verified_patches
// ============================================================================
function listVerifiedPatches(args = {}) {
  const repoFilter = typeof args.repo === 'string' ? args.repo.trim().toLowerCase() : '';
  const entries = readdirSync(PATCHES_DIR)
    .filter(name => name.endsWith('.patch'))
    .sort();

  const patches = [];
  for (const filename of entries) {
    const fullPath = join(PATCHES_DIR, filename);
    const stat = statSync(fullPath);
    const content = readFileSync(fullPath, 'utf8');
    const lines = content.split('\n');
    const files = [];
    let additions = 0;
    let deletions = 0;

    for (const line of lines) {
      const m = line.match(/^diff --git a\/(.+) b\/(.+)$/);
      if (m) {
        files.push(m[2]);
      } else if (line.startsWith('+') && !line.startsWith('+++')) {
        additions++;
      } else if (line.startsWith('-') && !line.startsWith('---')) {
        deletions++;
      }
    }

    const meta = PATCH_REPO_MAP[filename] || { repo: 'unknown', commit: 'unknown' };
    if (repoFilter && meta.repo.toLowerCase() !== repoFilter) continue;

    patches.push({
      filename,
      repo: meta.repo,
      commit: meta.commit,
      bytes: stat.size,
      lines: lines.length,
      additions,
      deletions,
      files
    });
  }

  return {
    patchesDir: PATCHES_DIR,
    count: patches.length,
    patches
  };
}

// ============================================================================
// Tool Registry
// ============================================================================
const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false
};

const TOOLS = [
  {
    name: 'audit_outpost_request',
    description:
      'Classifies an HTTP MCP request under outpost@a664c95 (HEAD) vs patched route classification and reports middleware bypasses (missing Authorization, JSON-RPC batch arrays, compressed Content-Encoding, non-SSE GET).',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        method: { type: 'string', description: 'HTTP method (GET, POST, DELETE, etc.)', default: 'POST' },
        path: { type: 'string', description: 'Request path (e.g. /connect/mcp/sess_1)', default: '/connect/mcp/sess_1' },
        headers: {
          type: 'object',
          additionalProperties: { type: 'string' },
          description: 'HTTP request headers'
        },
        body: { type: 'string', description: 'Raw HTTP request body string' }
      }
    },
    handler: auditOutpostRequest
  },
  {
    name: 'audit_sse_chunks',
    description:
      'Feeds arbitrary string chunks into the outpost@a664c95 (HEAD) vs patched SSE stream parser and detects spurious \\n\\n frame splits across CR|LF chunk boundaries.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        chunks: {
          type: 'array',
          items: { type: 'string' },
          description: 'Ordered list of raw text chunks received from upstream SSE response'
        }
      },
      required: ['chunks']
    },
    handler: auditSseChunks
  },
  {
    name: 'audit_cosmos_mtls',
    description:
      'Evaluates cosmos@251381f (HEAD) vs patched mTLS ClientAuth enforcement, peer certificate CN binding, and Vault certificate TTL renewal/hot-reload behavior.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        tlsEnabled: { type: 'boolean', default: true },
        peerCertPresent: { type: 'boolean', default: false },
        peerCertVerified: { type: 'boolean', default: false },
        peerCertCN: { type: 'string', default: '' },
        claimedHostname: { type: 'string', default: 'prod-node-01' },
        certTtlHours: { type: 'number', default: 720 },
        elapsedHours: { type: 'number', default: 730 },
        renewBeforeHours: { type: 'number', default: 168 }
      }
    },
    handler: auditCosmosMtls
  },
  {
    name: 'audit_signal_delivery',
    description:
      'Evaluates signal@b90112b (HEAD) vs patched webhook delivery behavior for soft-deleted destinations, non-POST methods, Metorial-Signature header overwrites, cross-protocol SSRF agent mismatch, and Azure 168.63.129.16 metadata blocking.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        destinationStatus: { type: 'string', enum: ['active', 'inactive'], default: 'active' },
        destinationDeleted: { type: 'boolean', default: false },
        webhookMethod: { type: 'string', enum: ['POST', 'PUT', 'PATCH'], default: 'POST' },
        webhookUrl: { type: 'string', default: 'https://hooks.example.com/ingest' },
        redirectUrl: { type: 'string', description: 'Optional redirect target URL' },
        resolvedIp: { type: 'string', description: 'Optional resolved IP address (e.g. 168.63.129.16)' },
        customHeaders: {
          type: 'object',
          additionalProperties: { type: 'string' },
          description: 'Custom event headers attached to delivery'
        }
      }
    },
    handler: auditSignalDelivery
  },
  {
    name: 'audit_cargo_bay_digest',
    description:
      'Evaluates cargo-bay@2c6591e (HEAD) vs patched OCI :digest handling for path traversal, UTF-8 byte-index-2 slicing panic, non-2xx upstream cache poisoning, SHA-256 verification, and cross-repository cache ACL leaks.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        digest: { type: 'string', description: 'Requested OCI :digest path parameter' },
        repository: { type: 'string', default: 'tenant-b/app' },
        cachedRepositories: {
          type: 'array',
          items: { type: 'string' },
          description: 'Repositories that already populated this cache entry'
        },
        upstreamStatus: { type: 'number', default: 200 },
        actualPayloadSha256: { type: 'string', description: 'Optional actual sha256:... of upstream bytes' }
      },
      required: ['digest']
    },
    handler: auditCargoBayDigest
  },
  {
    name: 'audit_object_storage_key',
    description:
      'Evaluates object-storage@60d5ff3 (HEAD) vs patched Azure SAS token scope (container sr=c vs blob sr=b) and LocalBackend Path::with_extension("meta.json") sibling metadata collisions.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        bucket: { type: 'string', default: 'tenant-bucket' },
        key: { type: 'string', default: 'reports/q4.pdf' },
        siblingKey: { type: 'string', description: 'Optional sibling key to test metadata collision against' },
        purpose: { type: 'string', enum: ['retrieve', 'upload'], default: 'retrieve' }
      },
      required: ['key']
    },
    handler: auditObjectStorageKey
  },
  {
    name: 'list_verified_patches',
    description:
      'Reads verified unified .patch files from patches/ on disk and returns filenames, target repos/commits, byte counts, line counts, diff stats, and touched file paths.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      properties: {
        repo: { type: 'string', description: 'Optional repository name filter (e.g. outpost, cosmos, signal)' }
      }
    },
    handler: listVerifiedPatches
  }
];

const TOOL_MAP = new Map(TOOLS.map(t => [t.name, t]));

// ============================================================================
// JSON-RPC 2.0 Stdio Transport Loop
// ============================================================================
function sendMessage(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function sendResult(id, result) {
  sendMessage({ jsonrpc: '2.0', id, result });
}

function sendError(id, code, message, data) {
  sendMessage({
    jsonrpc: '2.0',
    id,
    error: data !== undefined ? { code, message, data } : { code, message }
  });
}

function handleMessage(rawLine) {
  const trimmed = rawLine.trim();
  if (!trimmed) return;

  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch (err) {
    sendError(null, -32700, 'Parse error', String(err.message));
    return;
  }

  if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0') {
    sendError(msg?.id ?? null, -32600, 'Invalid Request');
    return;
  }

  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined;
  const method = msg.method;

  // Notifications have no id and must not receive a response
  if (!hasId) {
    return;
  }

  if (typeof method !== 'string') {
    sendError(msg.id, -32600, 'Invalid Request: missing method');
    return;
  }

  try {
    switch (method) {
      case 'initialize': {
        const requestedVersion = msg.params?.protocolVersion;
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
          ? requestedVersion
          : SUPPORTED_PROTOCOL_VERSIONS[0];
        sendResult(msg.id, {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false }
          },
          serverInfo: SERVER_INFO
        });
        return;
      }

      case 'ping': {
        sendResult(msg.id, {});
        return;
      }

      case 'tools/list': {
        sendResult(msg.id, {
          tools: TOOLS.map(({ name, description, inputSchema, annotations }) => ({
            name,
            description,
            inputSchema,
            annotations
          }))
        });
        return;
      }

      case 'tools/call': {
        const toolName = msg.params?.name;
        const toolArgs = msg.params?.arguments ?? {};
        const tool = TOOL_MAP.get(toolName);
        if (!tool) {
          sendError(msg.id, -32602, `Unknown tool: ${String(toolName)}`);
          return;
        }
        const output = tool.handler(toolArgs);
        sendResult(msg.id, {
          content: [
            {
              type: 'text',
              text: JSON.stringify(output, null, 2)
            }
          ],
          structuredContent: output,
          isError: false
        });
        return;
      }

      default: {
        sendError(msg.id, -32601, `Method not found: ${method}`);
        return;
      }
    }
  } catch (err) {
    sendError(msg.id, -32603, 'Internal error', err instanceof Error ? err.message : String(err));
  }
}

const rl = createInterface({
  input: process.stdin,
  crlfDelay: Infinity
});

rl.on('line', handleMessage);
rl.on('close', () => {
  process.exit(0);
});
