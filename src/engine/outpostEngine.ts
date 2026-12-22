import type {
  EngineMode,
  OutpostAuthCorsInput,
  OutpostAuthCorsResult,
  OutpostClassifyInput,
  OutpostClassifyResult,
  OutpostParentAdapterInput,
  OutpostParentAdapterResult,
  OutpostPostSseInput,
  OutpostPostSseResult,
  OutpostPreset,
  OutpostSseFrame,
  OutpostSseResult,
} from './types';

const SAFE_PARAM_RE = /^[a-zA-Z0-9_-]+$/;

function extractQueryConnectionToken(path: string, explicit?: string): string | undefined {
  if (explicit && explicit.trim().length > 0) {
    return explicit.trim();
  }
  const qIndex = path.indexOf('?');
  if (qIndex === -1) return undefined;
  const query = path.slice(qIndex + 1);
  for (const part of query.split('&')) {
    const eq = part.indexOf('=');
    const key = eq === -1 ? part : part.slice(0, eq);
    if (key === 'connection_token' && eq !== -1) {
      const val = part.slice(eq + 1).trim();
      if (val.length > 0) return val;
    }
  }
  return undefined;
}

function isMcpConnectPath(rawPath: string): boolean {
  const cleanPath = rawPath.split('?')[0];
  return cleanPath === '/connect/mcp' || cleanPath.startsWith('/connect/mcp/');
}

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Simulates metorial/outpost@a664c95 `route-classification.ts` L9-35.
 */
export function simulateClassifyRequest(
  input: OutpostClassifyInput,
  mode: EngineMode,
): OutpostClassifyResult {
  const method = input.method.toUpperCase();
  const mcpPath = isMcpConnectPath(input.path);
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  trace.push(`[${mode}] ${method} ${input.path}`);

  if (!mcpPath) {
    trace.push('Path is outside /connect/mcp*; legitimate passthrough.');
    return {
      mode,
      classification: 'passthrough',
      middlewareExecuted: false,
      piiRedacted: false,
      blockedStatus: null,
      upstreamReached: true,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  const hasAuthHeader = Boolean(input.authorization && input.authorization.trim().length > 0);
  const queryToken = extractQueryConnectionToken(input.path, input.connectionTokenQuery);
  const hasQueryToken = Boolean(queryToken);

  if (mode === 'head') {
    if (!hasAuthHeader) {
      if (hasQueryToken) {
        vulnerabilitiesTriggered.push('query-token-auth-bypass');
        trace.push(
          'HEAD: route-classification.ts only checks Authorization header; ?connection_token request fails open to passthrough with zero middleware.',
        );
      } else {
        vulnerabilitiesTriggered.push('unauth-mcp-fail-open');
        trace.push(
          'HEAD: unauthenticated request to /connect/mcp* fails open to passthrough instead of rejecting.',
        );
      }
      return {
        mode,
        classification: 'passthrough',
        middlewareExecuted: false,
        piiRedacted: false,
        blockedStatus: null,
        upstreamReached: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    if (method === 'GET') {
      const acceptsSse = (input.accept ?? '').toLowerCase().includes('text/event-stream');
      if (!acceptsSse) {
        vulnerabilitiesTriggered.push('non-sse-get-misclassified');
        trace.push(
          'HEAD: authed GET without Accept: text/event-stream is misclassified as mcp_get SSE stream.',
        );
      } else {
        trace.push('HEAD: authed GET with Accept: text/event-stream classified as mcp_get.');
      }
      return {
        mode,
        classification: 'mcp_get',
        middlewareExecuted: true,
        piiRedacted: acceptsSse,
        blockedStatus: null,
        upstreamReached: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    if (method === 'POST') {
      const encoding = (input.contentEncoding ?? '').trim().toLowerCase();
      if (encoding.length > 0 && encoding !== 'identity') {
        vulnerabilitiesTriggered.push('compressed-body-fail-open');
        trace.push(
          `HEAD: Content-Encoding "${encoding}" is not decompressed; JSON.parse fails and silently falls open to passthrough (PII unredacted).`,
        );
        return {
          mode,
          classification: 'passthrough',
          middlewareExecuted: false,
          piiRedacted: false,
          blockedStatus: null,
          upstreamReached: true,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(input.rawBody);
      } catch {
        vulnerabilitiesTriggered.push('malformed-json-fail-open');
        trace.push('HEAD: JSON.parse threw on POST body; silently failed open to passthrough.');
        return {
          mode,
          classification: 'passthrough',
          middlewareExecuted: false,
          piiRedacted: false,
          blockedStatus: null,
          upstreamReached: true,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      if (Array.isArray(parsed)) {
        vulnerabilitiesTriggered.push('batch-array-fail-open');
        trace.push(
          'HEAD: JSON-RPC batch array fails !Array.isArray(body) guard and falls open to passthrough, bypassing all middleware & PII redaction.',
        );
        return {
          mode,
          classification: 'passthrough',
          middlewareExecuted: false,
          piiRedacted: false,
          blockedStatus: null,
          upstreamReached: true,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      if (
        typeof parsed === 'object' &&
        parsed !== null &&
        (parsed as Record<string, unknown>).jsonrpc === '2.0'
      ) {
        trace.push('HEAD: single JSON-RPC 2.0 POST classified as mcp_post; middleware & PII redaction run.');
        return {
          mode,
          classification: 'mcp_post',
          middlewareExecuted: true,
          piiRedacted: true,
          blockedStatus: null,
          upstreamReached: true,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      vulnerabilitiesTriggered.push('non-jsonrpc-fail-open');
      trace.push('HEAD: JSON object lacks jsonrpc:"2.0"; silently fails open to passthrough.');
      return {
        mode,
        classification: 'passthrough',
        middlewareExecuted: false,
        piiRedacted: false,
        blockedStatus: null,
        upstreamReached: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    trace.push(`HEAD: ${method} on /connect/mcp* forwarded as passthrough.`);
    return {
      mode,
      classification: 'passthrough',
      middlewareExecuted: false,
      piiRedacted: false,
      blockedStatus: null,
      upstreamReached: true,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode: fail closed on /connect/mcp*
  if (!hasAuthHeader && !hasQueryToken) {
    trace.push('PATCHED: missing both Authorization header and ?connection_token on /connect/mcp*; fail-closed 401.');
    return {
      mode,
      classification: 'rejected',
      middlewareExecuted: false,
      piiRedacted: false,
      blockedStatus: 401,
      upstreamReached: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (hasQueryToken && !hasAuthHeader) {
    trace.push('PATCHED: recognized ?connection_token credential for MCP route classification.');
  }

  if (method === 'GET') {
    const acceptsSse = (input.accept ?? '').toLowerCase().includes('text/event-stream');
    if (!acceptsSse) {
      trace.push('PATCHED: GET /connect/mcp* missing Accept: text/event-stream; fail-closed 406.');
      return {
        mode,
        classification: 'rejected',
        middlewareExecuted: false,
        piiRedacted: false,
        blockedStatus: 406,
        upstreamReached: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }
    trace.push('PATCHED: authed GET with Accept: text/event-stream classified as mcp_get.');
    return {
      mode,
      classification: 'mcp_get',
      middlewareExecuted: true,
      piiRedacted: true,
      blockedStatus: null,
      upstreamReached: true,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (method === 'POST') {
    const encoding = (input.contentEncoding ?? '').trim().toLowerCase();
    if (encoding.length > 0 && encoding !== 'identity') {
      trace.push(`PATCHED: unsupported Content-Encoding "${encoding}" on MCP POST rejected with 415.`);
      return {
        mode,
        classification: 'rejected',
        middlewareExecuted: false,
        piiRedacted: false,
        blockedStatus: 415,
        upstreamReached: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(input.rawBody);
    } catch {
      trace.push('PATCHED: malformed JSON on /connect/mcp* rejected with 400.');
      return {
        mode,
        classification: 'rejected',
        middlewareExecuted: false,
        piiRedacted: false,
        blockedStatus: 400,
        upstreamReached: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    if (Array.isArray(parsed)) {
      trace.push('PATCHED: JSON-RPC batch array rejected fail-closed with 400 (no uninspected passthrough).');
      return {
        mode,
        classification: 'rejected',
        middlewareExecuted: false,
        piiRedacted: false,
        blockedStatus: 400,
        upstreamReached: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      (parsed as Record<string, unknown>).jsonrpc === '2.0'
    ) {
      trace.push('PATCHED: single JSON-RPC 2.0 POST classified as mcp_post; middleware & PII redaction enforced.');
      return {
        mode,
        classification: 'mcp_post',
        middlewareExecuted: true,
        piiRedacted: true,
        blockedStatus: null,
        upstreamReached: true,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    trace.push('PATCHED: non-JSON-RPC 2.0 payload on /connect/mcp* rejected fail-closed with 400.');
    return {
      mode,
      classification: 'rejected',
      middlewareExecuted: false,
      piiRedacted: false,
      blockedStatus: 400,
      upstreamReached: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (method === 'DELETE') {
    trace.push('PATCHED: authenticated DELETE /connect/mcp* session termination allowed.');
    return {
      mode,
      classification: 'passthrough',
      middlewareExecuted: true,
      piiRedacted: true,
      blockedStatus: null,
      upstreamReached: true,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  trace.push(`PATCHED: unsupported method ${method} on /connect/mcp* rejected with 405.`);
  return {
    mode,
    classification: 'rejected',
    middlewareExecuted: false,
    piiRedacted: false,
    blockedStatus: 405,
    upstreamReached: false,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/outpost@a664c95 `sse.ts` L18-46 chunked CRLF normalization.
 */
export function simulateSseChunks(chunks: string[], mode: EngineMode): OutpostSseResult {
  const trace: string[] = [];
  const groundTruth = chunks.join('').replace(/\r\n|\r/g, '\n');

  let normalizedStream = '';

  if (mode === 'head') {
    for (let i = 0; i < chunks.length; i++) {
      const replaced = chunks[i].replace(/\r\n|\r/g, '\n');
      normalizedStream += replaced;
      trace.push(`HEAD chunk[${i}]: per-chunk replace(/\\r\\n|\\r/g, '\\n') appended ${replaced.length} chars.`);
    }
  } else {
    let pendingCR = false;
    for (let i = 0; i < chunks.length; i++) {
      const rawChunk = chunks[i];
      if (rawChunk.length === 0) {
        trace.push(`PATCHED chunk[${i}]: empty chunk skipped (pendingCR=${String(pendingCR)} preserved).`);
        continue;
      }
      let chunk = rawChunk;
      if (pendingCR) {
        if (chunk.startsWith('\n')) {
          chunk = chunk.slice(1);
          trace.push(`PATCHED chunk[${i}]: coalesced split \\r|\\n across chunk boundary into single \\n.`);
        }
        normalizedStream += '\n';
        pendingCR = false;
      }
      if (chunk.endsWith('\r')) {
        pendingCR = true;
        chunk = chunk.slice(0, -1);
        trace.push(`PATCHED chunk[${i}]: trailing \\r held in pendingCR.`);
      }
      normalizedStream += chunk.replace(/\r\n|\r/g, '\n');
    }
    if (pendingCR) {
      normalizedStream += '\n';
      trace.push('PATCHED EOF: flushed trailing pendingCR as \\n.');
    }
  }

  const spuriousSplitDetected = normalizedStream !== groundTruth;
  if (spuriousSplitDetected) {
    trace.push('DETECTED: per-chunk CRLF normalization fabricated a spurious \\n\\n frame boundary.');
  }

  const rawBlocks = normalizedStream.split('\n\n').filter((block) => block.length > 0);
  const frames: OutpostSseFrame[] = rawBlocks.map((raw, index) => {
    let event: string | null = null;
    let id: string | null = null;
    const dataLines: string[] = [];

    for (const line of raw.split('\n')) {
      if (line.startsWith('event:')) {
        event = line.slice(6).trim();
      } else if (line.startsWith('id:')) {
        id = line.slice(3).trim();
      } else if (line.startsWith('data:')) {
        const afterColon = line.slice(5);
        dataLines.push(afterColon.startsWith(' ') ? afterColon.slice(1) : afterColon);
      }
    }

    const data = dataLines.length > 0 ? dataLines.join('\n') : null;
    let jsonValid = false;
    if (data !== null) {
      try {
        JSON.parse(data);
        jsonValid = true;
      } catch {
        jsonValid = false;
      }
    }

    const unparsedRawPassthrough = data === null || !jsonValid;
    const middlewareExecuted = !unparsedRawPassthrough;

    return {
      index,
      raw,
      event,
      id,
      data,
      jsonValid,
      middlewareExecuted,
      unparsedRawPassthrough,
    };
  });

  const unparsedRawPassthroughCount = frames.filter((f) => f.unparsedRawPassthrough).length;
  trace.push(
    `Parsed ${frames.length} SSE frame(s); unparsedRawPassthroughCount=${unparsedRawPassthroughCount}.`,
  );

  return {
    mode,
    frames,
    spuriousSplitDetected,
    unparsedRawPassthroughCount,
    trace,
  };
}

/**
 * Simulates metorial/outpost@a664c95 `exchange.ts` L25-29, L80-150.
 */
export function simulatePostSseExchange(
  input: OutpostPostSseInput,
  mode: EngineMode,
): OutpostPostSseResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const lowerMedia = input.upstreamContentType.split(';')[0].trim().toLowerCase();
  let recognizedMediaType: 'sse' | 'json' | 'unrecognized';

  if (mode === 'head') {
    if (input.upstreamContentType.includes('text/event-stream')) {
      recognizedMediaType = 'sse';
    } else if (input.upstreamContentType.includes('application/json')) {
      recognizedMediaType = 'json';
    } else {
      recognizedMediaType = 'unrecognized';
      if (lowerMedia === 'text/event-stream' || lowerMedia === 'application/json') {
        vulnerabilitiesTriggered.push('case-sensitive-content-type-bypass');
        trace.push(
          `HEAD: case-sensitive Content-Type check failed on "${input.upstreamContentType}"; fell through uninspected.`,
        );
      }
    }
  } else {
    if (lowerMedia === 'text/event-stream') {
      recognizedMediaType = 'sse';
    } else if (lowerMedia === 'application/json') {
      recognizedMediaType = 'json';
    } else {
      recognizedMediaType = 'unrecognized';
    }
    trace.push(`PATCHED: lowercased media type "${lowerMedia}" -> ${recognizedMediaType}.`);
  }

  if (recognizedMediaType === 'unrecognized') {
    return {
      mode,
      recognizedMediaType,
      clientHttpStatus: input.upstreamHttpStatus,
      wwwAuthenticatePreserved: true,
      matchedEventIndex: null,
      matchedFrameKind: 'none',
      intermediateMiddlewareExecutedCount: 0,
      intermediateMiddlewareBypassedCount: 0,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (recognizedMediaType === 'json') {
    const isNon2xx = input.upstreamHttpStatus < 200 || input.upstreamHttpStatus >= 300;
    if (mode === 'head' && isNon2xx) {
      vulnerabilitiesTriggered.push('non-2xx-rewritten-to-200');
      if (input.upstreamHttpStatus === 401 || input.upstreamHttpStatus === 403) {
        vulnerabilitiesTriggered.push('www-authenticate-stripped');
      }
      trace.push(
        `HEAD: upstream JSON HTTP ${input.upstreamHttpStatus} rewritten to HTTP 200 and WWW-Authenticate header stripped.`,
      );
      return {
        mode,
        recognizedMediaType,
        clientHttpStatus: 200,
        wwwAuthenticatePreserved: false,
        matchedEventIndex: input.events.length > 0 ? 0 : null,
        matchedFrameKind: input.events.length > 0 ? 'reply' : 'none',
        intermediateMiddlewareExecutedCount: 0,
        intermediateMiddlewareBypassedCount: 0,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    trace.push(
      `[${mode}] JSON response preserved HTTP ${input.upstreamHttpStatus} and WWW-Authenticate header.`,
    );
    return {
      mode,
      recognizedMediaType,
      clientHttpStatus: input.upstreamHttpStatus,
      wwwAuthenticatePreserved: true,
      matchedEventIndex: input.events.length > 0 ? 0 : null,
      matchedFrameKind: input.events.length > 0 ? 'reply' : 'none',
      intermediateMiddlewareExecutedCount: 0,
      intermediateMiddlewareBypassedCount: 0,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // SSE stream matching
  let matchedEventIndex: number | null = null;
  let matchedFrameKind: 'reply' | 'server_request_hijack' | 'none' = 'none';
  let intermediateMiddlewareExecutedCount = 0;
  let intermediateMiddlewareBypassedCount = 0;

  for (let i = 0; i < input.events.length; i++) {
    const ev = input.events[i];
    const isServerRequest = ev.id !== undefined && ev.method !== undefined;
    const isReply =
      ev.id !== undefined &&
      ev.method === undefined &&
      (ev.result !== undefined || ev.error !== undefined);
    const idMatches = ev.id !== undefined && ev.id === input.clientRequestId;

    if (mode === 'head') {
      if (idMatches) {
        matchedEventIndex = i;
        if (isServerRequest) {
          matchedFrameKind = 'server_request_hijack';
          vulnerabilitiesTriggered.push('server-request-id-hijack');
          trace.push(
            `HEAD: event[${i}] server-to-client request "${ev.method}" with colliding id=${String(ev.id)} hijacked reply matching.`,
          );
        } else {
          matchedFrameKind = 'reply';
          trace.push(`HEAD: matched event[${i}] by id=${String(ev.id)}.`);
        }
        break;
      } else {
        intermediateMiddlewareBypassedCount += 1;
        trace.push(
          `HEAD: intermediate SSE event[${i}] (${ev.method ?? 'frame'}) forwarded without middleware.`,
        );
      }
    } else {
      if (idMatches && isReply) {
        matchedEventIndex = i;
        matchedFrameKind = 'reply';
        trace.push(`PATCHED: matched verified JSON-RPC reply at event[${i}] for id=${String(ev.id)}.`);
        break;
      } else {
        intermediateMiddlewareExecutedCount += 1;
        if (idMatches && isServerRequest) {
          trace.push(
            `PATCHED: event[${i}] is server-to-client request "${ev.method}" (not isJSONRPCReply); ran middleware and kept waiting for real reply.`,
          );
        } else {
          trace.push(
            `PATCHED: ran response middleware on intermediate SSE event[${i}] (${ev.method ?? 'frame'}).`,
          );
        }
      }
    }
  }

  if (mode === 'head' && intermediateMiddlewareBypassedCount > 0) {
    vulnerabilitiesTriggered.push('intermediate-sse-middleware-bypass');
  }

  return {
    mode,
    recognizedMediaType,
    clientHttpStatus: input.upstreamHttpStatus,
    wwwAuthenticatePreserved: true,
    matchedEventIndex,
    matchedFrameKind,
    intermediateMiddlewareExecutedCount,
    intermediateMiddlewareBypassedCount,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/outpost@a664c95 `outpost-parent-adapter.ts` L64-74 & `routes/manifest.ts` L19-31.
 */
export function simulateParentAdapter(
  input: OutpostParentAdapterInput,
  mode: EngineMode,
): OutpostParentAdapterResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const normalizedBase =
    '/' +
    input.basePath
      .replace(/^\/+/, '')
      .replace(/\/+$/, '');
  const upstream = new URL(input.upstreamEndpoint);
  const p2Raw = input.param2 ?? 'default';

  const buildRelativePath = (p1: string, p2: string): string => {
    switch (input.route) {
      case 'manifest':
        return `${p1}/manifest`;
      case 'public-key':
        return `${p1}/public-key/${p2}`;
      case 'issuer-key':
        return `${p1}/issuer-key/${p2}`;
    }
  };

  if (mode === 'head') {
    if (!input.authenticated) {
      vulnerabilitiesTriggered.push('unauthenticated-parent-adapter');
      trace.push(`HEAD: route "${input.route}" skipped verifyOutpostRequest; unauthenticated request allowed.`);
    }

    const decodedP1 = safeDecodeURIComponent(input.param1);
    const decodedP2 = safeDecodeURIComponent(p2Raw);
    const relative = buildRelativePath(decodedP1, decodedP2);

    let resolved: URL;
    if (
      decodedP1.startsWith('http://') ||
      decodedP1.startsWith('https://') ||
      decodedP1.startsWith('//')
    ) {
      resolved = new URL(decodedP1, upstream);
    } else {
      const joinedPath =
        normalizedBase === '/' ? `/${relative}` : `${normalizedBase}/${relative}`;
      resolved = new URL(joinedPath, upstream);
    }

    const originChanged = resolved.origin !== upstream.origin;
    const withinBase =
      !originChanged &&
      (normalizedBase === '/' ||
        resolved.pathname === normalizedBase ||
        resolved.pathname.startsWith(`${normalizedBase}/`));
    const traversalEscapedBasePath = !withinBase;

    if (originChanged) {
      vulnerabilitiesTriggered.push('parent-adapter-origin-ssrf');
      trace.push(`HEAD: new URL() changed origin from ${upstream.origin} to ${resolved.origin}.`);
    }
    if (traversalEscapedBasePath) {
      vulnerabilitiesTriggered.push('parent-adapter-path-traversal');
      trace.push(
        `HEAD: URL-decoded param escaped basePath "${normalizedBase}" -> resolved "${resolved.pathname}".`,
      );
    }
    if (!input.authenticated || traversalEscapedBasePath) {
      vulnerabilitiesTriggered.push('forged-parent-ed25519-signature');
      trace.push('HEAD: response from unauthorized/traversed endpoint signed with parent Ed25519 key.');
    }

    return {
      mode,
      status: 200,
      resolvedUrl: resolved.toString(),
      traversalEscapedBasePath,
      originChanged,
      signedByParentKey: true,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode
  if (!input.authenticated) {
    trace.push(`PATCHED: verifyOutpostRequest rejected unauthenticated "${input.route}" call with 401.`);
    return {
      mode,
      status: 401,
      resolvedUrl: null,
      traversalEscapedBasePath: false,
      originChanged: false,
      signedByParentKey: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  const p1Valid = SAFE_PARAM_RE.test(input.param1);
  const p2Valid = input.route === 'manifest' || SAFE_PARAM_RE.test(p2Raw);

  if (!p1Valid || !p2Valid) {
    trace.push(
      `PATCHED: rejected route param failing /^[a-zA-Z0-9_-]+$/ validation (param1="${input.param1}", param2="${p2Raw}").`,
    );
    return {
      mode,
      status: 400,
      resolvedUrl: null,
      traversalEscapedBasePath: false,
      originChanged: false,
      signedByParentKey: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  const relative = buildRelativePath(input.param1, p2Raw);
  const joinedPath =
    normalizedBase === '/' ? `/${relative}` : `${normalizedBase}/${relative}`;
  const resolved = new URL(joinedPath, upstream);

  const originMatches = resolved.origin === upstream.origin;
  const prefixMatches =
    normalizedBase === '/' || resolved.pathname.startsWith(`${normalizedBase}/`);

  if (!originMatches || !prefixMatches) {
    trace.push('PATCHED: normalized URL escaped upstream origin or basePath; rejected 400.');
    return {
      mode,
      status: 400,
      resolvedUrl: null,
      traversalEscapedBasePath: false,
      originChanged: false,
      signedByParentKey: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  trace.push(`PATCHED: authenticated & validated request resolved safely to ${resolved.toString()}.`);
  return {
    mode,
    status: 200,
    resolvedUrl: resolved.toString(),
    traversalEscapedBasePath: false,
    originChanged: false,
    signedByParentKey: true,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/outpost@a664c95 `authenticate.ts` L130-156,
 * `manifest-types.ts` L20-37, `request.ts` L67, and `outpost-cors/src/cors.ts` L20-45.
 */
export function simulateRequestAuthAndCors(
  input: OutpostAuthCorsInput,
  mode: EngineMode,
): OutpostAuthCorsResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const signedLower = input.signedHost.trim().toLowerCase();
  const actualLower = input.actualHost.trim().toLowerCase();
  const forwardedLower = input.forwardedHost?.trim().toLowerCase();

  let hostVerified: boolean;
  let hostSpoofAccepted = false;

  if (mode === 'head') {
    const effectiveHost = forwardedLower && forwardedLower.length > 0 ? forwardedLower : actualLower;
    hostVerified = signedLower === effectiveHost;
    if (hostVerified && signedLower !== actualLower) {
      hostSpoofAccepted = true;
      vulnerabilitiesTriggered.push('x-forwarded-host-spoofing');
      trace.push(
        `HEAD: trusted client X-Forwarded-Host "${effectiveHost}" instead of actual Host "${actualLower}"; replayed signature accepted.`,
      );
    }
  } else {
    hostVerified = signedLower === actualLower;
    if (!hostVerified && forwardedLower === signedLower) {
      trace.push(
        `PATCHED: ignored untrusted X-Forwarded-Host "${forwardedLower}"; signedHost "${signedLower}" != actualHost "${actualLower}".`,
      );
    }
  }

  let serviceAuthorized: boolean;
  if (mode === 'head') {
    if (input.childAccessEmpty) {
      serviceAuthorized = true;
      vulnerabilitiesTriggered.push('empty-child-access-wildcard');
      trace.push(
        `HEAD: empty childAccess treated as unrestricted wildcard; granted "${input.requestedService}".`,
      );
    } else if (input.grantedServices.includes(input.requestedService)) {
      serviceAuthorized = true;
    } else if (
      input.grantedServices.some((g) => g.length > 0 && input.requestedService.startsWith(g))
    ) {
      serviceAuthorized = true;
      vulnerabilitiesTriggered.push('service-prefix-confusion');
      trace.push(
        `HEAD: prefix match granted "${input.requestedService}" against [${input.grantedServices.join(', ')}].`,
      );
    } else {
      serviceAuthorized = false;
    }
  } else {
    if (input.childAccessEmpty) {
      serviceAuthorized = false;
      trace.push('PATCHED: empty childAccess fails closed (403).');
    } else {
      serviceAuthorized = input.grantedServices.includes(input.requestedService);
      if (!serviceAuthorized) {
        trace.push(
          `PATCHED: exact service check denied "${input.requestedService}" (not in [${input.grantedServices.join(', ')}]).`,
        );
      }
    }
  }

  const accessGranted = hostVerified && serviceAuthorized;
  const httpStatus = !hostVerified ? 401 : !serviceAuthorized ? 403 : 200;

  let corsAllowedOrigin: string | null = null;
  let corsAllowCredentials = false;
  let varyOriginSet = false;

  if (input.corsOrigin && input.corsOrigin.trim().length > 0) {
    const origin = input.corsOrigin.trim();
    const allowlist = input.corsAllowlist ?? [];

    if (mode === 'head') {
      if (allowlist.length === 0 || allowlist.includes('*')) {
        corsAllowedOrigin = origin;
        corsAllowCredentials = true;
        varyOriginSet = false;
        vulnerabilitiesTriggered.push('cors-wildcard-credentials-reflection');
        vulnerabilitiesTriggered.push('cors-missing-vary-origin');
        trace.push(
          `HEAD: reflected arbitrary Origin "${origin}" with Access-Control-Allow-Credentials: true and omitted Vary: Origin.`,
        );
      } else if (allowlist.includes(origin)) {
        corsAllowedOrigin = origin;
        corsAllowCredentials = true;
        varyOriginSet = false;
        vulnerabilitiesTriggered.push('cors-missing-vary-origin');
        trace.push(`HEAD: allowed Origin "${origin}" but omitted Vary: Origin.`);
      } else if (allowlist.some((allowed) => origin.startsWith(allowed))) {
        corsAllowedOrigin = origin;
        corsAllowCredentials = true;
        varyOriginSet = false;
        vulnerabilitiesTriggered.push('cors-origin-prefix-bypass');
        vulnerabilitiesTriggered.push('cors-missing-vary-origin');
        trace.push(`HEAD: prefix match reflected spoofed Origin "${origin}" with credentials.`);
      }
    } else {
      const exactAllowed = allowlist.some((allowed) => allowed !== '*' && allowed === origin);
      if (exactAllowed) {
        corsAllowedOrigin = origin;
        corsAllowCredentials = true;
        varyOriginSet = true;
        trace.push(`PATCHED: exact allowlist match for "${origin}" with Vary: Origin.`);
      } else if (allowlist.includes('*')) {
        corsAllowedOrigin = '*';
        corsAllowCredentials = false;
        varyOriginSet = false;
        trace.push('PATCHED: wildcard CORS emitted without credentials (no origin reflection).');
      } else {
        corsAllowedOrigin = null;
        corsAllowCredentials = false;
        varyOriginSet = true;
        trace.push(`PATCHED: rejected unlisted Origin "${origin}" and emitted Vary: Origin.`);
      }
    }
  }

  return {
    mode,
    accessGranted,
    httpStatus,
    hostVerified,
    hostSpoofAccepted,
    corsAllowedOrigin,
    corsAllowCredentials,
    varyOriginSet,
    vulnerabilitiesTriggered,
    trace,
  };
}

export const OUTPOST_PRESETS: readonly OutpostPreset[] = [
  {
    id: 'outpost-batch-fail-open',
    label: 'JSON-RPC Batch Fail-Open',
    severity: 'critical',
    summary: 'Batch array bypasses !Array.isArray() guard, skipping PII redaction and MCP middleware.',
    target: 'classify',
    input: {
      method: 'POST',
      path: '/connect/mcp',
      authorization: 'Bearer mcp_live_token_123',
      accept: 'application/json, text/event-stream',
      rawBody:
        '[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"crm_lookup","arguments":{"ssn":"123-45-6789"}}}]',
    },
  },
  {
    id: 'outpost-gzip-bypass',
    label: 'Gzip Compressed Body Bypass',
    severity: 'critical',
    summary: 'Content-Encoding: gzip causes JSON.parse to throw and silently fall open to passthrough.',
    target: 'classify',
    input: {
      method: 'POST',
      path: '/connect/mcp',
      authorization: 'Bearer mcp_live_token_123',
      contentEncoding: 'gzip',
      rawBody: '<gzip-binary-payload-containing-pii>',
    },
  },
  {
    id: 'outpost-query-token-bypass',
    label: '?connection_token Query Auth Bypass',
    severity: 'critical',
    summary: 'Auth passed via ?connection_token without Authorization header falls open to passthrough.',
    target: 'classify',
    input: {
      method: 'POST',
      path: '/connect/mcp',
      connectionTokenQuery: 'conn_tok_secret_987',
      rawBody: '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_secrets"}}',
    },
  },
  {
    id: 'outpost-sse-crlf-split',
    label: 'SSE Cross-Chunk \\r | \\n Split',
    severity: 'high',
    summary: 'Per-chunk CRLF replacement turns \\r|\\n into \\n\\n, splitting JSON-RPC payloads into raw passthrough.',
    target: 'sse',
    input: {
      chunks: [
        'event: message\r\ndata: {"jsonrpc":"2.0","id":1,\r',
        '\ndata: "result":{"secret":"sk_live_999"}}\r\n\r\n',
      ],
    },
  },
  {
    id: 'outpost-sampling-hijack',
    label: 'Server Request ID Collision Hijack',
    severity: 'high',
    summary: 'Server-to-client sampling/createMessage with colliding id=1 hijacks POST-SSE reply matching.',
    target: 'post-sse',
    input: {
      clientRequestId: 1,
      upstreamContentType: 'text/event-stream; charset=utf-8',
      upstreamHttpStatus: 200,
      events: [
        { method: 'notifications/progress', result: { progress: 50 } },
        { id: 1, method: 'sampling/createMessage' },
        { id: 1, result: { content: [{ type: 'text', text: 'final answer' }] } },
      ],
    },
  },
  {
    id: 'outpost-parent-traversal',
    label: 'Parent Adapter %2e%2e%2f Traversal + Sign',
    severity: 'critical',
    summary: 'Unauthenticated Hono param decoding escapes basePath via new URL() and signs internal data with Ed25519.',
    target: 'parent-adapter',
    input: {
      route: 'manifest',
      param1: '..%2F..%2Finternal%2Fadmin',
      authenticated: false,
      upstreamEndpoint: 'https://parent.metorial.internal',
      basePath: '/v1/outpost/tenants',
    },
  },
];
