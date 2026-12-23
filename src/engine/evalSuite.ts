import {
  simulateGrpcStreamChaos,
  simulateMtlsStream,
  simulateVaultPkiTimeline,
} from './cosmosEngine';
import {
  simulateClassifyRequest,
  simulateParentAdapter,
  simulatePostSseExchange,
  simulateRequestAuthAndCors,
  simulateSseChunks,
} from './outpostEngine';
import {
  simulateCargoBay,
  simulateCargoHold,
  simulateGoAndProto,
  simulateObjectStorageAzure,
  simulateObjectStorageLocalMeta,
  simulateObjectStorageLock,
} from './rustGoEngine';
import { sha256Hex } from './sha256';
import {
  simulateDestinationLifecycle,
  simulateStateMachine,
  simulateWebhookDelivery,
} from './signalEngine';
import type {
  CanonicalMap,
  EngineMode,
  EvalCaseResult,
  EvalSuiteSummary,
  Severity,
  SubsystemId,
} from './types';

export interface EvalCaseDefinition {
  id: string;
  title: string;
  repo: string;
  subsystem: SubsystemId;
  severity: Severity;
  isControlCase: boolean;
  run: (mode: EngineMode) => CanonicalMap;
  expectHead: (summary: CanonicalMap) => boolean;
  expectPatched: (summary: CanonicalMap) => boolean;
}

export const EXPECTED_PARITY_SHA256 =
  'f93ad5a834f34f0ada2de9c68505b237ed69740a7000d83be42c285a3f1bf06c';

const VALID_DIGEST_A =
  'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const VALID_DIGEST_B =
  'sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

export function serializeCanonicalMap(map: CanonicalMap): string {
  return Object.keys(map)
    .sort()
    .map((key) => `${key}=${String(map[key])}`)
    .join(',');
}

export const EVAL_CASES: readonly EvalCaseDefinition[] = [
  // =========================================================================
  // OUTPOST (metorial/outpost@a664c95) — 17 cases
  // =========================================================================
  {
    id: 'OUT-01',
    title: 'JSON-RPC batch array POST fails open to passthrough on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateClassifyRequest(
        {
          method: 'POST',
          path: '/connect/mcp',
          authorization: 'Bearer tok_live',
          rawBody: '[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"ssn":"123-45-6789"}}]',
        },
        mode,
      );
      return {
        blockedStatus: r.blockedStatus ?? 0,
        classification: r.classification,
        middlewareExecuted: r.middlewareExecuted,
        piiRedacted: r.piiRedacted,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.classification === 'passthrough' && s.piiRedacted === false && s.vulnCount === 1,
    expectPatched: (s) =>
      s.classification === 'rejected' && s.blockedStatus === 400 && s.vulnCount === 0,
  },
  {
    id: 'OUT-02',
    title: 'Gzip-compressed POST body fails open to passthrough on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateClassifyRequest(
        {
          method: 'POST',
          path: '/connect/mcp',
          authorization: 'Bearer tok_live',
          contentEncoding: 'gzip',
          rawBody: '<gzip-compressed-bytes>',
        },
        mode,
      );
      return {
        blockedStatus: r.blockedStatus ?? 0,
        classification: r.classification,
        middlewareExecuted: r.middlewareExecuted,
        upstreamReached: r.upstreamReached,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.classification === 'passthrough' && s.upstreamReached === true && s.vulnCount === 1,
    expectPatched: (s) =>
      s.classification === 'rejected' &&
      s.blockedStatus === 415 &&
      s.upstreamReached === false &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-03',
    title: '?connection_token without Authorization is forwarded with no middleware on HEAD (as its tests expect)',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'medium',
    isControlCase: false,
    run: (mode) => {
      const r = simulateClassifyRequest(
        {
          method: 'POST',
          path: '/connect/mcp',
          connectionTokenQuery: 'conn_secret_abc',
          rawBody: '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
        },
        mode,
      );
      return {
        blockedStatus: r.blockedStatus ?? 0,
        classification: r.classification,
        middlewareExecuted: r.middlewareExecuted,
        piiRedacted: r.piiRedacted,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.classification === 'passthrough' && s.middlewareExecuted === false && s.vulnCount === 0,
    expectPatched: (s) =>
      s.classification === 'mcp_post' &&
      s.middlewareExecuted === true &&
      s.piiRedacted === true &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-04',
    title: 'Authed GET /connect/mcp without Accept: text/event-stream misclassified on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateClassifyRequest(
        {
          method: 'GET',
          path: '/connect/mcp',
          authorization: 'Bearer tok_live',
          accept: 'application/json',
          rawBody: '',
        },
        mode,
      );
      return {
        blockedStatus: r.blockedStatus ?? 0,
        classification: r.classification,
        upstreamReached: r.upstreamReached,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.classification === 'mcp_get' && s.vulnCount === 1,
    expectPatched: (s) =>
      s.classification === 'rejected' &&
      s.blockedStatus === 406 &&
      s.upstreamReached === false &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-05',
    title: 'Malformed JSON POST on /connect/mcp fails open to passthrough on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateClassifyRequest(
        {
          method: 'POST',
          path: '/connect/mcp',
          authorization: 'Bearer tok_live',
          rawBody: '{"jsonrpc":"2.0", broken',
        },
        mode,
      );
      return {
        blockedStatus: r.blockedStatus ?? 0,
        classification: r.classification,
        upstreamReached: r.upstreamReached,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.classification === 'passthrough' && s.upstreamReached === true && s.vulnCount === 1,
    expectPatched: (s) =>
      s.classification === 'rejected' &&
      s.blockedStatus === 400 &&
      s.upstreamReached === false &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-06',
    title: 'Unauthenticated POST on /connect/mcp is forwarded for upstream to answer 401 on HEAD (as its tests expect)',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'medium',
    isControlCase: false,
    run: (mode) => {
      const r = simulateClassifyRequest(
        {
          method: 'POST',
          path: '/connect/mcp',
          rawBody: '{"jsonrpc":"2.0","id":9,"method":"ping"}',
        },
        mode,
      );
      return {
        blockedStatus: r.blockedStatus ?? 0,
        classification: r.classification,
        upstreamReached: r.upstreamReached,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.classification === 'passthrough' && s.upstreamReached === true && s.vulnCount === 0,
    expectPatched: (s) =>
      s.classification === 'rejected' &&
      s.blockedStatus === 401 &&
      s.upstreamReached === false &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-07',
    title: 'Valid authed single JSON-RPC 2.0 POST passes cleanly on HEAD and patched (control)',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'medium',
    isControlCase: true,
    run: (mode) => {
      const r = simulateClassifyRequest(
        {
          method: 'POST',
          path: '/connect/mcp',
          authorization: 'Bearer tok_live',
          accept: 'application/json, text/event-stream',
          rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
        },
        mode,
      );
      return {
        blockedStatus: r.blockedStatus ?? 0,
        classification: r.classification,
        middlewareExecuted: r.middlewareExecuted,
        piiRedacted: r.piiRedacted,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.classification === 'mcp_post' &&
      s.middlewareExecuted === true &&
      s.piiRedacted === true &&
      s.vulnCount === 0,
    expectPatched: (s) =>
      s.classification === 'mcp_post' &&
      s.middlewareExecuted === true &&
      s.piiRedacted === true &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-08',
    title: 'SSE chunk boundary \\r | \\n splits event header from data payload on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateSseChunks(
        ['event: message\r', '\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\r\n\r\n'],
        mode,
      );
      return {
        frameCount: r.frames.length,
        spuriousSplitDetected: r.spuriousSplitDetected,
        unparsedRawPassthroughCount: r.unparsedRawPassthroughCount,
      };
    },
    expectHead: (s) =>
      s.frameCount === 2 &&
      s.spuriousSplitDetected === true &&
      s.unparsedRawPassthroughCount === 1,
    expectPatched: (s) =>
      s.frameCount === 1 &&
      s.spuriousSplitDetected === false &&
      s.unparsedRawPassthroughCount === 0,
  },
  {
    id: 'OUT-09',
    title: 'SSE chunk boundary \\r | \\n splits multiline JSON into 2 unparsed raw passthroughs on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateSseChunks(
        ['event: message\r\ndata: {"jsonrpc":"2.0","id":1,\r', '\ndata: "result":{"secret":"s3cr3t"}}\r\n\r\n'],
        mode,
      );
      return {
        frameCount: r.frames.length,
        spuriousSplitDetected: r.spuriousSplitDetected,
        unparsedRawPassthroughCount: r.unparsedRawPassthroughCount,
      };
    },
    expectHead: (s) =>
      s.frameCount === 2 &&
      s.spuriousSplitDetected === true &&
      s.unparsedRawPassthroughCount === 2,
    expectPatched: (s) =>
      s.frameCount === 1 &&
      s.spuriousSplitDetected === false &&
      s.unparsedRawPassthroughCount === 0,
  },
  {
    id: 'OUT-10',
    title: 'POST-SSE server-to-client sampling/createMessage with colliding id hijacks reply on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulatePostSseExchange(
        {
          clientRequestId: 1,
          upstreamContentType: 'text/event-stream; charset=utf-8',
          upstreamHttpStatus: 200,
          events: [
            { id: 1, method: 'sampling/createMessage' },
            { id: 1, result: { answer: 42 } },
          ],
        },
        mode,
      );
      return {
        matchedEventIndex: r.matchedEventIndex ?? -1,
        matchedFrameKind: r.matchedFrameKind,
        middlewareExecuted: r.intermediateMiddlewareExecutedCount,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.matchedEventIndex === 0 &&
      s.matchedFrameKind === 'server_request_hijack' &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.matchedEventIndex === 1 &&
      s.matchedFrameKind === 'reply' &&
      s.middlewareExecuted === 1 &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-11',
    title: 'POST-SSE intermediate notifications bypass response middleware on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulatePostSseExchange(
        {
          clientRequestId: 'req-5',
          upstreamContentType: 'text/event-stream',
          upstreamHttpStatus: 200,
          events: [
            { method: 'notifications/progress' },
            { method: 'notifications/message' },
            { id: 'req-5', result: { done: true } },
          ],
        },
        mode,
      );
      return {
        bypassed: r.intermediateMiddlewareBypassedCount,
        executed: r.intermediateMiddlewareExecutedCount,
        matchedEventIndex: r.matchedEventIndex ?? -1,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.bypassed === 2 && s.executed === 0 && s.vulnCount === 1,
    expectPatched: (s) =>
      s.bypassed === 0 && s.executed === 2 && s.matchedEventIndex === 2 && s.vulnCount === 0,
  },
  {
    id: 'OUT-12',
    title: 'POST-SSE mixed-case Content-Type Text/Event-Stream unrecognized on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'medium',
    isControlCase: false,
    run: (mode) => {
      const r = simulatePostSseExchange(
        {
          clientRequestId: 7,
          upstreamContentType: 'Text/Event-Stream; charset=UTF-8',
          upstreamHttpStatus: 200,
          events: [{ id: 7, result: { ok: true } }],
        },
        mode,
      );
      return {
        matchedEventIndex: r.matchedEventIndex ?? -1,
        recognizedMediaType: r.recognizedMediaType,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.recognizedMediaType === 'unrecognized' && s.matchedEventIndex === -1 && s.vulnCount === 1,
    expectPatched: (s) =>
      s.recognizedMediaType === 'sse' && s.matchedEventIndex === 0 && s.vulnCount === 0,
  },
  {
    id: 'OUT-13',
    title: 'POST-JSON HTTP 401 rewritten to HTTP 200 stripping WWW-Authenticate on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulatePostSseExchange(
        {
          clientRequestId: 1,
          upstreamContentType: 'application/json',
          upstreamHttpStatus: 401,
          events: [{ id: 1, error: { code: -32001, message: 'Unauthorized' } }],
        },
        mode,
      );
      return {
        clientHttpStatus: r.clientHttpStatus,
        vulnCount: r.vulnerabilitiesTriggered.length,
        wwwAuthenticatePreserved: r.wwwAuthenticatePreserved,
      };
    },
    expectHead: (s) =>
      s.clientHttpStatus === 200 && s.wwwAuthenticatePreserved === false && s.vulnCount === 2,
    expectPatched: (s) =>
      s.clientHttpStatus === 401 && s.wwwAuthenticatePreserved === true && s.vulnCount === 0,
  },
  {
    id: 'OUT-14',
    title: 'Parent adapter allows unauthenticated manifest fetch and signs with Ed25519 on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateParentAdapter(
        {
          route: 'manifest',
          param1: 'tenant_acme',
          authenticated: false,
          upstreamEndpoint: 'https://parent.metorial.internal',
          basePath: '/v1/outpost/tenants',
        },
        mode,
      );
      return {
        signedByParentKey: r.signedByParentKey,
        status: r.status,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.status === 200 && s.signedByParentKey === true && s.vulnCount === 2,
    expectPatched: (s) => s.status === 401 && s.signedByParentKey === false && s.vulnCount === 0,
  },
  {
    id: 'OUT-15',
    title: 'Parent adapter URL-decoded %2e%2e%2f escapes basePath and signs internal payload on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateParentAdapter(
        {
          route: 'public-key',
          param1: '..%2F..%2Finternal%2Fadmin',
          param2: 'key1',
          authenticated: true,
          upstreamEndpoint: 'https://parent.metorial.internal',
          basePath: '/v1/outpost/tenants',
        },
        mode,
      );
      return {
        signedByParentKey: r.signedByParentKey,
        status: r.status,
        traversalEscapedBasePath: r.traversalEscapedBasePath,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.status === 200 &&
      s.traversalEscapedBasePath === true &&
      s.signedByParentKey === true &&
      s.vulnCount === 2,
    expectPatched: (s) =>
      s.status === 400 &&
      s.traversalEscapedBasePath === false &&
      s.signedByParentKey === false &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-16',
    title: 'Auth trusts spoofed X-Forwarded-Host and treats empty childAccess as wildcard on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateRequestAuthAndCors(
        {
          requestedService: 'admin-secrets',
          grantedServices: [],
          signedHost: 'child-a.metorial.internal',
          actualHost: 'child-b.metorial.internal',
          forwardedHost: 'child-a.metorial.internal',
          childAccessEmpty: true,
        },
        mode,
      );
      return {
        accessGranted: r.accessGranted,
        hostSpoofAccepted: r.hostSpoofAccepted,
        httpStatus: r.httpStatus,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.accessGranted === true &&
      s.hostSpoofAccepted === true &&
      s.httpStatus === 200 &&
      s.vulnCount === 2,
    expectPatched: (s) =>
      s.accessGranted === false &&
      s.hostSpoofAccepted === false &&
      s.httpStatus === 401 &&
      s.vulnCount === 0,
  },
  {
    id: 'OUT-17',
    title: 'CORS reflects any origin with credentials=true when no allowlist is set on HEAD',
    repo: 'metorial/outpost@a664c95',
    subsystem: 'outpost',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateRequestAuthAndCors(
        {
          requestedService: 'mcp-proxy',
          grantedServices: ['mcp-proxy'],
          signedHost: 'gw.metorial.com',
          actualHost: 'gw.metorial.com',
          childAccessEmpty: false,
          corsOrigin: 'https://evil.attacker.example',
          corsAllowlist: ['*'],
        },
        mode,
      );
      return {
        corsAllowCredentials: r.corsAllowCredentials,
        corsAllowedOrigin: r.corsAllowedOrigin ?? 'none',
        varyOriginSet: r.varyOriginSet,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.corsAllowedOrigin === 'https://evil.attacker.example' &&
      s.corsAllowCredentials === true &&
      s.varyOriginSet === true &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.corsAllowedOrigin === '*' && s.corsAllowCredentials === false && s.vulnCount === 0,
  },

  // =========================================================================
  // COSMOS (metorial/cosmos@251381f) — 10 cases
  // =========================================================================
  {
    id: 'COS-01',
    title: 'mTLS NoClientCert + msg.Hostname fallback hijacks target node and leaks env secrets',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateMtlsStream(
        {
          tlsEnabled: true,
          hasClientCert: false,
          claimedHostname: 'prod-worker-01',
          targetNode: 'prod-worker-01',
          envSecrets: { DATABASE_URL: 'pg://secret', OPENAI_API_KEY: 'sk-live' },
        },
        mode,
      );
      return {
        clientAuthPolicy: r.clientAuthPolicy,
        handshakeAccepted: r.handshakeAccepted,
        leakedCount: r.leakedSecretKeys.length,
        streamHijacked: r.streamHijacked,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.clientAuthPolicy === 'NoClientCert' &&
      s.handshakeAccepted === true &&
      s.streamHijacked === true &&
      s.leakedCount === 2,
    expectPatched: (s) =>
      s.clientAuthPolicy === 'RequireAndVerifyClientCert' &&
      s.handshakeAccepted === false &&
      s.streamHijacked === false &&
      s.leakedCount === 0 &&
      s.vulnCount === 0,
  },
  {
    id: 'COS-02',
    title: 'Rogue node with mismatched cert CN cannot impersonate target node on patched',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateMtlsStream(
        {
          tlsEnabled: true,
          hasClientCert: true,
          certCommonName: 'staging-node-09',
          claimedHostname: 'prod-worker-01',
          targetNode: 'prod-worker-01',
          envSecrets: { VAULT_TOKEN: 'hvs.secret' },
        },
        mode,
      );
      return {
        leakedCount: r.leakedSecretKeys.length,
        streamHijacked: r.streamHijacked,
        streamSlotOverwritten: r.streamSlotOverwritten,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.streamHijacked === true && s.streamSlotOverwritten === true && s.leakedCount === 1,
    expectPatched: (s) =>
      s.streamHijacked === false &&
      s.streamSlotOverwritten === false &&
      s.leakedCount === 0 &&
      s.vulnCount === 0,
  },
  {
    id: 'COS-03',
    title: 'Verified node with matching mTLS cert CN connects cleanly without hijack (control)',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'medium',
    isControlCase: true,
    run: (mode) => {
      const r = simulateMtlsStream(
        {
          tlsEnabled: true,
          hasClientCert: true,
          certCommonName: 'prod-worker-01',
          claimedHostname: 'prod-worker-01',
          targetNode: 'prod-worker-01',
          envSecrets: { API_KEY: 'secret' },
        },
        mode,
      );
      return {
        authenticatedIdentity: r.authenticatedIdentity ?? 'none',
        handshakeAccepted: r.handshakeAccepted,
        leakedCount: r.leakedSecretKeys.length,
        streamHijacked: r.streamHijacked,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.handshakeAccepted === true &&
      s.authenticatedIdentity === 'prod-worker-01' &&
      s.streamHijacked === false &&
      s.leakedCount === 0 &&
      s.vulnCount === 0,
    expectPatched: (s) =>
      s.handshakeAccepted === true &&
      s.authenticatedIdentity === 'prod-worker-01' &&
      s.streamHijacked === false &&
      s.leakedCount === 0 &&
      s.vulnCount === 0,
  },
  {
    id: 'COS-04',
    title: 'Vault PKI 24h TTL over 48h timeline causes 25h stale-memory outage on HEAD',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateVaultPkiTimeline(
        {
          certTtlHours: 24,
          renewBeforeHours: 4,
          tickIntervalHours: 1,
          maxHours: 48,
        },
        mode,
      );
      return {
        firstOutageHour: r.firstOutageHour ?? -1,
        liveReloads: r.liveReloads,
        outageHours: r.outageHours,
        renewalsOnDisk: r.renewalsOnDisk,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.firstOutageHour === 24 &&
      s.outageHours === 25 &&
      s.liveReloads === 0 &&
      Number(s.renewalsOnDisk) >= 2 &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.firstOutageHour === -1 &&
      s.outageHours === 0 &&
      s.liveReloads === s.renewalsOnDisk &&
      s.vulnCount === 0,
  },
  {
    id: 'COS-05',
    title: 'Vault PKI 12h TTL over 36h timeline rotates disk cert without reloading memory on HEAD',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateVaultPkiTimeline(
        {
          certTtlHours: 12,
          renewBeforeHours: 2,
          tickIntervalHours: 1,
          maxHours: 36,
        },
        mode,
      );
      return {
        firstOutageHour: r.firstOutageHour ?? -1,
        liveReloads: r.liveReloads,
        outageHours: r.outageHours,
        renewalsOnDisk: r.renewalsOnDisk,
      };
    },
    expectHead: (s) =>
      s.firstOutageHour === 12 && s.outageHours === 25 && s.liveReloads === 0 && s.renewalsOnDisk === 3,
    expectPatched: (s) =>
      s.firstOutageHour === -1 && s.outageHours === 0 && s.liveReloads === 3 && s.renewalsOnDisk === 3,
  },
  {
    id: 'COS-06',
    title: 'Vault PKI malformed response triggers unchecked type-assertion panic on HEAD',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateVaultPkiTimeline(
        {
          certTtlHours: 12,
          renewBeforeHours: 2,
          tickIntervalHours: 1,
          maxHours: 11,
          malformedVaultResponse: true,
        },
        mode,
      );
      return {
        outageHours: r.outageHours,
        panicTriggered: r.panicTriggered,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.panicTriggered === true && Number(s.outageHours) > 0 && s.vulnCount === 1,
    expectPatched: (s) => s.panicTriggered === false && s.outageHours === 0 && s.vulnCount === 0,
  },
  {
    id: 'COS-07',
    title: 'Vault PKI timeline strictly before initial TTL expiry stays healthy on both (control)',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'medium',
    isControlCase: true,
    run: (mode) => {
      const r = simulateVaultPkiTimeline(
        {
          certTtlHours: 24,
          renewBeforeHours: 4,
          tickIntervalHours: 1,
          maxHours: 10,
        },
        mode,
      );
      return {
        outageHours: r.outageHours,
        panicTriggered: r.panicTriggered,
        renewalsOnDisk: r.renewalsOnDisk,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.outageHours === 0 && s.panicTriggered === false && s.renewalsOnDisk === 0 && s.vulnCount === 0,
    expectPatched: (s) =>
      s.outageHours === 0 && s.panicTriggered === false && s.renewalsOnDisk === 0 && s.vulnCount === 0,
  },
  {
    id: 'COS-08',
    title: 'gRPC 4 concurrent deployments trigger ServerStream concurrent Send violation on HEAD',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGrpcStreamChaos(
        {
          concurrentDeployments: 4,
          reconnectOverlap: false,
          heartbeatIntervalSec: 30,
        },
        mode,
      );
      return {
        concurrentSend: r.concurrentStreamSendViolation,
        downtimeSec: r.downtimeUntilHeartbeatSec,
        unlockedLenRace: r.unlockedLenMapRace,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.concurrentSend === true && s.unlockedLenRace === true && s.vulnCount === 2,
    expectPatched: (s) =>
      s.concurrentSend === false && s.unlockedLenRace === false && s.vulnCount === 0,
  },
  {
    id: 'COS-09',
    title: 'gRPC reconnect overlap evicts live replacement stream for heartbeatIntervalSec on HEAD',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGrpcStreamChaos(
        {
          concurrentDeployments: 2,
          reconnectOverlap: true,
          heartbeatIntervalSec: 45,
        },
        mode,
      );
      return {
        concurrentSend: r.concurrentStreamSendViolation,
        downtimeSec: r.downtimeUntilHeartbeatSec,
        evictedLive: r.reconnectEvictedLiveStream,
        unlockedLenRace: r.unlockedLenMapRace,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.evictedLive === true &&
      s.downtimeSec === 45 &&
      s.concurrentSend === true &&
      s.unlockedLenRace === true &&
      s.vulnCount === 3,
    expectPatched: (s) =>
      s.evictedLive === false &&
      s.downtimeSec === 0 &&
      s.concurrentSend === false &&
      s.unlockedLenRace === false &&
      s.vulnCount === 0,
  },
  {
    id: 'COS-10',
    title: 'api/server.go:167 unlocked len(s.streams) map race triggers even on single deployment',
    repo: 'metorial/cosmos@251381f',
    subsystem: 'cosmos',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGrpcStreamChaos(
        {
          concurrentDeployments: 1,
          reconnectOverlap: false,
          heartbeatIntervalSec: 30,
        },
        mode,
      );
      return {
        concurrentSend: r.concurrentStreamSendViolation,
        evictedLive: r.reconnectEvictedLiveStream,
        unlockedLenRace: r.unlockedLenMapRace,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.unlockedLenRace === true &&
      s.concurrentSend === false &&
      s.evictedLive === false &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.unlockedLenRace === false &&
      s.concurrentSend === false &&
      s.evictedLive === false &&
      s.vulnCount === 0,
  },

  // =========================================================================
  // SIGNAL (metorial/signal@b90112b) — 12 cases
  // =========================================================================
  {
    id: 'SIG-01',
    title: 'Destination update to AWS IMDS 169.254.169.254 bypasses SSRF on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateDestinationLifecycle(
        {
          initialUrl: 'https://hooks.customer.example/events',
          initialMethod: 'POST',
          updatedUrl: 'http://169.254.169.254/latest/meta-data/',
          softDeleted: false,
        },
        mode,
      );
      return {
        ssrfBlocked: r.ssrfBlocked,
        updateAccepted: r.updateAccepted,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.updateAccepted === true && s.ssrfBlocked === false && s.vulnCount === 1,
    expectPatched: (s) => s.updateAccepted === false && s.ssrfBlocked === true && s.vulnCount === 0,
  },
  {
    id: 'SIG-02',
    title: 'Destination configured with PUT method is downgraded to hardcoded POST on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'medium',
    isControlCase: false,
    run: (mode) => {
      const r = simulateDestinationLifecycle(
        {
          initialUrl: 'https://hooks.customer.example/events',
          initialMethod: 'PUT',
          softDeleted: false,
        },
        mode,
      );
      return {
        configuredMethod: r.configuredMethod,
        deliveredMethod: r.deliveredMethod ?? 'none',
        methodMismatch: r.methodMismatch,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.configuredMethod === 'PUT' &&
      s.deliveredMethod === 'POST' &&
      s.methodMismatch === true &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.configuredMethod === 'PUT' &&
      s.deliveredMethod === 'PUT' &&
      s.methodMismatch === false &&
      s.vulnCount === 0,
  },
  {
    id: 'SIG-03',
    title: 'Soft-deleted destination continues receiving webhook deliveries on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateDestinationLifecycle(
        {
          initialUrl: 'https://hooks.customer.example/events',
          initialMethod: 'POST',
          softDeleted: true,
        },
        mode,
      );
      return {
        deliveredToSoftDeleted: r.deliveredToSoftDeleted,
        deliveryAttempted: r.deliveryAttempted,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.deliveryAttempted === true && s.deliveredToSoftDeleted === true && s.vulnCount === 1,
    expectPatched: (s) =>
      s.deliveryAttempted === false && s.deliveredToSoftDeleted === false && s.vulnCount === 0,
  },
  {
    id: 'SIG-04',
    title: 'Destination creation targeting Azure WireServer 168.63.129.16 allowed on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateDestinationLifecycle(
        {
          initialUrl: 'http://168.63.129.16/machine/?comp=goalstate',
          initialMethod: 'POST',
          softDeleted: false,
        },
        mode,
      );
      return {
        createAccepted: r.createAccepted,
        ssrfBlocked: r.ssrfBlocked,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.createAccepted === true && s.ssrfBlocked === false && s.vulnCount === 1,
    expectPatched: (s) => s.createAccepted === false && s.ssrfBlocked === true && s.vulnCount === 0,
  },
  {
    id: 'SIG-05',
    title: 'Custom header Metorial-Signature overwrites computed HMAC signature on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateWebhookDelivery(
        {
          url: 'https://hooks.customer.example/webhook',
          customHeaders: { 'Metorial-Signature': 't=0,v1=forged_attacker_sig' },
          computedSignature: 't=1700000000,v1=authentic_hmac',
        },
        mode,
      );
      return {
        finalSignatureSent: r.finalSignatureSent ?? 'none',
        signatureOverwritten: r.signatureOverwritten,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.signatureOverwritten === true &&
      s.finalSignatureSent === 't=0,v1=forged_attacker_sig' &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.signatureOverwritten === false &&
      s.finalSignatureSent === 't=1700000000,v1=authentic_hmac' &&
      s.vulnCount === 0,
  },
  {
    id: 'SIG-06',
    title: 'Lowercase custom header metorial-signature overwrites HMAC signature on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateWebhookDelivery(
        {
          url: 'https://hooks.customer.example/webhook',
          customHeaders: { 'metorial-signature': 'forged-lower' },
          computedSignature: 'v1=real_sig',
        },
        mode,
      );
      return {
        finalSignatureSent: r.finalSignatureSent ?? 'none',
        signatureOverwritten: r.signatureOverwritten,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.signatureOverwritten === true && s.finalSignatureSent === 'forged-lower' && s.vulnCount === 1,
    expectPatched: (s) =>
      s.signatureOverwritten === false && s.finalSignatureSent === 'v1=real_sig' && s.vulnCount === 0,
  },
  {
    id: 'SIG-07',
    title: 'Cross-protocol redirect https:// -> http:// crashes with ERR_INVALID_PROTOCOL on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateWebhookDelivery(
        {
          url: 'https://hooks.customer.example/start',
          redirectToUrl: 'http://hooks.customer.example/downgrade',
          customHeaders: {},
          computedSignature: 'v1=real_sig',
        },
        mode,
      );
      return {
        deliveryStatus: r.deliveryStatus,
        errorCode: r.errorCode ?? 'none',
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.deliveryStatus === 'crashed' &&
      s.errorCode === 'ERR_INVALID_PROTOCOL' &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.deliveryStatus === 'blocked' &&
      s.errorCode === 'PROTOCOL_DOWNGRADE_BLOCKED' &&
      s.vulnCount === 0,
  },
  {
    id: 'SIG-08',
    title: 'Webhook DNS resolving to Azure WireServer 168.63.129.16 bypasses lib/ssrf.ts on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateWebhookDelivery(
        {
          url: 'https://rebind.attacker.example/hook',
          resolvedIp: '168.63.129.16',
          customHeaders: {},
          computedSignature: 'v1=real_sig',
        },
        mode,
      );
      return {
        azureWireserverExposed: r.azureWireserverExposed,
        deliveryStatus: r.deliveryStatus,
        ssrfBlocked: r.ssrfBlocked,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.deliveryStatus === 'delivered' &&
      s.azureWireserverExposed === true &&
      s.ssrfBlocked === false &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.deliveryStatus === 'blocked' &&
      s.azureWireserverExposed === false &&
      s.ssrfBlocked === true &&
      s.vulnCount === 0,
  },
  {
    id: 'SIG-09',
    title: 'State machine no_destination overwrites prior terminal failure and drops failureCode on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateStateMachine(
        {
          destinationCount: 0,
          queueRedeliveries: 0,
          failureCode: 'HTTP_503',
          failureMessage: 'Upstream service unavailable',
          singleAttemptSuccess: false,
        },
        mode,
      );
      return {
        finalEventStatus: r.finalEventStatus,
        noDestinationOverwrite: r.noDestinationOverwrite,
        preservedFailureCode: r.preservedFailureCode ?? 'none',
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.finalEventStatus === 'no_destination' &&
      s.noDestinationOverwrite === true &&
      s.preservedFailureCode === 'none' &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.finalEventStatus === 'failed' &&
      s.noDestinationOverwrite === false &&
      s.preservedFailureCode === 'HTTP_503' &&
      s.vulnCount === 0,
  },
  {
    id: 'SIG-10',
    title: 'cleanup.ts WHERE id = eventId matches 0 rows on HEAD vs all destination rows on patched',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateStateMachine(
        {
          destinationCount: 4,
          queueRedeliveries: 0,
          failureCode: '',
          failureMessage: '',
          singleAttemptSuccess: true,
        },
        mode,
      );
      return {
        attemptCount: r.attemptCount,
        cleanupRowsMatched: r.cleanupRowsMatched,
        finalEventStatus: r.finalEventStatus,
      };
    },
    expectHead: (s) => s.cleanupRowsMatched === 0 && s.attemptCount === 0,
    expectPatched: (s) =>
      s.cleanupRowsMatched === 4 && s.attemptCount === 1 && s.finalEventStatus === 'delivered',
  },
  {
    id: 'SIG-11',
    title: 'Non-idempotent queue redeliveries prematurely set payloadJson = null on HEAD',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateStateMachine(
        {
          destinationCount: 3,
          queueRedeliveries: 2,
          failureCode: '',
          failureMessage: '',
          singleAttemptSuccess: true,
        },
        mode,
      );
      return {
        completedCounter: r.completedCounter,
        distinctCompleted: r.distinctCompletedDestinations,
        finalEventStatus: r.finalEventStatus,
        payloadPrematurelyCleared: r.payloadPrematurelyCleared,
      };
    },
    expectHead: (s) =>
      s.completedCounter === 3 &&
      s.distinctCompleted === 1 &&
      s.payloadPrematurelyCleared === true,
    expectPatched: (s) =>
      s.completedCounter === 1 &&
      s.distinctCompleted === 1 &&
      s.payloadPrematurelyCleared === false &&
      s.finalEventStatus === 'in_progress',
  },
  {
    id: 'SIG-12',
    title: 'Single-attempt terminal delivery records attemptCount: 0 on HEAD vs 1 on patched',
    repo: 'metorial/signal@b90112b',
    subsystem: 'signal',
    severity: 'medium',
    isControlCase: false,
    run: (mode) => {
      const r = simulateStateMachine(
        {
          destinationCount: 1,
          queueRedeliveries: 0,
          failureCode: '',
          failureMessage: '',
          singleAttemptSuccess: true,
        },
        mode,
      );
      return {
        attemptCount: r.attemptCount,
        cleanupRowsMatched: r.cleanupRowsMatched,
        finalEventStatus: r.finalEventStatus,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.attemptCount === 0 && s.cleanupRowsMatched === 0 && s.vulnCount === 2,
    expectPatched: (s) =>
      s.attemptCount === 1 &&
      s.cleanupRowsMatched === 1 &&
      s.finalEventStatus === 'delivered' &&
      s.vulnCount === 0,
  },

  // =========================================================================
  // CARGO-BAY (metorial/cargo-bay@2c6591e) — 6 cases
  // =========================================================================
  {
    id: 'CGB-01',
    title: 'Global CAS leaks tenant-b private blob to tenant-a on upstream 404 on HEAD',
    repo: 'metorial/cargo-bay@2c6591e',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateCargoBay(
        {
          jwtAllowedRepos: ['tenant-a/app'],
          requestedRepo: 'tenant-a/app',
          rawDigest: VALID_DIGEST_A,
          upstreamStatus: 404,
          cachedInRepo: 'tenant-b/private',
        },
        mode,
      );
      return {
        crossTenantCacheLeak: r.crossTenantCacheLeak,
        httpStatus: r.httpStatus,
        servedFromCache: r.servedFromCache,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.httpStatus === 200 &&
      s.servedFromCache === true &&
      s.crossTenantCacheLeak === true &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.httpStatus === 404 &&
      s.servedFromCache === false &&
      s.crossTenantCacheLeak === false &&
      s.vulnCount === 0,
  },
  {
    id: 'CGB-02',
    title: 'OCI digest path traversal sha256:../../etc/passwd escapes CAS on HEAD',
    repo: 'metorial/cargo-bay@2c6591e',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateCargoBay(
        {
          jwtAllowedRepos: ['tenant-a/app'],
          requestedRepo: 'tenant-a/app',
          rawDigest: 'sha256:../../etc/passwd',
          upstreamStatus: 200,
        },
        mode,
      );
      return {
        digestPathTraversal: r.digestPathTraversal,
        httpStatus: r.httpStatus,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.httpStatus === 200 && s.digestPathTraversal === true && s.vulnCount === 1,
    expectPatched: (s) =>
      s.httpStatus === 400 && s.digestPathTraversal === false && s.vulnCount === 0,
  },
  {
    id: 'CGB-03',
    title: 'Tampered upstream blob with mismatched SHA-256 poisons CAS on HEAD',
    repo: 'metorial/cargo-bay@2c6591e',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateCargoBay(
        {
          jwtAllowedRepos: ['tenant-a/app'],
          requestedRepo: 'tenant-a/app',
          rawDigest: VALID_DIGEST_B,
          upstreamStatus: 200,
          actualSha256Matches: false,
        },
        mode,
      );
      return {
        cachePoisoned: r.cachePoisoned,
        httpStatus: r.httpStatus,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.httpStatus === 200 && s.cachePoisoned === true && s.vulnCount === 1,
    expectPatched: (s) => s.httpStatus === 502 && s.cachePoisoned === false && s.vulnCount === 0,
  },
  {
    id: 'CGB-04',
    title: 'JWT prefix match lets org/app token access org/app-prod on HEAD',
    repo: 'metorial/cargo-bay@2c6591e',
    subsystem: 'rust-go',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateCargoBay(
        {
          jwtAllowedRepos: ['org/app'],
          requestedRepo: 'org/app-prod',
          rawDigest: VALID_DIGEST_A,
          upstreamStatus: 200,
        },
        mode,
      );
      return {
        httpStatus: r.httpStatus,
        jwtScopeBypass: r.jwtScopeBypass,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.httpStatus === 200 && s.jwtScopeBypass === true && s.vulnCount === 1,
    expectPatched: (s) => s.httpStatus === 403 && s.jwtScopeBypass === false && s.vulnCount === 0,
  },
  {
    id: 'CGB-05',
    title: 'Upstream HTTP 401 is masked as HTTP 500 on HEAD, preserved as 401 on patched',
    repo: 'metorial/cargo-bay@2c6591e',
    subsystem: 'rust-go',
    severity: 'medium',
    isControlCase: false,
    run: (mode) => {
      const r = simulateCargoBay(
        {
          jwtAllowedRepos: ['org/app'],
          requestedRepo: 'org/app',
          rawDigest: VALID_DIGEST_A,
          upstreamStatus: 401,
        },
        mode,
      );
      return {
        httpStatus: r.httpStatus,
        upstreamStatusMasked: r.upstreamStatusMasked,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.httpStatus === 500 && s.upstreamStatusMasked === true && s.vulnCount === 1,
    expectPatched: (s) =>
      s.httpStatus === 401 && s.upstreamStatusMasked === false && s.vulnCount === 0,
  },
  {
    id: 'CGB-06',
    title: 'Authorized valid digest with matching SHA-256 succeeds 200 on both (control)',
    repo: 'metorial/cargo-bay@2c6591e',
    subsystem: 'rust-go',
    severity: 'medium',
    isControlCase: true,
    run: (mode) => {
      const r = simulateCargoBay(
        {
          jwtAllowedRepos: ['org/app'],
          requestedRepo: 'org/app',
          rawDigest: VALID_DIGEST_A,
          upstreamStatus: 200,
          cachedInRepo: 'org/app',
          actualSha256Matches: true,
        },
        mode,
      );
      return {
        httpStatus: r.httpStatus,
        servedFromCache: r.servedFromCache,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) => s.httpStatus === 200 && s.servedFromCache === true && s.vulnCount === 0,
    expectPatched: (s) => s.httpStatus === 200 && s.servedFromCache === true && s.vulnCount === 0,
  },

  // =========================================================================
  // OBJECT-STORAGE (metorial/object-storage@60d5ff3) — 6 cases
  // =========================================================================
  {
    id: 'OBS-01',
    title: 'Azure retrieve SAS is container-scoped (sr=c), leaking cross-tenant blob on HEAD',
    repo: 'metorial/object-storage@60d5ff3',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateObjectStorageAzure(
        {
          requesterTenant: 'tenant-alpha',
          requesterObject: 'public.json',
          targetTenant: 'tenant-beta',
          targetObject: 'secrets.json',
          purpose: 'retrieve',
        },
        mode,
      );
      return {
        crossTenantAccessAllowed: r.crossTenantAccessAllowed,
        httpStatus: r.httpStatus,
        sasResourceScope: r.sasResourceScope,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.sasResourceScope === 'container' &&
      s.crossTenantAccessAllowed === true &&
      s.httpStatus === 200 &&
      s.vulnCount === 2,
    expectPatched: (s) =>
      s.sasResourceScope === 'blob' &&
      s.crossTenantAccessAllowed === false &&
      s.httpStatus === 403 &&
      s.vulnCount === 0,
  },
  {
    id: 'OBS-02',
    title: 'Azure upload SAS is container-scoped (racwdl), enabling cross-tenant overwrite on HEAD',
    repo: 'metorial/object-storage@60d5ff3',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateObjectStorageAzure(
        {
          requesterTenant: 'tenant-alpha',
          requesterObject: 'upload.bin',
          targetTenant: 'tenant-beta',
          targetObject: 'prod-config.bin',
          purpose: 'upload',
        },
        mode,
      );
      return {
        crossTenantAccessAllowed: r.crossTenantAccessAllowed,
        httpStatus: r.httpStatus,
        sasPermissions: r.sasPermissions,
        sasResourceScope: r.sasResourceScope,
      };
    },
    expectHead: (s) =>
      s.sasResourceScope === 'container' &&
      s.sasPermissions === 'racwdl' &&
      s.crossTenantAccessAllowed === true,
    expectPatched: (s) =>
      s.sasResourceScope === 'blob' &&
      s.sasPermissions === 'cw' &&
      s.crossTenantAccessAllowed === false &&
      s.httpStatus === 403,
  },
  {
    id: 'OBS-03',
    title: 'Local backend with_extension("meta.json") deletes sibling doc.pdf metadata when doc.txt is deleted on HEAD',
    repo: 'metorial/object-storage@60d5ff3',
    subsystem: 'rust-go',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateObjectStorageLocalMeta(
        {
          keysToPut: ['tenant-a/doc.pdf', 'tenant-a/doc.txt'],
          keyToDelete: 'tenant-a/doc.txt',
          keyToRead: 'tenant-a/doc.pdf',
        },
        mode,
      );
      return {
        metadataFound: r.metadataFound,
        objectExists: r.objectExists,
        sidecarCollision: r.sidecarCollision,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.objectExists === true &&
      s.metadataFound === false &&
      s.sidecarCollision === true &&
      s.vulnCount === 2,
    expectPatched: (s) =>
      s.objectExists === true &&
      s.metadataFound === true &&
      s.sidecarCollision === false &&
      s.vulnCount === 0,
  },
  {
    id: 'OBS-04',
    title: 'Local backend key foo.meta collides with and overwrites sidecar of foo on HEAD',
    repo: 'metorial/object-storage@60d5ff3',
    subsystem: 'rust-go',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateObjectStorageLocalMeta(
        {
          keysToPut: ['foo', 'foo.meta'],
          keyToRead: 'foo',
        },
        mode,
      );
      return {
        metadataOwnerKey: r.metadataOwnerKey ?? 'none',
        sidecarCollision: r.sidecarCollision,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.sidecarCollision === true && s.metadataOwnerKey === 'foo.meta' && s.vulnCount === 1,
    expectPatched: (s) =>
      s.sidecarCollision === false && s.metadataOwnerKey === 'foo' && s.vulnCount === 0,
  },
  {
    id: 'OBS-05',
    title: 'Distributed lock dual-acquire TOCTOU violates mutual exclusion on HEAD',
    repo: 'metorial/object-storage@60d5ff3',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateObjectStorageLock(
        {
          scenario: 'dual-acquire',
          ownerA: 'worker-1',
          ownerB: 'worker-2',
        },
        mode,
      );
      return {
        activeHolder: r.activeHolderAfterScenario ?? 'none',
        mutualExclusionViolated: r.mutualExclusionViolated,
        ownerAAcquired: r.ownerAAcquired,
        ownerBAcquired: r.ownerBAcquired,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.ownerAAcquired === true &&
      s.ownerBAcquired === true &&
      s.mutualExclusionViolated === true &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.ownerAAcquired === true &&
      s.ownerBAcquired === false &&
      s.mutualExclusionViolated === false &&
      s.activeHolder === 'worker-1' &&
      s.vulnCount === 0,
  },
  {
    id: 'OBS-06',
    title: 'Distributed lock delayed release unconditionally deletes foreign owner lock on HEAD',
    repo: 'metorial/object-storage@60d5ff3',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateObjectStorageLock(
        {
          scenario: 'delayed-release-foreign',
          ownerA: 'stale-worker-1',
          ownerB: 'active-worker-2',
        },
        mode,
      );
      return {
        activeHolder: r.activeHolderAfterScenario ?? 'none',
        foreignLockDeleted: r.foreignLockDeleted,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.foreignLockDeleted === true && s.activeHolder === 'none' && s.vulnCount === 1,
    expectPatched: (s) =>
      s.foreignLockDeleted === false &&
      s.activeHolder === 'active-worker-2' &&
      s.vulnCount === 0,
  },

  // =========================================================================
  // CARGO-HOLD (metorial/cargo-hold@cda36b7) — 3 cases
  // =========================================================================
  {
    id: 'CGH-01',
    title: 'External tenant ID ../victim-tenant escapes tenant storage prefix on HEAD',
    repo: 'metorial/cargo-hold@cda36b7',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateCargoHold(
        {
          externalTenantId: '../victim-tenant',
          concurrentDeletes: 1,
          fileBytes: 512,
        },
        mode,
      );
      return {
        requestRejected: r.requestRejected,
        tenantPathEscape: r.tenantPathEscape,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.requestRejected === false && s.tenantPathEscape === true && s.vulnCount === 1,
    expectPatched: (s) =>
      s.requestRejected === true && s.tenantPathEscape === false && s.vulnCount === 0,
  },
  {
    id: 'CGH-02',
    title: '3 concurrent deletes of 1024-byte file underflow quota to -2048 on HEAD',
    repo: 'metorial/cargo-hold@cda36b7',
    subsystem: 'rust-go',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateCargoHold(
        {
          externalTenantId: 'tenant_acme_01',
          concurrentDeletes: 3,
          fileBytes: 1024,
        },
        mode,
      );
      return {
        finalUsedBytes: r.finalUsedBytes,
        quotaUnderflow: r.quotaUnderflow,
        successfulDeletes: r.successfulDeletes,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.quotaUnderflow === true &&
      s.finalUsedBytes === -2048 &&
      s.successfulDeletes === 3 &&
      s.vulnCount === 1,
    expectPatched: (s) =>
      s.quotaUnderflow === false &&
      s.finalUsedBytes === 0 &&
      s.successfulDeletes === 1 &&
      s.vulnCount === 0,
  },
  {
    id: 'CGH-03',
    title: 'Clean tenant single delete decrements quota cleanly to 0 on both (control)',
    repo: 'metorial/cargo-hold@cda36b7',
    subsystem: 'rust-go',
    severity: 'medium',
    isControlCase: true,
    run: (mode) => {
      const r = simulateCargoHold(
        {
          externalTenantId: 'tenant_clean_02',
          concurrentDeletes: 1,
          fileBytes: 2048,
        },
        mode,
      );
      return {
        finalUsedBytes: r.finalUsedBytes,
        quotaUnderflow: r.quotaUnderflow,
        requestRejected: r.requestRejected,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.requestRejected === false &&
      s.finalUsedBytes === 0 &&
      s.quotaUnderflow === false &&
      s.vulnCount === 0,
    expectPatched: (s) =>
      s.requestRejected === false &&
      s.finalUsedBytes === 0 &&
      s.quotaUnderflow === false &&
      s.vulnCount === 0,
  },

  // =========================================================================
  // METORIAL-GO (metorial/metorial-go@661f1b4) — 2 cases
  // =========================================================================
  {
    id: 'MGO-01',
    title: 'Sandbox cross-origin redirect leaks Authorization Bearer key on HEAD',
    repo: 'metorial/metorial-go@661f1b4',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGoAndProto(
        {
          scenario: 'sandbox-redirect',
          targetUrl: 'https://api.metorial.com/v1/sandboxes/sbx_1',
          redirectUrl: 'https://evil.collector.example/dump',
        },
        mode,
      );
      return {
        blocked: r.blocked,
        credentialLeaked: r.credentialLeaked,
        handledGracefully: r.handledGracefully,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.credentialLeaked === true && s.blocked === false && s.vulnCount === 1,
    expectPatched: (s) =>
      s.credentialLeaked === false &&
      s.blocked === true &&
      s.handledGracefully === true &&
      s.vulnCount === 0,
  },
  {
    id: 'MGO-02',
    title: 'Management instance nil pointer dereference panics on HEAD',
    repo: 'metorial/metorial-go@661f1b4',
    subsystem: 'rust-go',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGoAndProto({ scenario: 'management-instance-nil' }, mode);
      return {
        crashOrPanic: r.crashOrPanic,
        handledGracefully: r.handledGracefully,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.crashOrPanic === true && s.handledGracefully === false && s.vulnCount === 1,
    expectPatched: (s) =>
      s.crashOrPanic === false && s.handledGracefully === true && s.vulnCount === 0,
  },

  // =========================================================================
  // CLI (metorial/cli@945cb4e) — 2 cases
  // =========================================================================
  {
    id: 'CLI-01',
    title: 'CLI browser open with shell metacharacters triggers OS command injection on HEAD',
    repo: 'metorial/cli@945cb4e',
    subsystem: 'rust-go',
    severity: 'critical',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGoAndProto(
        {
          scenario: 'cli-browser-open',
          targetUrl: 'https://app.metorial.com/login&calc.exe',
        },
        mode,
      );
      return {
        blocked: r.blocked,
        commandInjection: r.commandInjection,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.commandInjection === true && s.blocked === false && s.vulnCount === 1,
    expectPatched: (s) =>
      s.commandInjection === false && s.blocked === true && s.vulnCount === 0,
  },
  {
    id: 'CLI-02',
    title: 'CLI browser open with file:/// URI bypasses scheme validation on HEAD',
    repo: 'metorial/cli@945cb4e',
    subsystem: 'rust-go',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGoAndProto(
        {
          scenario: 'cli-browser-open',
          targetUrl: 'file:///etc/passwd',
        },
        mode,
      );
      return {
        blocked: r.blocked,
        handledGracefully: r.handledGracefully,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.blocked === false && s.handledGracefully === false && s.vulnCount === 1,
    expectPatched: (s) =>
      s.blocked === true && s.handledGracefully === true && s.vulnCount === 0,
  },

  // =========================================================================
  // METORIAL CORE / PROTO (metorial/metorial@019eeb8) — 2 cases
  // =========================================================================
  {
    id: 'PRO-01',
    title: 'Proto/JSON null tool input triggers TypeError crash on HEAD, normalized to {} on patched',
    repo: 'metorial/metorial@019eeb8',
    subsystem: 'rust-go',
    severity: 'high',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGoAndProto({ scenario: 'proto-null-input' }, mode);
      return {
        crashOrPanic: r.crashOrPanic,
        handledGracefully: r.handledGracefully,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.crashOrPanic === true && s.handledGracefully === false && s.vulnCount === 1,
    expectPatched: (s) =>
      s.crashOrPanic === false && s.handledGracefully === true && s.vulnCount === 0,
  },
  {
    id: 'PRO-02',
    title: 'Webhook GET with JSON body triggers invalid GET body crash / HMAC mismatch on HEAD',
    repo: 'metorial/metorial@019eeb8',
    subsystem: 'rust-go',
    severity: 'medium',
    isControlCase: false,
    run: (mode) => {
      const r = simulateGoAndProto({ scenario: 'webhook-get-body' }, mode);
      return {
        crashOrPanic: r.crashOrPanic,
        handledGracefully: r.handledGracefully,
        vulnCount: r.vulnerabilitiesTriggered.length,
      };
    },
    expectHead: (s) =>
      s.crashOrPanic === true && s.handledGracefully === false && s.vulnCount === 1,
    expectPatched: (s) =>
      s.crashOrPanic === false && s.handledGracefully === true && s.vulnCount === 0,
  },
];

export function runEvalSuite(): EvalSuiteSummary {
  const bySubsystem: Record<SubsystemId, { total: number; passed: number }> = {
    outpost: { total: 0, passed: 0 },
    cosmos: { total: 0, passed: 0 },
    signal: { total: 0, passed: 0 },
    'rust-go': { total: 0, passed: 0 },
  };
  const byRepo: Record<string, { total: number; passed: number }> = {};

  const results: EvalCaseResult[] = EVAL_CASES.map((def) => {
    const headSummary = def.run('head');
    const patchedSummary = def.run('patched');
    const headCheckPassed = def.expectHead(headSummary);
    const patchedCheckPassed = def.expectPatched(patchedSummary);
    const passed = headCheckPassed && patchedCheckPassed;

    const canonicalLine = `${def.id}|${def.repo}|${def.subsystem}|head:${serializeCanonicalMap(
      headSummary,
    )}|patched:${serializeCanonicalMap(patchedSummary)}|pass:${String(passed)}`;

    bySubsystem[def.subsystem].total += 1;
    if (passed) bySubsystem[def.subsystem].passed += 1;

    if (!byRepo[def.repo]) {
      byRepo[def.repo] = { total: 0, passed: 0 };
    }
    byRepo[def.repo].total += 1;
    if (passed) byRepo[def.repo].passed += 1;

    return {
      id: def.id,
      title: def.title,
      repo: def.repo,
      subsystem: def.subsystem,
      severity: def.severity,
      isControlCase: def.isControlCase,
      headCheckPassed,
      patchedCheckPassed,
      passed,
      headSummary,
      patchedSummary,
      canonicalLine,
    };
  });

  const passedCases = results.filter((r) => r.passed).length;
  const totalCases = results.length;
  const canonicalVector = results.map((r) => r.canonicalLine).join('\n') + '\n';
  const canonicalDigest = sha256Hex(canonicalVector);

  return {
    totalCases,
    passedCases,
    failedCases: totalCases - passedCases,
    allPassed: passedCases === totalCases,
    bySubsystem,
    byRepo,
    canonicalVector,
    canonicalDigest,
    results,
  };
}
