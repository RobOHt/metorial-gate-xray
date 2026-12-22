import { describe, expect, it } from 'vitest';
import {
  simulateGrpcStreamChaos,
  simulateMtlsStream,
  simulateVaultPkiTimeline,
} from './cosmosEngine';
import { EVAL_CASES, EXPECTED_PARITY_SHA256, runEvalSuite } from './evalSuite';
import {
  OUTPOST_PRESETS,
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

describe('sha256Hex pure TypeScript FIPS 180-4 implementation', () => {
  it('matches NIST standard vectors and UTF-8 multi-byte inputs', () => {
    expect(sha256Hex('')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(
      sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    ).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    expect(sha256Hex('metorial-gate-xray:café-✓')).toBe(
      '1196c8eb0e6e5812e42cb5c796d99766ee400f2546db6f535468177ac3c0c19e',
    );
  });
});

describe('Outpost engine (metorial/outpost@a664c95)', () => {
  it('exports 6 attack presets', () => {
    expect(OUTPOST_PRESETS).toHaveLength(6);
  });

  it('reproduces HEAD bugs and verifies patched fixes across all 5 Outpost simulators', () => {
    const batchHead = simulateClassifyRequest(
      {
        method: 'POST',
        path: '/connect/mcp',
        authorization: 'Bearer t',
        rawBody: '[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]',
      },
      'head',
    );
    const batchPatched = simulateClassifyRequest(
      {
        method: 'POST',
        path: '/connect/mcp',
        authorization: 'Bearer t',
        rawBody: '[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]',
      },
      'patched',
    );
    expect(batchHead.classification).toBe('passthrough');
    expect(batchPatched.classification).toBe('rejected');
    expect(batchPatched.blockedStatus).toBe(400);

    const sseHead = simulateSseChunks(
      ['event: message\r', '\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\r\n\r\n'],
      'head',
    );
    const ssePatched = simulateSseChunks(
      ['event: message\r', '\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\r\n\r\n'],
      'patched',
    );
    expect(sseHead.spuriousSplitDetected).toBe(true);
    expect(ssePatched.spuriousSplitDetected).toBe(false);
    expect(ssePatched.unparsedRawPassthroughCount).toBe(0);

    const postSseHead = simulatePostSseExchange(
      {
        clientRequestId: 1,
        upstreamContentType: 'text/event-stream',
        upstreamHttpStatus: 200,
        events: [
          { id: 1, method: 'sampling/createMessage' },
          { id: 1, result: { ok: true } },
        ],
      },
      'head',
    );
    const postSsePatched = simulatePostSseExchange(
      {
        clientRequestId: 1,
        upstreamContentType: 'text/event-stream',
        upstreamHttpStatus: 200,
        events: [
          { id: 1, method: 'sampling/createMessage' },
          { id: 1, result: { ok: true } },
        ],
      },
      'patched',
    );
    expect(postSseHead.matchedFrameKind).toBe('server_request_hijack');
    expect(postSsePatched.matchedFrameKind).toBe('reply');
    expect(postSsePatched.matchedEventIndex).toBe(1);

    const parentHead = simulateParentAdapter(
      {
        route: 'manifest',
        param1: '..%2F..%2Fadmin',
        authenticated: false,
        upstreamEndpoint: 'https://parent.internal',
        basePath: '/v1/outpost',
      },
      'head',
    );
    const parentPatched = simulateParentAdapter(
      {
        route: 'manifest',
        param1: '..%2F..%2Fadmin',
        authenticated: false,
        upstreamEndpoint: 'https://parent.internal',
        basePath: '/v1/outpost',
      },
      'patched',
    );
    expect(parentHead.traversalEscapedBasePath).toBe(true);
    expect(parentHead.signedByParentKey).toBe(true);
    expect(parentPatched.status).toBe(401);
    expect(parentPatched.signedByParentKey).toBe(false);

    const authHead = simulateRequestAuthAndCors(
      {
        requestedService: 'billing-admin',
        grantedServices: ['billing'],
        signedHost: 'a.internal',
        actualHost: 'b.internal',
        forwardedHost: 'a.internal',
        childAccessEmpty: false,
        corsOrigin: 'https://app.metorial.com.evil.test',
        corsAllowlist: ['https://app.metorial.com'],
      },
      'head',
    );
    const authPatched = simulateRequestAuthAndCors(
      {
        requestedService: 'billing-admin',
        grantedServices: ['billing'],
        signedHost: 'a.internal',
        actualHost: 'b.internal',
        forwardedHost: 'a.internal',
        childAccessEmpty: false,
        corsOrigin: 'https://app.metorial.com.evil.test',
        corsAllowlist: ['https://app.metorial.com'],
      },
      'patched',
    );
    expect(authHead.accessGranted).toBe(true);
    expect(authHead.corsAllowedOrigin).toBe('https://app.metorial.com.evil.test');
    expect(authPatched.accessGranted).toBe(false);
    expect(authPatched.corsAllowedOrigin).toBeNull();
    expect(authPatched.varyOriginSet).toBe(true);
  });
});

describe('Cosmos, Signal, and Rust/Go engines', () => {
  it('reproduces Cosmos mTLS, Vault PKI, and gRPC chaos bugs on HEAD and fixes on patched', () => {
    const mtlsHead = simulateMtlsStream(
      {
        tlsEnabled: true,
        hasClientCert: false,
        claimedHostname: 'node-1',
        targetNode: 'node-1',
        envSecrets: { SECRET_A: '1' },
      },
      'head',
    );
    const mtlsPatched = simulateMtlsStream(
      {
        tlsEnabled: true,
        hasClientCert: false,
        claimedHostname: 'node-1',
        targetNode: 'node-1',
        envSecrets: { SECRET_A: '1' },
      },
      'patched',
    );
    expect(mtlsHead.streamHijacked).toBe(true);
    expect(mtlsPatched.handshakeAccepted).toBe(false);

    const pkiHead = simulateVaultPkiTimeline(
      { certTtlHours: 24, renewBeforeHours: 4, tickIntervalHours: 1, maxHours: 48 },
      'head',
    );
    const pkiPatched = simulateVaultPkiTimeline(
      { certTtlHours: 24, renewBeforeHours: 4, tickIntervalHours: 1, maxHours: 48 },
      'patched',
    );
    expect(pkiHead.outageHours).toBe(25);
    expect(pkiPatched.outageHours).toBe(0);

    const grpcHead = simulateGrpcStreamChaos(
      { concurrentDeployments: 3, reconnectOverlap: true, heartbeatIntervalSec: 60 },
      'head',
    );
    const grpcPatched = simulateGrpcStreamChaos(
      { concurrentDeployments: 3, reconnectOverlap: true, heartbeatIntervalSec: 60 },
      'patched',
    );
    expect(grpcHead.reconnectEvictedLiveStream).toBe(true);
    expect(grpcHead.downtimeUntilHeartbeatSec).toBe(60);
    expect(grpcPatched.downtimeUntilHeartbeatSec).toBe(0);
  });

  it('reproduces Signal lifecycle, delivery, and state-machine bugs on HEAD and fixes on patched', () => {
    const lifeHead = simulateDestinationLifecycle(
      {
        initialUrl: 'https://hooks.example.com/v1',
        initialMethod: 'PATCH',
        updatedUrl: 'http://127.0.0.1:8080/internal',
        softDeleted: true,
      },
      'head',
    );
    const lifePatched = simulateDestinationLifecycle(
      {
        initialUrl: 'https://hooks.example.com/v1',
        initialMethod: 'PATCH',
        updatedUrl: 'http://127.0.0.1:8080/internal',
        softDeleted: true,
      },
      'patched',
    );
    expect(lifeHead.deliveredToSoftDeleted).toBe(true);
    expect(lifeHead.methodMismatch).toBe(true);
    expect(lifePatched.updateAccepted).toBe(false);
    expect(lifePatched.deliveryAttempted).toBe(false);

    const delivHead = simulateWebhookDelivery(
      {
        url: 'https://hooks.example.com/v1',
        customHeaders: { 'Metorial-Signature': 'evil' },
        computedSignature: 'real',
        resolvedIp: '168.63.129.16',
      },
      'head',
    );
    const delivPatched = simulateWebhookDelivery(
      {
        url: 'https://hooks.example.com/v1',
        customHeaders: { 'Metorial-Signature': 'evil' },
        computedSignature: 'real',
        resolvedIp: '168.63.129.16',
      },
      'patched',
    );
    expect(delivHead.azureWireserverExposed).toBe(true);
    expect(delivHead.signatureOverwritten).toBe(true);
    expect(delivPatched.ssrfBlocked).toBe(true);

    const smHead = simulateStateMachine(
      {
        destinationCount: 3,
        queueRedeliveries: 2,
        failureCode: '',
        failureMessage: '',
        singleAttemptSuccess: true,
      },
      'head',
    );
    const smPatched = simulateStateMachine(
      {
        destinationCount: 3,
        queueRedeliveries: 2,
        failureCode: '',
        failureMessage: '',
        singleAttemptSuccess: true,
      },
      'patched',
    );
    expect(smHead.payloadPrematurelyCleared).toBe(true);
    expect(smHead.cleanupRowsMatched).toBe(0);
    expect(smPatched.payloadPrematurelyCleared).toBe(false);
    expect(smPatched.cleanupRowsMatched).toBe(3);
  });

  it('reproduces Cargo-Bay, Object-Storage, Cargo-Hold, Go, CLI, and Proto bugs', () => {
    const digest =
      'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    expect(
      simulateCargoBay(
        {
          jwtAllowedRepos: ['a/r'],
          requestedRepo: 'a/r',
          rawDigest: digest,
          upstreamStatus: 404,
          cachedInRepo: 'b/r',
        },
        'head',
      ).crossTenantCacheLeak,
    ).toBe(true);
    expect(
      simulateCargoBay(
        {
          jwtAllowedRepos: ['a/r'],
          requestedRepo: 'a/r',
          rawDigest: digest,
          upstreamStatus: 404,
          cachedInRepo: 'b/r',
        },
        'patched',
      ).crossTenantCacheLeak,
    ).toBe(false);

    expect(
      simulateObjectStorageAzure(
        {
          requesterTenant: 't1',
          requesterObject: 'o1',
          targetTenant: 't2',
          targetObject: 'o2',
          purpose: 'retrieve',
        },
        'head',
      ).crossTenantAccessAllowed,
    ).toBe(true);
    expect(
      simulateObjectStorageAzure(
        {
          requesterTenant: 't1',
          requesterObject: 'o1',
          targetTenant: 't2',
          targetObject: 'o2',
          purpose: 'retrieve',
        },
        'patched',
      ).crossTenantAccessAllowed,
    ).toBe(false);

    expect(
      simulateObjectStorageLocalMeta(
        { keysToPut: ['doc.pdf', 'doc.txt'], keyToDelete: 'doc.txt', keyToRead: 'doc.pdf' },
        'head',
      ).metadataFound,
    ).toBe(false);
    expect(
      simulateObjectStorageLocalMeta(
        { keysToPut: ['doc.pdf', 'doc.txt'], keyToDelete: 'doc.txt', keyToRead: 'doc.pdf' },
        'patched',
      ).metadataFound,
    ).toBe(true);

    expect(
      simulateObjectStorageLock(
        { scenario: 'dual-acquire', ownerA: 'a', ownerB: 'b' },
        'head',
      ).mutualExclusionViolated,
    ).toBe(true);
    expect(
      simulateObjectStorageLock(
        { scenario: 'dual-acquire', ownerA: 'a', ownerB: 'b' },
        'patched',
      ).mutualExclusionViolated,
    ).toBe(false);

    expect(
      simulateCargoHold(
        { externalTenantId: '../x', concurrentDeletes: 2, fileBytes: 100 },
        'head',
      ).quotaUnderflow,
    ).toBe(true);
    expect(
      simulateCargoHold(
        { externalTenantId: '../x', concurrentDeletes: 2, fileBytes: 100 },
        'patched',
      ).requestRejected,
    ).toBe(true);

    expect(
      simulateGoAndProto(
        { scenario: 'cli-browser-open', targetUrl: 'https://metorial.com&whoami' },
        'head',
      ).commandInjection,
    ).toBe(true);
    expect(
      simulateGoAndProto(
        { scenario: 'cli-browser-open', targetUrl: 'https://metorial.com&whoami' },
        'patched',
      ).blocked,
    ).toBe(true);
  });
});

describe('60-case verification and cross-language parity suite', () => {
  it('runs all 60 cases covering all 9 repositories and passes 60/60', () => {
    expect(EVAL_CASES).toHaveLength(60);
    const summary = runEvalSuite();
    expect(summary.totalCases).toBe(60);
    expect(summary.passedCases).toBe(60);
    expect(summary.failedCases).toBe(0);
    expect(summary.allPassed).toBe(true);
    expect(Object.keys(summary.byRepo)).toHaveLength(9);
    expect(summary.canonicalDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(summary.canonicalDigest).toBe(EXPECTED_PARITY_SHA256);
    expect(summary.canonicalDigest).toBe(
      'c7ac3f0bb0db4c5ac87daaeffd89bc4b0098338b394c1f0aef7b47ab853a743d',
    );
  });
});
