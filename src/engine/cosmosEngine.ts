import type {
  CosmosGrpcChaosEvent,
  CosmosGrpcChaosInput,
  CosmosGrpcChaosResult,
  CosmosMtlsInput,
  CosmosMtlsResult,
  CosmosVaultPkiInput,
  CosmosVaultPkiResult,
  CosmosVaultTimelinePoint,
  EngineMode,
} from './types';

/**
 * Simulates metorial/cosmos@251381f `vault.go:195-202` (ClientAuth unset = tls.NoClientCert)
 * and `controller/grpc/server.go:88-125` (StreamAgentMessages fallback to msg.Hostname).
 */
export function simulateMtlsStream(
  input: CosmosMtlsInput,
  mode: EngineMode,
): CosmosMtlsResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];
  const sortedSecretKeys = Object.keys(input.envSecrets).sort();

  if (mode === 'head') {
    const clientAuthPolicy = 'NoClientCert';
    trace.push(
      `HEAD: tls.Config leaves ClientAuth unset (${clientAuthPolicy}); server never requests or verifies client cert.`,
    );

    if (!input.tlsEnabled) {
      vulnerabilitiesTriggered.push('plaintext-agent-stream-allowed');
      trace.push('HEAD: plaintext gRPC agent connection accepted.');
    }

    if (!input.hasClientCert) {
      vulnerabilitiesTriggered.push('mtls-client-auth-disabled');
      trace.push('HEAD: client connected with zero client certificate and handshake succeeded.');
    }

    // Because Go server uses tls.NoClientCert, PeerCertificates is empty and StreamAgentMessages
    // falls back directly to msg.Hostname.
    const verifiedPeer = false;
    const authenticatedIdentity = input.claimedHostname;
    const isImpersonation =
      !input.hasClientCert ||
      !input.certCommonName ||
      input.certCommonName !== input.claimedHostname;

    if (!verifiedPeer && isImpersonation) {
      vulnerabilitiesTriggered.push('hostname-fallback-impersonation');
      trace.push(
        `HEAD: StreamAgentMessages fell back to untrusted msg.Hostname="${input.claimedHostname}".`,
      );
    }

    const streamSlotOverwritten = authenticatedIdentity === input.targetNode;
    const streamHijacked = streamSlotOverwritten && isImpersonation;
    const leakedSecretKeys = streamHijacked ? sortedSecretKeys : [];

    if (streamHijacked) {
      vulnerabilitiesTriggered.push('node-stream-hijack-secret-exfil');
      trace.push(
        `HEAD: s.streams["${input.targetNode}"] overwritten by rogue agent; future DeployContainer leaks [${leakedSecretKeys.join(', ')}].`,
      );
    } else {
      trace.push(`HEAD: stream registered under "${authenticatedIdentity}".`);
    }

    return {
      mode,
      clientAuthPolicy,
      handshakeAccepted: true,
      authenticatedIdentity,
      streamSlotOverwritten,
      streamHijacked,
      leakedSecretKeys,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode
  const clientAuthPolicy = 'RequireAndVerifyClientCert';
  if (!input.tlsEnabled) {
    trace.push('PATCHED: plaintext agent connection rejected (TLS + mTLS required).');
    return {
      mode,
      clientAuthPolicy,
      handshakeAccepted: false,
      authenticatedIdentity: null,
      streamSlotOverwritten: false,
      streamHijacked: false,
      leakedSecretKeys: [],
      vulnerabilitiesTriggered,
      trace,
    };
  }

  if (!input.hasClientCert || !input.certCommonName || input.certCommonName.trim().length === 0) {
    trace.push(
      'PATCHED: tls.RequireAndVerifyClientCert aborted handshake; missing or unverified client certificate.',
    );
    return {
      mode,
      clientAuthPolicy,
      handshakeAccepted: false,
      authenticatedIdentity: null,
      streamSlotOverwritten: false,
      streamHijacked: false,
      leakedSecretKeys: [],
      vulnerabilitiesTriggered,
      trace,
    };
  }

  const verifiedCn = input.certCommonName.trim();
  if (verifiedCn !== input.claimedHostname) {
    trace.push(
      `PATCHED: verified cert CN "${verifiedCn}" != claimed msg.Hostname "${input.claimedHostname}"; rejected impersonation.`,
    );
    return {
      mode,
      clientAuthPolicy,
      handshakeAccepted: true,
      authenticatedIdentity: verifiedCn,
      streamSlotOverwritten: false,
      streamHijacked: false,
      leakedSecretKeys: [],
      vulnerabilitiesTriggered,
      trace,
    };
  }

  trace.push(
    `PATCHED: verified mTLS cert CN "${verifiedCn}" matches hostname; legitimate node stream registered safely.`,
  );
  return {
    mode,
    clientAuthPolicy,
    handshakeAccepted: true,
    authenticatedIdentity: verifiedCn,
    streamSlotOverwritten: verifiedCn === input.targetNode,
    streamHijacked: false,
    leakedSecretKeys: [],
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/cosmos@251381f `vault.go:154-201` and `cmd/cosmos-agent/main.go:174-196`.
 * All hours are exact integers (0..maxHours).
 */
export function simulateVaultPkiTimeline(
  input: CosmosVaultPkiInput,
  mode: EngineMode,
): CosmosVaultPkiResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];
  const points: CosmosVaultTimelinePoint[] = [];

  const ttl = Math.max(1, Math.trunc(input.certTtlHours));
  const renewBefore = Math.max(0, Math.trunc(input.renewBeforeHours));
  const tickInterval = Math.max(1, Math.trunc(input.tickIntervalHours));
  const maxHours = Math.max(0, Math.trunc(input.maxHours));
  const malformed = Boolean(input.malformedVaultResponse);

  let diskCertExpiresAt = ttl;
  let memoryCertExpiresAt = ttl;
  let renewalsOnDisk = 0;
  let liveReloads = 0;
  let panicTriggered = false;
  let outageHours = 0;
  let firstOutageHour: number | null = null;
  let processCrashed = false;
  let malformedHandled = false;

  trace.push(
    `[${mode}] Initial Vault PKI cert issued at t=0h (TTL=${ttl}h, renewBefore=${renewBefore}h, tick=${tickInterval}h).`,
  );

  for (let hour = 0; hour <= maxHours; hour++) {
    let renewedOnDisk = false;
    let reloadedInMemory = false;
    let panickedThisHour = false;

    const isRenewalTick =
      !processCrashed &&
      hour > 0 &&
      hour % tickInterval === 0 &&
      diskCertExpiresAt - hour <= renewBefore;

    if (isRenewalTick) {
      if (malformed) {
        if (mode === 'head') {
          panicTriggered = true;
          panickedThisHour = true;
          processCrashed = true;
          vulnerabilitiesTriggered.push('vault-unchecked-type-assertion-panic');
          trace.push(
            `HEAD t=${hour}h: malformed Vault PKI payload hit unguarded secret.Data["certificate"].(string) -> PANIC.`,
          );
        } else {
          if (!malformedHandled) {
            malformedHandled = true;
            trace.push(
              `PATCHED t=${hour}h: malformed Vault PKI response caught via two-value type assertion; error logged without panic.`,
            );
          }
        }
      } else {
        diskCertExpiresAt = hour + ttl;
        renewalsOnDisk += 1;
        renewedOnDisk = true;
        if (mode === 'head') {
          trace.push(
            `HEAD t=${hour}h: renewed cert written to disk (expires t=${diskCertExpiresAt}h), but static tls.Config still holds t=${memoryCertExpiresAt}h cert in memory.`,
          );
        } else {
          memoryCertExpiresAt = diskCertExpiresAt;
          liveReloads += 1;
          reloadedInMemory = true;
          trace.push(
            `PATCHED t=${hour}h: renewed cert on disk and hot-reloaded in-memory cert via GetCertificate (expires t=${memoryCertExpiresAt}h).`,
          );
        }
      }
    }

    const handshakeHealthy = !processCrashed && hour < memoryCertExpiresAt;
    if (!handshakeHealthy) {
      outageHours += 1;
      if (firstOutageHour === null) {
        firstOutageHour = hour;
        if (!processCrashed && mode === 'head' && diskCertExpiresAt > hour) {
          vulnerabilitiesTriggered.push('stale-in-memory-cert-outage');
          trace.push(
            `HEAD t=${hour}h: fleet outage begins — in-memory cert expired at t=${memoryCertExpiresAt}h despite fresh disk cert valid until t=${diskCertExpiresAt}h.`,
          );
        }
      }
    }

    points.push({
      hour,
      diskCertExpiresAt,
      memoryCertExpiresAt,
      handshakeHealthy,
      renewedOnDisk,
      reloadedInMemory,
      panicked: panickedThisHour,
    });
  }

  // If malformed response was configured but no renewal tick occurred within maxHours,
  // simulate initial boot fetch behavior at t=0 so malformed Vault testing is always observable.
  if (malformed && !panicTriggered && !malformedHandled) {
    if (mode === 'head') {
      panicTriggered = true;
      vulnerabilitiesTriggered.push('vault-unchecked-type-assertion-panic');
      for (const p of points) {
        p.handshakeHealthy = false;
      }
      if (points.length > 0) {
        points[0].panicked = true;
      }
      outageHours = points.length;
      firstOutageHour = 0;
      trace.push('HEAD t=0h: initial malformed Vault PKI response triggered unchecked type-assertion panic.');
    } else {
      trace.push('PATCHED t=0h: initial malformed Vault PKI response handled cleanly with typed error (no panic).');
    }
  }

  return {
    mode,
    points,
    outageHours,
    firstOutageHour,
    panicTriggered,
    renewalsOnDisk,
    liveReloads,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/cosmos@251381f `controller/grpc/server.go:100-121, 395-431`
 * and `api/server.go:167`.
 */
export function simulateGrpcStreamChaos(
  input: CosmosGrpcChaosInput,
  mode: EngineMode,
): CosmosGrpcChaosResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];
  const events: CosmosGrpcChaosEvent[] = [];

  const deployments = Math.max(0, Math.trunc(input.concurrentDeployments));
  const heartbeatSec = Math.max(1, Math.trunc(input.heartbeatIntervalSec));
  let step = 1;

  let unlockedLenMapRace = false;
  let concurrentStreamSendViolation = false;
  let reconnectEvictedLiveStream = false;
  let downtimeUntilHeartbeatSec = 0;

  if (mode === 'head') {
    events.push({
      step: step++,
      actor: 'api/server.go:167',
      action: 'Health/status handler executes len(s.streams) without acquiring s.mu',
      hazard: input.reconnectOverlap || deployments > 0 ? 'unlocked-map-len-race' : null,
    });
    if (input.reconnectOverlap || deployments > 0) {
      unlockedLenMapRace = true;
      vulnerabilitiesTriggered.push('unlocked-len-map-race');
      trace.push(
        'HEAD: api/server.go:167 reads len(s.streams) without mutex while StreamAgentMessages mutates map.',
      );
    }

    if (deployments > 1) {
      concurrentStreamSendViolation = true;
      vulnerabilitiesTriggered.push('concurrent-grpc-stream-send');
      events.push({
        step: step++,
        actor: 'controller/grpc/server.go:395-431',
        action: `${deployments} deployment goroutines call stream.Send() concurrently after releasing s.mu`,
        hazard: 'grpc-concurrent-send-violation',
      });
      trace.push(
        `HEAD: ${deployments} concurrent stream.Send() calls violate gRPC-Go ServerStream single-sender invariant.`,
      );
    } else if (deployments === 1) {
      events.push({
        step: step++,
        actor: 'controller/grpc/server.go:395-431',
        action: 'Single deployment goroutine invokes stream.Send()',
        hazard: null,
      });
    }

    if (input.reconnectOverlap) {
      reconnectEvictedLiveStream = true;
      downtimeUntilHeartbeatSec = heartbeatSec;
      vulnerabilitiesTriggered.push('reconnect-defer-evicts-live-stream');
      events.push({
        step: step++,
        actor: 'agent-reconnect',
        action: 'New stream_2 overwrites s.streams[node] before stream_1 cleanup runs',
        hazard: null,
      });
      events.push({
        step: step++,
        actor: 'controller/grpc/server.go:100-121',
        action: 'Old stream_1 defer executes unconditional delete(s.streams, node), evicting live stream_2',
        hazard: 'live-stream-evicted',
      });
      trace.push(
        `HEAD: old stream defer deleted replacement stream; node blackholed for ${heartbeatSec}s until next heartbeat.`,
      );
    }
  } else {
    events.push({
      step: step++,
      actor: 'api/server.go:167',
      action: 'ActiveStreamCount() acquires s.mu.RLock() before reading len(s.streams)',
      hazard: null,
    });
    trace.push('PATCHED: map length read protected by s.mu.RLock().');

    if (deployments > 0) {
      events.push({
        step: step++,
        actor: 'controller/grpc/server.go:395-431',
        action: `${deployments} deployment goroutine(s) serialized via per-stream sendMu around stream.Send()`,
        hazard: null,
      });
      trace.push(`PATCHED: serialized ${deployments} deployment send(s) with per-stream mutex.`);
    }

    if (input.reconnectOverlap) {
      events.push({
        step: step++,
        actor: 'agent-reconnect',
        action: 'New stream_2 registered in s.streams[node]',
        hazard: null,
      });
      events.push({
        step: step++,
        actor: 'controller/grpc/server.go:100-121',
        action: 'Old stream_1 defer checks s.streams[node] == stream_1 (false) -> preserves live stream_2',
        hazard: null,
      });
      trace.push('PATCHED: pointer-checked defer preserved replacement stream (0s downtime).');
    }
  }

  return {
    mode,
    unlockedLenMapRace,
    concurrentStreamSendViolation,
    reconnectEvictedLiveStream,
    downtimeUntilHeartbeatSec,
    events,
    vulnerabilitiesTriggered,
    trace,
  };
}
