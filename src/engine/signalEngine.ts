import type {
  EngineMode,
  SignalDestinationLifecycleInput,
  SignalDestinationLifecycleResult,
  SignalHttpMethod,
  SignalStateMachineInput,
  SignalStateMachineResult,
  SignalWebhookDeliveryInput,
  SignalWebhookDeliveryResult,
} from './types';

interface SsrfEvaluation {
  isUnsafe: boolean;
  isAzureWireserver: boolean;
  isStandardPrivate: boolean;
  isNonHttpProtocol: boolean;
  reason: string | null;
}

function parseIpv4(host: string): [number, number, number, number] | null {
  const clean = host.startsWith('::ffff:') ? host.slice(7) : host;
  const parts = clean.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function classifyIpOrHost(hostOrIp: string): {
  isAzureWireserver: boolean;
  isStandardPrivate: boolean;
  isCgnat: boolean;
} {
  const lower = hostOrIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower === '::1' ||
    lower === '0:0:0:0:0:0:0:1' ||
    lower === 'metadata.google.internal' ||
    lower.startsWith('fe80:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd')
  ) {
    return { isAzureWireserver: false, isStandardPrivate: true, isCgnat: false };
  }

  const ipv4 = parseIpv4(lower);
  if (!ipv4) {
    return { isAzureWireserver: false, isStandardPrivate: false, isCgnat: false };
  }

  const [a, b, c, d] = ipv4;
  if (a === 168 && b === 63 && c === 129 && d === 16) {
    return { isAzureWireserver: true, isStandardPrivate: false, isCgnat: false };
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return { isAzureWireserver: false, isStandardPrivate: false, isCgnat: true };
  }
  const standardPrivate =
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168);

  return { isAzureWireserver: false, isStandardPrivate: standardPrivate, isCgnat: false };
}

function evaluateUrlSsrf(rawUrl: string, resolvedIp?: string): SsrfEvaluation {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      isUnsafe: true,
      isAzureWireserver: false,
      isStandardPrivate: false,
      isNonHttpProtocol: true,
      reason: 'invalid-url',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      isUnsafe: true,
      isAzureWireserver: false,
      isStandardPrivate: false,
      isNonHttpProtocol: true,
      reason: `disallowed-protocol:${parsed.protocol}`,
    };
  }

  const hostCheck = classifyIpOrHost(parsed.hostname);
  const ipCheck = resolvedIp
    ? classifyIpOrHost(resolvedIp)
    : { isAzureWireserver: false, isStandardPrivate: false, isCgnat: false };

  const isAzureWireserver = hostCheck.isAzureWireserver || ipCheck.isAzureWireserver;
  const isStandardPrivate = hostCheck.isStandardPrivate || ipCheck.isStandardPrivate;
  const isCgnat = hostCheck.isCgnat || ipCheck.isCgnat;

  if (isAzureWireserver) {
    return {
      isUnsafe: true,
      isAzureWireserver: true,
      isStandardPrivate,
      isNonHttpProtocol: false,
      reason: 'azure-wireserver-168.63.129.16',
    };
  }
  if (isStandardPrivate) {
    return {
      isUnsafe: true,
      isAzureWireserver: false,
      isStandardPrivate: true,
      isNonHttpProtocol: false,
      reason: 'private-or-link-local-ip',
    };
  }
  if (isCgnat) {
    return {
      isUnsafe: true,
      isAzureWireserver: false,
      isStandardPrivate: false,
      isNonHttpProtocol: false,
      reason: 'cgnat-metadata-range',
    };
  }

  return {
    isUnsafe: false,
    isAzureWireserver: false,
    isStandardPrivate: false,
    isNonHttpProtocol: false,
    reason: null,
  };
}

/**
 * Simulates metorial/signal@b90112b `init.ts:19-28`, `eventDestination.ts:204-254`,
 * and `delivery.ts:98-101`.
 */
export function simulateDestinationLifecycle(
  input: SignalDestinationLifecycleInput,
  mode: EngineMode,
): SignalDestinationLifecycleResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const initialSsrf = evaluateUrlSsrf(input.initialUrl);
  let createAccepted = true;
  let updateAccepted = input.updatedUrl !== undefined || input.updatedMethod !== undefined;
  let effectiveUrl = input.initialUrl;
  let configuredMethod: SignalHttpMethod = input.initialMethod;
  let ssrfBlocked = false;

  if (mode === 'head') {
    // HEAD: init/create misses Azure 168.63.129.16 (only blocks standard private/non-http on create)
    if (initialSsrf.isStandardPrivate || initialSsrf.isNonHttpProtocol) {
      createAccepted = false;
      ssrfBlocked = true;
      trace.push(`HEAD create: blocked initial URL "${input.initialUrl}" (${initialSsrf.reason}).`);
    } else if (initialSsrf.isAzureWireserver) {
      createAccepted = true;
      vulnerabilitiesTriggered.push('create-azure-wireserver-ssrf-gap');
      trace.push(
        `HEAD create: accepted Azure WireServer URL "${input.initialUrl}" because 168.63.129.16 is missing from SSRF denylist.`,
      );
    } else {
      trace.push(`HEAD create: created destination "${input.initialUrl}" (${input.initialMethod}).`);
    }

    if (createAccepted && input.updatedUrl !== undefined) {
      const updatedSsrf = evaluateUrlSsrf(input.updatedUrl);
      effectiveUrl = input.updatedUrl;
      updateAccepted = true;
      if (updatedSsrf.isUnsafe) {
        vulnerabilitiesTriggered.push('update-destination-ssrf-bypass');
        trace.push(
          `HEAD update: eventDestination.ts skipped SSRF validation on update; mutated destination to "${input.updatedUrl}" (${updatedSsrf.reason}).`,
        );
      } else {
        trace.push(`HEAD update: updated URL to "${input.updatedUrl}".`);
      }
    }

    if (createAccepted && input.updatedMethod !== undefined) {
      configuredMethod = input.updatedMethod;
      updateAccepted = true;
    }

    if (!createAccepted) {
      return {
        mode,
        createAccepted: false,
        updateAccepted: false,
        effectiveUrl,
        configuredMethod,
        deliveredMethod: null,
        deliveryAttempted: false,
        ssrfBlocked,
        deliveredToSoftDeleted: false,
        methodMismatch: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    // HEAD: delivery.ts:98-101 ignores deletedAt AND hardcodes POST
    const deliveryAttempted = true;
    const deliveredToSoftDeleted = input.softDeleted;
    if (deliveredToSoftDeleted) {
      vulnerabilitiesTriggered.push('soft-deleted-destination-delivered');
      trace.push(
        'HEAD delivery: destination was soft-deleted (deletedAt != null), yet delivery still executed.',
      );
    }

    const deliveredMethod: SignalHttpMethod = 'POST';
    const methodMismatch = configuredMethod !== deliveredMethod;
    if (methodMismatch) {
      vulnerabilitiesTriggered.push('hardcoded-post-method');
      trace.push(
        `HEAD delivery: configured method "${configuredMethod}" ignored; delivery.ts hardcoded "POST".`,
      );
    }

    return {
      mode,
      createAccepted,
      updateAccepted,
      effectiveUrl,
      configuredMethod,
      deliveredMethod,
      deliveryAttempted,
      ssrfBlocked,
      deliveredToSoftDeleted,
      methodMismatch,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode
  if (initialSsrf.isUnsafe) {
    ssrfBlocked = true;
    trace.push(
      `PATCHED create: full SSRF validator rejected "${input.initialUrl}" (${initialSsrf.reason}).`,
    );
    return {
      mode,
      createAccepted: false,
      updateAccepted: false,
      effectiveUrl,
      configuredMethod,
      deliveredMethod: null,
      deliveryAttempted: false,
      ssrfBlocked,
      deliveredToSoftDeleted: false,
      methodMismatch: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  trace.push(`PATCHED create: validated "${input.initialUrl}" (${input.initialMethod}).`);

  if (input.updatedUrl !== undefined) {
    const updatedSsrf = evaluateUrlSsrf(input.updatedUrl);
    if (updatedSsrf.isUnsafe) {
      updateAccepted = false;
      ssrfBlocked = true;
      trace.push(
        `PATCHED update: re-validated updated URL and blocked "${input.updatedUrl}" (${updatedSsrf.reason}).`,
      );
    } else {
      effectiveUrl = input.updatedUrl;
      updateAccepted = true;
      trace.push(`PATCHED update: validated and applied updated URL "${input.updatedUrl}".`);
    }
  }

  if (input.updatedMethod !== undefined && (input.updatedUrl === undefined || updateAccepted)) {
    configuredMethod = input.updatedMethod;
    updateAccepted = true;
  }

  if (input.softDeleted) {
    trace.push('PATCHED delivery: destination has deletedAt != null; skipped delivery.');
    return {
      mode,
      createAccepted,
      updateAccepted,
      effectiveUrl,
      configuredMethod,
      deliveredMethod: null,
      deliveryAttempted: false,
      ssrfBlocked,
      deliveredToSoftDeleted: false,
      methodMismatch: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  trace.push(`PATCHED delivery: dispatched webhook using configured HTTP method "${configuredMethod}".`);
  return {
    mode,
    createAccepted,
    updateAccepted,
    effectiveUrl,
    configuredMethod,
    deliveredMethod: configuredMethod,
    deliveryAttempted: true,
    ssrfBlocked,
    deliveredToSoftDeleted: false,
    methodMismatch: false,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/signal@b90112b `delivery.ts:105-122` & `lib/ssrf.ts:21-48`.
 */
export function simulateWebhookDelivery(
  input: SignalWebhookDeliveryInput,
  mode: EngineMode,
): SignalWebhookDeliveryResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const targetSsrf = evaluateUrlSsrf(input.url, input.resolvedIp);

  if (mode === 'head') {
    // HEAD SSRF check blocks standard private IPs, but misses Azure 168.63.129.16 and CGNAT
    if (targetSsrf.isStandardPrivate || targetSsrf.isNonHttpProtocol) {
      trace.push(`HEAD: blocked target "${input.url}" (${targetSsrf.reason}).`);
      return {
        mode,
        deliveryStatus: 'blocked',
        errorCode: 'SSRF_BLOCKED',
        finalSignatureSent: null,
        signatureOverwritten: false,
        ssrfBlocked: true,
        azureWireserverExposed: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    let azureWireserverExposed = false;
    if (targetSsrf.isAzureWireserver) {
      azureWireserverExposed = true;
      vulnerabilitiesTriggered.push('azure-wireserver-ssrf-gap');
      trace.push(
        `HEAD: lib/ssrf.ts missed Azure WireServer 168.63.129.16 for "${input.url}" (resolvedIp=${input.resolvedIp ?? 'host'}).`,
      );
    }

    // HEAD header merge: { 'Metorial-Signature': computedSignature, ...customHeaders }
    let finalSignatureSent = input.computedSignature;
    let signatureOverwritten = false;
    for (const [k, v] of Object.entries(input.customHeaders)) {
      if (k.toLowerCase() === 'metorial-signature') {
        finalSignatureSent = v;
        if (v !== input.computedSignature) {
          signatureOverwritten = true;
          vulnerabilitiesTriggered.push('signature-header-overwrite');
          trace.push(
            `HEAD: custom header "${k}: ${v}" overwrote computed Metorial-Signature "${input.computedSignature}".`,
          );
        }
      }
    }

    // Redirect handling on HEAD
    if (input.redirectToUrl) {
      const initialProto = new URL(input.url).protocol;
      const redirectSsrf = evaluateUrlSsrf(input.redirectToUrl);
      let redirectProto: string | null = null;
      try {
        redirectProto = new URL(input.redirectToUrl).protocol;
      } catch {
        redirectProto = null;
      }

      if (redirectProto !== null && redirectProto !== initialProto) {
        vulnerabilitiesTriggered.push('cross-protocol-redirect-crash');
        trace.push(
          `HEAD: redirect from ${initialProto} to ${redirectProto} hit pinned HTTP(S) agent -> ERR_INVALID_PROTOCOL crash.`,
        );
        return {
          mode,
          deliveryStatus: 'crashed',
          errorCode: 'ERR_INVALID_PROTOCOL',
          finalSignatureSent,
          signatureOverwritten,
          ssrfBlocked: false,
          azureWireserverExposed,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      if (redirectSsrf.isUnsafe) {
        if (redirectSsrf.isAzureWireserver) {
          azureWireserverExposed = true;
        }
        vulnerabilitiesTriggered.push('redirect-ssrf-bypass');
        trace.push(
          `HEAD: followed redirect to "${input.redirectToUrl}" without re-checking SSRF (${redirectSsrf.reason}).`,
        );
      }
    }

    trace.push(`HEAD: delivered webhook to "${input.url}".`);
    return {
      mode,
      deliveryStatus: 'delivered',
      errorCode: null,
      finalSignatureSent,
      signatureOverwritten,
      ssrfBlocked: false,
      azureWireserverExposed,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Patched mode
  if (targetSsrf.isUnsafe) {
    trace.push(
      `PATCHED: full SSRF check blocked "${input.url}" (resolvedIp=${input.resolvedIp ?? 'host'}, reason=${targetSsrf.reason}).`,
    );
    return {
      mode,
      deliveryStatus: 'blocked',
      errorCode: 'SSRF_BLOCKED',
      finalSignatureSent: null,
      signatureOverwritten: false,
      ssrfBlocked: true,
      azureWireserverExposed: false,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Strip reserved metorial-signature header from customHeaders before signing
  for (const key of Object.keys(input.customHeaders)) {
    if (key.toLowerCase() === 'metorial-signature') {
      trace.push(`PATCHED: stripped caller-supplied reserved header "${key}" to protect HMAC signature.`);
    }
  }
  const finalSignatureSent = input.computedSignature;

  if (input.redirectToUrl) {
    const initialProto = new URL(input.url).protocol;
    const redirectSsrf = evaluateUrlSsrf(input.redirectToUrl);
    if (redirectSsrf.isUnsafe) {
      trace.push(
        `PATCHED: manual redirect validator blocked redirect to "${input.redirectToUrl}" (${redirectSsrf.reason}).`,
      );
      return {
        mode,
        deliveryStatus: 'blocked',
        errorCode: redirectSsrf.isNonHttpProtocol ? 'INVALID_REDIRECT_PROTOCOL' : 'SSRF_BLOCKED',
        finalSignatureSent: null,
        signatureOverwritten: false,
        ssrfBlocked: true,
        azureWireserverExposed: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    const redirectProto = new URL(input.redirectToUrl).protocol;
    if (initialProto === 'https:' && redirectProto === 'http:') {
      trace.push(
        'PATCHED: blocked HTTPS->HTTP redirect downgrade cleanly without ERR_INVALID_PROTOCOL crash.',
      );
      return {
        mode,
        deliveryStatus: 'blocked',
        errorCode: 'PROTOCOL_DOWNGRADE_BLOCKED',
        finalSignatureSent: null,
        signatureOverwritten: false,
        ssrfBlocked: false,
        azureWireserverExposed: false,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    trace.push(
      `PATCHED: validated safe redirect ${initialProto} -> ${redirectProto} using protocol-matched transport.`,
    );
  }

  trace.push(`PATCHED: delivered webhook with protected Metorial-Signature="${finalSignatureSent}".`);
  return {
    mode,
    deliveryStatus: 'delivered',
    errorCode: null,
    finalSignatureSent,
    signatureOverwritten: false,
    ssrfBlocked: false,
    azureWireserverExposed: false,
    vulnerabilitiesTriggered,
    trace,
  };
}

/**
 * Simulates metorial/signal@b90112b `intent.ts:19-64, 86`, `cleanup.ts:19-46`,
 * and `delivery.ts:155-182`.
 */
export function simulateStateMachine(
  input: SignalStateMachineInput,
  mode: EngineMode,
): SignalStateMachineResult {
  const trace: string[] = [];
  const vulnerabilitiesTriggered: string[] = [];

  const destCount = Math.max(0, Math.trunc(input.destinationCount));
  const redeliveries = Math.max(0, Math.trunc(input.queueRedeliveries));
  const hasPriorFailure =
    input.failureCode.trim().length > 0 || input.failureMessage.trim().length > 0;

  // Case 1: Zero active destinations
  if (destCount === 0) {
    if (hasPriorFailure) {
      if (mode === 'head') {
        vulnerabilitiesTriggered.push('no-destination-status-overwrite');
        trace.push(
          `HEAD: intent.ts overwrote prior terminal failure (${input.failureCode}) with status="no_destination", losing failure diagnostics.`,
        );
        return {
          mode,
          finalEventStatus: 'no_destination',
          attemptCount: 0,
          completedCounter: 0,
          distinctCompletedDestinations: 0,
          payloadJsonCleared: true,
          payloadPrematurelyCleared: false,
          cleanupRowsMatched: 0,
          noDestinationOverwrite: true,
          preservedFailureCode: null,
          vulnerabilitiesTriggered,
          trace,
        };
      }

      trace.push(
        `PATCHED: preserved terminal status="failed" and failureCode="${input.failureCode}" (no_destination did not overwrite).`,
      );
      return {
        mode,
        finalEventStatus: 'failed',
        attemptCount: 1,
        completedCounter: 0,
        distinctCompletedDestinations: 0,
        payloadJsonCleared: false,
        payloadPrematurelyCleared: false,
        cleanupRowsMatched: 1,
        noDestinationOverwrite: false,
        preservedFailureCode: input.failureCode,
        vulnerabilitiesTriggered,
        trace,
      };
    }

    trace.push(`[${mode}] Zero destinations matched; event marked no_destination.`);
    return {
      mode,
      finalEventStatus: 'no_destination',
      attemptCount: 0,
      completedCounter: 0,
      distinctCompletedDestinations: 0,
      payloadJsonCleared: true,
      payloadPrematurelyCleared: false,
      cleanupRowsMatched: mode === 'head' ? 0 : 1,
      noDestinationOverwrite: false,
      preservedFailureCode: null,
      vulnerabilitiesTriggered,
      trace,
    };
  }

  // Case 2: destCount > 0
  // Simulate 1 destination completing, plus `redeliveries` duplicate queue deliveries of that same intent.
  const distinctCompletedDestinations =
    redeliveries > 0 ? 1 : destCount;

  const attemptCount =
    mode === 'head'
      ? 0 // HEAD delivery.ts:155-182 only increments attemptCount in retry branch, leaving 0 on single-attempt terminal delivery
      : 1;

  if (mode === 'head') {
    vulnerabilitiesTriggered.push('attempt-count-zero-on-terminal');
    trace.push(
      'HEAD: delivery.ts:155-182 returned on single-attempt terminal delivery with attemptCount=0.',
    );
  } else {
    trace.push('PATCHED: incremented attemptCount=1 on initial HTTP delivery attempt.');
  }

  const completedCounter =
    mode === 'head'
      ? distinctCompletedDestinations + redeliveries
      : distinctCompletedDestinations;

  const allDistinctComplete = distinctCompletedDestinations >= destCount;
  const payloadJsonCleared = completedCounter >= destCount;
  const payloadPrematurelyCleared = payloadJsonCleared && !allDistinctComplete;

  if (payloadPrematurelyCleared) {
    vulnerabilitiesTriggered.push('non-idempotent-counter-clears-payload');
    trace.push(
      `HEAD: ${redeliveries} queue redelivery(ies) bumped completedCounter=${completedCounter} >= destinationCount=${destCount} with only ${distinctCompletedDestinations} distinct destination(s) done -> payloadJson prematurely nulled.`,
    );
  } else if (redeliveries > 0 && mode === 'patched') {
    trace.push(
      `PATCHED: idempotent completion deduplicated ${redeliveries} queue redelivery(ies); completedCounter stayed ${completedCounter}/${destCount}, payloadJson preserved.`,
    );
  }

  // cleanup.ts:19-46 bug: WHERE id = eventId matches 0 intent/attempt rows on HEAD
  const cleanupRowsMatched = mode === 'head' ? 0 : destCount;
  if (mode === 'head') {
    vulnerabilitiesTriggered.push('cleanup-wrong-id-column-zero-rows');
    trace.push(
      `HEAD: cleanup.ts queried WHERE id = eventId instead of WHERE event_id = eventId -> matched 0/${destCount} rows.`,
    );
  } else {
    trace.push(`PATCHED: cleanup.ts queried WHERE event_id = eventId -> matched ${destCount} row(s).`);
  }

  let finalEventStatus: 'delivered' | 'failed' | 'in_progress' | 'no_destination';
  if (payloadPrematurelyCleared) {
    finalEventStatus = input.singleAttemptSuccess ? 'delivered' : 'failed';
  } else if (!allDistinctComplete) {
    finalEventStatus = 'in_progress';
  } else {
    finalEventStatus = input.singleAttemptSuccess ? 'delivered' : 'failed';
  }

  const preservedFailureCode =
    !input.singleAttemptSuccess && input.failureCode.trim().length > 0
      ? input.failureCode
      : null;

  return {
    mode,
    finalEventStatus,
    attemptCount,
    completedCounter,
    distinctCompletedDestinations,
    payloadJsonCleared,
    payloadPrematurelyCleared,
    cleanupRowsMatched,
    noDestinationOverwrite: false,
    preservedFailureCode,
    vulnerabilitiesTriggered,
    trace,
  };
}
