export type EngineMode = 'head' | 'patched';

export type Severity = 'critical' | 'high' | 'medium';

export type SubsystemId = 'outpost' | 'cosmos' | 'signal' | 'rust-go';

export type CanonicalScalar = string | number | boolean;

export type CanonicalMap = Record<string, CanonicalScalar>;

// ---------------------------------------------------------------------------
// Outpost (metorial/outpost@a664c95)
// ---------------------------------------------------------------------------

export interface OutpostClassifyInput {
  method: string;
  path: string;
  authorization?: string;
  connectionTokenQuery?: string;
  accept?: string;
  contentEncoding?: string;
  rawBody: string;
}

export type OutpostRouteClassification =
  | 'mcp_post'
  | 'mcp_get'
  | 'passthrough'
  | 'rejected';

export interface OutpostClassifyResult {
  mode: EngineMode;
  classification: OutpostRouteClassification;
  middlewareExecuted: boolean;
  piiRedacted: boolean;
  blockedStatus: number | null;
  upstreamReached: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface OutpostSseFrame {
  index: number;
  raw: string;
  event: string | null;
  id: string | null;
  data: string | null;
  jsonValid: boolean;
  middlewareExecuted: boolean;
  unparsedRawPassthrough: boolean;
}

export interface OutpostSseResult {
  mode: EngineMode;
  frames: OutpostSseFrame[];
  spuriousSplitDetected: boolean;
  unparsedRawPassthroughCount: number;
  trace: string[];
}

export interface OutpostPostSseEvent {
  id?: number | string;
  method?: string;
  result?: unknown;
  error?: unknown;
}

export interface OutpostPostSseInput {
  clientRequestId: number | string;
  upstreamContentType: string;
  upstreamHttpStatus: number;
  events: OutpostPostSseEvent[];
}

export interface OutpostPostSseResult {
  mode: EngineMode;
  recognizedMediaType: 'sse' | 'json' | 'unrecognized';
  clientHttpStatus: number;
  wwwAuthenticatePreserved: boolean;
  matchedEventIndex: number | null;
  matchedFrameKind: 'reply' | 'server_request_hijack' | 'none';
  intermediateMiddlewareExecutedCount: number;
  intermediateMiddlewareBypassedCount: number;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface OutpostParentAdapterInput {
  route: 'manifest' | 'public-key' | 'issuer-key';
  param1: string;
  param2?: string;
  authenticated: boolean;
  upstreamEndpoint: string;
  basePath: string;
}

export interface OutpostParentAdapterResult {
  mode: EngineMode;
  status: number;
  resolvedUrl: string | null;
  traversalEscapedBasePath: boolean;
  originChanged: boolean;
  signedByParentKey: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface OutpostAuthCorsInput {
  requestedService: string;
  grantedServices: string[];
  signedHost: string;
  actualHost: string;
  forwardedHost?: string;
  childAccessEmpty: boolean;
  corsOrigin?: string;
  corsAllowlist?: string[];
}

export interface OutpostAuthCorsResult {
  mode: EngineMode;
  accessGranted: boolean;
  httpStatus: number;
  hostVerified: boolean;
  hostSpoofAccepted: boolean;
  corsAllowedOrigin: string | null;
  corsAllowCredentials: boolean;
  varyOriginSet: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export type OutpostPreset =
  | {
      id: string;
      label: string;
      severity: Severity;
      summary: string;
      target: 'classify';
      input: OutpostClassifyInput;
    }
  | {
      id: string;
      label: string;
      severity: Severity;
      summary: string;
      target: 'sse';
      input: { chunks: string[] };
    }
  | {
      id: string;
      label: string;
      severity: Severity;
      summary: string;
      target: 'post-sse';
      input: OutpostPostSseInput;
    }
  | {
      id: string;
      label: string;
      severity: Severity;
      summary: string;
      target: 'parent-adapter';
      input: OutpostParentAdapterInput;
    }
  | {
      id: string;
      label: string;
      severity: Severity;
      summary: string;
      target: 'auth-cors';
      input: OutpostAuthCorsInput;
    };

// ---------------------------------------------------------------------------
// Cosmos (metorial/cosmos@251381f)
// ---------------------------------------------------------------------------

export interface CosmosMtlsInput {
  tlsEnabled: boolean;
  hasClientCert: boolean;
  certCommonName?: string;
  claimedHostname: string;
  targetNode: string;
  envSecrets: Record<string, string>;
}

export interface CosmosMtlsResult {
  mode: EngineMode;
  clientAuthPolicy: 'NoClientCert' | 'RequireAndVerifyClientCert';
  handshakeAccepted: boolean;
  authenticatedIdentity: string | null;
  streamSlotOverwritten: boolean;
  streamHijacked: boolean;
  leakedSecretKeys: string[];
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface CosmosVaultPkiInput {
  certTtlHours: number;
  renewBeforeHours: number;
  tickIntervalHours: number;
  maxHours: number;
  malformedVaultResponse?: boolean;
}

export interface CosmosVaultTimelinePoint {
  hour: number;
  diskCertExpiresAt: number;
  memoryCertExpiresAt: number;
  handshakeHealthy: boolean;
  renewedOnDisk: boolean;
  reloadedInMemory: boolean;
  panicked: boolean;
}

export interface CosmosVaultPkiResult {
  mode: EngineMode;
  points: CosmosVaultTimelinePoint[];
  outageHours: number;
  firstOutageHour: number | null;
  panicTriggered: boolean;
  renewalsOnDisk: number;
  liveReloads: number;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface CosmosGrpcChaosInput {
  concurrentDeployments: number;
  reconnectOverlap: boolean;
  heartbeatIntervalSec: number;
}

export interface CosmosGrpcChaosEvent {
  step: number;
  actor: string;
  action: string;
  hazard: string | null;
}

export interface CosmosGrpcChaosResult {
  mode: EngineMode;
  unlockedLenMapRace: boolean;
  concurrentStreamSendViolation: boolean;
  reconnectEvictedLiveStream: boolean;
  downtimeUntilHeartbeatSec: number;
  events: CosmosGrpcChaosEvent[];
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

// ---------------------------------------------------------------------------
// Signal (metorial/signal@b90112b)
// ---------------------------------------------------------------------------

export type SignalHttpMethod = 'POST' | 'PUT' | 'PATCH';

export interface SignalDestinationLifecycleInput {
  initialUrl: string;
  initialMethod: SignalHttpMethod;
  updatedUrl?: string;
  updatedMethod?: SignalHttpMethod;
  softDeleted: boolean;
}

export interface SignalDestinationLifecycleResult {
  mode: EngineMode;
  createAccepted: boolean;
  updateAccepted: boolean;
  effectiveUrl: string;
  configuredMethod: SignalHttpMethod;
  deliveredMethod: SignalHttpMethod | null;
  deliveryAttempted: boolean;
  ssrfBlocked: boolean;
  deliveredToSoftDeleted: boolean;
  methodMismatch: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface SignalWebhookDeliveryInput {
  url: string;
  redirectToUrl?: string;
  customHeaders: Record<string, string>;
  computedSignature: string;
  resolvedIp?: string;
}

export interface SignalWebhookDeliveryResult {
  mode: EngineMode;
  deliveryStatus: 'delivered' | 'blocked' | 'crashed';
  errorCode: string | null;
  finalSignatureSent: string | null;
  signatureOverwritten: boolean;
  ssrfBlocked: boolean;
  azureWireserverExposed: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface SignalStateMachineInput {
  destinationCount: number;
  queueRedeliveries: number;
  failureCode: string;
  failureMessage: string;
  singleAttemptSuccess: boolean;
}

export interface SignalStateMachineResult {
  mode: EngineMode;
  finalEventStatus: 'delivered' | 'failed' | 'in_progress' | 'no_destination';
  attemptCount: number;
  completedCounter: number;
  distinctCompletedDestinations: number;
  payloadJsonCleared: boolean;
  payloadPrematurelyCleared: boolean;
  cleanupRowsMatched: number;
  noDestinationOverwrite: boolean;
  preservedFailureCode: string | null;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

// ---------------------------------------------------------------------------
// Rust / Go / CLI / Proto (6 repos)
// ---------------------------------------------------------------------------

export interface CargoBayInput {
  jwtAllowedRepos: string[];
  requestedRepo: string;
  rawDigest: string;
  upstreamStatus: number;
  cachedInRepo?: string;
  actualSha256Matches?: boolean;
}

export interface CargoBayResult {
  mode: EngineMode;
  httpStatus: number;
  servedFromCache: boolean;
  crossTenantCacheLeak: boolean;
  digestPathTraversal: boolean;
  cachePoisoned: boolean;
  jwtScopeBypass: boolean;
  upstreamStatusMasked: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface ObjectStorageAzureInput {
  requesterTenant: string;
  requesterObject: string;
  targetTenant: string;
  targetObject: string;
  purpose: 'retrieve' | 'upload';
}

export interface ObjectStorageAzureResult {
  mode: EngineMode;
  sasResourceScope: 'container' | 'blob';
  sasPermissions: string;
  targetAccessAllowed: boolean;
  crossTenantAccessAllowed: boolean;
  httpStatus: number;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface ObjectStorageLocalMetaInput {
  keysToPut: string[];
  keyToDelete?: string;
  keyToRead: string;
}

export interface ObjectStorageLocalMetaResult {
  mode: EngineMode;
  objectExists: boolean;
  metadataFound: boolean;
  metadataOwnerKey: string | null;
  orphanedMetadataReturned: boolean;
  sidecarCollision: boolean;
  pathTraversalRejected: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface ObjectStorageLockInput {
  scenario: 'dual-acquire' | 'delayed-release-foreign';
  ownerA: string;
  ownerB: string;
}

export interface ObjectStorageLockResult {
  mode: EngineMode;
  ownerAAcquired: boolean;
  ownerBAcquired: boolean;
  mutualExclusionViolated: boolean;
  foreignLockDeleted: boolean;
  activeHolderAfterScenario: string | null;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export interface CargoHoldInput {
  externalTenantId: string;
  concurrentDeletes: number;
  fileBytes: number;
}

export interface CargoHoldResult {
  mode: EngineMode;
  requestRejected: boolean;
  tenantPathEscape: boolean;
  successfulDeletes: number;
  finalUsedBytes: number;
  quotaUnderflow: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

export type GoAndProtoScenario =
  | 'sandbox-redirect'
  | 'management-instance-nil'
  | 'cli-browser-open'
  | 'proto-null-input'
  | 'webhook-get-body';

export interface GoAndProtoInput {
  scenario: GoAndProtoScenario;
  targetUrl?: string;
  redirectUrl?: string;
}

export interface GoAndProtoResult {
  mode: EngineMode;
  scenario: GoAndProtoScenario;
  blocked: boolean;
  crashOrPanic: boolean;
  credentialLeaked: boolean;
  commandInjection: boolean;
  handledGracefully: boolean;
  vulnerabilitiesTriggered: string[];
  trace: string[];
}

// ---------------------------------------------------------------------------
// 60-Case Verification & Parity Eval Suite
// ---------------------------------------------------------------------------

export interface EvalCaseResult {
  id: string;
  title: string;
  repo: string;
  subsystem: SubsystemId;
  severity: Severity;
  isControlCase: boolean;
  headCheckPassed: boolean;
  patchedCheckPassed: boolean;
  passed: boolean;
  headSummary: CanonicalMap;
  patchedSummary: CanonicalMap;
  canonicalLine: string;
}

export interface EvalSuiteSummary {
  totalCases: number;
  passedCases: number;
  failedCases: number;
  allPassed: boolean;
  bySubsystem: Record<SubsystemId, { total: number; passed: number }>;
  byRepo: Record<string, { total: number; passed: number }>;
  canonicalVector: string;
  canonicalDigest: string;
  results: EvalCaseResult[];
}
