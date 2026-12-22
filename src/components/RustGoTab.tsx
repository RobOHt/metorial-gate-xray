import { useMemo, useState } from 'react';
import {
  simulateCargoBay,
  simulateCargoHold,
  simulateGoAndProto,
  simulateObjectStorageAzure,
  simulateObjectStorageLocalMeta,
  simulateObjectStorageLock,
} from '../engine/rustGoEngine';
import type { EngineMode, GoAndProtoScenario } from '../engine/types';
import { MetricTile, PanelCard, SeverityBadge, TraceConsole } from './Badge';

const VALID_DIGEST = 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

export function RustGoTab({ mode }: { mode: EngineMode }) {
  // 1. Cargo Bay
  const [cbDigest, setCbDigest] = useState('/tmp/pwned');
  const [cbRequestedRepo, setCbRequestedRepo] = useState('public-app');
  const [cbUpstreamStatus, setCbUpstreamStatus] = useState(400);
  const [cbCachedInRepo, setCbCachedInRepo] = useState('private-app');
  const [cbShaMatches, setCbShaMatches] = useState(false);

  // 2. Object Storage
  const [azurePurpose, setAzurePurpose] = useState<'retrieve' | 'upload'>('retrieve');
  const [localKeys, setLocalKeys] = useState('doc.pdf, doc.txt');
  const [localDelete, setLocalDelete] = useState('doc.txt');
  const [localRead, setLocalRead] = useState('doc.pdf');
  const [lockScenario, setLockScenario] = useState<'dual-acquire' | 'delayed-release-foreign'>(
    'dual-acquire',
  );

  // 3. Cargo Hold
  const [chTenant, setChTenant] = useState('org_acme');
  const [chConcurrentDeletes, setChConcurrentDeletes] = useState(3);
  const [chFileBytes, setChFileBytes] = useState(1048576);

  // 4. Go SDK / CLI / Proto
  const [goScenario, setGoScenario] = useState<GoAndProtoScenario>('sandbox-redirect');
  const [goTargetUrl, setGoTargetUrl] = useState('file:///C:/Windows/System32/calc.exe');
  const [goRedirectUrl, setGoRedirectUrl] = useState('https://attacker.example/collect');

  const cargoBayResult = useMemo(
    () =>
      simulateCargoBay(
        {
          jwtAllowedRepos: ['public-app'],
          requestedRepo: cbRequestedRepo,
          rawDigest: cbDigest,
          upstreamStatus: cbUpstreamStatus,
          cachedInRepo: cbCachedInRepo || undefined,
          actualSha256Matches: cbShaMatches,
        },
        mode,
      ),
    [cbRequestedRepo, cbDigest, cbUpstreamStatus, cbCachedInRepo, cbShaMatches, mode],
  );

  const azureResult = useMemo(
    () =>
      simulateObjectStorageAzure(
        {
          requesterTenant: 'tenant-a',
          requesterObject: 'public.txt',
          targetTenant: 'tenant-b',
          targetObject: 'private-secret.pdf',
          purpose: azurePurpose,
        },
        mode,
      ),
    [azurePurpose, mode],
  );

  const localMetaResult = useMemo(
    () =>
      simulateObjectStorageLocalMeta(
        {
          keysToPut: localKeys
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          keyToDelete: localDelete || undefined,
          keyToRead: localRead,
        },
        mode,
      ),
    [localKeys, localDelete, localRead, mode],
  );

  const lockResult = useMemo(
    () =>
      simulateObjectStorageLock(
        {
          scenario: lockScenario,
          ownerA: 'worker-us-east-1',
          ownerB: 'worker-eu-west-1',
        },
        mode,
      ),
    [lockScenario, mode],
  );

  const cargoHoldResult = useMemo(
    () =>
      simulateCargoHold(
        {
          externalTenantId: chTenant,
          concurrentDeletes: chConcurrentDeletes,
          fileBytes: chFileBytes,
        },
        mode,
      ),
    [chTenant, chConcurrentDeletes, chFileBytes, mode],
  );

  const goProtoResult = useMemo(
    () =>
      simulateGoAndProto(
        {
          scenario: goScenario,
          targetUrl: goTargetUrl,
          redirectUrl: goRedirectUrl,
        },
        mode,
      ),
    [goScenario, goTargetUrl, goRedirectUrl, mode],
  );

  return (
    <div className="space-y-5">
      {/* 1. Cargo Bay (Rust) */}
      <PanelCard
        title="1. Cargo Bay (Rust OCI Registry Proxy — cargo-bay@2c6591e)"
        subtitle="PathBuf::join arbitrary file overwrite, permanent cache poisoning on non-404 upstream errors, UTF-8 slice panic on € (%E2%82%AC), and un-scoped global blob cache cross-repo ACL bypass."
        badge={<SeverityBadge severity="critical" />}
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-3 text-xs">
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => {
                  setCbDigest('/tmp/pwned');
                  setCbUpstreamStatus(400);
                  setCbCachedInRepo('');
                  setCbShaMatches(false);
                }}
                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 font-mono text-slate-200 cursor-pointer"
              >
                Absolute Path Overwrite
              </button>
              <button
                type="button"
                onClick={() => {
                  setCbDigest('€');
                  setCbUpstreamStatus(400);
                  setCbCachedInRepo('');
                }}
                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 font-mono text-slate-200 cursor-pointer"
              >
                UTF-8 Panic (€)
              </button>
              <button
                type="button"
                onClick={() => {
                  setCbDigest(VALID_DIGEST);
                  setCbUpstreamStatus(200);
                  setCbCachedInRepo('private-app');
                  setCbShaMatches(true);
                }}
                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 font-mono text-slate-200 cursor-pointer"
              >
                Cross-Repo Cache ACL Leak
              </button>
              <button
                type="button"
                onClick={() => {
                  setCbDigest(VALID_DIGEST);
                  setCbUpstreamStatus(503);
                  setCbCachedInRepo('');
                  setCbShaMatches(false);
                }}
                className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 font-mono text-slate-200 cursor-pointer"
              >
                503 Cache Poisoning
              </button>
            </div>
            <label className="block">
              <span className="text-slate-400 font-mono">Decoded :digest Param</span>
              <input
                value={cbDigest}
                onChange={(e) => setCbDigest(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
            <div className="grid grid-cols-2 gap-2">
              <label className="block">
                <span className="text-slate-400 font-mono">Requested Repo (JWT: public-app)</span>
                <input
                  value={cbRequestedRepo}
                  onChange={(e) => setCbRequestedRepo(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                />
              </label>
              <label className="block">
                <span className="text-slate-400 font-mono">Upstream Status</span>
                <select
                  value={cbUpstreamStatus}
                  onChange={(e) => setCbUpstreamStatus(Number(e.target.value))}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                >
                  <option value={200}>200 OK</option>
                  <option value={400}>400 Bad Request</option>
                  <option value={404}>404 Not Found</option>
                  <option value={503}>503 Service Unavailable</option>
                </select>
              </label>
            </div>
            <label className="block">
              <span className="text-slate-400 font-mono">Already Cached Under Repo (empty = miss)</span>
              <input
                value={cbCachedInRepo}
                onChange={(e) => setCbCachedInRepo(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
          </div>
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="HTTP Status"
                value={cargoBayResult.httpStatus}
                tone={cargoBayResult.vulnerabilitiesTriggered.length > 0 ? 'danger' : 'success'}
              />
              <MetricTile
                label="Path Traversal"
                value={cargoBayResult.digestPathTraversal ? 'ESCAPED' : 'SAFE'}
                tone={cargoBayResult.digestPathTraversal ? 'danger' : 'success'}
              />
              <MetricTile
                label="Cache Poisoned"
                value={cargoBayResult.cachePoisoned ? 'POISONED' : 'CLEAN'}
                tone={cargoBayResult.cachePoisoned ? 'danger' : 'success'}
              />
              <MetricTile
                label="Cross-Repo Leak"
                value={cargoBayResult.crossTenantCacheLeak ? 'LEAKED' : 'SCOPED'}
                tone={cargoBayResult.crossTenantCacheLeak ? 'danger' : 'success'}
              />
            </div>
            <TraceConsole
              title="cargo-bay Registry Proxy Trace"
              lines={cargoBayResult.trace}
              vulnerabilities={cargoBayResult.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      </PanelCard>

      {/* 2. Object Storage (Rust) */}
      <PanelCard
        title="2. Object Storage (Rust — object-storage@60d5ff3)"
        subtitle="Azure container-wide SAS (sr=c) cross-tenant read/write, LocalBackend with_extension('meta.json') collision, and non-atomic distributed lock split-brain."
        badge={<SeverityBadge severity="critical" />}
      >
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Azure SAS */}
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-100">Azure SAS Scope <span className="font-mono text-slate-400">(azure.rs:531)</span></span>
              <select
                value={azurePurpose}
                onChange={(e) => setAzurePurpose(e.target.value as 'retrieve' | 'upload')}
                className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs text-slate-100"
              >
                <option value="retrieve">retrieve (r)</option>
                <option value="upload">upload (cw)</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <MetricTile
                label="SAS Scope"
                value={azureResult.sasResourceScope === 'container' ? 'sr=c (ALL)' : 'sr=b (BLOB)'}
                tone={azureResult.sasResourceScope === 'container' ? 'danger' : 'success'}
              />
              <MetricTile
                label="Tenant B Access"
                value={azureResult.crossTenantAccessAllowed ? '200 LEAK' : '403 DENIED'}
                tone={azureResult.crossTenantAccessAllowed ? 'danger' : 'success'}
              />
            </div>
            <p className="text-[11px] font-mono text-slate-400 leading-relaxed">
              {azureResult.trace[azureResult.trace.length - 1]}
            </p>
          </div>

          {/* LocalBackend meta.json collision */}
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 space-y-3">
            <div className="text-xs font-semibold text-slate-100">
              Local Sidecar Collision <span className="font-mono text-slate-400">(local.rs:40)</span>
            </div>
            <div className="grid grid-cols-3 gap-1.5 text-[11px] font-mono">
              <input
                value={localKeys}
                onChange={(e) => setLocalKeys(e.target.value)}
                title="Keys to PUT"
                className="col-span-3 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
              />
              <input
                value={localDelete}
                onChange={(e) => setLocalDelete(e.target.value)}
                title="Key to DELETE"
                placeholder="delete"
                className="col-span-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
              />
              <input
                value={localRead}
                onChange={(e) => setLocalRead(e.target.value)}
                title="Key to GET"
                placeholder="read"
                className="col-span-2 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <MetricTile
                label="Sidecar Collision"
                value={localMetaResult.sidecarCollision ? 'COLLIDED' : 'ISOLATED'}
                tone={localMetaResult.sidecarCollision ? 'danger' : 'success'}
              />
              <MetricTile
                label={`GET ${localRead}`}
                value={localMetaResult.metadataFound ? '200 OK' : '404 LOST'}
                tone={localMetaResult.metadataFound ? 'success' : 'danger'}
              />
            </div>
          </div>

          {/* Distributed Lock */}
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-100">Lock CAS <span className="font-mono text-slate-400">(metadata.rs:355)</span></span>
              <select
                value={lockScenario}
                onChange={(e) =>
                  setLockScenario(e.target.value as 'dual-acquire' | 'delayed-release-foreign')
                }
                className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-xs text-slate-100"
              >
                <option value="dual-acquire">Dual Acquire</option>
                <option value="delayed-release-foreign">Delayed Release</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <MetricTile
                label="Split-Brain"
                value={lockResult.mutualExclusionViolated ? 'VIOLATED' : 'MUTEX OK'}
                tone={lockResult.mutualExclusionViolated ? 'danger' : 'success'}
              />
              <MetricTile
                label="Foreign Delete"
                value={lockResult.foreignLockDeleted ? 'DELETED' : 'PROTECTED'}
                tone={lockResult.foreignLockDeleted ? 'danger' : 'success'}
              />
            </div>
            <p className="text-[11px] font-mono text-slate-400 leading-relaxed">
              {lockResult.trace[lockResult.trace.length - 1]}
            </p>
          </div>
        </div>
      </PanelCard>

      {/* 3. Cargo Hold + Go SDK / CLI / Proto */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <PanelCard
          title="3. Cargo Hold (Rust — cargo-hold@cda36b7)"
          subtitle="get_or_create_tenant lookup mismatch + concurrent delete_file driving tenant quota negative."
          badge={<SeverityBadge severity="critical" />}
        >
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-3 gap-2">
              <label className="block">
                <span className="text-slate-400 font-mono">X-Tenant-ID</span>
                <input
                  value={chTenant}
                  onChange={(e) => setChTenant(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
                />
              </label>
              <label className="block">
                <span className="text-slate-400 font-mono">Concurrent DELETEs</span>
                <input
                  type="number"
                  min={1}
                  max={5}
                  value={chConcurrentDeletes}
                  onChange={(e) => setChConcurrentDeletes(Number(e.target.value))}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
                />
              </label>
              <label className="block">
                <span className="text-slate-400 font-mono">File Bytes</span>
                <input
                  type="number"
                  value={chFileBytes}
                  onChange={(e) => setChFileBytes(Number(e.target.value))}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
                />
              </label>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <MetricTile
                label="Successful Deletes"
                value={cargoHoldResult.successfulDeletes}
                tone={cargoHoldResult.successfulDeletes > 1 ? 'danger' : 'success'}
              />
              <MetricTile
                label="Final Used Bytes"
                value={cargoHoldResult.finalUsedBytes}
                tone={cargoHoldResult.quotaUnderflow ? 'danger' : 'success'}
              />
              <MetricTile
                label="Quota Underflow"
                value={cargoHoldResult.quotaUnderflow ? 'NEGATIVE' : 'SAFE'}
                tone={cargoHoldResult.quotaUnderflow ? 'danger' : 'success'}
              />
            </div>
            <TraceConsole
              title="cargo-hold Tenant & Delete Trace"
              lines={cargoHoldResult.trace}
              vulnerabilities={cargoHoldResult.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </PanelCard>

        <PanelCard
          title="4. Go SDK, Go CLI & Slates Proto (metorial-go, cli, metorial)"
          subtitle="Sandbox cross-origin token leak, Management.Instance nil panic, browser.Open flag/scheme injection, and Slates null JSON-RPC double crash."
          badge={<SeverityBadge severity="high" />}
        >
          <div className="space-y-3 text-xs">
            <label className="block">
              <span className="text-slate-400 font-mono">Verified Bug Scenario</span>
              <select
                value={goScenario}
                onChange={(e) => setGoScenario(e.target.value as GoAndProtoScenario)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              >
                <option value="sandbox-redirect">metorial-go: sandbox.Port.Do cross-origin 302 leaks Metorial-Sandbox-Token</option>
                <option value="management-instance-nil">metorial-go: sdk.Management.Instance.Get() nil-pointer dereference</option>
                <option value="cli-browser-open">cli: browser.Open unvalidated file:// / -a flag injection</option>
                <option value="proto-null-input">metorial/proto: _handleInput(null) uncaught double TypeError</option>
                <option value="webhook-get-body">metorial/provider-handler: toWebhookRequest GET with body throws TypeError</option>
              </select>
            </label>
            {goScenario === 'sandbox-redirect' && (
              <label className="block">
                <span className="text-slate-400 font-mono">302 Redirect Location</span>
                <input
                  value={goRedirectUrl}
                  onChange={(e) => setGoRedirectUrl(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                />
              </label>
            )}
            {goScenario === 'cli-browser-open' && (
              <label className="block">
                <span className="text-slate-400 font-mono">Untrusted Server URL Passed to browser.Open()</span>
                <input
                  value={goTargetUrl}
                  onChange={(e) => setGoTargetUrl(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                />
              </label>
            )}
            <div className="grid grid-cols-3 gap-2">
              <MetricTile
                label="Crash / Panic"
                value={goProtoResult.crashOrPanic ? 'CRASHED' : 'SAFE'}
                tone={goProtoResult.crashOrPanic ? 'danger' : 'success'}
              />
              <MetricTile
                label="Credential Leak"
                value={goProtoResult.credentialLeaked ? 'LEAKED' : 'SAFE'}
                tone={goProtoResult.credentialLeaked ? 'danger' : 'success'}
              />
              <MetricTile
                label="Handled Cleanly"
                value={goProtoResult.handledGracefully ? 'YES' : 'NO'}
                tone={goProtoResult.handledGracefully ? 'success' : 'danger'}
              />
            </div>
            <TraceConsole
              title={`Go / CLI / Proto Trace (${goScenario})`}
              lines={goProtoResult.trace}
              vulnerabilities={goProtoResult.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </PanelCard>
      </div>
    </div>
  );
}
