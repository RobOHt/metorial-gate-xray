import { useMemo, useState } from 'react';
import {
  simulateDestinationLifecycle,
  simulateStateMachine,
  simulateWebhookDelivery,
} from '../engine/signalEngine';
import type { EngineMode, SignalHttpMethod } from '../engine/types';
import { MetricTile, PanelCard, SeverityBadge, TraceConsole } from './Badge';

export function SignalTab({ mode }: { mode: EngineMode }) {
  // 1. Destination lifecycle
  const [initialUrl, setInitialUrl] = useState('https://hooks.customer.example/v1/events');
  const [initialMethod, setInitialMethod] = useState<SignalHttpMethod>('POST');
  const [updatedUrl, setUpdatedUrl] = useState('https://hooks.customer.example/v2/ingest');
  const [updatedMethod, setUpdatedMethod] = useState<SignalHttpMethod>('PUT');
  const [softDeleted, setSoftDeleted] = useState(true);

  // 2. Delivery headers & SSRF
  const [deliveryUrl, setDeliveryUrl] = useState('http://hooks.customer.example/events');
  const [redirectUrl, setRedirectUrl] = useState('https://hooks.customer.example/events');
  const [forgedSig, setForgedSig] = useState('t=0,v1=forged_attacker_hmac');
  const [resolvedIp, setResolvedIp] = useState('168.63.129.16');

  // 3. State machine
  const [destinationCount, setDestinationCount] = useState(2);
  const [queueRedeliveries, setQueueRedeliveries] = useState(2);
  const [failureCode, setFailureCode] = useState('upstream_503');
  const [failureMessage, setFailureMessage] = useState('503 Service Unavailable after 5 retries');
  const [singleAttemptSuccess, setSingleAttemptSuccess] = useState(false);

  const lifecycleHead = useMemo(
    () =>
      simulateDestinationLifecycle(
        {
          initialUrl,
          initialMethod,
          updatedUrl: updatedUrl || undefined,
          updatedMethod,
          softDeleted,
        },
        'head',
      ),
    [initialUrl, initialMethod, updatedUrl, updatedMethod, softDeleted],
  );
  const lifecyclePatched = useMemo(
    () =>
      simulateDestinationLifecycle(
        {
          initialUrl,
          initialMethod,
          updatedUrl: updatedUrl || undefined,
          updatedMethod,
          softDeleted,
        },
        'patched',
      ),
    [initialUrl, initialMethod, updatedUrl, updatedMethod, softDeleted],
  );
  const lifecycleActive = mode === 'head' ? lifecycleHead : lifecyclePatched;

  const deliveryHead = useMemo(
    () =>
      simulateWebhookDelivery(
        {
          url: deliveryUrl,
          redirectToUrl: redirectUrl || undefined,
          customHeaders: forgedSig ? { 'Metorial-Signature': forgedSig } : {},
          computedSignature: 't=1797906000,v1=genuine_hmac_sha256',
          resolvedIp: resolvedIp || undefined,
        },
        'head',
      ),
    [deliveryUrl, redirectUrl, forgedSig, resolvedIp],
  );
  const deliveryPatched = useMemo(
    () =>
      simulateWebhookDelivery(
        {
          url: deliveryUrl,
          redirectToUrl: redirectUrl || undefined,
          customHeaders: forgedSig ? { 'Metorial-Signature': forgedSig } : {},
          computedSignature: 't=1797906000,v1=genuine_hmac_sha256',
          resolvedIp: resolvedIp || undefined,
        },
        'patched',
      ),
    [deliveryUrl, redirectUrl, forgedSig, resolvedIp],
  );
  const deliveryActive = mode === 'head' ? deliveryHead : deliveryPatched;

  const smHead = useMemo(
    () =>
      simulateStateMachine(
        {
          destinationCount,
          queueRedeliveries,
          failureCode,
          failureMessage,
          singleAttemptSuccess,
        },
        'head',
      ),
    [destinationCount, queueRedeliveries, failureCode, failureMessage, singleAttemptSuccess],
  );
  const smPatched = useMemo(
    () =>
      simulateStateMachine(
        {
          destinationCount,
          queueRedeliveries,
          failureCode,
          failureMessage,
          singleAttemptSuccess,
        },
        'patched',
      ),
    [destinationCount, queueRedeliveries, failureCode, failureMessage, singleAttemptSuccess],
  );
  const smActive = mode === 'head' ? smHead : smPatched;

  return (
    <div className="space-y-5">
      {/* 1. Soft Delete + Orphan Update + Method */}
      <PanelCard
        title="1. Webhook Destination Lifecycle: Soft-Delete Leak & Dropped Updates (init.ts:19 + eventDestination.ts:204)"
        subtitle="Soft-deleted (status: 'inactive') destinations continue receiving all events indefinitely, updateEventDestination creates an orphan EventDestinationInstance without setting currentInstanceOid, and delivery hardcodes axios.post()."
        badge={<SeverityBadge severity="critical" />}
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-3 text-xs">
            <div className="grid grid-cols-3 gap-2">
              <label className="block col-span-2">
                <span className="text-slate-400 font-mono">Initial URL</span>
                <input
                  value={initialUrl}
                  onChange={(e) => setInitialUrl(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                />
              </label>
              <label className="block">
                <span className="text-slate-400 font-mono">Initial Method</span>
                <select
                  value={initialMethod}
                  onChange={(e) => setInitialMethod(e.target.value as SignalHttpMethod)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
                >
                  <option value="POST">POST</option>
                  <option value="PUT">PUT</option>
                  <option value="PATCH">PATCH</option>
                </select>
              </label>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <label className="block col-span-2">
                <span className="text-slate-400 font-mono">Updated URL</span>
                <input
                  value={updatedUrl}
                  onChange={(e) => setUpdatedUrl(e.target.value)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                />
              </label>
              <label className="block">
                <span className="text-slate-400 font-mono">Updated Method</span>
                <select
                  value={updatedMethod}
                  onChange={(e) => setUpdatedMethod(e.target.value as SignalHttpMethod)}
                  className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
                >
                  <option value="PUT">PUT</option>
                  <option value="PATCH">PATCH</option>
                  <option value="POST">POST</option>
                </select>
              </label>
            </div>
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={softDeleted}
                onChange={(e) => setSoftDeleted(e.target.checked)}
                className="accent-rose-500"
              />
              <span>Tenant calls <code className="font-mono text-rose-300">deleteEventDestination()</code> before emitting event</span>
            </label>
          </div>
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="Sent to Deleted"
                value={lifecycleActive.deliveredToSoftDeleted ? 'LEAKED' : 'STOPPED'}
                tone={lifecycleActive.deliveredToSoftDeleted ? 'danger' : 'success'}
              />
              <MetricTile
                label="Delivered Method"
                value={lifecycleActive.deliveredMethod ?? 'NONE'}
                tone={lifecycleActive.methodMismatch ? 'danger' : 'info'}
                subtext={`Configured: ${lifecycleActive.configuredMethod}`}
              />
              <MetricTile
                label="URL Update Applied"
                value={
                  lifecycleActive.effectiveUrl === (updatedUrl || initialUrl) ? 'APPLIED' : 'ORPHANED'
                }
                tone={
                  lifecycleActive.effectiveUrl === (updatedUrl || initialUrl) ? 'success' : 'danger'
                }
              />
              <MetricTile
                label="Delivery Ran"
                value={lifecycleActive.deliveryAttempted ? 'YES' : 'SKIPPED'}
                tone={lifecycleActive.vulnerabilitiesTriggered.length > 0 ? 'danger' : 'success'}
              />
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs space-y-1">
              <div>
                <span className="text-slate-400">HEAD effective URL: </span>
                <span className="text-rose-300">{lifecycleHead.effectiveUrl}</span>
              </div>
              <div>
                <span className="text-slate-400">Patched effective URL: </span>
                <span className="text-emerald-300">{lifecyclePatched.effectiveUrl}</span>
              </div>
            </div>
            <TraceConsole
              title="Signal Destination Lifecycle Trace"
              lines={lifecycleActive.trace}
              vulnerabilities={lifecycleActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      </PanelCard>

      {/* 2. Signature Header Overwrite & SSRF Cross-Protocol Agent */}
      <PanelCard
        title="2. Signature Header Overwrite & Cross-Protocol Redirect Crash (delivery.ts:105-122 + lib/ssrf.ts:21-48)"
        subtitle="Custom event.headers spread AFTER Metorial-Signature overwrites HMACs, getAxiosSsrfFilter reuses one protocol Agent causing ERR_INVALID_PROTOCOL on http->https redirects, and 168.63.129.16 bypasses checkIp."
        badge={<SeverityBadge severity="high" />}
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-3 text-xs">
            <label className="block">
              <span className="text-slate-400 font-mono">Initial Webhook URL</span>
              <input
                value={deliveryUrl}
                onChange={(e) => setDeliveryUrl(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">301/302 Redirect Location</span>
              <input
                value={redirectUrl}
                onChange={(e) => setRedirectUrl(e.target.value)}
                placeholder="(empty = no redirect)"
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">Custom event.headers['Metorial-Signature']</span>
              <input
                value={forgedSig}
                onChange={(e) => setForgedSig(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">DNS Resolved IP (try Azure 168.63.129.16 or 93.184.216.34)</span>
              <input
                value={resolvedIp}
                onChange={(e) => setResolvedIp(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
          </div>
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="Delivery Status"
                value={deliveryActive.deliveryStatus}
                tone={deliveryActive.deliveryStatus === 'crashed' ? 'danger' : deliveryActive.vulnerabilitiesTriggered.length > 0 ? 'warn' : 'success'}
                subtext={deliveryActive.errorCode ?? 'ok'}
              />
              <MetricTile
                label="Signature Forged"
                value={deliveryActive.signatureOverwritten ? 'OVERWRITTEN' : 'INTACT'}
                tone={deliveryActive.signatureOverwritten ? 'danger' : 'success'}
              />
              <MetricTile
                label="Azure 168.63.129.16"
                value={deliveryActive.azureWireserverExposed ? 'EXPOSED' : 'BLOCKED'}
                tone={deliveryActive.azureWireserverExposed ? 'danger' : 'success'}
              />
              <MetricTile
                label="SSRF Guard"
                value={deliveryActive.ssrfBlocked ? 'BLOCKED' : 'ALLOWED'}
                tone={deliveryActive.ssrfBlocked ? 'info' : 'neutral'}
              />
            </div>
            <TraceConsole
              title="Delivery Headers & SSRF Agent Trace"
              lines={deliveryActive.trace}
              vulnerabilities={deliveryActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      </PanelCard>

      {/* 3. Delivery State Machine */}
      <PanelCard
        title="3. Delivery State-Machine & Queue Redelivery Corruption (intent.ts:41-86 + cleanup.ts:19-46)"
        subtitle="Non-idempotent counter increments fire eventCleanupQueue prematurely (nulling payloadJson mid-retry while cleanup WHERE id=eventId matches 0 intents), and intentFailed overwrites real errors with 'no_destination'."
        badge={<SeverityBadge severity="high" />}
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-4 space-y-3 text-xs">
            <label className="block">
              <span className="text-slate-400 font-mono">Destinations subscribed: {destinationCount}</span>
              <input
                type="range"
                min={1}
                max={4}
                value={destinationCount}
                onChange={(e) => setDestinationCount(Number(e.target.value))}
                className="mt-1 w-full accent-sky-500"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">At-least-once queue deliveries of Intent #1: {queueRedeliveries}</span>
              <input
                type="range"
                min={1}
                max={4}
                value={queueRedeliveries}
                onChange={(e) => setQueueRedeliveries(Number(e.target.value))}
                className="mt-1 w-full accent-sky-500"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">Actual Upstream Error Code</span>
              <input
                value={failureCode}
                onChange={(e) => setFailureCode(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">Actual Upstream Error Message</span>
              <input
                value={failureMessage}
                onChange={(e) => setFailureMessage(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={singleAttemptSuccess}
                onChange={(e) => setSingleAttemptSuccess(e.target.checked)}
                className="accent-sky-500"
              />
              <span>Single-attempt success (inspect missing attemptCount increment)</span>
            </label>
          </div>
          <div className="lg:col-span-8 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="payloadJson Nulled Early"
                value={smActive.payloadPrematurelyCleared ? 'YES (CRASH)' : 'NO'}
                tone={smActive.payloadPrematurelyCleared ? 'danger' : 'success'}
                subtext={`Counter ${smActive.completedCounter}/${destinationCount}`}
              />
              <MetricTile
                label="Error Code Stored"
                value={smActive.preservedFailureCode ?? 'none'}
                tone={smActive.noDestinationOverwrite ? 'danger' : 'info'}
                subtext={`HEAD: ${smHead.preservedFailureCode ?? 'n/a'} · Patched: ${smPatched.preservedFailureCode ?? 'n/a'}`}
              />
              <MetricTile
                label="Cleanup Rows Matched"
                value={smActive.cleanupRowsMatched}
                tone={smActive.payloadJsonCleared && smActive.cleanupRowsMatched === 0 ? 'danger' : 'info'}
              />
              <MetricTile
                label="attemptCount"
                value={smActive.attemptCount}
                tone={smActive.attemptCount === 0 ? 'danger' : 'success'}
              />
            </div>
            <TraceConsole
              title="Signal Queue State-Machine Trace"
              lines={smActive.trace}
              vulnerabilities={smActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      </PanelCard>
    </div>
  );
}
