import { useMemo, useState } from 'react';
import {
  simulateGrpcStreamChaos,
  simulateMtlsStream,
  simulateVaultPkiTimeline,
} from '../engine/cosmosEngine';
import type { EngineMode } from '../engine/types';
import { MetricTile, PanelCard, SeverityBadge, TraceConsole } from './Badge';

export function CosmosTab({ mode }: { mode: EngineMode }) {
  // 1. mTLS impersonation controls
  const [hasClientCert, setHasClientCert] = useState(false);
  const [certCn, setCertCn] = useState('');
  const [claimedHostname, setClaimedHostname] = useState('prod-node-1');

  // 2. Vault PKI 72h clock controls
  const [certTtlHours, setCertTtlHours] = useState(72);
  const [renewBeforeHours, setRenewBeforeHours] = useState(24);
  const [tickIntervalHours, setTickIntervalHours] = useState(24);
  const [maxHours, setMaxHours] = useState(96);
  const [malformedVault, setMalformedVault] = useState(false);

  // 3. gRPC stream chaos controls
  const [concurrentDeployments, setConcurrentDeployments] = useState(3);
  const [reconnectOverlap, setReconnectOverlap] = useState(true);
  const [heartbeatIntervalSec, setHeartbeatIntervalSec] = useState(30);

  const mtlsHead = useMemo(
    () =>
      simulateMtlsStream(
        {
          tlsEnabled: true,
          hasClientCert,
          certCommonName: certCn || undefined,
          claimedHostname,
          targetNode: 'prod-node-1',
          envSecrets: {
            VAULT_TOKEN: 'hvs.CAESIJ...',
            DATABASE_URL: 'postgres://prod:secret@rds',
            METORIAL_SIGNING_KEY: 'ed25519_priv_...',
          },
        },
        'head',
      ),
    [hasClientCert, certCn, claimedHostname],
  );
  const mtlsPatched = useMemo(
    () =>
      simulateMtlsStream(
        {
          tlsEnabled: true,
          hasClientCert,
          certCommonName: certCn || undefined,
          claimedHostname,
          targetNode: 'prod-node-1',
          envSecrets: {
            VAULT_TOKEN: 'hvs.CAESIJ...',
            DATABASE_URL: 'postgres://prod:secret@rds',
            METORIAL_SIGNING_KEY: 'ed25519_priv_...',
          },
        },
        'patched',
      ),
    [hasClientCert, certCn, claimedHostname],
  );
  const mtlsActive = mode === 'head' ? mtlsHead : mtlsPatched;

  const vaultHead = useMemo(
    () =>
      simulateVaultPkiTimeline(
        {
          certTtlHours,
          renewBeforeHours,
          tickIntervalHours,
          maxHours,
          malformedVaultResponse: malformedVault,
        },
        'head',
      ),
    [certTtlHours, renewBeforeHours, tickIntervalHours, maxHours, malformedVault],
  );
  const vaultPatched = useMemo(
    () =>
      simulateVaultPkiTimeline(
        {
          certTtlHours,
          renewBeforeHours,
          tickIntervalHours,
          maxHours,
          malformedVaultResponse: malformedVault,
        },
        'patched',
      ),
    [certTtlHours, renewBeforeHours, tickIntervalHours, maxHours, malformedVault],
  );
  const vaultActive = mode === 'head' ? vaultHead : vaultPatched;

  const grpcHead = useMemo(
    () =>
      simulateGrpcStreamChaos(
        { concurrentDeployments, reconnectOverlap, heartbeatIntervalSec },
        'head',
      ),
    [concurrentDeployments, reconnectOverlap, heartbeatIntervalSec],
  );
  const grpcPatched = useMemo(
    () =>
      simulateGrpcStreamChaos(
        { concurrentDeployments, reconnectOverlap, heartbeatIntervalSec },
        'patched',
      ),
    [concurrentDeployments, reconnectOverlap, heartbeatIntervalSec],
  );
  const grpcActive = mode === 'head' ? grpcHead : grpcPatched;

  return (
    <div className="space-y-5">
      {/* 1. mTLS Impersonation */}
      <PanelCard
        title="1. Cosmos mTLS Bypass & Stream Hijacking (vault.go:195-202 + grpc/server.go:88-125)"
        subtitle="Zero occurrences of tls.Config.ClientAuth in metorial/cosmos@251381f: Go defaults to tls.NoClientCert, letting any unauthenticated gRPC peer claim prod-node-1 and steal ComponentDeployment env secrets."
        badge={<SeverityBadge severity="critical" />}
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-3 text-xs">
            <label className="flex items-center gap-2 cursor-pointer text-slate-200">
              <input
                type="checkbox"
                checked={hasClientCert}
                onChange={(e) => setHasClientCert(e.target.checked)}
                className="accent-sky-500"
              />
              <span>Peer presents Vault-signed client TLS certificate</span>
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">Client Cert Subject CN</span>
              <input
                value={certCn}
                disabled={!hasClientCert}
                onChange={(e) => setCertCn(e.target.value)}
                placeholder={hasClientCert ? 'e.g. prod-node-1' : '(no client cert sent)'}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100 disabled:opacity-50"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">Self-Asserted AgentMessage.Hostname</span>
              <input
                value={claimedHostname}
                onChange={(e) => setClaimedHostname(e.target.value)}
                className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              />
            </label>
            <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 font-mono text-[11px] space-y-1">
              <div className="text-slate-400">Comparison (Target Node: prod-node-1):</div>
              <div className="text-rose-300">
                HEAD: ClientAuth={mtlsHead.clientAuthPolicy} · Hijacked={String(mtlsHead.streamHijacked)} ·
                Leaked={mtlsHead.leakedSecretKeys.length} secrets
              </div>
              <div className="text-emerald-300">
                Patched: ClientAuth={mtlsPatched.clientAuthPolicy} · Hijacked={String(mtlsPatched.streamHijacked)} ·
                Leaked={mtlsPatched.leakedSecretKeys.length} secrets
              </div>
            </div>
          </div>

          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="tls.ClientAuth"
                value={mtlsActive.clientAuthPolicy === 'NoClientCert' ? 'NoClientCert' : 'Require+Verify'}
                tone={mtlsActive.clientAuthPolicy === 'NoClientCert' ? 'danger' : 'success'}
              />
              <MetricTile
                label="Stream Hijacked"
                value={mtlsActive.streamHijacked ? 'YES' : 'BLOCKED'}
                tone={mtlsActive.streamHijacked ? 'danger' : 'success'}
              />
              <MetricTile
                label="Leaked Env Secrets"
                value={mtlsActive.leakedSecretKeys.length}
                tone={mtlsActive.leakedSecretKeys.length > 0 ? 'danger' : 'success'}
                subtext={mtlsActive.leakedSecretKeys.join(', ') || 'none'}
              />
              <MetricTile
                label="Verified Identity"
                value={mtlsActive.authenticatedIdentity ?? 'unauthenticated'}
                tone={mtlsActive.authenticatedIdentity ? 'info' : 'warn'}
              />
            </div>
            <TraceConsole
              title="StreamAgentMessages Handshake & Registration Trace"
              lines={mtlsActive.trace}
              vulnerabilities={mtlsActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      </PanelCard>

      {/* 2. Vault PKI 72h Expiry Clock */}
      <PanelCard
        title="2. HashiCorp Vault PKI Static Cert Load Outage Timeline (vault.go:154-201 + main.go:174-196)"
        subtitle="RenewCertificate writes fresh keypairs to disk every 24h, while LoadTLSConfig loads a static tls.Certificate slice once at boot with no GetCertificate/GetClientCertificate callback."
        badge={<SeverityBadge severity="high" />}
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-4 space-y-3 text-xs">
            <label className="block">
              <span className="text-slate-400 font-mono">COSMOS_CERT_TTL: {certTtlHours}h</span>
              <input
                type="range"
                min={24}
                max={96}
                step={12}
                value={certTtlHours}
                onChange={(e) => setCertTtlHours(Number(e.target.value))}
                className="mt-1 w-full accent-sky-500"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">COSMOS_CERT_RENEW_BEFORE: {renewBeforeHours}h</span>
              <input
                type="range"
                min={6}
                max={48}
                step={6}
                value={renewBeforeHours}
                onChange={(e) => setRenewBeforeHours(Number(e.target.value))}
                className="mt-1 w-full accent-sky-500"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">Simulation Horizon: {maxHours}h</span>
              <input
                type="range"
                min={48}
                max={144}
                step={12}
                value={maxHours}
                onChange={(e) => setMaxHours(Number(e.target.value))}
                className="mt-1 w-full accent-sky-500"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">Renewal Ticker: {tickIntervalHours}h</span>
              <input
                type="range"
                min={6}
                max={24}
                step={6}
                value={tickIntervalHours}
                onChange={(e) => setTickIntervalHours(Number(e.target.value))}
                className="mt-1 w-full accent-sky-500"
              />
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={malformedVault}
                onChange={(e) => setMalformedVault(e.target.checked)}
                className="accent-rose-500"
              />
              <span>Inject malformed Vault PKI secret (<code className="font-mono text-amber-300">secret.Data</code> nil)</span>
            </label>
          </div>

          <div className="lg:col-span-8 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="Fleet Outage Hours"
                value={`${vaultActive.outageHours}h`}
                tone={vaultActive.outageHours > 0 ? 'danger' : 'success'}
                subtext={
                  vaultActive.firstOutageHour !== null
                    ? `Outage starts at t=${vaultActive.firstOutageHour}h`
                    : 'Zero downtime'
                }
              />
              <MetricTile
                label="Disk Renewals"
                value={vaultActive.renewalsOnDisk}
                tone="info"
              />
              <MetricTile
                label="Live TLS Reloads"
                value={vaultActive.liveReloads}
                tone={vaultActive.liveReloads === 0 && vaultActive.renewalsOnDisk > 0 ? 'danger' : 'success'}
              />
              <MetricTile
                label="Type-Assert Panic"
                value={vaultActive.panicTriggered ? 'CRASHED' : 'SAFE'}
                tone={vaultActive.panicTriggered ? 'danger' : 'success'}
              />
            </div>

            {/* Hourly Health Strip Visualization */}
            <div className="rounded-lg border border-slate-800 bg-[#05080f] p-3">
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 mb-2">
                <span>Hourly Fleet TLS Health (0h → {maxHours}h)</span>
                <span className="flex items-center gap-3">
                  <span className="inline-flex items-center gap-1">
                    <span className="w-2.5 h-2.5 rounded-xs bg-emerald-500 inline-block" /> Healthy
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="w-2.5 h-2.5 rounded-xs bg-sky-400 inline-block" /> Renewed
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="w-2.5 h-2.5 rounded-xs bg-rose-500 inline-block" /> Expired Outage
                  </span>
                </span>
              </div>
              <div className="flex gap-0.5 h-8 items-end">
                {vaultActive.points.map((pt) => {
                  const color = pt.panicked
                    ? 'bg-amber-500'
                    : !pt.handshakeHealthy
                      ? 'bg-rose-500'
                      : pt.reloadedInMemory || pt.renewedOnDisk
                        ? 'bg-sky-400'
                        : 'bg-emerald-500/80';
                  return (
                    <div
                      key={pt.hour}
                      title={`t=${pt.hour}h | diskExp=${pt.diskCertExpiresAt}h | memExp=${pt.memoryCertExpiresAt}h | healthy=${pt.handshakeHealthy}`}
                      className={`flex-1 rounded-xs transition-all ${color} ${pt.handshakeHealthy ? 'h-6' : 'h-8'}`}
                    />
                  );
                })}
              </div>
              <div className="flex justify-between text-[10px] font-mono text-slate-500 mt-1">
                <span>t=0h</span>
                <span>t={Math.floor(maxHours / 2)}h</span>
                <span>t={maxHours}h</span>
              </div>
            </div>

            <TraceConsole
              title="VaultCertManager Lifecycle Trace"
              lines={vaultActive.trace}
              vulnerabilities={vaultActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      </PanelCard>

      {/* 3. gRPC Stream Chaos */}
      <PanelCard
        title="3. Controller gRPC Stream Concurrency & Reconnect Eviction (grpc/server.go:100-121, 395-431)"
        subtitle="Unlocked len(s.streams) map read, concurrent grpc.ServerStream.Send() from unbounded go ProcessDeployment, and dead Stream A evicting newly connected Stream B."
        badge={<SeverityBadge severity="high" />}
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-4 space-y-3 text-xs">
            <label className="block">
              <span className="text-slate-400 font-mono">
                Concurrent POST /api/v1/deployments: {concurrentDeployments}
              </span>
              <input
                type="range"
                min={1}
                max={6}
                value={concurrentDeployments}
                onChange={(e) => setConcurrentDeployments(Number(e.target.value))}
                className="mt-1 w-full accent-sky-500"
              />
            </label>
            <label className="block">
              <span className="text-slate-400 font-mono">
                Agent Heartbeat Interval: {heartbeatIntervalSec}s
              </span>
              <input
                type="range"
                min={10}
                max={60}
                step={5}
                value={heartbeatIntervalSec}
                onChange={(e) => setHeartbeatIntervalSec(Number(e.target.value))}
                className="mt-1 w-full accent-sky-500"
              />
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={reconnectOverlap}
                onChange={(e) => setReconnectOverlap(e.target.checked)}
                className="accent-sky-500"
              />
              <span>Agent reconnects (Stream B) before stale Stream A hits EOF</span>
            </label>
          </div>

          <div className="lg:col-span-8 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="Unlocked Map Read"
                value={grpcActive.unlockedLenMapRace ? 'DATA RACE' : 'LOCKED'}
                tone={grpcActive.unlockedLenMapRace ? 'danger' : 'success'}
              />
              <MetricTile
                label="Concurrent Send()"
                value={grpcActive.concurrentStreamSendViolation ? 'VIOLATION' : 'SERIALIZED'}
                tone={grpcActive.concurrentStreamSendViolation ? 'danger' : 'success'}
              />
              <MetricTile
                label="Live Stream B Evicted"
                value={grpcActive.reconnectEvictedLiveStream ? 'EVICTED' : 'PRESERVED'}
                tone={grpcActive.reconnectEvictedLiveStream ? 'danger' : 'success'}
              />
              <MetricTile
                label="Blackout Window"
                value={`${grpcActive.downtimeUntilHeartbeatSec}s`}
                tone={grpcActive.downtimeUntilHeartbeatSec > 0 ? 'danger' : 'success'}
                subtext={`HEAD: ${grpcHead.downtimeUntilHeartbeatSec}s · Patched: ${grpcPatched.downtimeUntilHeartbeatSec}s`}
              />
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/75 divide-y divide-slate-800/80 text-xs font-mono">
              {grpcActive.events.map((ev) => (
                <div key={ev.step} className="px-3 py-2 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="text-slate-500 mr-2">#{ev.step}</span>
                    <span className="text-sky-300 mr-2">[{ev.actor}]</span>
                    <span className="text-slate-200">{ev.action}</span>
                  </div>
                  {ev.hazard && (
                    <span className="px-2 py-0.5 rounded bg-rose-500/20 border border-rose-500/40 text-rose-200 text-[11px]">
                      {ev.hazard}
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      </PanelCard>
    </div>
  );
}
