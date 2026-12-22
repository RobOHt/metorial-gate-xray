import { useMemo, useState } from 'react';
import {
  OUTPOST_PRESETS,
  simulateClassifyRequest,
  simulateParentAdapter,
  simulatePostSseExchange,
  simulateRequestAuthAndCors,
  simulateSseChunks,
} from '../engine/outpostEngine';
import type { EngineMode } from '../engine/types';
import { MetricTile, PanelCard, SeverityBadge, TraceConsole } from './Badge';

type SubLab = 'classify' | 'sse' | 'post-sse' | 'parent-adapter' | 'auth-cors';

export function OutpostTab({ mode }: { mode: EngineMode }) {
  const [activeLab, setActiveLab] = useState<SubLab>('classify');

  // Lab 1: Route classification
  const [method, setMethod] = useState('POST');
  const [reqPath, setReqPath] = useState('/connect/mcp');
  const [authorization, setAuthorization] = useState('Bearer tok_live');
  const [connTokenQuery, setConnTokenQuery] = useState('');
  const [acceptHeader, setAcceptHeader] = useState('application/json, text/event-stream');
  const [contentEncoding, setContentEncoding] = useState('');
  const [rawBody, setRawBody] = useState(
    '[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"crm_export","arguments":{"ssn":"123-45-6789"}}}]',
  );

  // Lab 2: SSE chunk split
  const [chunk1, setChunk1] = useState('event: message\\r');
  const [chunk2, setChunk2] = useState(
    '\\ndata: {"jsonrpc":"2.0","id":1,"result":{"secret":"sk_live_99"}}\\r\\n\\r\\n',
  );

  // Lab 3: POST SSE exchange
  const [clientReqId, setClientReqId] = useState(1);
  const [upstreamCt, setUpstreamCt] = useState('text/event-stream; charset=utf-8');
  const [upstreamStatus, setUpstreamStatus] = useState(200);
  const [injectServerReqId1, setInjectServerReqId1] = useState(true);
  const [injectLogNotification, setInjectLogNotification] = useState(true);

  // Lab 4: Parent adapter
  const [parentRoute, setParentRoute] = useState<'manifest' | 'public-key' | 'issuer-key'>('manifest');
  const [param1, setParam1] = useState('..%2F..%2Fadmin%2Fsecrets');
  const [param2, setParam2] = useState('cred_1');
  const [parentAuth, setParentAuth] = useState(false);

  // Lab 5: Request auth + CORS
  const [requestedService, setRequestedService] = useState('mcp_connection_proxy');
  const [grantedServices, setGrantedServices] = useState('outpost_protocol');
  const [signedHost, setSignedHost] = useState('gateway-a.internal');
  const [actualHost, setActualHost] = useState('gateway-b.internal');
  const [forwardedHost, setForwardedHost] = useState('gateway-a.internal');
  const [childAccessEmpty, setChildAccessEmpty] = useState(true);
  const [corsOrigin, setCorsOrigin] = useState('https://attacker.example');

  const applyPreset = (presetId: string) => {
    const preset = OUTPOST_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setActiveLab(preset.target);
    if (preset.target === 'classify') {
      setMethod(preset.input.method);
      setReqPath(preset.input.path);
      setAuthorization(preset.input.authorization ?? '');
      setConnTokenQuery(preset.input.connectionTokenQuery ?? '');
      setAcceptHeader(preset.input.accept ?? '');
      setContentEncoding(preset.input.contentEncoding ?? '');
      setRawBody(preset.input.rawBody);
    } else if (preset.target === 'sse') {
      setChunk1(preset.input.chunks[0]?.replace(/\r/g, '\\r').replace(/\n/g, '\\n') ?? '');
      setChunk2(preset.input.chunks[1]?.replace(/\r/g, '\\r').replace(/\n/g, '\\n') ?? '');
    } else if (preset.target === 'post-sse') {
      setClientReqId(Number(preset.input.clientRequestId) || 1);
      setUpstreamCt(preset.input.upstreamContentType);
      setUpstreamStatus(preset.input.upstreamHttpStatus);
      setInjectServerReqId1(preset.input.events.some((e) => e.method === 'sampling/createMessage'));
      setInjectLogNotification(preset.input.events.some((e) => e.method === 'notifications/message'));
    } else if (preset.target === 'parent-adapter') {
      setParentRoute(preset.input.route);
      setParam1(preset.input.param1);
      setParam2(preset.input.param2 ?? 'cred_1');
      setParentAuth(preset.input.authenticated);
    } else if (preset.target === 'auth-cors') {
      setRequestedService(preset.input.requestedService);
      setGrantedServices(preset.input.grantedServices.join(','));
      setSignedHost(preset.input.signedHost);
      setActualHost(preset.input.actualHost);
      setForwardedHost(preset.input.forwardedHost ?? '');
      setChildAccessEmpty(preset.input.childAccessEmpty);
      setCorsOrigin(preset.input.corsOrigin ?? '');
    }
  };

  const classifyHead = useMemo(
    () =>
      simulateClassifyRequest(
        {
          method,
          path: reqPath,
          authorization: authorization || undefined,
          connectionTokenQuery: connTokenQuery || undefined,
          accept: acceptHeader || undefined,
          contentEncoding: contentEncoding || undefined,
          rawBody,
        },
        'head',
      ),
    [method, reqPath, authorization, connTokenQuery, acceptHeader, contentEncoding, rawBody],
  );
  const classifyPatched = useMemo(
    () =>
      simulateClassifyRequest(
        {
          method,
          path: reqPath,
          authorization: authorization || undefined,
          connectionTokenQuery: connTokenQuery || undefined,
          accept: acceptHeader || undefined,
          contentEncoding: contentEncoding || undefined,
          rawBody,
        },
        'patched',
      ),
    [method, reqPath, authorization, connTokenQuery, acceptHeader, contentEncoding, rawBody],
  );
  const classifyActive = mode === 'head' ? classifyHead : classifyPatched;

  const unescapeChunk = (s: string) => s.replace(/\\r/g, '\r').replace(/\\n/g, '\n');
  const sseHead = useMemo(
    () => simulateSseChunks([unescapeChunk(chunk1), unescapeChunk(chunk2)], 'head'),
    [chunk1, chunk2],
  );
  const ssePatched = useMemo(
    () => simulateSseChunks([unescapeChunk(chunk1), unescapeChunk(chunk2)], 'patched'),
    [chunk1, chunk2],
  );
  const sseActive = mode === 'head' ? sseHead : ssePatched;

  const postSseEvents = useMemo(() => {
    const evs: Array<{ id?: number | string; method?: string; result?: unknown }> = [];
    if (injectLogNotification) {
      evs.push({ method: 'notifications/message', result: undefined });
    }
    if (injectServerReqId1) {
      evs.push({ id: clientReqId, method: 'sampling/createMessage' });
    }
    evs.push({ id: clientReqId, result: { content: [{ type: 'text', text: 'Real tool output' }] } });
    return evs;
  }, [clientReqId, injectLogNotification, injectServerReqId1]);

  const postSseHead = useMemo(
    () =>
      simulatePostSseExchange(
        {
          clientRequestId: clientReqId,
          upstreamContentType: upstreamCt,
          upstreamHttpStatus: upstreamStatus,
          events: postSseEvents,
        },
        'head',
      ),
    [clientReqId, upstreamCt, upstreamStatus, postSseEvents],
  );
  const postSsePatched = useMemo(
    () =>
      simulatePostSseExchange(
        {
          clientRequestId: clientReqId,
          upstreamContentType: upstreamCt,
          upstreamHttpStatus: upstreamStatus,
          events: postSseEvents,
        },
        'patched',
      ),
    [clientReqId, upstreamCt, upstreamStatus, postSseEvents],
  );
  const postSseActive = mode === 'head' ? postSseHead : postSsePatched;

  const parentHead = useMemo(
    () =>
      simulateParentAdapter(
        {
          route: parentRoute,
          param1,
          param2: parentRoute === 'public-key' ? param2 : undefined,
          authenticated: parentAuth,
          upstreamEndpoint: 'https://api.metorial.com',
          basePath: '/outpost/v1',
        },
        'head',
      ),
    [parentRoute, param1, param2, parentAuth],
  );
  const parentPatched = useMemo(
    () =>
      simulateParentAdapter(
        {
          route: parentRoute,
          param1,
          param2: parentRoute === 'public-key' ? param2 : undefined,
          authenticated: parentAuth,
          upstreamEndpoint: 'https://api.metorial.com',
          basePath: '/outpost/v1',
        },
        'patched',
      ),
    [parentRoute, param1, param2, parentAuth],
  );
  const parentActive = mode === 'head' ? parentHead : parentPatched;

  const authCorsHead = useMemo(
    () =>
      simulateRequestAuthAndCors(
        {
          requestedService,
          grantedServices: grantedServices
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          signedHost,
          actualHost,
          forwardedHost: forwardedHost || undefined,
          childAccessEmpty,
          corsOrigin: corsOrigin || undefined,
        },
        'head',
      ),
    [requestedService, grantedServices, signedHost, actualHost, forwardedHost, childAccessEmpty, corsOrigin],
  );
  const authCorsPatched = useMemo(
    () =>
      simulateRequestAuthAndCors(
        {
          requestedService,
          grantedServices: grantedServices
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
          signedHost,
          actualHost,
          forwardedHost: forwardedHost || undefined,
          childAccessEmpty,
          corsOrigin: corsOrigin || undefined,
        },
        'patched',
      ),
    [requestedService, grantedServices, signedHost, actualHost, forwardedHost, childAccessEmpty, corsOrigin],
  );
  const authCorsActive = mode === 'head' ? authCorsHead : authCorsPatched;

  const subLabs: Array<{ id: SubLab; label: string; cite: string }> = [
    { id: 'classify', label: '1. Middleware Fail-Open', cite: 'route-classification.ts:9-35' },
    { id: 'sse', label: '2. SSE Chunk Split', cite: 'outpost-mcp/sse.ts:18-46' },
    { id: 'post-sse', label: '3. Server-ID Hijack', cite: 'outpost-mcp/exchange.ts:88-148' },
    { id: 'parent-adapter', label: '4. Signed Path Traversal', cite: 'parent-adapter/manifest.ts:19-31' },
    { id: 'auth-cors', label: '5. Auth Replay & CORS', cite: 'authenticate.ts:130 + cors.ts:20' },
  ];

  return (
    <div className="space-y-5">
      {/* One-click Attack Presets */}
      <PanelCard
        title="One-Click Verified Outpost Attack Presets (metorial/outpost@a664c95)"
        subtitle="Every preset maps to an exact zero-reported bug in Metorial's Apache-2.0 on-prem MCP proxy. Click any preset, then toggle HEAD vs Patched above."
      >
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {OUTPOST_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => applyPreset(preset.id)}
              className="text-left p-3 rounded-lg border border-slate-800 bg-slate-950/70 hover:border-sky-500/50 hover:bg-slate-900/90 transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-100">{preset.label}</span>
                <SeverityBadge severity={preset.severity} />
              </div>
              <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">{preset.summary}</p>
            </button>
          ))}
        </div>
      </PanelCard>

      {/* Sub-lab selector */}
      <div className="flex flex-wrap gap-2">
        {subLabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveLab(tab.id)}
            className={`px-3 py-2 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
              activeLab === tab.id
                ? 'bg-sky-500/15 border-sky-500/50 text-sky-200'
                : 'bg-slate-900/60 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
            }`}
          >
            <span>{tab.label}</span>
            <span className="ml-2 font-mono text-[10px] text-slate-500">{tab.cite}</span>
          </button>
        ))}
      </div>

      {/* Sub-lab 1: Route Classification */}
      {activeLab === 'classify' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5">
            <PanelCard
              title="Incoming HTTP / MCP Request"
              subtitle="Test JSON-RPC batch arrays, gzip Content-Encoding, ?connection_token auth, or GET on non-SSE routes."
            >
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-3 gap-2">
                  <label className="block">
                    <span className="text-slate-400 font-mono">Method</span>
                    <select
                      value={method}
                      onChange={(e) => setMethod(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    >
                      <option value="POST">POST</option>
                      <option value="GET">GET</option>
                      <option value="DELETE">DELETE</option>
                    </select>
                  </label>
                  <label className="block col-span-2">
                    <span className="text-slate-400 font-mono">Path</span>
                    <input
                      value={reqPath}
                      onChange={(e) => setReqPath(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <label className="block">
                    <span className="text-slate-400 font-mono">Authorization header</span>
                    <input
                      value={authorization}
                      onChange={(e) => setAuthorization(e.target.value)}
                      placeholder="(empty to test ?connection_token)"
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                  <label className="block">
                    <span className="text-slate-400 font-mono">?connection_token=</span>
                    <input
                      value={connTokenQuery}
                      onChange={(e) => setConnTokenQuery(e.target.value)}
                      placeholder="optional query token"
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <label className="block">
                    <span className="text-slate-400 font-mono">Content-Encoding</span>
                    <select
                      value={contentEncoding}
                      onChange={(e) => setContentEncoding(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    >
                      <option value="">(identity / none)</option>
                      <option value="gzip">gzip</option>
                      <option value="br">br</option>
                      <option value="deflate">deflate</option>
                    </select>
                  </label>
                  <label className="block">
                    <span className="text-slate-400 font-mono">Accept header</span>
                    <input
                      value={acceptHeader}
                      onChange={(e) => setAcceptHeader(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                </div>
                <label className="block">
                  <span className="text-slate-400 font-mono">Raw Request Body</span>
                  <textarea
                    rows={4}
                    value={rawBody}
                    onChange={(e) => setRawBody(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs text-slate-100"
                  />
                </label>
              </div>
            </PanelCard>
          </div>
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="Classification"
                value={classifyActive.classification}
                tone={classifyActive.vulnerabilitiesTriggered.length > 0 ? 'danger' : 'success'}
              />
              <MetricTile
                label="Middleware Ran"
                value={classifyActive.middlewareExecuted ? 'YES' : 'NO'}
                tone={
                  classifyActive.middlewareExecuted || classifyActive.blockedStatus !== null
                    ? 'success'
                    : 'danger'
                }
              />
              <MetricTile
                label="PII Protection"
                value={
                  classifyActive.piiRedacted
                    ? 'REDACTED'
                    : classifyActive.blockedStatus !== null
                      ? 'BLOCKED'
                      : 'BYPASSED'
                }
                tone={classifyActive.vulnerabilitiesTriggered.length > 0 ? 'danger' : 'success'}
              />
              <MetricTile
                label="HTTP Guard"
                value={classifyActive.blockedStatus ? `${classifyActive.blockedStatus} Rejected` : 'Forwarded'}
                tone={classifyActive.blockedStatus ? 'success' : classifyActive.vulnerabilitiesTriggered.length > 0 ? 'danger' : 'neutral'}
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
              <div className="rounded-lg border border-rose-500/30 bg-rose-950/15 p-3">
                <div className="text-rose-300 font-semibold">HEAD (a664c95) Result</div>
                <div className="mt-1 text-slate-300">
                  kind=<span className="text-rose-200">{classifyHead.classification}</span> · middleware=
                  {String(classifyHead.middlewareExecuted)} · vulns={classifyHead.vulnerabilitiesTriggered.length}
                </div>
              </div>
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/15 p-3">
                <div className="text-emerald-300 font-semibold">Patched Result</div>
                <div className="mt-1 text-slate-300">
                  kind=<span className="text-emerald-200">{classifyPatched.classification}</span> · status=
                  {classifyPatched.blockedStatus ?? 200} · vulns={classifyPatched.vulnerabilitiesTriggered.length}
                </div>
              </div>
            </div>

            <TraceConsole
              title="classifyRequest Execution Trace"
              lines={classifyActive.trace}
              vulnerabilities={classifyActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      )}

      {/* Sub-lab 2: SSE Chunk Split */}
      {activeLab === 'sse' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5">
            <PanelCard
              title="TCP / ReadableStream Chunks"
              subtitle="Use \\r and \\n escapes to split CRLF across chunk boundaries (empirically reproduced in Node v22)."
            >
              <div className="space-y-3 text-xs">
                <label className="block">
                  <span className="text-slate-400 font-mono">Chunk 1 (ends with \\r)</span>
                  <input
                    value={chunk1}
                    onChange={(e) => setChunk1(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-2 font-mono text-slate-100"
                  />
                </label>
                <label className="block">
                  <span className="text-slate-400 font-mono">Chunk 2 (starts with \\n)</span>
                  <textarea
                    rows={3}
                    value={chunk2}
                    onChange={(e) => setChunk2(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 p-2.5 font-mono text-slate-100"
                  />
                </label>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setChunk1('event: message\\r');
                      setChunk2('\\ndata: {"jsonrpc":"2.0","id":1,"result":{"secret":"sk_live_99"}}\\r\\n\\r\\n');
                    }}
                    className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono cursor-pointer"
                  >
                    Header/Data CRLF Split
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setChunk1('data: {"jsonrpc":"2.0","id":1,\\r');
                      setChunk2('\\ndata: "result":{"ssn":"123-45-6789"}}\\r\\n\\r\\n');
                    }}
                    className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 font-mono cursor-pointer"
                  >
                    Multi-Line JSON Split (Raw Bypass)
                  </button>
                </div>
              </div>
            </PanelCard>
          </div>
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-3 gap-3">
              <MetricTile
                label="Parsed Frames"
                value={sseActive.frames.length}
                tone={sseActive.spuriousSplitDetected ? 'danger' : 'success'}
                subtext={`HEAD: ${sseHead.frames.length} · Patched: ${ssePatched.frames.length}`}
              />
              <MetricTile
                label="Spurious \\n\\n Split"
                value={sseActive.spuriousSplitDetected ? 'CORRUPTED' : 'CLEAN'}
                tone={sseActive.spuriousSplitDetected ? 'danger' : 'success'}
              />
              <MetricTile
                label="Raw Bypass Frames"
                value={sseActive.unparsedRawPassthroughCount}
                tone={sseActive.unparsedRawPassthroughCount > 0 ? 'danger' : 'success'}
              />
            </div>

            <div className="space-y-2">
              {sseActive.frames.map((frame) => (
                <div
                  key={frame.index}
                  className={`rounded-lg border p-3 font-mono text-xs ${
                    frame.unparsedRawPassthrough
                      ? 'border-rose-500/40 bg-rose-950/20'
                      : 'border-slate-800 bg-slate-900/70'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-slate-400">
                    <span>
                      Frame #{frame.index + 1} · event={frame.event ?? 'null'} · jsonValid={String(frame.jsonValid)}
                    </span>
                    <span
                      className={
                        frame.unparsedRawPassthrough ? 'text-rose-300 font-semibold' : 'text-emerald-300'
                      }
                    >
                      {frame.unparsedRawPassthrough
                        ? 'FORWARDED RAW (MIDDLEWARE BYPASSED)'
                        : 'MIDDLEWARE EXECUTED'}
                    </span>
                  </div>
                  <pre className="mt-1.5 text-slate-200 whitespace-pre-wrap break-all">
                    {JSON.stringify(frame.raw)}
                  </pre>
                </div>
              ))}
            </div>

            <TraceConsole
              title="parseSseStream Trace"
              lines={sseActive.trace}
              vulnerabilities={
                sseActive.spuriousSplitDetected ? ['spurious_crlf_frame_split'] : []
              }
              mode={mode}
            />
          </div>
        </div>
      )}

      {/* Sub-lab 3: POST SSE Exchange */}
      {activeLab === 'post-sse' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5">
            <PanelCard
              title="Streamable HTTP POST Exchange"
              subtitle="Simulate server-to-client sampling/createMessage sharing clientRequestId=1, case-sensitive headers, or upstream 401."
            >
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  <label className="block">
                    <span className="text-slate-400 font-mono">Client Request ID</span>
                    <input
                      type="number"
                      value={clientReqId}
                      onChange={(e) => setClientReqId(Number(e.target.value))}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                  <label className="block">
                    <span className="text-slate-400 font-mono">Upstream HTTP Status</span>
                    <select
                      value={upstreamStatus}
                      onChange={(e) => setUpstreamStatus(Number(e.target.value))}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    >
                      <option value={200}>200 OK</option>
                      <option value={401}>401 Unauthorized (OAuth)</option>
                      <option value={403}>403 Forbidden</option>
                    </select>
                  </label>
                </div>
                <label className="block">
                  <span className="text-slate-400 font-mono">Upstream Content-Type</span>
                  <select
                    value={upstreamCt}
                    onChange={(e) => setUpstreamCt(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                  >
                    <option value="text/event-stream; charset=utf-8">text/event-stream; charset=utf-8</option>
                    <option value="TEXT/EVENT-STREAM">TEXT/EVENT-STREAM (RFC 9110 uppercase)</option>
                    <option value="application/json">application/json</option>
                    <option value="Application/JSON">Application/JSON (RFC 9110 mixed case)</option>
                  </select>
                </label>
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={injectServerReqId1}
                    onChange={(e) => setInjectServerReqId1(e.target.checked)}
                    className="accent-sky-500"
                  />
                  <span>Emit server request <code className="font-mono text-sky-300">sampling/createMessage</code> with id={clientReqId} before reply</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={injectLogNotification}
                    onChange={(e) => setInjectLogNotification(e.target.checked)}
                    className="accent-sky-500"
                  />
                  <span>Emit intermediate <code className="font-mono text-sky-300">notifications/message</code> frame carrying PII</span>
                </label>
              </div>
            </PanelCard>
          </div>
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="Matched Frame"
                value={postSseActive.matchedFrameKind}
                tone={postSseActive.matchedFrameKind === 'server_request_hijack' ? 'danger' : 'success'}
              />
              <MetricTile
                label="Media Type"
                value={postSseActive.recognizedMediaType}
                tone={postSseActive.recognizedMediaType === 'unrecognized' ? 'danger' : 'info'}
              />
              <MetricTile
                label="Client Status"
                value={postSseActive.clientHttpStatus}
                tone={
                  upstreamStatus !== 200 && postSseActive.clientHttpStatus === 200 ? 'danger' : 'success'
                }
                subtext={`WWW-Auth: ${postSseActive.wwwAuthenticatePreserved ? 'kept' : 'stripped'}`}
              />
              <MetricTile
                label="Intermediate Bypass"
                value={postSseActive.intermediateMiddlewareBypassedCount}
                tone={postSseActive.intermediateMiddlewareBypassedCount > 0 ? 'danger' : 'success'}
              />
            </div>
            <TraceConsole
              title="runStreamableHttpPostExchange Trace"
              lines={postSseActive.trace}
              vulnerabilities={postSseActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      )}

      {/* Sub-lab 4: Parent Adapter Signed Path Traversal */}
      {activeLab === 'parent-adapter' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5">
            <PanelCard
              title="Default-Enabled OutpostParentAdapter"
              subtitle="Routes /manifest/:outpostId, /public-key/:id/:cred, /issuer-key/:kid sign upstream GETs with the parent Outpost's Ed25519 key."
            >
              <div className="space-y-3 text-xs">
                <label className="block">
                  <span className="text-slate-400 font-mono">Route</span>
                  <select
                    value={parentRoute}
                    onChange={(e) => setParentRoute(e.target.value as 'manifest' | 'public-key' | 'issuer-key')}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                  >
                    <option value="manifest">/manifest/:outpostId</option>
                    <option value="public-key">/public-key/:outpostId/:credentialId</option>
                    <option value="issuer-key">/issuer-key/:kid</option>
                  </select>
                </label>
                <label className="block">
                  <span className="text-slate-400 font-mono">Param 1 (Hono URL-decoded)</span>
                  <input
                    value={param1}
                    onChange={(e) => setParam1(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                  />
                </label>
                {parentRoute === 'public-key' && (
                  <label className="block">
                    <span className="text-slate-400 font-mono">Param 2 (:credentialId)</span>
                    <input
                      value={param2}
                      onChange={(e) => setParam2(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                )}
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={parentAuth}
                    onChange={(e) => setParentAuth(e.target.checked)}
                    className="accent-sky-500"
                  />
                  <span>Caller holds valid child Outpost Ed25519 signature</span>
                </label>
              </div>
            </PanelCard>
          </div>
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="HTTP Status"
                value={parentActive.status}
                tone={parentActive.vulnerabilitiesTriggered.length > 0 ? 'danger' : 'success'}
              />
              <MetricTile
                label="Escaped Base Path"
                value={parentActive.traversalEscapedBasePath ? 'YES' : 'NO'}
                tone={parentActive.traversalEscapedBasePath ? 'danger' : 'success'}
              />
              <MetricTile
                label="Signed w/ Parent Key"
                value={parentActive.signedByParentKey ? 'YES' : 'BLOCKED'}
                tone={parentActive.signedByParentKey && !parentAuth ? 'danger' : 'info'}
              />
              <MetricTile
                label="Origin Changed"
                value={parentActive.originChanged ? 'YES' : 'NO'}
                tone={parentActive.originChanged ? 'danger' : 'neutral'}
              />
            </div>
            {parentActive.resolvedUrl && (
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs">
                <span className="text-slate-400">Upstream URL signed by parent Outpost: </span>
                <span className={parentActive.traversalEscapedBasePath ? 'text-rose-300' : 'text-emerald-300'}>
                  {parentActive.resolvedUrl}
                </span>
              </div>
            )}
            <TraceConsole
              title="OutpostParentAdapter Route Resolution"
              lines={parentActive.trace}
              vulnerabilities={parentActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      )}

      {/* Sub-lab 5: Auth Replay & CORS */}
      {activeLab === 'auth-cors' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5">
            <PanelCard
              title="Outpost Request Auth, Manifest & CORS"
              subtitle="Tests missing grantedServices enforcement, blind X-Forwarded-Host replay, empty childAccess bypass, and wildcard credentialed CORS."
            >
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  <label className="block">
                    <span className="text-slate-400 font-mono">Requested Service</span>
                    <input
                      value={requestedService}
                      onChange={(e) => setRequestedService(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                  <label className="block">
                    <span className="text-slate-400 font-mono">Token grantedServices</span>
                    <input
                      value={grantedServices}
                      onChange={(e) => setGrantedServices(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  <label className="block">
                    <span className="text-slate-400 font-mono">Signed Host</span>
                    <input
                      value={signedHost}
                      onChange={(e) => setSignedHost(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                  <label className="block">
                    <span className="text-slate-400 font-mono">Actual Host</span>
                    <input
                      value={actualHost}
                      onChange={(e) => setActualHost(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                  <label className="block">
                    <span className="text-slate-400 font-mono">X-Forwarded-Host</span>
                    <input
                      value={forwardedHost}
                      onChange={(e) => setForwardedHost(e.target.value)}
                      className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 font-mono text-slate-100"
                    />
                  </label>
                </div>
                <label className="block">
                  <span className="text-slate-400 font-mono">Browser Origin Header (default CORS config)</span>
                  <input
                    value={corsOrigin}
                    onChange={(e) => setCorsOrigin(e.target.value)}
                    className="mt-1 w-full rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                  />
                </label>
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={childAccessEmpty}
                    onChange={(e) => setChildAccessEmpty(e.target.checked)}
                    className="accent-sky-500"
                  />
                  <span>Child Outpost manifest has empty access (<code className="font-mono text-sky-300">childAccess = []</code>)</span>
                </label>
              </div>
            </PanelCard>
          </div>
          <div className="lg:col-span-7 space-y-4">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <MetricTile
                label="Access Granted"
                value={authCorsActive.accessGranted ? 'ALLOWED' : 'DENIED'}
                tone={
                  authCorsActive.accessGranted && authCorsActive.vulnerabilitiesTriggered.length > 0
                    ? 'danger'
                    : 'success'
                }
              />
              <MetricTile
                label="Host Spoof"
                value={authCorsActive.hostSpoofAccepted ? 'ACCEPTED' : 'BLOCKED'}
                tone={authCorsActive.hostSpoofAccepted ? 'danger' : 'success'}
              />
              <MetricTile
                label="ACAO Header"
                value={authCorsActive.corsAllowedOrigin ?? '(none)'}
                tone={
                  authCorsActive.corsAllowCredentials && authCorsActive.corsAllowedOrigin === corsOrigin
                    ? 'danger'
                    : 'info'
                }
              />
              <MetricTile
                label="ACAC: true"
                value={authCorsActive.corsAllowCredentials ? 'YES (LEAK)' : 'NO'}
                tone={authCorsActive.corsAllowCredentials ? 'danger' : 'success'}
              />
            </div>
            <TraceConsole
              title="verifyOutpostRequest + CORS Trace"
              lines={authCorsActive.trace}
              vulnerabilities={authCorsActive.vulnerabilitiesTriggered}
              mode={mode}
            />
          </div>
        </div>
      )}
    </div>
  );
}
