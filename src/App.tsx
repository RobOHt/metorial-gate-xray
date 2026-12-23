import { useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Cpu,
  FileCode2,
  Github,
  Lock,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Webhook,
} from 'lucide-react';
import { CosmosTab } from './components/CosmosTab';
import { EvalsPatchesTab } from './components/EvalsPatchesTab';
import { OutpostTab } from './components/OutpostTab';
import { RustGoTab } from './components/RustGoTab';
import { SignalTab } from './components/SignalTab';
import { VERIFIED_PATCHES } from './data/patchesData';
import type { EngineMode } from './engine/types';

type TabId = 'outpost' | 'cosmos' | 'signal' | 'rust-go' | 'evals';

const TABS: Array<{ id: TabId; label: string; sub: string; icon: typeof Lock }> = [
  { id: 'outpost', label: 'Outpost MCP Proxy', sub: 'TypeScript · a664c95', icon: Radio },
  { id: 'cosmos', label: 'Cosmos Go + Vault', sub: 'Go · gRPC · 251381f', icon: Lock },
  { id: 'signal', label: 'Signal Webhooks', sub: 'TypeScript · b90112b', icon: Webhook },
  { id: 'rust-go', label: 'Rust & Go Infra', sub: '6 Repos · OCI/SAS/SDK', icon: Cpu },
  { id: 'evals', label: '60-Case Evals & Patches', sub: 'TS/Py Parity · 9 Diffs', icon: FileCode2 },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('outpost');
  const [mode, setMode] = useState<EngineMode>('head');

  return (
    <div className="min-h-screen bg-[#070b12] text-slate-100 flex flex-col">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#070b12]/95 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-sky-500/25 to-emerald-500/20 border border-sky-500/40 flex items-center justify-center">
              <Activity className="w-5 h-5 text-sky-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-white">Metorial Gate X-Ray</h1>
                <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[10px] font-mono text-slate-300">
                  Simulation · 9 Repos · 9 Patches
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Interactive HEAD vs Patched verification workbench for Metorial&apos;s Outpost MCP proxy, Cosmos Go/Vault fleet, Signal webhooks, and Rust/Go infra
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {/* Global Mode Switch */}
            <div
              role="group"
              aria-label="Simulation engine mode"
              className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5"
            >
              <button
                type="button"
                onClick={() => setMode('head')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-mono font-semibold transition-colors cursor-pointer ${
                  mode === 'head'
                    ? 'bg-rose-500/20 text-rose-200 border border-rose-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                Current HEAD
              </button>
              <button
                type="button"
                onClick={() => setMode('patched')}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-mono font-semibold transition-colors cursor-pointer ${
                  mode === 'patched'
                    ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Patched
              </button>
            </div>

            <a
              href="https://github.com/RobOHt/metorial-gate-xray"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 hover:border-slate-700 text-xs font-mono text-slate-300"
            >
              <Github className="w-3.5 h-3.5" />
              GitHub
            </a>
          </div>
        </div>

        {/* Tab Strip */}
        <div className="max-w-7xl mx-auto px-4 sm:px-6 pb-2.5 flex gap-2 overflow-x-auto">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`shrink-0 flex items-center gap-2.5 px-3.5 py-2 rounded-lg border text-left transition-colors cursor-pointer ${
                  active
                    ? 'bg-slate-800/90 border-sky-500/50 text-white'
                    : 'bg-slate-900/40 border-slate-800/80 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                }`}
              >
                <Icon className={`w-4 h-4 ${active ? 'text-sky-400' : 'text-slate-500'}`} />
                <div>
                  <div className="text-xs font-semibold leading-none">{tab.label}</div>
                  <div className="text-[10px] font-mono text-slate-500 mt-1 leading-none">{tab.sub}</div>
                </div>
              </button>
            );
          })}
        </div>
      </header>

      <div className="border-b border-amber-500/30 bg-amber-500/10">
        <p className="max-w-7xl mx-auto px-4 sm:px-6 py-3 text-sm text-amber-100 leading-relaxed">
          This page is a simulation written in TypeScript. It does not run Metorial&apos;s code, and its other tabs have not been checked against running
          services. For the batch and gzip finding,{' '}
          <a href="./outpost/" className="font-semibold underline underline-offset-2">
            this page runs Outpost&apos;s real adapter
          </a>{' '}
          before and after the fix.
        </p>
      </div>

      {/* Main Content */}
      <main className="max-w-7xl w-full mx-auto px-4 sm:px-6 py-5 flex-1">
        {activeTab === 'outpost' && <OutpostTab mode={mode} />}
        {activeTab === 'cosmos' && <CosmosTab mode={mode} />}
        {activeTab === 'signal' && <SignalTab mode={mode} />}
        {activeTab === 'rust-go' && <RustGoTab mode={mode} />}
        {activeTab === 'evals' && <EvalsPatchesTab />}
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/80 bg-slate-950/80">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 font-mono">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>
              All {VERIFIED_PATCHES.length} diffs apply cleanly. Only the Outpost diff has been run against its repo's own tests.
            </span>
          </div>
          <span>Built by Robin Zhong · github.com/RobOHt/metorial-gate-xray</span>
        </div>
      </footer>
    </div>
  );
}
