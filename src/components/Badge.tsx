import type { ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';
import type { EngineMode, Severity } from '../engine/types';

export function SeverityBadge({ severity }: { severity: Severity | 'low' }) {
  const styles: Record<string, string> = {
    critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    high: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    medium: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    low: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-semibold uppercase tracking-wider border ${styles[severity] ?? styles.medium}`}
    >
      {severity}
    </span>
  );
}

export function ModePill({ mode }: { mode: EngineMode }) {
  return mode === 'head' ? (
    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-rose-500/15 text-rose-300 border border-rose-500/40">
      <ShieldAlert className="w-3.5 h-3.5" />
      HEAD (Vulnerable)
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/40">
      <ShieldCheck className="w-3.5 h-3.5" />
      Patched (Verified)
    </span>
  );
}

export function MetricTile({
  label,
  value,
  tone = 'neutral',
  subtext,
}: {
  label: string;
  value: string | number;
  tone?: 'neutral' | 'danger' | 'success' | 'info' | 'warn';
  subtext?: string;
}) {
  const toneClasses: Record<string, string> = {
    neutral: 'border-slate-800 bg-slate-900/60 text-slate-100',
    danger: 'border-rose-500/40 bg-rose-950/25 text-rose-200',
    success: 'border-emerald-500/40 bg-emerald-950/25 text-emerald-200',
    info: 'border-sky-500/40 bg-sky-950/25 text-sky-200',
    warn: 'border-amber-500/40 bg-amber-950/25 text-amber-200',
  };
  return (
    <div className={`rounded-lg border p-3 ${toneClasses[tone]}`}>
      <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">{label}</div>
      <div className="mt-1 text-base sm:text-lg font-mono font-semibold break-words leading-snug">{value}</div>
      {subtext && <div className="mt-0.5 text-xs text-slate-400">{subtext}</div>}
    </div>
  );
}

export function PanelCard({
  title,
  subtitle,
  badge,
  children,
}: {
  title: string;
  subtitle?: string;
  badge?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="rounded-xl border border-slate-800/90 bg-slate-900/55 shadow-lg shadow-black/25 overflow-hidden">
      <header className="px-4 py-3 border-b border-slate-800/80 bg-slate-900/90 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100 tracking-tight">{title}</h3>
          {subtitle && <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>}
        </div>
        {badge}
      </header>
      <div className="p-4">{children}</div>
    </section>
  );
}

export function TraceConsole({
  title,
  lines,
  vulnerabilities,
  mode,
}: {
  title: string;
  lines: string[];
  vulnerabilities?: string[];
  mode: EngineMode;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#05080f] overflow-hidden">
      <div className="px-3 py-2 border-b border-slate-800/80 flex items-center justify-between gap-2 bg-slate-900/70">
        <div className="flex items-center gap-2 text-xs font-mono text-slate-300">
          <Terminal className="w-3.5 h-3.5 text-sky-400" />
          <span>{title}</span>
        </div>
        <ModePill mode={mode} />
      </div>
      {vulnerabilities && vulnerabilities.length > 0 && (
        <div className="px-3 py-2 bg-rose-950/35 border-b border-rose-500/30 flex flex-wrap items-center gap-2">
          <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
          <span className="text-xs font-mono font-semibold text-rose-300">Triggered:</span>
          {vulnerabilities.map((v) => (
            <span
              key={v}
              className="px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-500/40 text-[11px] font-mono text-rose-200"
            >
              {v}
            </span>
          ))}
        </div>
      )}
      {vulnerabilities && vulnerabilities.length === 0 && (
        <div className="px-3 py-2 bg-emerald-950/25 border-b border-emerald-500/30 flex items-center gap-2">
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span className="text-xs font-mono text-emerald-300">
            Zero vulnerabilities triggered in {mode.toUpperCase()} mode
          </span>
        </div>
      )}
      <ol className="p-3 space-y-1.5 font-mono text-xs text-slate-300 max-h-64 overflow-y-auto">
        {lines.map((line, i) => (
          <li key={i} className="flex gap-2.5 leading-relaxed">
            <span className="text-slate-600 select-none shrink-0 w-5 text-right">{i + 1}.</span>
            <span className="break-words">{line}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}
