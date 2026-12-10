'use client';

import React from 'react';
import { Check, CheckCircle2, Clock, Copy, Loader2, MinusCircle, XCircle } from 'lucide-react';
import { cn } from '@/lib/utils';

type StatusTone = 'active' | 'muted' | 'warning' | 'danger';

const STATUS_TONES: Record<StatusTone, string> = {
  active: 'border-emerald-500/20 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  muted: 'border-border bg-muted/60 text-muted-foreground',
  warning: 'border-amber-500/20 bg-amber-500/10 text-amber-700 dark:text-amber-400',
  danger: 'border-destructive/20 bg-destructive/10 text-destructive',
};

/**
 * Refined status pill with crisp icon + soft semantic tint.
 */
export function StatusPill({
  label,
  tone = 'active',
  spinning = false,
  className,
}: {
  label: string;
  tone?: StatusTone;
  spinning?: boolean;
  className?: string;
}) {
  const Icon =
    tone === 'active'
      ? CheckCircle2
      : tone === 'danger'
        ? XCircle
        : tone === 'warning'
          ? Clock
          : MinusCircle;

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium',
        STATUS_TONES[tone],
        className,
      )}
    >
      {spinning ? <Loader2 className="size-3.5 animate-spin" /> : <Icon className="size-3.5 shrink-0" />}
      {label}
    </span>
  );
}

/** A monospace "pull URL / identifier" cell with an inline copy affordance. */
export function MonoRef({ value, className }: { value: string; className?: string }) {
  const [copied, setCopied] = React.useState(false);
  return (
    <button
      type="button"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          setTimeout(() => setCopied(false), 1400);
        } catch {
          // ignore
        }
      }}
      className={cn(
        'group inline-flex max-w-full items-center gap-1.5 rounded-md px-1.5 py-0.5 font-mono text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground cursor-pointer',
        className,
      )}
      title="Click to copy"
    >
      {copied ? (
        <Check className="size-3 shrink-0 text-success" />
      ) : (
        <Copy className="size-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-100" />
      )}
      <span className="truncate">{value}</span>
    </button>
  );
}

export interface DataColumn {
  key: string;
  header: string;
  /** Tailwind width / grow classes for this column. */
  className?: string;
  align?: 'left' | 'right';
}

/**
 * A clean, borderless data table matching the Chainguard registry look:
 * light header row, generous row height, hover highlight, divider lines.
 */
export function DataList<T extends { id: string }>({
  columns,
  rows,
  renderCell,
  onRowClick,
  empty,
  className,
}: {
  columns: DataColumn[];
  rows: T[];
  renderCell: (row: T, columnKey: string) => React.ReactNode;
  onRowClick?: (row: T) => void;
  empty?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn('overflow-hidden rounded-xl border border-border bg-card', className)}>
      <div
        className="grid items-center gap-4 border-b border-border px-5 py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground"
        style={{ gridTemplateColumns: columns.map((c) => c.className ?? '1fr').join(' ') }}
      >
        {columns.map((c) => (
          <div key={c.key} className={cn(c.align === 'right' && 'text-right')}>
            {c.header}
          </div>
        ))}
      </div>

      {rows.length === 0 ? (
        <div className="px-5 py-8 text-center text-sm text-muted-foreground">{empty ?? 'Nothing here yet.'}</div>
      ) : (
        <div className="divide-y divide-border">
          {rows.map((row) => (
            <div
              key={row.id}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
              className={cn(
                'grid items-center gap-4 px-5 py-3 text-sm transition-colors',
                onRowClick && 'cursor-pointer hover:bg-muted/40',
              )}
              style={{ gridTemplateColumns: columns.map((c) => c.className ?? '1fr').join(' ') }}
            >
              {columns.map((c) => (
                <div key={c.key} className={cn('min-w-0', c.align === 'right' && 'text-right')}>
                  {renderCell(row, c.key)}
                </div>
              ))}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
