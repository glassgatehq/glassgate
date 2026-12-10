'use client';

import React, { useEffect, useRef, useState } from 'react';
import { ChevronDown, Filter, Search, X } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Button } from './button';
import { Input } from './input';

const RECENT_MS = 15 * 60_000;

export function isRecentlySeen(iso: string | null | undefined): boolean {
  if (!iso) return false;
  const ms = new Date(iso).getTime();
  return !Number.isNaN(ms) && Date.now() - ms < RECENT_MS;
}

export function formatLastSeenShort(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Never';
  const diffMs = Date.now() - date.getTime();
  if (diffMs < RECENT_MS) return 'Connected';
  const mins = Math.floor(diffMs / 60_000);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const now = new Date();
  if (date.getFullYear() === now.getFullYear()) {
    return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  }
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

export function LastSeenIndicator({
  state,
  label,
  title,
}: {
  state: 'connected' | 'muted' | 'warning' | 'danger';
  label: string;
  title?: string;
}) {
  const dotClass =
    state === 'connected'
      ? 'bg-emerald-500'
      : state === 'warning'
        ? 'bg-amber-500'
        : state === 'danger'
          ? 'bg-destructive'
          : 'bg-muted-foreground/35';

  return (
    <span
      title={title}
      className="inline-flex items-center gap-2 whitespace-nowrap text-xs font-medium text-foreground/90"
    >
      <span className={cn('size-2 shrink-0 rounded-full', dotClass)} aria-hidden="true" />
      <span className={cn(state === 'muted' && 'text-muted-foreground font-normal')}>{label}</span>
    </span>
  );
}

export function RowTag({
  children,
  tone = 'neutral',
  title,
  onClick,
  className,
}: {
  children: React.ReactNode;
  tone?: 'neutral' | 'warning' | 'danger' | 'accent';
  title?: string;
  onClick?: () => void;
  className?: string;
}) {
  const toneClass =
    tone === 'danger'
      ? 'bg-destructive/10 text-destructive'
      : tone === 'warning'
        ? 'bg-amber-500/12 text-amber-700 dark:text-amber-400'
        : tone === 'accent'
          ? 'bg-primary/10 text-primary'
          : 'bg-muted text-muted-foreground';

  const base = cn(
    'inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium leading-tight',
    toneClass,
    onClick && 'hover:bg-muted-foreground/20 transition-colors cursor-pointer',
    className,
  );

  if (onClick) {
    return (
      <button type="button" title={title} onClick={onClick} className={base}>
        {children}
      </button>
    );
  }
  return (
    <span title={title} className={base}>
      {children}
    </span>
  );
}

export function CountPill({
  filtered,
  total,
  singular,
  plural,
  isFiltered,
}: {
  filtered: number;
  total: number;
  singular: string;
  plural: string;
  isFiltered?: boolean;
}) {
  const noun = total === 1 ? singular : plural;
  const text = isFiltered ? `${filtered} of ${total} ${noun}` : `${total} ${noun}`;
  return (
    <span className="inline-flex items-center rounded-md bg-muted px-2.5 py-1 text-xs font-medium text-muted-foreground tabular-nums">
      {text}
    </span>
  );
}

export function FilterChip({ label, onRemove }: { label: string; onRemove: () => void }) {
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-2 py-0.5 text-xs text-foreground">
      <span>{label}</span>
      <button
        type="button"
        onClick={onRemove}
        aria-label={`Remove filter ${label}`}
        className="rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground cursor-pointer"
      >
        <X className="size-3" />
      </button>
    </span>
  );
}

export function ResourceSearchInput({
  value,
  onChange,
  placeholder,
  ariaLabel,
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  ariaLabel: string;
  className?: string;
}) {
  return (
    <div className={cn('relative flex-1 min-w-[180px]', className)}>
      <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
      <Input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel}
        className="h-9 bg-background pl-9 pr-8 text-sm"
      />
      {value && (
        <button
          type="button"
          onClick={() => onChange('')}
          aria-label="Clear search"
          className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground cursor-pointer"
        >
          <X className="size-3.5" />
        </button>
      )}
    </div>
  );
}

export function FilterDropdown({
  activeCount,
  onReset,
  children,
}: {
  activeCount: number;
  onReset: () => void;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (wrapRef.current?.contains(e.target as Node)) return;
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  return (
    <div ref={wrapRef} className="relative">
      <Button
        type="button"
        variant="outline"
        size="sm"
        aria-expanded={open}
        aria-haspopup="dialog"
        onClick={() => setOpen((v) => !v)}
        className={cn(
          'h-9 gap-2 px-3 text-xs font-medium',
          activeCount > 0 && 'border-primary/40 bg-primary/[0.04] text-foreground',
        )}
      >
        <Filter className="size-3.5 text-muted-foreground" />
        <span>Filters</span>
        {activeCount > 0 && (
          <span className="inline-flex size-4 items-center justify-center rounded-full bg-primary text-[10px] font-semibold text-primary-foreground tabular-nums">
            {activeCount}
          </span>
        )}
        <ChevronDown className={cn('size-3.5 text-muted-foreground transition-transform', open && 'rotate-180')} />
      </Button>

      {open && (
        <div className="absolute left-0 sm:left-auto sm:right-0 top-full z-40 mt-1.5 w-[min(18rem,calc(100vw-2rem))] rounded-xl border border-border bg-popover p-4 text-popover-foreground shadow-lg">
          <div className="flex flex-col gap-3.5">{children}</div>
          <div className="mt-4 flex items-center justify-between border-t border-border pt-3">
            <button
              type="button"
              disabled={activeCount === 0}
              onClick={onReset}
              className="text-xs font-medium text-muted-foreground hover:text-foreground disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
            >
              Reset filters
            </button>
            <Button type="button" size="sm" variant="outline" className="h-7 px-2.5 text-xs" onClick={() => setOpen(false)}>
              Done
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

export interface HeaderActionMenuItem {
  label: string;
  description?: string;
  icon?: React.ReactNode;
  onSelect: () => void;
  separatorBefore?: boolean;
}

export function HeaderActionMenu({
  label,
  items,
}: {
  label: string;
  items: HeaderActionMenuItem[];
}) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (wrapRef.current?.contains(e.target as Node)) return;
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  return (
    <div ref={wrapRef} className="relative shrink-0">
      <Button
        type="button"
        size="default"
        aria-expanded={open}
        aria-haspopup="menu"
        onClick={() => setOpen((v) => !v)}
        className="h-9 gap-2 px-3.5 text-sm"
      >
        <span>{label}</span>
        <ChevronDown className={cn('size-3.5 opacity-80 transition-transform', open && 'rotate-180')} />
      </Button>

      {open && (
        <div
          role="menu"
          className="absolute right-0 top-full z-40 mt-1.5 w-[min(16rem,calc(100vw-2rem))] overflow-hidden rounded-xl border border-border bg-popover p-1.5 text-popover-foreground shadow-lg"
        >
          {items.map((item, idx) => (
            <React.Fragment key={`${item.label}-${idx}`}>
              {item.separatorBefore && <div className="my-1 h-px bg-border" />}
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setOpen(false);
                  item.onSelect();
                }}
                className="flex w-full items-start gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors hover:bg-muted/70 cursor-pointer"
              >
                {item.icon && <span className="mt-0.5 shrink-0 text-muted-foreground [&_svg]:size-4">{item.icon}</span>}
                <span className="min-w-0 flex-1">
                  <span className="block text-xs font-medium text-foreground">{item.label}</span>
                  {item.description && (
                    <span className="block truncate text-[11px] text-muted-foreground">{item.description}</span>
                  )}
                </span>
              </button>
            </React.Fragment>
          ))}
        </div>
      )}
    </div>
  );
}
