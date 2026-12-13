'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { ArrowRight, Download, Lock, Moon, RefreshCw, Search, Sparkles, Sun, Unlock } from 'lucide-react';
import type { NavTab, SecurityState } from './types';
import { Input } from './ui/input';

interface PaletteAction {
  id: string;
  label: string;
  hint?: string;
  onSelect: () => void;
}

export function CommandPalette({
  open,
  onClose,
  onNavigateTab,
  onRefresh,
  onToggleTheme,
  isDark,
  security,
  lockedDown,
  canToggleLockdown = true,
  hostedMode = false,
  onToggleLockdown,
  onOpenQuickStart,
  onOpenDownloadApps,
}: {
  open: boolean;
  onClose: () => void;
  onNavigateTab: (tab: NavTab) => void;
  onRefresh: () => void;
  onToggleTheme: () => void;
  isDark: boolean;
  security: SecurityState;
  lockedDown?: boolean;
  canToggleLockdown?: boolean;
  hostedMode?: boolean;
  onToggleLockdown: () => void;
  onOpenQuickStart?: () => void;
  onOpenDownloadApps?: () => void;
}) {
  const [query, setQuery] = useState('');
  const isPaused = lockedDown ?? security.lockedDown;

  useEffect(() => {
    if (!open) {
      setQuery('');
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const actions = useMemo<PaletteAction[]>(() => {
    const navs: Array<[NavTab, string, string]> = [
      ['overview', 'Overview', 'Live map & Glassgate Connect status'],
      ['approvals', 'Approvals', 'Approve or decline sensitive actions'],
      ['activity', 'Activity Log', 'Live metadata-first audit log'],
      ['agents', 'Agents', 'Connected AI clients & profile routing'],
      ['events', 'Handoffs', 'Watch your AIs pass work to each other & auto-wake'],
      ['connections', 'Connected Apps', 'Connected apps, custom tools & scope limits'],
      ['memory', 'Memory', 'Memory Vaults, grants, and stateless mode'],
      ['skills', 'Skills', 'Instructions, separate from Memory Vaults'],
      ['profiles', 'Profiles', 'Profiles, memory routing, and the safety ceiling'],
      ['firewall', 'Firewall', 'Separate from Profiles. Inspects requests and replies'],
      ['devices', 'Devices', 'iPhone Face ID & Mac companion'],
      ['people', 'People', 'Members & invite links'],
      ['profile', 'Account Profile', 'Your name, passkeys, recovery codes & sessions'],
      [
        'settings',
        'Settings',
        hostedMode ? 'Guardrails, backups, diagnostics & about' : 'Guardrails, diagnostics, testing & instance settings',
      ],
    ];

    const list: PaletteAction[] = navs.map(([id, label, hint]) => ({
      id: `nav-${id}`,
      label,
      hint,
      onSelect: () => {
        onNavigateTab(id);
        onClose();
      },
    }));

    list.push(
      ...(onOpenDownloadApps
        ? [
            {
              id: 'act-downloads',
              label: 'Download companion apps',
              hint: 'Mac, iPhone & GitHub Releases',
              onSelect: () => {
                onOpenDownloadApps();
                onClose();
              },
            },
          ]
        : []),
      ...(onOpenQuickStart
        ? [
            {
              id: 'act-quickstart',
              label: 'Open Quick Start guide',
              hint: '3 quick wins',
              onSelect: () => {
                onOpenQuickStart();
                onClose();
              },
            },
          ]
        : []),
      {
        id: 'act-refresh',
        label: 'Refresh data',
        hint: 'Sync now',
        onSelect: () => {
          onRefresh();
          onClose();
        },
      },
      {
        id: 'act-theme',
        label: isDark ? 'Switch to Light appearance' : 'Switch to Dark appearance',
        hint: 'Theme',
        onSelect: () => {
          onToggleTheme();
          onClose();
        },
      },
      ...(canToggleLockdown
        ? [
            {
              id: 'act-lockdown',
              label: isPaused ? 'Resume AI Access' : 'Emergency Lockdown (Pause All AI)',
              hint: isPaused ? 'Paused' : 'Kill switch',
              onSelect: () => {
                onToggleLockdown();
                onClose();
              },
            },
          ]
        : []),
    );

    return list;
  }, [
    canToggleLockdown,
    hostedMode,
    isDark,
    isPaused,
    onClose,
    onNavigateTab,
    onOpenDownloadApps,
    onOpenQuickStart,
    onRefresh,
    onToggleLockdown,
    onToggleTheme,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) => a.label.toLowerCase().includes(q) || (a.hint && a.hint.toLowerCase().includes(q)),
    );
  }, [actions, query]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[14vh] px-4" role="dialog" aria-modal="true">
      <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={onClose} />
      <div className="relative z-10 w-full max-w-lg overflow-hidden rounded-xl border border-border bg-card shadow-xl">
        <div className="flex items-center gap-2 border-b border-border px-3.5 py-2.5">
          <Search className="size-4 text-muted-foreground shrink-0" />
          <Input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search pages, profiles, or actions..."
            className="border-0 shadow-none focus-visible:ring-0 px-1 h-8"
          />
          <kbd className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
            ESC
          </kbd>
        </div>
        <div className="max-h-80 overflow-y-auto p-1.5 flex flex-col gap-0.5">
          {filtered.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">No matching results.</div>
          ) : (
            filtered.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={item.onSelect}
                className="w-full flex items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-sm hover:bg-accent transition-colors cursor-pointer"
              >
                <span className="flex items-center gap-2.5 font-medium min-w-0 truncate">
                  {item.id === 'act-lockdown' ? (
                    isPaused ? (
                      <Unlock className="size-4 shrink-0 text-muted-foreground" />
                    ) : (
                      <Lock className="size-4 shrink-0 text-destructive" />
                    )
                  ) : item.id === 'act-theme' ? (
                    isDark ? (
                      <Sun className="size-4 shrink-0 text-muted-foreground" />
                    ) : (
                      <Moon className="size-4 shrink-0 text-muted-foreground" />
                    )
                  ) : item.id === 'act-downloads' ? (
                    <Download className="size-4 shrink-0 text-primary" />
                  ) : item.id === 'act-quickstart' ? (
                    <Sparkles className="size-4 shrink-0 text-primary" />
                  ) : item.id === 'act-refresh' ? (
                    <RefreshCw className="size-4 shrink-0 text-muted-foreground" />
                  ) : (
                    <ArrowRight className="size-4 shrink-0 text-primary/70" />
                  )}
                  <span className="truncate">{item.label}</span>
                </span>
                <span className="text-xs text-muted-foreground shrink-0">{item.hint}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
