'use client';

import React from 'react';
import { BrandMark, BrandWordmark } from './ui/BrandIcon';
import { Skeleton } from './ui/skeleton';

const NAV_GROUPS = [
  ['w-20', 'w-22', 'w-24'],
  ['w-16', 'w-28', 'w-18', 'w-14'],
  ['w-18', 'w-16', 'w-18'],
];

const ACTIVITY_ROWS = ['w-64', 'w-52', 'w-72', 'w-48'];

export function BrandLoadingScreen({
  label = 'Loading glassgate...',
}: {
  label?: string;
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      aria-label={label}
      data-testid="auth-loading"
      className="min-h-screen flex bg-background text-foreground"
    >
      <span className="sr-only">{label}</span>

      {/* Desktop Sidebar Skeleton */}
      <aside
        aria-hidden="true"
        className="hidden md:block w-60 shrink-0 border-r border-border bg-sidebar"
      >
        <div className="sticky top-0 flex h-screen flex-col justify-between p-4">
          <div className="flex flex-col gap-5">
            <div className="flex items-center justify-between gap-2 px-1 py-0.5">
              <div className="flex items-center gap-2 opacity-85">
                <BrandMark className="size-7 shrink-0" />
                <BrandWordmark size="sm" />
              </div>
              <Skeleton className="h-6 w-9 rounded-md" />
            </div>

            <nav className="flex flex-col gap-3">
              {NAV_GROUPS.map((items, gi) => (
                <div
                  key={gi}
                  className={`flex flex-col gap-1 ${gi > 0 ? 'border-t border-border/60 pt-3' : ''}`}
                >
                  {items.map((widthClass, ii) => (
                    <div
                      key={ii}
                      className={`flex items-center gap-2.5 rounded-lg px-3 py-1.5 ${
                        gi === 0 && ii === 0 ? 'bg-muted/50' : ''
                      }`}
                    >
                      <Skeleton className="size-4 shrink-0 rounded" />
                      <Skeleton className={`h-3.5 ${widthClass}`} />
                    </div>
                  ))}
                </div>
              ))}
            </nav>
          </div>

          {/* Bottom Profile Skeleton */}
          <div className="border-t border-border/60 pt-3">
            <div className="flex items-center justify-between gap-2 px-2.5 py-2">
              <div className="flex min-w-0 items-center gap-2.5">
                <Skeleton className="size-7 shrink-0 rounded-full" />
                <div className="flex flex-col gap-1.5">
                  <Skeleton className="h-3 w-20" />
                  <Skeleton className="h-2.5 w-28" />
                </div>
              </div>
              <Skeleton className="size-3.5 shrink-0" />
            </div>
          </div>
        </div>
      </aside>

      {/* Main Column Skeleton */}
      <div aria-hidden="true" className="flex min-w-0 flex-1 flex-col bg-background">
        {/* Mobile Header Skeleton */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-border bg-background/85 px-4 py-3 md:hidden">
          <div className="flex items-center gap-2.5">
            <Skeleton className="size-7 rounded-md" />
            <Skeleton className="h-4 w-28" />
          </div>
          <Skeleton className="h-8 w-20 rounded-md" />
        </header>

        <main className="flex-1 min-w-0">
          <div className="mx-auto max-w-5xl px-4 py-5 sm:px-8 sm:py-8 flex flex-col gap-7">
            {/* Header */}
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="flex flex-col gap-2">
                <Skeleton className="h-7 w-44" />
                <Skeleton className="h-4 w-72 max-w-[75vw]" />
              </div>
              <Skeleton className="h-8 w-28 rounded-lg" />
            </div>

            {/* Gateway Topology Skeleton */}
            <div className="rounded-2xl border border-border bg-card overflow-hidden">
              <div className="flex items-center justify-between gap-3 border-b border-border/70 px-5 py-3 bg-muted/20">
                <Skeleton className="h-4 w-36" />
                <div className="flex items-center gap-2">
                  <Skeleton className="h-4 w-16" />
                  <Skeleton className="h-6 w-14 rounded-md" />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 items-center gap-6 px-5 py-8 sm:px-8 sm:py-10">
                <div className="flex flex-col gap-2.5">
                  <div className="flex items-center gap-2.5 rounded-xl border border-border/60 bg-background/60 px-3 py-2.5">
                    <Skeleton className="size-7 shrink-0 rounded-lg" />
                    <div className="flex flex-1 flex-col gap-1.5">
                      <Skeleton className="h-3 w-24" />
                      <Skeleton className="h-2.5 w-16" />
                    </div>
                  </div>
                  <div className="flex items-center gap-2.5 rounded-xl border border-border/60 bg-background/60 px-3 py-2.5">
                    <Skeleton className="size-7 shrink-0 rounded-lg" />
                    <div className="flex flex-1 flex-col gap-1.5">
                      <Skeleton className="h-3 w-20" />
                      <Skeleton className="h-2.5 w-14" />
                    </div>
                  </div>
                </div>

                <div className="flex justify-center">
                  <div className="flex flex-col items-center gap-2.5 rounded-2xl border border-border/70 bg-muted/20 px-6 py-5">
                    <Skeleton className="size-10 rounded-xl" />
                    <Skeleton className="h-3.5 w-20" />
                    <Skeleton className="h-2.5 w-28" />
                  </div>
                </div>

                <div className="flex flex-col gap-2.5">
                  <div className="flex items-center gap-2.5 rounded-xl border border-border/60 bg-background/60 px-3 py-2.5">
                    <Skeleton className="size-7 shrink-0 rounded-lg" />
                    <div className="flex flex-1 flex-col gap-1.5">
                      <Skeleton className="h-3 w-22" />
                      <Skeleton className="h-2.5 w-16" />
                    </div>
                  </div>
                  <div className="flex items-center gap-2.5 rounded-xl border border-border/60 bg-background/60 px-3 py-2.5">
                    <Skeleton className="size-7 shrink-0 rounded-lg" />
                    <div className="flex flex-1 flex-col gap-1.5">
                      <Skeleton className="h-3 w-24" />
                      <Skeleton className="h-2.5 w-14" />
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* 5-Stat Summary Strip Skeleton */}
            <div className="grid grid-cols-2 lg:grid-cols-5 gap-px rounded-xl border border-border/80 bg-border/60 overflow-hidden">
              {Array.from({ length: 5 }).map((_, idx) => (
                <div
                  key={idx}
                  className={`bg-card px-4 py-3.5 sm:px-5 ${
                    idx === 4 ? 'col-span-2 lg:col-span-1' : ''
                  }`}
                >
                  <Skeleton className="h-6 w-10" />
                  <Skeleton className="mt-2 h-3 w-20" />
                </div>
              ))}
            </div>

            {/* Recent Activity List Skeleton */}
            <div className="flex flex-col gap-3">
              <div className="flex items-center justify-between">
                <Skeleton className="h-4 w-28" />
                <Skeleton className="h-3.5 w-16" />
              </div>
              <div className="divide-y divide-border/70 border-t border-b border-border/70">
                {ACTIVITY_ROWS.map((widthClass, idx) => (
                  <div key={idx} className="flex items-center justify-between gap-3 py-3.5">
                    <Skeleton className={`h-4 max-w-[70%] ${widthClass}`} />
                    <Skeleton className="h-3 w-14 shrink-0" />
                  </div>
                ))}
              </div>
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}
