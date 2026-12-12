'use client';

import React, { useState } from 'react';
import { AlertTriangle, Check, ChevronDown, ChevronUp, Plug, X } from 'lucide-react';
import type { BundledFlaggedToolItem, FlaggedToolAppBundle } from '../lib/flagged-tools';
import { BrandIcon, resolveConnectionBrand } from './ui/BrandIcon';
import { Button } from './ui/button';
import { RowTag } from './ui/resource-list';

export function FlaggedToolBundles({
  bundles,
  canReview = true,
  defaultExpandLimit = 4,
  compact = false,
  onAcceptAll,
  onBlockAll,
  onReviewTool,
}: {
  bundles: FlaggedToolAppBundle[];
  canReview?: boolean;
  defaultExpandLimit?: number;
  compact?: boolean;
  onAcceptAll: (bundle: FlaggedToolAppBundle) => Promise<void>;
  onBlockAll: (bundle: FlaggedToolAppBundle) => Promise<void>;
  onReviewTool: (tool: BundledFlaggedToolItem, decision: 'approve' | 'block') => Promise<void>;
}) {
  const [expandedKeys, setExpandedKeys] = useState<Record<string, boolean>>({});
  const [busyBundles, setBusyBundles] = useState<Record<string, 'approve' | 'block'>>({});
  const [busyTools, setBusyTools] = useState<Record<string, 'approve' | 'block'>>({});

  if (bundles.length === 0) return null;

  const isBundleExpanded = (bundle: FlaggedToolAppBundle): boolean => {
    if (bundle.key in expandedKeys) return Boolean(expandedKeys[bundle.key]);
    return bundles.length === 1 && bundle.tools.length <= defaultExpandLimit;
  };

  return (
    <div className="flex flex-col gap-2.5" data-testid="flagged-tool-bundles">
      {bundles.map((bundle) => {
        const expanded = isBundleExpanded(bundle);
        const bundleBusy = busyBundles[bundle.key];
        const brand = resolveConnectionBrand({
          provider: bundle.provider,
          base_url: bundle.baseUrl,
          server_metadata: bundle.serverMetadata,
        });
        const totalTools = bundle.tools.length;
        const hasPending = bundle.pendingCount > 0;
        const approveCount = hasPending ? bundle.pendingCount : totalTools;
        const acceptAllLabel =
          approveCount === 1
            ? 'Allow tool'
            : hasPending
              ? `Accept all (${approveCount})`
              : `Allow all (${approveCount})`;
        const blockAllLabel =
          bundle.pendingCount === 1 ? 'Keep blocked' : `Block all (${bundle.pendingCount})`;

        const previewNames = bundle.tools
          .slice(0, 4)
          .map((t) => t.rawToolName)
          .join(', ');
        const remainingPreview = totalTools > 4 ? ` +${totalTools - 4} more` : '';

        return (
          <div
            key={bundle.key}
            data-testid={`flagged-tool-bundle-${bundle.connectionId ?? bundle.provider}`}
            className="overflow-hidden rounded-xl border border-amber-500/35 bg-card"
          >
            {/* App Bundle Header */}
            <div
              className={`flex flex-col gap-2.5 ${
                compact
                  ? 'px-3 py-2.5'
                  : 'px-3.5 py-3 sm:flex-row sm:items-center sm:justify-between'
              }`}
            >
              <button
                type="button"
                aria-expanded={expanded}
                onClick={() =>
                  setExpandedKeys((prev) => ({
                    ...prev,
                    [bundle.key]: !expanded,
                  }))
                }
                className="flex items-start gap-2.5 min-w-0 flex-1 text-left cursor-pointer"
              >
                <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-white/95 dark:bg-muted/60 p-1.5">
                  <BrandIcon
                    name={bundle.appName}
                    domain={brand.domain}
                    simpleIconSlug={brand.simpleIconSlug}
                    iconUrl={brand.iconUrl}
                    fallbackIcon={<Plug className="size-4" />}
                    className="size-4"
                  />
                </div>
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-xs font-semibold text-foreground truncate">{bundle.appName}</span>
                    <RowTag tone={hasPending ? 'warning' : 'danger'}>
                      {hasPending
                        ? `${bundle.pendingCount} ${bundle.pendingCount === 1 ? 'tool' : 'tools'} held`
                        : `${bundle.blockedCount} blocked`}
                    </RowTag>
                    {hasPending && bundle.blockedCount > 0 && (
                      <RowTag tone="danger">{bundle.blockedCount} blocked</RowTag>
                    )}
                    {bundle.mutatedCount > 0 && (
                      <RowTag tone="warning">Description changed</RowTag>
                    )}
                  </div>
                  <div className="flex items-center gap-1 text-[11px] text-muted-foreground min-w-0">
                    <span className="truncate font-mono">{previewNames}</span>
                    {remainingPreview && <span className="shrink-0">{remainingPreview}</span>}
                  </div>
                </div>
              </button>

              <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                {canReview && (
                  <>
                    <Button
                      type="button"
                      size="sm"
                      data-testid={`accept-all-tools-${bundle.connectionId ?? bundle.provider}`}
                      disabled={Boolean(bundleBusy)}
                      onClick={async () => {
                        setBusyBundles((prev) => ({ ...prev, [bundle.key]: 'approve' }));
                        try {
                          await onAcceptAll(bundle);
                        } finally {
                          setBusyBundles((prev) => {
                            const next = { ...prev };
                            delete next[bundle.key];
                            return next;
                          });
                        }
                      }}
                      className="h-7 px-2.5 text-xs"
                    >
                      <Check className="size-3.5" />
                      {bundleBusy === 'approve' ? 'Accepting…' : acceptAllLabel}
                    </Button>
                    {hasPending && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        data-testid={`block-all-tools-${bundle.connectionId ?? bundle.provider}`}
                        disabled={Boolean(bundleBusy)}
                        onClick={async () => {
                          setBusyBundles((prev) => ({ ...prev, [bundle.key]: 'block' }));
                          try {
                            await onBlockAll(bundle);
                          } finally {
                            setBusyBundles((prev) => {
                              const next = { ...prev };
                              delete next[bundle.key];
                              return next;
                            });
                          }
                        }}
                        className="h-7 px-2.5 text-xs"
                      >
                        <X className="size-3.5" />
                        {bundleBusy === 'block' ? 'Blocking…' : blockAllLabel}
                      </Button>
                    )}
                  </>
                )}
                <button
                  type="button"
                  aria-label={expanded ? `Hide tools for ${bundle.appName}` : `Show tools for ${bundle.appName}`}
                  onClick={() =>
                    setExpandedKeys((prev) => ({
                      ...prev,
                      [bundle.key]: !expanded,
                    }))
                  }
                  className="inline-flex h-7 items-center gap-1 rounded-md px-2 text-[11px] font-medium text-muted-foreground hover:bg-muted/60 hover:text-foreground transition-colors cursor-pointer"
                >
                  <span>{expanded ? 'Hide' : `Inspect (${totalTools})`}</span>
                  {expanded ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
                </button>
              </div>
            </div>

            {/* Individual Scanned Tools inside this App Bundle */}
            {expanded && (
              <div className="divide-y divide-border/70 border-t border-border/70 bg-muted/15 max-h-[360px] overflow-y-auto">
                {bundle.tools.map((t) => {
                  const isBlocked = t.firewallStatus === 'blocked';
                  const toolBusy = busyTools[t.key] || bundleBusy;
                  return (
                    <div
                      key={t.key}
                      className={`flex flex-col gap-2 ${compact ? 'px-3 py-2' : 'px-3.5 py-2.5'} sm:flex-row sm:items-start sm:justify-between`}
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5 text-xs">
                          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-foreground">
                            {t.rawToolName}
                          </code>
                          <RowTag tone={isBlocked ? 'danger' : 'warning'}>
                            {isBlocked
                              ? 'Blocked'
                              : t.firewallStatus === 'schema_mutated'
                                ? 'Description changed'
                                : 'Flagged by Safety Shield'}
                          </RowTag>
                        </div>
                        {t.findings.length > 0 ? (
                          <ul className="space-y-0.5 text-[11px] text-muted-foreground">
                            {t.findings.slice(0, 3).map((f, idx) => (
                              <li key={idx} className="flex items-start gap-1">
                                <AlertTriangle className="size-3 mt-0.5 shrink-0 text-amber-500/80" />
                                <span>{f.detail ?? f.code ?? 'Flagged by Safety Shield'}</span>
                              </li>
                            ))}
                          </ul>
                        ) : t.description ? (
                          <p className="text-[11px] text-muted-foreground line-clamp-2">{t.description}</p>
                        ) : (
                          <p className="text-[11px] text-muted-foreground">
                            Safety Shield held this tool definition for review.
                          </p>
                        )}
                      </div>

                      {canReview && (
                        <div className="flex items-center gap-1.5 shrink-0">
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={Boolean(toolBusy)}
                            onClick={async () => {
                              setBusyTools((prev) => ({ ...prev, [t.key]: 'approve' }));
                              try {
                                await onReviewTool(t, 'approve');
                              } finally {
                                setBusyTools((prev) => {
                                  const next = { ...prev };
                                  delete next[t.key];
                                  return next;
                                });
                              }
                            }}
                            className="h-7 px-2 text-[11px]"
                          >
                            <Check className="size-3" />
                            {busyTools[t.key] === 'approve' ? 'Allowing…' : 'Allow'}
                          </Button>
                          {!isBlocked && (
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              disabled={Boolean(toolBusy)}
                              onClick={async () => {
                                setBusyTools((prev) => ({ ...prev, [t.key]: 'block' }));
                                try {
                                  await onReviewTool(t, 'block');
                                } finally {
                                  setBusyTools((prev) => {
                                    const next = { ...prev };
                                    delete next[t.key];
                                    return next;
                                  });
                                }
                              }}
                              className="h-7 px-2 text-[11px] text-muted-foreground hover:text-destructive"
                            >
                              <X className="size-3" />
                              {busyTools[t.key] === 'block' ? 'Blocking…' : 'Block'}
                            </Button>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
