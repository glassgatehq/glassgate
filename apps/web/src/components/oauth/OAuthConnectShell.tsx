'use client';

import React from 'react';
import { Check, X } from 'lucide-react';
import { BrandMark, BrandWordmark } from '../ui/BrandIcon';
import { cn } from '@/lib/utils';

export type OAuthBridgeStatus = 'idle' | 'connecting' | 'success' | 'error';

export function OAuthStage({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <main
      className={cn(
        'relative min-h-screen bg-background gg-oauth-canvas flex flex-col items-center justify-center px-4 py-8 sm:py-12 overflow-x-hidden',
        className,
      )}
    >
      {/* Whisper-soft Glassgate zenith glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 -top-48 h-[420px] bg-[radial-gradient(ellipse_55%_60%_at_50%_0%,rgba(109,40,217,0.08),transparent_72%)] dark:bg-[radial-gradient(ellipse_55%_60%_at_50%_0%,rgba(139,92,246,0.14),transparent_72%)]"
      />
      <div className="relative z-10 w-full flex flex-col items-center">{children}</div>
    </main>
  );
}

export function OAuthCard({
  children,
  size = 'compact',
  className,
}: {
  children: React.ReactNode;
  size?: 'compact' | 'default';
  className?: string;
}) {
  return (
    <div
      className={cn(
        'relative w-full rounded-[24px] border border-border/80 bg-card text-card-foreground overflow-hidden flex flex-col',
        'shadow-[0_24px_64px_-24px_rgba(15,13,28,0.13),0_4px_16px_-4px_rgba(15,13,28,0.05)] dark:shadow-[0_24px_64px_-20px_rgba(0,0,0,0.65)]',
        size === 'compact' ? 'max-w-[424px]' : 'max-w-[468px]',
        className,
      )}
    >
      {children}
    </div>
  );
}

export function OAuthIconTile({
  children,
  size = 'lg',
  className,
}: {
  children: React.ReactNode;
  size?: 'md' | 'lg';
  className?: string;
}) {
  return (
    <div
      className={cn(
        'relative flex shrink-0 items-center justify-center bg-white dark:bg-[#f4f4f7] text-zinc-800',
        'border border-black/[0.07] dark:border-white/20',
        'shadow-[0_12px_30px_-8px_rgba(15,13,28,0.15),0_2px_6px_-1px_rgba(15,13,28,0.06),inset_0_1px_0_rgba(255,255,255,0.95)]',
        'dark:shadow-[0_14px_32px_-8px_rgba(0,0,0,0.65),0_0_0_1px_rgba(255,255,255,0.08)]',
        size === 'lg' ? 'size-[62px] rounded-[18px]' : 'size-[52px] rounded-[15px]',
        className,
      )}
    >
      {children}
    </div>
  );
}

export function OAuthGlassgateTile({ size = 'lg' }: { size?: 'md' | 'lg' }) {
  return (
    <OAuthIconTile size={size}>
      <BrandMark className={cn('!text-[#6d28d9]', size === 'lg' ? 'size-7' : 'size-6')} />
    </OAuthIconTile>
  );
}

function OAuthBridge({ status }: { status: OAuthBridgeStatus }) {
  if (status === 'success') {
    return (
      <div className="flex w-14 shrink-0 items-center justify-center" aria-hidden="true">
        <div className="gg-oauth-pop flex size-9 items-center justify-center rounded-full bg-emerald-600 dark:bg-emerald-500 text-white shadow-sm ring-[5px] ring-emerald-500/15">
          <Check className="size-[18px]" strokeWidth={2.75} />
        </div>
      </div>
    );
  }

  if (status === 'error') {
    return (
      <div className="flex w-14 shrink-0 items-center justify-center" aria-hidden="true">
        <div className="gg-oauth-pop flex size-9 items-center justify-center rounded-full bg-zinc-600 dark:bg-zinc-600 text-white shadow-sm ring-[5px] ring-zinc-500/15">
          <X className="size-[18px]" strokeWidth={2.5} />
        </div>
      </div>
    );
  }

  const isActive = status === 'connecting';

  return (
    <div className="flex w-14 shrink-0 flex-col items-center justify-center gap-2 px-1" aria-hidden="true">
      {/* Left -> right stream */}
      <div className="relative h-[2px] w-full overflow-hidden rounded-full bg-foreground/[0.09] dark:bg-white/[0.12]">
        <div
          className={cn(
            'absolute inset-y-0 w-8 rounded-full bg-gradient-to-r from-transparent via-primary to-transparent',
            isActive ? 'gg-oauth-beam-ltr-fast' : 'gg-oauth-beam-ltr',
          )}
        />
      </div>
      {/* Right -> left stream */}
      <div className="relative h-[2px] w-full overflow-hidden rounded-full bg-foreground/[0.09] dark:bg-white/[0.12]">
        <div
          className={cn(
            'absolute inset-y-0 w-8 rounded-full bg-gradient-to-r from-transparent to-transparent',
            isActive
              ? 'gg-oauth-beam-rtl-fast via-foreground/80 dark:via-white/85'
              : 'gg-oauth-beam-rtl via-foreground/60 dark:via-white/65',
          )}
        />
      </div>
    </div>
  );
}

const HERO_WASH: Record<OAuthBridgeStatus, string> = {
  idle: 'bg-[radial-gradient(ellipse_95%_82%_at_50%_-15%,rgba(109,40,217,0.15),rgba(24,24,27,0.055)_52%,transparent_100%)] dark:bg-[radial-gradient(ellipse_95%_82%_at_50%_-15%,rgba(139,92,246,0.25),rgba(255,255,255,0.04)_52%,transparent_100%)]',
  connecting:
    'bg-[radial-gradient(ellipse_95%_82%_at_50%_-15%,rgba(109,40,217,0.17),rgba(24,24,27,0.06)_52%,transparent_100%)] dark:bg-[radial-gradient(ellipse_95%_82%_at_50%_-15%,rgba(139,92,246,0.28),rgba(255,255,255,0.04)_52%,transparent_100%)]',
  success:
    'bg-[radial-gradient(ellipse_95%_82%_at_50%_-15%,rgba(22,163,74,0.15),rgba(109,40,217,0.045)_55%,transparent_100%)] dark:bg-[radial-gradient(ellipse_95%_82%_at_50%_-15%,rgba(34,197,94,0.22),rgba(139,92,246,0.06)_55%,transparent_100%)]',
  error:
    'bg-[radial-gradient(ellipse_95%_82%_at_50%_-15%,rgba(113,113,122,0.18),rgba(220,38,38,0.05)_55%,transparent_100%)] dark:bg-[radial-gradient(ellipse_95%_82%_at_50%_-15%,rgba(161,161,170,0.20),rgba(239,68,68,0.07)_55%,transparent_100%)]',
};

export function OAuthHero({
  leftTile,
  rightTile,
  status = 'idle',
  title,
  subtitle,
  compact = false,
  className,
}: {
  leftTile: React.ReactNode;
  rightTile: React.ReactNode;
  status?: OAuthBridgeStatus;
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  compact?: boolean;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'relative flex flex-col items-center text-center',
        compact ? 'px-5 pt-7 pb-4' : 'px-6 pt-10 pb-6',
        className,
      )}
    >
      {/* Signature Glassgate frosted prism top wash */}
      <div
        aria-hidden="true"
        className={cn('pointer-events-none absolute inset-x-0 top-0 h-44 transition-colors duration-300', HERO_WASH[status])}
      />

      {/* Dual floating icon tiles + optical bridge */}
      <div className={cn('relative z-10 flex items-center justify-center', compact ? 'mb-5' : 'mb-6')}>
        {leftTile}
        <OAuthBridge status={status} />
        {rightTile}
      </div>

      {/* Headline & calm subtitle */}
      <h1
        className={cn(
          'relative z-10 font-semibold tracking-[-0.025em] leading-[1.26] text-foreground text-balance',
          compact ? 'text-[19px]' : 'text-[21px] sm:text-[22px]',
        )}
      >
        {title}
      </h1>
      {subtitle && (
        <p className="relative z-10 mt-2 max-w-[340px] text-[13.5px] leading-[1.55] text-muted-foreground text-balance">
          {subtitle}
        </p>
      )}
    </div>
  );
}

export function OAuthErrorBox({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      role="alert"
      className={cn(
        'w-full rounded-xl border border-border/80 bg-muted/45 px-4 py-3 text-left font-mono text-[12.5px] leading-relaxed text-foreground/90 break-words',
        className,
      )}
    >
      {children}
    </div>
  );
}

export function OAuthSecuredSeal({ className }: { className?: string }) {
  return (
    <div className={cn('inline-flex items-center justify-center gap-1.5 text-[11.5px] text-muted-foreground', className)}>
      <span>Secured by</span>
      <span className="inline-flex items-center gap-1">
        <BrandMark className="size-3.5 shrink-0" />
        <BrandWordmark size="xs" />
      </span>
    </div>
  );
}

export function OAuthFooter({
  children,
  meta,
  className,
}: {
  children?: React.ReactNode;
  meta?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'border-t border-border/70 bg-muted/[0.16] px-6 py-5 flex flex-col items-center gap-3.5',
        className,
      )}
    >
      {children && <div className="w-full flex flex-col gap-2">{children}</div>}
      <OAuthSecuredSeal />
      {meta && <div className="text-[11px] text-muted-foreground text-center">{meta}</div>}
    </div>
  );
}
