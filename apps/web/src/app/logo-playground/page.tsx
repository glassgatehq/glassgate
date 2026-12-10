'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { IBM_Plex_Mono } from 'next/font/google';
import { ArrowLeft, Check, Copy, Download, Moon, Sun } from 'lucide-react';
import logoSketchImg from '../../../public/illustrations/logo-sketch.png';
import { formatBrowserTitle } from '../../lib/page-title';
import { Button } from '../../components/ui/button';
import { Card } from '../../components/ui/card';

const ibmPlexMono = IBM_Plex_Mono({ subsets: ['latin'], weight: ['500', '600', '700'] });

type SurfaceVariant = 'flat-mono' | 'flat-purple' | 'inverted-purple' | 'inverted-mono' | 'sketch';

const RAW_MARK_SVG = `<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M12 2.5L20.2 7.25V16.75L12 21.5L3.8 16.75V7.25L12 2.5Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M3.8 7.25L12 12L20.2 7.25M12 12V21.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" stroke-opacity="0.4"/><path fill-rule="evenodd" clip-rule="evenodd" d="M8.5 9H15.5V15H8.5V9ZM10.1 11V12.9H11.3V11H10.1ZM12.7 11V12.9H13.9V11H12.7Z" fill="currentColor"/></svg>`;

function GlassgateSvg({ className = 'size-8' }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" className={className} aria-hidden="true">
      <path
        d="M12 2.5L20.2 7.25V16.75L12 21.5L3.8 16.75V7.25L12 2.5Z"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path
        d="M3.8 7.25L12 12L20.2 7.25M12 12V21.5"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeOpacity="0.4"
      />
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M8.5 9H15.5V15H8.5V9ZM10.1 11V12.9H11.3V11H10.1ZM12.7 11V12.9H13.9V11H12.7Z"
        fill="currentColor"
      />
    </svg>
  );
}

function CopySvgButton({ value, label = 'Copy SVG' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      className="h-7 px-2.5 text-xs"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          setTimeout(() => setCopied(false), 1400);
        } catch {
          // ignore
        }
      }}
    >
      {copied ? <Check className="size-3.5 text-emerald-600" /> : <Copy className="size-3.5" />}
      <span>{copied ? 'Copied' : label}</span>
    </Button>
  );
}

export default function BrandKitPage() {
  const [darkPreview, setDarkPreview] = useState(false);
  const [variant, setVariant] = useState<SurfaceVariant>('flat-purple');
  const [sizePx, setSizePx] = useState<number>(36);

  useEffect(() => {
    document.title = formatBrowserTitle('Brand Kit');
  }, []);

  function renderMark(px: number, styleOverride?: SurfaceVariant) {
    const v = styleOverride ?? variant;
    const iconPx = v.startsWith('inverted') ? Math.round(px * 0.66) : px;
    if (v === 'sketch') {
      return (
        <span style={{ width: px, height: px }} className="inline-flex shrink-0 items-center justify-center">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img
            src={logoSketchImg.src}
            alt="glassgate sketch logo"
            width={px}
            height={px}
            className="size-full object-contain select-none dark:invert"
          />
        </span>
      );
    }
    if (v === 'inverted-purple') {
      return (
        <div
          style={{ width: px, height: px }}
          className="flex items-center justify-center rounded-xl bg-[#6d28d9] text-white shadow-xs shrink-0"
        >
          <div style={{ width: iconPx, height: iconPx }}>
            <GlassgateSvg className="size-full" />
          </div>
        </div>
      );
    }
    if (v === 'inverted-mono') {
      return (
        <div
          style={{ width: px, height: px }}
          className="flex items-center justify-center rounded-xl bg-foreground text-background shadow-xs shrink-0"
        >
          <div style={{ width: iconPx, height: iconPx }}>
            <GlassgateSvg className="size-full" />
          </div>
        </div>
      );
    }
    if (v === 'flat-purple') {
      return (
        <span style={{ width: px, height: px }} className="inline-flex shrink-0 text-[#6d28d9] dark:text-[#8b5cf6]">
          <GlassgateSvg className="size-full" />
        </span>
      );
    }
    return (
      <span style={{ width: px, height: px }} className="inline-flex shrink-0 text-foreground">
        <GlassgateSvg className="size-full" />
      </span>
    );
  }

  function renderWordmark(sizeClass: string) {
    const base = `${ibmPlexMono.className} font-bold tracking-[-0.04em] leading-none select-none ${sizeClass}`;
    return (
      <span className={base}>
        <span className="text-foreground">glass</span>
        <span className="text-[#6d28d9] dark:text-[#8b5cf6]">gate</span>
      </span>
    );
  }

  return (
    <main className={`min-h-screen transition-colors ${darkPreview ? 'dark bg-[#0a0a0c] text-[#fafafa]' : 'bg-[#fcfcfd] text-[#18181b]'}`}>
      <div className="mx-auto max-w-4xl px-6 py-10 flex flex-col gap-8">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border pb-5">
          <div className="flex flex-col gap-1">
            <Link
              href="/"
              className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground w-fit"
            >
              <ArrowLeft className="size-3.5" />
              Back to glassgate
            </Link>
            <h1 className="text-2xl font-semibold tracking-tight mt-1">glassgate Brand Kit</h1>
            <p className="text-sm text-muted-foreground">
              Isometric Cube mark (flat, inverted, and sketch) + IBM Plex Mono wordmark across size variations.
            </p>
          </div>

          <div className="flex items-center gap-2">
            {variant === 'sketch' ? (
              <a
                href={logoSketchImg.src}
                download="glassgate-logo-sketch.png"
                className="inline-flex h-7 items-center justify-center gap-1.5 whitespace-nowrap rounded-md border border-input bg-background px-2.5 text-xs font-medium shadow-xs transition-colors hover:bg-accent hover:text-accent-foreground"
              >
                <Download className="size-3.5" />
                <span>Download PNG</span>
              </a>
            ) : (
              <CopySvgButton value={RAW_MARK_SVG} />
            )}
            <Button variant="outline" size="sm" onClick={() => setDarkPreview((v) => !v)}>
              {darkPreview ? <Sun className="size-4" /> : <Moon className="size-4" />}
              {darkPreview ? 'Light surface' : 'Dark surface'}
            </Button>
          </div>
        </div>

        {/* Interactive Lockup Controls */}
        <Card className="p-6 flex flex-col gap-6">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-5">
            <div className="inline-flex flex-wrap items-center rounded-lg border border-border bg-muted/40 p-1 text-xs">
              {(
                [
                  ['flat-purple', 'Flat Purple'],
                  ['flat-mono', 'Flat Black/White'],
                  ['inverted-purple', 'Inverted Purple'],
                  ['inverted-mono', 'Inverted Mono'],
                  ['sketch', 'Sketch'],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setVariant(id)}
                  className={`rounded-md px-2.5 py-1.5 font-medium cursor-pointer transition-colors ${
                    variant === id ? 'bg-card text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="inline-flex items-center rounded-lg border border-border bg-muted/40 p-1 text-xs">
              {[20, 28, 36, 48, 64].map((sz) => (
                <button
                  key={sz}
                  type="button"
                  onClick={() => setSizePx(sz)}
                  className={`rounded-md px-2 py-1 font-mono cursor-pointer ${
                    sizePx === sz ? 'bg-card font-semibold text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  {sz}px
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center justify-center rounded-xl border border-border bg-background py-14">
            <div className="flex items-center gap-3.5">
              {renderMark(sizePx)}
              {renderWordmark(sizePx >= 48 ? 'text-4xl' : sizePx >= 36 ? 'text-3xl' : 'text-xl')}
            </div>
          </div>

          {/* All 5 Surface Variations side-by-side */}
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-5">
            {(
              [
                ['flat-purple', 'Flat Purple'],
                ['flat-mono', 'Flat Mono'],
                ['inverted-purple', 'Inverted Purple'],
                ['inverted-mono', 'Inverted Mono'],
                ['sketch', 'Sketch'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setVariant(id)}
                className={`flex flex-col items-center gap-2 rounded-xl border bg-background p-5 cursor-pointer transition-colors hover:border-primary/40 ${
                  variant === id ? 'border-primary/60 ring-1 ring-primary/20' : 'border-border'
                }`}
              >
                <div className="flex h-16 items-center justify-center">{renderMark(36, id)}</div>
                <span className="text-xs font-medium text-muted-foreground">{label}</span>
              </button>
            ))}
          </div>

          {/* Size Scale Reference */}
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-border bg-muted/25 px-5 py-4">
            <span className="text-xs font-medium text-muted-foreground">Scale check (IBM Plex Mono + Isometric Cube)</span>
            <div className="flex items-end gap-5">
              {[16, 20, 24, 32, 48, 64].map((sz) => (
                <div key={sz} className="flex flex-col items-center gap-1.5">
                  {renderMark(sz)}
                  <span className="font-mono text-[10px] text-muted-foreground">{sz}px</span>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>
    </main>
  );
}
