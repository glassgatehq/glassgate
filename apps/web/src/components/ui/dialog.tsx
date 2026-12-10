'use client';

import React, { useEffect } from 'react';
import { X } from 'lucide-react';
import { cn } from '@/lib/utils';

export function Dialog({
  open,
  onOpenChange,
  closeOnBackdropClick = true,
  className,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  closeOnBackdropClick?: boolean;
  className?: string;
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onOpenChange(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onOpenChange]);

  if (!open) return null;

  const hasMaxWidth = Boolean(className && /\bmax-w-/.test(className));
  const hasScrollControl = Boolean(className && /\b(max-h-|overflow-)/.test(className));
  const hasPaddingControl = Boolean(className && /\bp-0\b/.test(className));
  const hasRadiusControl = Boolean(className && /\brounded-/.test(className));

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-4" role="dialog" aria-modal="true">
      <div
        className="fixed inset-0 bg-black/45 backdrop-blur-[1px]"
        onClick={closeOnBackdropClick ? () => onOpenChange(false) : undefined}
      />
      <div
        className={cn(
          'relative z-10 w-full border border-border bg-card text-card-foreground shadow-xl',
          !hasRadiusControl && 'rounded-xl',
          !hasPaddingControl && 'p-4 sm:p-6',
          !hasMaxWidth && 'max-w-lg',
          !hasScrollControl && 'max-h-[90dvh] overflow-y-auto',
          className,
        )}
      >
        <button
          type="button"
          onClick={() => onOpenChange(false)}
          aria-label="Close dialog"
          className="absolute right-3 top-3 sm:right-4 sm:top-4 z-20 rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
        >
          <X className="size-4" />
        </button>
        {children}
      </div>
    </div>
  );
}

export function DialogHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('flex flex-col gap-1.5 pb-4', className)} {...props} />;
}

export function DialogTitle({ className, ...props }: React.HTMLAttributes<HTMLHeadingElement>) {
  return <h2 className={cn('text-lg font-semibold leading-none tracking-tight', className)} {...props} />;
}

export function DialogDescription({ className, ...props }: React.HTMLAttributes<HTMLParagraphElement>) {
  return <p className={cn('text-sm text-muted-foreground', className)} {...props} />;
}
