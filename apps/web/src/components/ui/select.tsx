'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown } from 'lucide-react';
import { cn } from '@/lib/utils';

interface SelectOptionItem {
  value: string;
  label: string;
  disabled?: boolean;
}

function extractText(node: React.ReactNode): string {
  if (node === null || node === undefined || typeof node === 'boolean') return '';
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(extractText).join('');
  if (React.isValidElement<{ children?: React.ReactNode }>(node)) {
    return extractText(node.props.children);
  }
  return '';
}

function collectOptions(children: React.ReactNode): SelectOptionItem[] {
  const items: SelectOptionItem[] = [];
  React.Children.forEach(children, (child) => {
    if (!React.isValidElement(child)) return;
    if (child.type === React.Fragment) {
      const fragProps = child.props as { children?: React.ReactNode };
      items.push(...collectOptions(fragProps.children));
      return;
    }
    if (child.type === 'option') {
      const optProps = child.props as React.OptionHTMLAttributes<HTMLOptionElement>;
      const label = extractText(optProps.children);
      const val = optProps.value !== undefined ? String(optProps.value) : label;
      items.push({ value: val, label, disabled: Boolean(optProps.disabled) });
      return;
    }
    const nested = (child.props as { children?: React.ReactNode })?.children;
    if (nested) {
      items.push(...collectOptions(nested));
    }
  });
  return items;
}

export function Select({
  className,
  children,
  value,
  defaultValue,
  onChange,
  onClick,
  disabled,
  id,
  name,
  'aria-label': ariaLabel,
}: React.SelectHTMLAttributes<HTMLSelectElement>) {
  const options = useMemo(() => collectOptions(children), [children]);
  const [internalValue, setInternalValue] = useState<string>(() =>
    defaultValue !== undefined ? String(defaultValue) : options[0]?.value ?? '',
  );
  const currentValue = value !== undefined ? String(value) : internalValue;
  const selectedOption = options.find((o) => o.value === currentValue) ?? options[0] ?? null;

  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{
    top: number;
    left: number;
    minWidth: number;
    openUp: boolean;
    maxHeight: number;
  } | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);

  const updatePosition = useCallback(() => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom;
    const spaceAbove = rect.top;
    const openUp = spaceBelow < 220 && spaceAbove > spaceBelow;
    const available = openUp ? spaceAbove - 16 : spaceBelow - 16;
    setCoords({
      top: openUp ? rect.top - 6 : rect.bottom + 6,
      left: rect.left,
      minWidth: rect.width,
      openUp,
      maxHeight: Math.max(120, Math.min(280, available)),
    });
  }, []);

  const chooseValue = useCallback(
    (nextVal: string, closeMenu = true) => {
      if (value === undefined) {
        setInternalValue(nextVal);
      }
      if (onChange) {
        onChange({
          target: { value: nextVal, name: name ?? '' },
          currentTarget: { value: nextVal, name: name ?? '' },
          stopPropagation: () => {},
          preventDefault: () => {},
        } as unknown as React.ChangeEvent<HTMLSelectElement>);
      }
      if (closeMenu) setOpen(false);
    },
    [value, onChange, name],
  );

  useEffect(() => {
    if (!open) return;
    updatePosition();

    const onPointerDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (triggerRef.current?.contains(t)) return;
      if (menuRef.current?.contains(t)) return;
      setOpen(false);
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
      } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const enabled = options.filter((o) => !o.disabled);
        if (enabled.length === 0) return;
        const idx = enabled.findIndex((o) => o.value === currentValue);
        const nextIdx =
          e.key === 'ArrowDown'
            ? (idx + 1) % enabled.length
            : (idx - 1 + enabled.length) % enabled.length;
        const next = enabled[nextIdx];
        if (next) chooseValue(next.value, false);
      }
    };
    const onScrollOrResize = () => updatePosition();

    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('resize', onScrollOrResize);
    window.addEventListener('scroll', onScrollOrResize, true);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('resize', onScrollOrResize);
      window.removeEventListener('scroll', onScrollOrResize, true);
    };
  }, [open, currentValue, options, chooseValue, updatePosition]);

  const menuContent =
    open && coords && typeof document !== 'undefined'
      ? createPortal(
          <div
            ref={menuRef}
            role="listbox"
            aria-label={ariaLabel}
            onClick={(e) => e.stopPropagation()}
            onMouseDown={(e) => e.stopPropagation()}
            style={{
              position: 'fixed',
              top: coords.top,
              left: coords.left,
              minWidth: coords.minWidth,
              maxHeight: coords.maxHeight,
              transform: coords.openUp ? 'translateY(-100%)' : undefined,
            }}
            className="z-[100] w-max max-w-[320px] overflow-y-auto rounded-xl border border-border bg-popover p-1 text-popover-foreground shadow-lg"
          >
            {options.length === 0 ? (
              <div className="px-3 py-2 text-xs text-muted-foreground">No options</div>
            ) : (
              options.map((opt) => {
                const selected = opt.value === currentValue;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    aria-selected={selected}
                    disabled={opt.disabled}
                    onClick={() => {
                      if (!opt.disabled) chooseValue(opt.value);
                    }}
                    className={cn(
                      'flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-1.5 text-left text-xs transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed',
                      selected
                        ? 'bg-accent text-accent-foreground font-medium'
                        : 'text-foreground hover:bg-muted/70',
                    )}
                  >
                    <span className="truncate">{opt.label}</span>
                    {selected && <Check className="size-3.5 shrink-0 text-primary" />}
                  </button>
                );
              })
            )}
          </div>,
          document.body,
        )
      : null;

  return (
    <div className="relative w-full">
      <button
        ref={triggerRef}
        id={id}
        type="button"
        role="combobox"
        aria-label={ariaLabel}
        aria-expanded={open}
        aria-haspopup="listbox"
        disabled={disabled}
        onClick={(e) => {
          onClick?.(e as unknown as React.MouseEvent<HTMLSelectElement>);
          setOpen((v) => !v);
        }}
        className={cn(
          'flex h-9 w-full items-center justify-between gap-2 rounded-lg border border-input bg-card px-3 py-1 text-left text-sm text-foreground shadow-2xs transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer',
          className,
        )}
      >
        <span className="truncate">{selectedOption?.label ?? ''}</span>
        <ChevronDown
          className={cn(
            'size-3.5 shrink-0 text-muted-foreground transition-transform duration-150',
            open && 'rotate-180',
          )}
        />
      </button>
      {menuContent}
    </div>
  );
}
