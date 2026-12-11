'use client';

import React, { useMemo } from 'react';
import { generateQrMatrix } from '@/lib/qr';

export function QrCode({
  value,
  size = 176,
  ariaLabel = 'Pairing QR Code',
}: {
  value: string;
  size?: number;
  ariaLabel?: string;
}) {
  const matrix = useMemo(() => generateQrMatrix(value), [value]);
  const n = matrix.length;
  const quiet = 4;
  const total = n + quiet * 2;

  const pathData = useMemo(() => {
    const parts: string[] = [];
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (matrix[r]![c]) {
          parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
        }
      }
    }
    return parts.join('');
  }, [matrix, n]);

  return (
    <div className="inline-flex items-center justify-center rounded-xl border border-border bg-white p-3">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${total} ${total}`}
        shapeRendering="crispEdges"
        role="img"
        aria-label={ariaLabel}
      >
        <rect width={total} height={total} fill="#ffffff" />
        <path d={pathData} fill="#09090b" />
      </svg>
    </div>
  );
}
