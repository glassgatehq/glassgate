// Deterministic ISO 18004 QR Code Generator (Byte mode, ECC Level M, Versions 1-12)
// Zero external dependencies — works air-gapped and renders as crisp SVG.

interface VersionSpec {
  version: number;
  size: number;
  dataCodewords: number;
  ecPerBlock: number;
  blocks: Array<{ count: number; dataCw: number }>;
  alignments: number[];
}

// Version 1..12 ECC Level M tables (ISO/IEC 18004)
const VERSIONS: VersionSpec[] = [
  { version: 1, size: 21, dataCodewords: 16, ecPerBlock: 10, blocks: [{ count: 1, dataCw: 16 }], alignments: [] },
  { version: 2, size: 25, dataCodewords: 28, ecPerBlock: 16, blocks: [{ count: 1, dataCw: 28 }], alignments: [6, 18] },
  { version: 3, size: 29, dataCodewords: 44, ecPerBlock: 26, blocks: [{ count: 1, dataCw: 44 }], alignments: [6, 22] },
  { version: 4, size: 33, dataCodewords: 64, ecPerBlock: 18, blocks: [{ count: 2, dataCw: 32 }], alignments: [6, 26] },
  { version: 5, size: 37, dataCodewords: 86, ecPerBlock: 24, blocks: [{ count: 2, dataCw: 43 }], alignments: [6, 30] },
  { version: 6, size: 41, dataCodewords: 108, ecPerBlock: 16, blocks: [{ count: 4, dataCw: 27 }], alignments: [6, 34] },
  { version: 7, size: 45, dataCodewords: 124, ecPerBlock: 18, blocks: [{ count: 4, dataCw: 31 }], alignments: [6, 22, 38] },
  {
    version: 8,
    size: 49,
    dataCodewords: 154,
    ecPerBlock: 22,
    blocks: [{ count: 2, dataCw: 38 }, { count: 2, dataCw: 39 }],
    alignments: [6, 24, 42],
  },
  {
    version: 9,
    size: 53,
    dataCodewords: 182,
    ecPerBlock: 22,
    blocks: [{ count: 3, dataCw: 36 }, { count: 2, dataCw: 37 }],
    alignments: [6, 26, 46],
  },
  {
    version: 10,
    size: 57,
    dataCodewords: 216,
    ecPerBlock: 26,
    blocks: [{ count: 4, dataCw: 43 }, { count: 1, dataCw: 44 }],
    alignments: [6, 28, 50],
  },
  {
    version: 11,
    size: 61,
    dataCodewords: 254,
    ecPerBlock: 30,
    blocks: [{ count: 1, dataCw: 50 }, { count: 4, dataCw: 51 }],
    alignments: [6, 30, 54],
  },
  {
    version: 12,
    size: 65,
    dataCodewords: 290,
    ecPerBlock: 22,
    blocks: [{ count: 6, dataCw: 36 }, { count: 2, dataCw: 37 }],
    alignments: [6, 32, 58],
  },
];

// GF(256) with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255]!;
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[(GF_LOG[a]! + GF_LOG[b]!) % 255]!;
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i]!;
    for (let j = 0; j < poly.length; j++) {
      next[j]! ^= poly[j]!;
      next[j + 1]! ^= gfMul(poly[j]!, factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEc(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const res = new Uint8Array(data.length + ecLen);
  res.set(data);
  for (let i = 0; i < data.length; i++) {
    const coef = res[i]!;
    if (coef !== 0) {
      for (let j = 0; j < gen.length; j++) {
        res[i + j]! ^= gfMul(gen[j]!, coef);
      }
    }
  }
  return res.slice(data.length);
}

function encodeBits(bytes: Uint8Array, spec: VersionSpec): number[] {
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };

  // Mode: Byte (0100)
  pushBits(0b0100, 4);
  // Char count indicator (8 bits for v1-9, 16 bits for v10+)
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
  for (const b of bytes) {
    pushBits(b, 8);
  }

  const maxBits = spec.dataCodewords * 8;
  // Terminator up to 4 zero bits
  const termLen = Math.min(4, maxBits - bits.length);
  for (let i = 0; i < termLen; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const pads = [0xec, 0x11];
  let padIdx = 0;
  while (bits.length < maxBits) {
    pushBits(pads[padIdx % 2]!, 8);
    padIdx++;
  }
  return bits;
}

function buildCodewords(bytes: Uint8Array, spec: VersionSpec): number[] {
  const bits = encodeBits(bytes, spec);
  const dataBytes = new Uint8Array(spec.dataCodewords);
  for (let i = 0; i < spec.dataCodewords; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) {
      v = (v << 1) | (bits[i * 8 + b] ?? 0);
    }
    dataBytes[i] = v;
  }

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (const grp of spec.blocks) {
    for (let c = 0; c < grp.count; c++) {
      const slice = dataBytes.slice(offset, offset + grp.dataCw);
      offset += grp.dataCw;
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeEc(slice, spec.ecPerBlock));
    }
  }

  const out: number[] = [];
  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out.push(blk[i]!);
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const blk of ecBlocks) {
      if (i < blk.length) out.push(blk[i]!);
    }
  }
  return out;
}

// Precomputed 15-bit format info for ECC M (00) + masks 0..7 (BCH(15,5) + mask 0x5412)
const FORMAT_BITS_M = [
  0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0,
];

// Version information (18 bits) for versions 7..12
const VERSION_BITS: Record<number, number> = {
  7: 0x07c94,
  8: 0x085bc,
  9: 0x09a99,
  10: 0x0a4d3,
  11: 0x0bbf6,
  12: 0x0c762,
};

function makeEmptyMatrix(size: number): { modules: boolean[][]; isFunc: boolean[][] } {
  const modules = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunc = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  return { modules, isFunc };
}

function setFunc(
  modules: boolean[][],
  isFunc: boolean[][],
  r: number,
  c: number,
  val: boolean,
) {
  modules[r]![c] = val;
  isFunc[r]![c] = true;
}

function drawFinder(modules: boolean[][], isFunc: boolean[][], top: number, left: number, size: number) {
  for (let dr = -1; dr <= 7; dr++) {
    for (let dc = -1; dc <= 7; dc++) {
      const r = top + dr;
      const c = left + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const inInner = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      setFunc(modules, isFunc, r, c, inOuter && (onBorder || inInner));
    }
  }
}

function drawAlignment(modules: boolean[][], isFunc: boolean[][], cr: number, cc: number) {
  for (let dr = -2; dr <= 2; dr++) {
    for (let dc = -2; dc <= 2; dc++) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      setFunc(modules, isFunc, cr + dr, cc + dc, dist !== 1);
    }
  }
}

function drawFormat(modules: boolean[][], isFunc: boolean[][], size: number, mask: number) {
  const bits = FORMAT_BITS_M[mask]!;
  for (let i = 0; i <= 5; i++) setFunc(modules, isFunc, 8, i, ((bits >>> (14 - i)) & 1) === 1);
  setFunc(modules, isFunc, 8, 7, ((bits >>> 8) & 1) === 1);
  setFunc(modules, isFunc, 8, 8, ((bits >>> 7) & 1) === 1);
  setFunc(modules, isFunc, 7, 8, ((bits >>> 6) & 1) === 1);
  for (let i = 9; i < 15; i++) setFunc(modules, isFunc, 14 - i, 8, ((bits >>> (14 - i)) & 1) === 1);

  for (let i = 0; i < 8; i++) setFunc(modules, isFunc, 8, size - 1 - i, ((bits >>> i) & 1) === 1);
  for (let i = 8; i < 15; i++) setFunc(modules, isFunc, size - 15 + i, 8, ((bits >>> i) & 1) === 1);
  setFunc(modules, isFunc, size - 8, 8, true); // Dark module
}

function drawVersion(modules: boolean[][], isFunc: boolean[][], size: number, version: number) {
  const vBits = VERSION_BITS[version];
  if (!vBits) return;
  for (let i = 0; i < 18; i++) {
    const bit = ((vBits >>> i) & 1) === 1;
    const a = Math.floor(i / 3);
    const b = i % 3;
    setFunc(modules, isFunc, size - 11 + b, a, bit);
    setFunc(modules, isFunc, a, size - 11 + b, bit);
  }
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function penaltyScore(modules: boolean[][]): number {
  const size = modules.length;
  let penalty = 0;

  for (let r = 0; r < size; r++) {
    let runColor = modules[r]![0]!;
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      if (modules[r]![c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = modules[r]![c]!;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  for (let c = 0; c < size; c++) {
    let runColor = modules[0]![c]!;
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      if (modules[r]![c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = modules[r]![c]!;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = modules[r]![c]!;
      if (modules[r]![c + 1] === v && modules[r + 1]![c] === v && modules[r + 1]![c + 1] === v) {
        penalty += 3;
      }
    }
  }

  let dark = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r]![c]) dark++;
    }
  }
  const pct = (dark * 100) / (size * size);
  penalty += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return penalty;
}

export function generateQrMatrix(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  const spec = VERSIONS.find((v) => {
    const headerBits = 4 + (v.version <= 9 ? 8 : 16);
    const totalBits = headerBits + bytes.length * 8;
    return totalBits <= v.dataCodewords * 8;
  });

  if (!spec) {
    throw new Error('QR payload too large for v1-12');
  }

  const codewords = buildCodewords(bytes, spec);
  const { size } = spec;

  let bestMask = 0;
  let bestScore = Number.POSITIVE_INFINITY;
  let bestMatrix: boolean[][] = [];

  for (let mask = 0; mask < 8; mask++) {
    const { modules, isFunc } = makeEmptyMatrix(size);

    drawFinder(modules, isFunc, 0, 0, size);
    drawFinder(modules, isFunc, 0, size - 7, size);
    drawFinder(modules, isFunc, size - 7, 0, size);

    for (const r of spec.alignments) {
      for (const c of spec.alignments) {
        if ((r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8)) continue;
        drawAlignment(modules, isFunc, r, c);
      }
    }

    for (let i = 8; i < size - 8; i++) {
      setFunc(modules, isFunc, 6, i, i % 2 === 0);
      setFunc(modules, isFunc, i, 6, i % 2 === 0);
    }

    drawFormat(modules, isFunc, size, mask);
    drawVersion(modules, isFunc, size, spec.version);

    // Place codeword bits in zigzag columns
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let vert = 0; vert < size; vert++) {
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          const upward = ((right + 1) & 2) === 0;
          const r = upward ? size - 1 - vert : vert;
          if (!isFunc[r]![c]!) {
            let bit = false;
            if (bitIdx < totalBits) {
              const cw = codewords[bitIdx >>> 3]!;
              bit = ((cw >>> (7 - (bitIdx & 7))) & 1) === 1;
              bitIdx++;
            }
            modules[r]![c] = bit !== maskBit(mask, r, c);
          }
        }
      }
    }

    const score = penaltyScore(modules);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestMatrix = modules;
    }
  }

  void bestMask;
  return bestMatrix;
}
