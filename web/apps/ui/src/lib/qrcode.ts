/**
 * Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, Error Correction Level M,
 * Versions 1–10: up to 213 UTF-8 bytes — plenty for any `otpauth://totp/...` URI).
 * Renders offline with zero external network calls or CSP relaxations.
 */

type VersionSpec = readonly [number, number, number, number, number, number];

// Per-version Level M table: [totalCodewords, ecCodewordsPerBlock, group1Blocks, group1Data, group2Blocks, group2Data]
const VERSION_M: readonly (VersionSpec | null)[] = [
  null,
  [26, 10, 1, 16, 0, 0],
  [44, 16, 1, 28, 0, 0],
  [70, 26, 1, 44, 0, 0],
  [100, 18, 2, 32, 0, 0],
  [134, 24, 2, 43, 0, 0],
  [172, 16, 4, 27, 0, 0],
  [196, 18, 4, 31, 0, 0],
  [242, 22, 2, 38, 2, 39],
  [292, 22, 3, 36, 2, 37],
  [346, 26, 4, 43, 1, 44],
];

const ALIGNMENT_POSITIONS: readonly (readonly number[])[] = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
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
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255]!;
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i]!;
    for (let j = 0; j < poly.length; j++) {
      const pj = poly[j]!;
      next[j] = next[j]! ^ pj;
      next[j + 1] = next[j + 1]! ^ gfMul(pj, factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGenerator(ecLen);
  const rem = new Uint8Array(ecLen);
  for (const byte of data) {
    const factor = byte ^ rem[0]!;
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] = rem[j]! ^ gfMul(gen[j + 1]!, factor);
      }
    }
  }
  return rem;
}

function formatBits(mask: number): number {
  // Level M = 00 in 2-bit format indicator
  const data = (0b00 << 3) | (mask & 0b111);
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(version: number): number {
  let rem = version << 12;
  for (let i = 17; i >= 12; i--) {
    if ((rem >> i) & 1) rem ^= 0x1f25 << (i - 12);
  }
  return (version << 12) | rem;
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
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function cell(grid: boolean[][], r: number, c: number): boolean {
  return grid[r]![c]!;
}

function setCell(grid: boolean[][], r: number, c: number, val: boolean): void {
  grid[r]![c] = val;
}

function penalty(grid: boolean[][]): number {
  const n = grid.length;
  let score = 0;
  for (let r = 0; r < n; r++) {
    let run = 1;
    for (let c = 1; c < n; c++) {
      if (cell(grid, r, c) === cell(grid, r, c - 1)) {
        run++;
        if (run === 5) score += 3;
        else if (run > 5) score += 1;
      } else {
        run = 1;
      }
    }
  }
  for (let c = 0; c < n; c++) {
    let run = 1;
    for (let r = 1; r < n; r++) {
      if (cell(grid, r, c) === cell(grid, r - 1, c)) {
        run++;
        if (run === 5) score += 3;
        else if (run > 5) score += 1;
      } else {
        run = 1;
      }
    }
  }
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = cell(grid, r, c);
      if (v === cell(grid, r, c + 1) && v === cell(grid, r + 1, c) && v === cell(grid, r + 1, c + 1)) {
        score += 3;
      }
    }
  }
  // Rule 3 (N3): finder-like 1:1:3:1:1 patterns (10111010000 or 00001011101)
  const isN3 = (get: (i: number) => boolean, s: number): boolean =>
    (get(s) && !get(s + 1) && get(s + 2) && get(s + 3) && get(s + 4) && !get(s + 5) && get(s + 6) && !get(s + 7) && !get(s + 8) && !get(s + 9) && !get(s + 10)) ||
    (!get(s) && !get(s + 1) && !get(s + 2) && !get(s + 3) && get(s + 4) && !get(s + 5) && get(s + 6) && get(s + 7) && get(s + 8) && !get(s + 9) && get(s + 10));
  for (let r = 0; r < n; r++) {
    for (let c = 0; c <= n - 11; c++) {
      if (isN3((i) => cell(grid, r, i), c)) score += 40;
    }
  }
  for (let c = 0; c < n; c++) {
    for (let r = 0; r <= n - 11; r++) {
      if (isN3((i) => cell(grid, i, c), r)) score += 40;
    }
  }
  let dark = 0;
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (cell(grid, r, c)) dark++;
  const pct = (dark * 100) / (n * n);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

/** Encodes `text` into a QR Code matrix (`true` = dark module, `false` = light). */
export function encodeQrMatrix(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= 10; v++) {
    const spec = VERSION_M[v];
    if (!spec) continue;
    const [, , g1b, g1d, g2b, g2d] = spec;
    const dataCap = g1b * g1d + g2b * g2d;
    const countBits = v <= 9 ? 8 : 16;
    const neededBits = 4 + countBits + bytes.length * 8;
    if (Math.ceil(neededBits / 8) <= dataCap) {
      version = v;
      break;
    }
  }
  if (version === 0) throw new Error("QR payload too long");

  const [, ecLen, g1b, g1d, g2b, g2d] = VERSION_M[version]!;
  const dataCap = g1b * g1d + g2b * g2d;
  const countBits = version <= 9 ? 8 : 16;

  // Build bit buffer: Byte mode (0100), byte length, payload, terminator, pad bytes
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, countBits);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = dataCap * 8;
  const term = Math.min(4, maxBits - bits.length);
  pushBits(0, term);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCodewords = new Uint8Array(dataCap);
  for (let i = 0; i < bits.length / 8; i++) {
    let byte = 0;
    for (let b = 0; b < 8; b++) byte = (byte << 1) | bits[i * 8 + b]!;
    dataCodewords[i] = byte;
  }
  let padIdx = 0;
  const padBytes = [0xec, 0x11] as const;
  for (let i = bits.length / 8; i < dataCap; i++) {
    dataCodewords[i] = padBytes[padIdx++ & 1]!;
  }

  // Split into blocks & compute Reed-Solomon EC codewords
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < g1b; i++) {
    const blk = dataCodewords.slice(offset, offset + g1d);
    offset += g1d;
    dataBlocks.push(blk);
    ecBlocks.push(rsRemainder(blk, ecLen));
  }
  for (let i = 0; i < g2b; i++) {
    const blk = dataCodewords.slice(offset, offset + g2d);
    offset += g2d;
    dataBlocks.push(blk);
    ecBlocks.push(rsRemainder(blk, ecLen));
  }

  // Interleave data codewords, then EC codewords
  const codewords: number[] = [];
  const maxDataLen = Math.max(g1d, g2d);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) codewords.push(blk[i]!);
  }
  for (let i = 0; i < ecLen; i++) {
    for (const blk of ecBlocks) codewords.push(blk[i]!);
  }

  const size = version * 4 + 17;
  const base: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunc: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      setCell(base, r, c, dark);
      setCell(isFunc, r, c, true);
    }
  };

  // Finder patterns + separators
  const drawFinder = (tr: number, tc: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = tr + dr;
        const c = tc + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const border = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const center = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (border || center));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns: skip ONLY the three finder corners (intermediate patterns on row/col 6
  // intentionally overwrite timing marks per ISO/IEC 18004 §6.3.6).
  const pos = ALIGNMENT_POSITIONS[version] ?? [];
  const finderCorner = size - 7;
  for (const ar of pos) {
    for (const ac of pos) {
      if (
        (ar === 6 && ac === 6) ||
        (ar === 6 && ac === finderCorner) ||
        (ar === finderCorner && ac === 6)
      ) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(ar + dr, ac + dc, dist !== 1);
        }
      }
    }
  }

  // Reserve format areas + dark module
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, false);
    setFunc(size - 1 - i, 8, false);
  }
  setFunc(size - 8, 8, true);

  // Version information for Version >= 7
  if (version >= 7) {
    const vb = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vb >> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  // Place data + EC bits in standard upward/downward 2-column zig-zag
  const dataBits: boolean[] = [];
  for (const cw of codewords) {
    for (let b = 7; b >= 0; b--) dataBits.push(((cw >> b) & 1) === 1);
  }
  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = right - dc;
        if (!cell(isFunc, r, c)) {
          setCell(base, r, c, bitIdx < dataBits.length ? dataBits[bitIdx++]! : false);
        }
      }
    }
    upward = !upward;
  }

  // Evaluate all 8 masks and pick the lowest penalty
  let bestGrid: boolean[][] | null = null;
  let bestScore = Number.POSITIVE_INFINITY;
  for (let mask = 0; mask < 8; mask++) {
    const grid = base.map((row, r) =>
      row.map((val, c) => (cell(isFunc, r, c) ? val : maskBit(mask, r, c) ? !val : val)),
    );
    const fmt = formatBits(mask);
    // Top-left format strip
    for (let i = 0; i <= 5; i++) setCell(grid, 8, i, ((fmt >> (14 - i)) & 1) === 1);
    setCell(grid, 8, 7, ((fmt >> 8) & 1) === 1);
    setCell(grid, 8, 8, ((fmt >> 7) & 1) === 1);
    setCell(grid, 7, 8, ((fmt >> 6) & 1) === 1);
    for (let i = 9; i < 15; i++) setCell(grid, 14 - i, 8, ((fmt >> (14 - i)) & 1) === 1);
    // Bottom-left & top-right format strips
    for (let i = 0; i < 7; i++) setCell(grid, size - 1 - i, 8, ((fmt >> (14 - i)) & 1) === 1);
    for (let i = 0; i < 8; i++) setCell(grid, 8, size - 8 + i, ((fmt >> (7 - i)) & 1) === 1);

    const score = penalty(grid);
    if (score < bestScore) {
      bestScore = score;
      bestGrid = grid;
    }
  }
  return bestGrid!;
}
