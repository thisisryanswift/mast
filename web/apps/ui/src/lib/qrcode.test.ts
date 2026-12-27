import { describe, expect, it } from "vitest";
import { encodeQrMatrix } from "./qrcode";

// Independent ISO/IEC 18004 verifier: extracts format bits, unmasks, reads zig-zag
// codewords, checks GF(256) Reed-Solomon syndromes == 0, and decodes Byte-mode UTF-8.
function verifyAndDecodeLevelM(grid: boolean[][]): string {
  const size = grid.length;
  const version = (size - 17) / 4;
  expect(Number.isInteger(version) && version >= 1 && version <= 10).toBe(true);

  const fmtCoords: [number, number][] = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  let rawFmt = 0;
  for (const [r, c] of fmtCoords) rawFmt = (rawFmt << 1) | (grid[r]?.[c] ? 1 : 0);
  const unmaskedFmt = rawFmt ^ 0x5412;
  const eccBits = (unmaskedFmt >> 13) & 0b11;
  const mask = (unmaskedFmt >> 10) & 0b111;
  expect(eccBits).toBe(0b00); // Level M

  let rawFmt2 = 0;
  for (let i = 0; i < 7; i++) rawFmt2 = (rawFmt2 << 1) | (grid[size - 1 - i]?.[8] ? 1 : 0);
  for (let i = 0; i < 8; i++) rawFmt2 = (rawFmt2 << 1) | (grid[8]?.[size - 8 + i] ? 1 : 0);
  expect(rawFmt2).toBe(rawFmt);

  const isFunc: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const mark = (r: number, c: number) => {
    if (r >= 0 && r < size && c >= 0 && c < size) isFunc[r]![c] = true;
  };
  for (const [tr, tc] of [[0, 0], [0, size - 7], [size - 7, 0]] as [number, number][]) {
    for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) mark(tr + dr, tc + dc);
  }
  for (let i = 0; i < size; i++) { mark(6, i); mark(i, 6); }
  const alignPos: Record<number, number[]> = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
    7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
  };
  const lastCorner = size - 7;
  for (const ar of alignPos[version]!) {
    for (const ac of alignPos[version]!) {
      if (
        (ar === 6 && ac === 6) ||
        (ar === 6 && ac === lastCorner) ||
        (ar === lastCorner && ac === 6)
      ) {
        continue;
      }
      // Verify the 5x5 alignment pattern actually exists in the rendered grid (catches dropped
      // row/col 6 intermediate patterns in Versions 7–10).
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          expect(grid[ar + dr]![ac + dc]).toBe(dist !== 1);
          mark(ar + dr, ac + dc);
        }
      }
    }
  }
  for (let i = 0; i < 9; i++) { mark(8, i); mark(i, 8); }
  for (let i = 0; i < 8; i++) { mark(8, size - 1 - i); mark(size - 1 - i, 8); }
  if (version >= 7) {
    // Verify 18-bit BCH(18,6) version information in both top-right and bottom-left blocks.
    let vTopRight = 0;
    let vBottomLeft = 0;
    for (let i = 17; i >= 0; i--) {
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      vTopRight = (vTopRight << 1) | (grid[a]![b] ? 1 : 0);
      vBottomLeft = (vBottomLeft << 1) | (grid[b]![a] ? 1 : 0);
      mark(a, b); mark(b, a);
    }
    expect(vTopRight).toBe(vBottomLeft);
    expect(vTopRight >> 12).toBe(version);
  }

  const maskFn = (r: number, c: number) => {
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
  };

  const bits: number[] = [];
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = right - dc;
        if (!isFunc[r]![c]) {
          const val = grid[r]![c]!;
          bits.push((maskFn(r, c) ? !val : val) ? 1 : 0);
        }
      }
    }
    upward = !upward;
  }

  const cw: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j]!;
    cw.push(b);
  }

  const specs: Record<number, [number, number, number, number, number, number]> = {
    // [ecLen, g1b, g1d, g2b, g2d, remainderBits] per ISO/IEC 18004 Table 1 & Table 9
    1: [10, 1, 16, 0, 0, 0], 2: [16, 1, 28, 0, 0, 7], 3: [26, 1, 44, 0, 0, 7],
    4: [18, 2, 32, 0, 0, 7], 5: [24, 2, 43, 0, 0, 7], 6: [16, 4, 27, 0, 0, 7],
    7: [18, 4, 31, 0, 0, 0], 8: [22, 2, 38, 2, 39, 0], 9: [22, 3, 36, 2, 37, 0],
    10: [26, 4, 43, 1, 44, 0],
  };
  const [ecLen, g1b, g1d, g2b, g2d, remainderBits] = specs[version]!;
  const expectedTotalCodewords = (g1b * g1d + g2b * g2d) + (g1b + g2b) * ecLen;
  expect(bits.length).toBe(expectedTotalCodewords * 8 + remainderBits);
  const blockLens = [...Array<number>(g1b).fill(g1d), ...Array<number>(g2b).fill(g2d)];
  const dataBlocks: number[][] = blockLens.map(() => []);
  let idx = 0;
  const maxD = Math.max(g1d, g2d);
  for (let i = 0; i < maxD; i++) {
    for (let b = 0; b < blockLens.length; b++) {
      if (i < blockLens[b]!) dataBlocks[b]!.push(cw[idx++]!);
    }
  }
  const ecBlocks: number[][] = blockLens.map(() => []);
  for (let i = 0; i < ecLen; i++) {
    for (let b = 0; b < blockLens.length; b++) ecBlocks[b]!.push(cw[idx++]!);
  }

  const exp = new Uint8Array(512);
  const log = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) { exp[i] = x; log[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
  for (let i = 255; i < 512; i++) exp[i] = exp[i - 255]!;
  const mul = (a: number, b: number) => (a && b ? exp[log[a]! + log[b]!]! : 0);

  for (let b = 0; b < blockLens.length; b++) {
    const full = [...dataBlocks[b]!, ...ecBlocks[b]!];
    for (let root = 0; root < ecLen; root++) {
      const alpha = exp[root]!;
      let acc = 0;
      for (const coef of full) acc = mul(acc, alpha) ^ coef;
      expect(acc).toBe(0);
    }
  }

  const dBits: number[] = [];
  for (const blk of dataBlocks) {
    for (const byte of blk) for (let i = 7; i >= 0; i--) dBits.push((byte >> i) & 1);
  }
  let pos = 0;
  const readBits = (n: number) => {
    let v = 0;
    for (let i = 0; i < n; i++) v = (v << 1) | dBits[pos++]!;
    return v;
  };
  expect(readBits(4)).toBe(0b0100);
  const len = readBits(version <= 9 ? 8 : 16);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = readBits(8);
  return new TextDecoder().decode(out);
}

describe("encodeQrMatrix", () => {
  it("round-trip decodes payloads across every supported Version 1–10 with exact module counts, alignment stamps, and zero RS syndrome errors", () => {
    // Byte-mode Level M payload lengths hitting every single version from 1 through 10,
    // including realistic MAST otpauth://totp/ URIs (107+ bytes => Versions 7–10).
    const cases: [number, string][] = [
      [1, "hello"],
      [2, "x".repeat(20)],
      [3, "x".repeat(35)],
      [4, "x".repeat(55)],
      [5, "x".repeat(75)],
      [6, "x".repeat(106)],
      [7, "otpauth://totp/MAST:a?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAST&algorithm=SHA1&digits=6&period=30"],
      [7, "otpauth://totp/MAST:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAST&algorithm=SHA1&digits=6&period=30"],
      [8, `otpauth://totp/MAST:${"a".repeat(30)}?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAST&algorithm=SHA1&digits=6&period=30`],
      [9, `otpauth://totp/MAST:${"b".repeat(60)}?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAST&algorithm=SHA1&digits=6&period=30`],
      [10, `otpauth://totp/MAST:${"c".repeat(90)}?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAST&algorithm=SHA1&digits=6&period=30`],
    ];
    for (const [expectedVersion, uri] of cases) {
      const m = encodeQrMatrix(uri);
      expect((m.length - 17) / 4).toBe(expectedVersion);
      expect(verifyAndDecodeLevelM(m)).toBe(uri);
    }
  });

  it("throws when payload exceeds Version 10 capacity", () => {
    expect(() => encodeQrMatrix("x".repeat(300))).toThrow(/too long/i);
  });
});
