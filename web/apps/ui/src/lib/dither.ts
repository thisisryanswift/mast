/**
 * Procedural 1-bit nautical plates. Each variant is a tone field (0 = shadow, 1 = lit) that an
 * ordered 4×4 Bayer matrix reduces to on/off cells. Pure: no canvas, so it runs anywhere.
 */
export type DitherVariant = "mast" | "compass" | "lock" | "seal";

const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];

/** `x` is centred on 0 and `y` runs 0 (top) to 1 (bottom); both are in units of plate height. */
type Tone = (x: number, y: number) => number;

const clamp = (v: number, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, v));
const mix = (a: number, b: number, t: number) => a + (b - a) * clamp(t);

function segment(x: number, y: number, ax: number, ay: number, bx: number, by: number): number {
  const dx = bx - ax;
  const dy = by - ay;
  const t = clamp(((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy));
  return Math.hypot(x - ax - t * dx, y - ay - t * dy);
}

/** Deterministic noise in 0..1 for stars and glitter. */
function hash(x: number, y: number): number {
  const s = Math.sin(x * 127.1 + y * 311.7) * 43758.5453;
  return s - Math.floor(s);
}

type Sail = { cx: number; top: number; bottom: number; w0: number; w1: number };

/** A square sail bellied by the wind: lit on the weather side, cut away in a curve at the foot. */
function sailTone(s: Sail, x: number, y: number, line: number): number | null {
  const v = (y - s.top) / (s.bottom - s.top);
  if (v < 0) return null;
  const half = mix(s.w0, s.w1, v);
  const u = (x - s.cx) / half;
  const foot = 1 - 0.2 * (1 - u * u);
  if (Math.abs(u) > 1 || v > foot) return null;
  if ((1 - Math.abs(u)) * half < line || (foot - v) * (s.bottom - s.top) < line) return 0;
  return 0.9 - 0.42 * clamp((u + 0.5) / 1.5) - 0.3 * Math.pow(v / foot, 3);
}

function sea(x: number, y: number, horizon: number, moonX: number, phase: number): number {
  const depth = (y - horizon) / (1 - horizon);
  const drift = phase * 0.55;
  const swell =
    0.5 +
    0.5 *
      Math.sin(
        y * 150 - depth * 40 - drift * 2.2 + Math.sin(x * 9 + y * 30 + drift * 0.9) * 1.6,
      );
  const path = Math.exp(-Math.pow((x - moonX) / (0.1 + depth * 0.24), 2));
  const shimmer = 0.85 + 0.15 * Math.sin(x * 26 - y * 48 + drift * 3.1);
  return 0.05 + 0.2 * swell + path * 0.65 * swell * shimmer;
}

function sky(x: number, y: number, horizon: number, moonX: number, moonY: number, r: number): number {
  const d = Math.hypot(x - moonX, y - moonY);
  if (d < r) return 1 - 0.12 * Math.pow(d / r, 4);
  return 0.02 + 0.3 * Math.pow(y / horizon, 3) + 0.42 * Math.exp(-(d - r) * 7);
}

/** A three-masted ship, moonlit, for wide plates. */
function ship(cell: number, phase: number): Tone {
  const horizon = 0.72;
  const line = cell * 0.9;
  const moonX = 0.54;
  const moonY = 0.25;
  const masts = [
    { x: -0.34, top: 0.16, s: 0.78 },
    { x: 0, top: 0.05, s: 0.94 },
    { x: 0.32, top: 0.13, s: 0.82 },
  ];
  const sails: Sail[] = masts.flatMap(({ x, top, s }) => {
    const h = 0.62 - top;
    return [
      { cx: x, top: top + h * 0.05, bottom: top + h * 0.28, w0: 0.072 * s, w1: 0.096 * s },
      { cx: x, top: top + h * 0.28, bottom: top + h * 0.64, w0: 0.1 * s, w1: 0.14 * s },
      { cx: x, top: top + h * 0.64, bottom: top + h * 1.0, w0: 0.145 * s, w1: 0.16 * s },
    ];
  });
  return (x, y) => {
    // Subtle breathing stern lantern at the aft rail.
    if (Math.hypot(x + 0.45, y - 0.58) < cell * 1.45) {
      return 0.82 + 0.18 * Math.sin(phase * 1.7);
    }
    // Hull: sheer rises toward stern (left) and stem (right).
    const deck = 0.64 - 0.048 * Math.pow(Math.abs(x) / 0.54, 2.5) - (x < -0.36 ? 0.028 : 0);
    const keel = 0.75;
    const reach = 0.51 - (y - 0.6) * (x > 0 ? 0.5 : 0.22);
    if (y > deck && y < keel && Math.abs(x) < reach) {
      const v = (y - deck) / (keel - deck);
      if (v < 0.12) return 0.95;
      const port = Math.abs(((x + 1) % 0.068) - 0.034) < 0.012;
      if (v > 0.3 && v < 0.52) return port ? 0 : 0.8;
      return 0.04;
    }
    for (const s of sails) {
      const t = sailTone(s, x, y, line);
      if (t !== null) return t;
    }
    for (const m of masts) if (y > m.top && y < 0.66 && Math.abs(x - m.x) < line * 0.6) return 0;
    const rig = Math.min(
      segment(x, y, 0.47, 0.61, 0.72, 0.51),
      segment(x, y, 0.72, 0.51, 0.32, 0.15),
      segment(x, y, 0.59, 0.56, 0.32, 0.36),
      segment(x, y, 0.32, 0.15, 0, 0.07),
      segment(x, y, 0, 0.07, -0.34, 0.18),
      segment(x, y, -0.34, 0.18, -0.52, 0.58),
    );
    if (rig < line * 0.55) return y < 0.62 && x < 0.49 ? 0 : 0.95;
    if (y > horizon) return sea(x, y, horizon, moonX, phase);
    if (y < horizon - 0.08) {
      const gx = Math.floor(x / cell);
      const gy = Math.floor(y / cell);
      const star = hash(gx, gy);
      if (star > 0.9945) {
        // Soft, asynchronous twinkling across the starfield.
        const speed = 0.7 + (star - 0.9945) * 260;
        const offset = hash(gy, gx) * Math.PI * 2;
        const pulse = 0.5 + 0.5 * Math.sin(phase * speed + offset);
        if (pulse > 0.28) return 1;
      }
    }
    return sky(x, y, horizon, moonX, moonY, 0.17);
  };
}

/** A single mast on clean ground: flat sails and hull, so it stays legible at emblem size. */
function mast(cell: number): Tone {
  const sails = [
    { top: 0.15, bottom: 0.33, w0: 0.13, w1: 0.19 },
    { top: 0.38, bottom: 0.67, w0: 0.22, w1: 0.3 },
  ];
  return (x, y) => {
    for (const s of sails) {
      const v = (y - s.top) / (s.bottom - s.top);
      const u = x / mix(s.w0, s.w1, v);
      if (v >= 0 && v < 1 - 0.16 * (1 - u * u) && Math.abs(u) < 1) return u < 0.2 ? 1 : 0.5;
    }
    if (y > 0.05 && y < 0.72 && Math.abs(x) < cell) return 1;
    if (y > 0.72 && y < 0.83) return Math.abs(x) < 0.4 - (y - 0.72) ? 1 : 0;
    const row = Math.floor(y / cell) - Math.floor(0.88 / cell);
    if (row === 0) return Math.sin(x * 22) > -0.5 ? 1 : 0;
    if (row === 2) return Math.sin(x * 22 + 2.5) > 0.1 ? 1 : 0;
    return 0;
  };
}

/** A sixteen-wind rose. Each point is split into a lit and a shaded half, as on an engraved chart. */
function compass(cell: number): Tone {
  const line = cell * 0.6;
  const tiers = [
    { n: 4, offset: 0, r: 0.45, w: 0.085 },
    { n: 4, offset: Math.PI / 4, r: 0.32, w: 0.075 },
    { n: 8, offset: Math.PI / 8, r: 0.24, w: 0.045 },
  ];
  return (x, y0) => {
    const y = y0 - 0.5;
    const r = Math.hypot(x, y);
    const a = Math.atan2(x, -y);
    if (r < 0.035) return r < 0.018 ? 0 : 1;
    for (const { n, offset, r: len, w } of tiers) {
      const step = (Math.PI * 2) / n;
      let d = (a - offset) % step;
      if (d > step / 2) d -= step;
      if (d < -step / 2) d += step;
      const along = r * Math.cos(d);
      const across = r * Math.sin(d);
      const half = along < w ? along : w * (1 - (along - w) / (len - w));
      if (along > 0 && Math.abs(across) < half) {
        const edge = half - Math.abs(across) < line;
        return edge ? 1 : across < 0 ? 1 : 0.06;
      }
    }
    if (Math.abs(r - 0.37) < line || Math.abs(r - 0.41) < line) return 1;
    if (r > 0.37 && r < 0.41) return Math.floor(((a + Math.PI) / (Math.PI * 2)) * 32) % 2 ? 0.95 : 0.05;
    if (r < 0.37) return 0.1 + 0.45 * Math.pow(r / 0.37, 2);
    return 0.34 * clamp(1 - (r - 0.41) * 4);
  };
}

function lock(cell: number): Tone {
  const line = cell * 0.9;
  return (x, y) => {
    const bx = Math.abs(x) / 0.27;
    const inBody = bx < 1 && y > 0.46 && y < 0.9;
    if (inBody) {
      const edge = Math.min((1 - bx) * 0.27, y - 0.46, 0.9 - y);
      if (edge < line) return 1;
      if (edge < line * 2.4) return 0;
      if (Math.hypot(x, y - 0.63) < 0.055 || (y > 0.63 && y < 0.79 && Math.abs(x) < 0.02 + (y - 0.63) * 0.12)) return 0;
      if (Math.hypot(x, y - 0.67) < 0.16 && Math.hypot(x, y - 0.67) > 0.16 - line) return 0;
      return 0.86 - 0.62 * clamp((x + 0.2) / 0.47) - 0.18 * clamp((y - 0.6) / 0.3);
    }
    // Shackle: a tube, lit along its weather side.
    const d = y < 0.3 ? Math.abs(Math.hypot(x, y - 0.3) - 0.165) : Math.abs(Math.abs(x) - 0.165);
    if (d < 0.05 && y < 0.46) {
      if (0.05 - d < line) return 1;
      const across = (y < 0.3 ? Math.hypot(x, y - 0.3) : Math.abs(x)) - 0.165;
      return clamp(0.55 - (x < 0 ? -across : across) * 9 - x * 0.8, 0.05, 0.95);
    }
    const r = Math.hypot(x, y - 0.55);
    return 0.36 * clamp(1 - r * 1.35);
  };
}

/** Struck wax: scalloped rim, raised ring, and an anchor in relief. */
function seal(cell: number): Tone {
  const line = cell * 0.8;
  return (x, y0) => {
    const y = y0 - 0.5;
    const r = Math.hypot(x, y);
    const a = Math.atan2(y, x);
    const rim = 0.43 + 0.014 * Math.sin(a * 11) + 0.01 * Math.sin(a * 7 + 1);
    const light = (-x - y) * 0.7;
    if (r > rim) return 0.3 * clamp(1 - (r - rim) * 5);
    if (r > rim - line) return 1;
    if (r > 0.34) return clamp(0.5 + light * 1.1 * Math.sin(((r - 0.34) / (rim - 0.34)) * Math.PI));
    if (r > 0.34 - line) return 0;

    const ay = y + 0.02;
    const arc = Math.hypot(x, ay - 0.02);
    const anchor = Math.min(
      Math.abs(Math.hypot(x, ay + 0.2) - 0.035) - 0.012,
      segment(x, ay, 0, -0.16, 0, 0.2) - 0.022,
      segment(x, ay, -0.1, -0.1, 0.1, -0.1) - 0.018,
      ay > 0.05 ? Math.abs(arc - 0.185) - 0.02 : 1,
      segment(x, ay, -0.2, 0.03, -0.14, 0.08) - 0.02,
      segment(x, ay, 0.2, 0.03, 0.14, 0.08) - 0.02,
    );
    if (anchor < 0) return 1;
    if (anchor < line * 1.2) return 0;
    return clamp(0.42 - light * 0.9);
  };
}

function toneFor(variant: DitherVariant, width: number, height: number, phase: number): Tone {
  const cell = 1 / height;
  if (variant === "mast") return width / height > 1.5 ? ship(cell, phase) : mast(cell);
  return { compass, lock, seal }[variant](cell);
}

/** Row-major cells: 1 where the plate is lit. */
export function ditherPlate(variant: DitherVariant, width: number, height: number, phase = 0): Uint8Array {
  const tone = toneFor(variant, width, height, phase);
  const out = new Uint8Array(width * height);
  for (let py = 0; py < height; py++) {
    for (let px = 0; px < width; px++) {
      const t = tone((px + 0.5 - width / 2) / height, (py + 0.5) / height);
      if (t > (BAYER[(py % 4) * 4 + (px % 4)]! + 0.5) / 16) out[py * width + px] = 1;
    }
  }
  return out;
}
