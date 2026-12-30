/**
 * Procedural 1-bit nautical plates. Each variant is a tone field (0 = shadow, 1 = lit) that an
 * ordered 4×4 Bayer matrix reduces to on/off cells. Pure: no canvas, so it runs anywhere.
 */
export type DitherVariant =
  | "mast"
  | "compass"
  | "lock"
  | "seal"
  | "sextant"
  | "lantern"
  | "ledger"
  | "helm"
  | "key";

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
  const pad = cell * 2;
  return (x, y) => {
    // Skip hull, sails, masts, and rigging outside the ship's bounding box so ultrawide plates stay fast.
    if (x > -0.55 - pad && x < 0.75 + pad && y > 0.04 - pad && y < 0.76) {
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
    }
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

/** Square three-masted moonlit tall ship emblem for the sidebar logo and square plates. */
function mast(cell: number): Tone {
  const horizon = 0.77;
  const line = cell * 0.95;
  const moonX = 0.3;
  const moonY = 0.19;
  const moonR = 0.105;
  const masts = [
    { x: -0.23, top: 0.22, s: 0.72 },
    { x: -0.01, top: 0.11, s: 0.92 },
    { x: 0.2, top: 0.18, s: 0.78 },
  ];
  const sails: Sail[] = masts.flatMap(({ x, top, s }) => {
    const h = 0.65 - top;
    return [
      { cx: x, top: top + h * 0.06, bottom: top + h * 0.3, w0: 0.058 * s, w1: 0.078 * s },
      { cx: x, top: top + h * 0.3, bottom: top + h * 0.64, w0: 0.082 * s, w1: 0.112 * s },
      { cx: x, top: top + h * 0.64, bottom: top + h * 0.98, w0: 0.114 * s, w1: 0.128 * s },
    ];
  });
  return (x, y) => {
    // Hull with graceful sheer and gunport stripe.
    const deck = 0.68 - 0.045 * Math.pow(Math.abs(x) / 0.38, 2.4) - (x < -0.24 ? 0.025 : 0);
    const keel = 0.795;
    const reach = 0.35 - (y - 0.64) * (x > 0 ? 0.45 : 0.24);
    if (y > deck && y < keel && Math.abs(x) < reach) {
      const v = (y - deck) / (keel - deck);
      if (v < 0.15) return 0.96;
      const port = Math.abs(((x + 1) % 0.062) - 0.031) < 0.011;
      if (v > 0.32 && v < 0.56) return port ? 0.05 : 0.84;
      return 0.06;
    }
    // Jib sail forward of foremast.
    if (x > 0.2 && x < 0.44 && y > 0.24 && y < 0.64) {
      const jibTop = mix(0.24, 0.55, (x - 0.2) / 0.24);
      const jibBot = mix(0.58, 0.57, (x - 0.2) / 0.24);
      if (y > jibTop && y < jibBot) {
        const u = (x - 0.2) / 0.24;
        if (Math.abs(y - jibTop) < line || Math.abs(y - jibBot) < line) return 0;
        return 0.88 - 0.32 * u;
      }
    }
    // Square sails.
    for (const s of sails) {
      const t = sailTone(s, x, y, line);
      if (t !== null) return t;
    }
    // Masts and mainmast pennant.
    for (const m of masts) {
      if (y > m.top && y < 0.7 && Math.abs(x - m.x) < line * 0.65) return 0.04;
    }
    if (
      x > -0.01 &&
      x < 0.08 &&
      Math.abs(y - (0.115 + (x + 0.01) * 0.15)) < 0.018 * (1 - (x + 0.01) / 0.09)
    ) {
      return 0.95;
    }
    // Bowsprit and standing stays.
    const rig = Math.min(
      segment(x, y, 0.32, 0.66, 0.46, 0.54),
      segment(x, y, 0.46, 0.54, 0.2, 0.2),
      segment(x, y, 0.2, 0.2, -0.01, 0.12),
      segment(x, y, -0.01, 0.12, -0.23, 0.23),
      segment(x, y, -0.23, 0.23, -0.35, 0.62),
    );
    if (rig < line * 0.62) return x > 0.33 ? 0.95 : 0.12;
    // Moonlit sea.
    if (y > horizon) {
      const depth = (y - horizon) / (1 - horizon);
      const swell = 0.5 + 0.5 * Math.sin(y * 165 - depth * 28 + Math.sin(x * 12 + y * 25) * 1.4);
      const path = Math.exp(-Math.pow((x - moonX) / (0.09 + depth * 0.22), 2));
      return 0.04 + 0.24 * swell + path * 0.65 * swell;
    }
    // Sky, moon, and subtle stars.
    const d = Math.hypot(x - moonX, y - moonY);
    if (d < moonR) return 1 - 0.12 * Math.pow(d / moonR, 4);
    if (y < horizon - 0.08) {
      const star = hash(Math.floor(x / (cell * 2)), Math.floor(y / (cell * 2)));
      if (star > 0.986) return 0.95;
    }
    return 0.03 + 0.28 * Math.pow(y / horizon, 2.8) + 0.4 * Math.exp(-(d - moonR) * 8.5);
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

/** A brass maritime sextant for Services. */
function sextant(cell: number): Tone {
  const line = cell * 0.8;
  return (x, y0) => {
    const y = y0 - 0.5;
    const pivotY = -0.27;
    const px = x;
    const py = y - pivotY;
    const r = Math.hypot(px, py);
    const a = Math.atan2(px, py);
    const spread = 0.68;
    if (Math.abs(a) < spread && r > 0.5 && r < 0.62) {
      if (Math.abs(r - 0.62) < line || Math.abs(r - 0.5) < line) return 1;
      if (r > 0.57 && Math.floor((a + spread) * 24) % 2 === 0) return 0.1;
      return clamp(0.84 - (r - 0.5) * 3.5, 0.25, 0.95);
    }
    const leftStrut = segment(px, py, 0, 0, -Math.sin(spread) * 0.56, Math.cos(spread) * 0.56);
    const rightStrut = segment(px, py, 0, 0, Math.sin(spread) * 0.56, Math.cos(spread) * 0.56);
    const midArc = Math.abs(a) < spread && Math.abs(r - 0.32) < 0.026;
    if (Math.min(leftStrut, rightStrut) < 0.028 || midArc) {
      return clamp(0.78 - px * 0.9, 0.22, 0.95);
    }
    const arm = segment(px, py, 0, 0, Math.sin(0.22) * 0.65, Math.cos(0.22) * 0.65);
    if (arm < 0.026) return 0.95;
    if (r < 0.09) {
      if (r > 0.09 - line) return 1;
      return r < 0.04 ? 0.1 : 0.85;
    }
    const scope = segment(px, py, -0.34, 0.2, -0.06, 0.22);
    if (scope < 0.036) return 0.9;
    return 0.28 * clamp(1 - Math.hypot(x, y) * 1.4);
  };
}

/** A ship's lantern with a warm flame for Bundles. */
function lantern(cell: number): Tone {
  const line = cell * 0.85;
  return (x, y) => {
    const ring = Math.abs(Math.hypot(x, y - 0.13) - 0.07);
    if (ring < 0.02 && y < 0.17) return 0.9;
    if (y >= 0.17 && y < 0.31) {
      const half = mix(0.08, 0.24, (y - 0.17) / 0.14);
      if (Math.abs(x) < half) {
        if (half - Math.abs(x) < line || y < 0.17 + line) return 1;
        return clamp(0.75 - (x + half) / (half * 2.2), 0.12, 0.9);
      }
    }
    if (y >= 0.77 && y < 0.89) {
      const half = mix(0.2, 0.26, (y - 0.77) / 0.12);
      if (Math.abs(x) < half) {
        if (half - Math.abs(x) < line || y > 0.89 - line) return 1;
        return clamp(0.72 - (x + half) / (half * 2.2), 0.12, 0.88);
      }
    }
    if (y >= 0.31 && y < 0.77) {
      const half = mix(0.21, 0.17, (y - 0.31) / 0.46);
      if (Math.abs(x) < half) {
        if (half - Math.abs(x) < line * 1.4 || (Math.abs(x) < line * 0.65 && y > 0.66)) return 0.95;
        if (Math.abs(Math.abs(x) - half * 0.48) < line * 0.7) return 0.1;
        const fy = (y - 0.56) / 0.14;
        const fx = x / (0.075 * (1 - clamp((0.56 - y) * 3.5)));
        if (Math.hypot(fx, fy) < 1) return 1;
        const glow = Math.exp(-Math.hypot(x, y - 0.54) * 5.5);
        return clamp(0.18 + glow * 0.8, 0.08, 0.95);
      }
    }
    const glow = Math.exp(-Math.hypot(x, y - 0.53) * 3.6);
    return 0.42 * glow;
  };
}

/** An open captain's logbook for Audit. */
function ledger(cell: number): Tone {
  const line = cell * 0.85;
  return (x, y) => {
    const inBook = Math.abs(x) < 0.39 && y > 0.18 && y < 0.82;
    if (inBook) {
      const spine = Math.exp(-Math.abs(x) * 14) * 0.04;
      const top = 0.21 + spine;
      const bot = 0.79 - spine * 0.6;
      if (y < top || y > bot || Math.abs(x) > 0.35) {
        if (Math.abs(x) > 0.39 - line || y < 0.18 + line || y > 0.82 - line) return 0.95;
        return 0.15;
      }
      if (Math.abs(x) < line * 0.9) return 0.05;
      const row = Math.round((y - 0.28) / 0.085);
      const onRule =
        row >= 0 &&
        row <= 5 &&
        Math.abs(y - 0.28 - row * 0.085) < line * 0.55 &&
        Math.abs(x) > 0.06 &&
        Math.abs(x) < 0.3;
      if (onRule) return 0.12;
      const gutter = clamp(Math.abs(x) / 0.16);
      return clamp((x < 0 ? 0.92 : 0.76) * (0.45 + 0.55 * gutter), 0.15, 0.95);
    }
    if (y >= 0.78 && y < 0.91 && Math.abs(x - 0.05) < 0.035 && y < 0.91 - Math.abs(x - 0.05) * 1.1) return 0.95;
    return 0.24 * clamp(1 - Math.hypot(x, y - 0.5) * 1.35);
  };
}

/** An eight-spoke ship's helm for Users. */
function helm(cell: number): Tone {
  const line = cell * 0.8;
  return (x, y0) => {
    const y = y0 - 0.5;
    const r = Math.hypot(x, y);
    const a = Math.atan2(y, x);
    const step = Math.PI / 4;
    let d = a % step;
    if (d > step / 2) d -= step;
    if (d < -step / 2) d += step;
    const across = Math.abs(r * Math.sin(d));
    const inSpoke = r < 0.44 && across < (r > 0.33 ? 0.022 : 0.025);
    const inRing = r > 0.25 && r < 0.34;
    const inHub = r < 0.1;
    if (inHub) {
      if (r < 0.04) return 0.05;
      if (r > 0.1 - line) return 1;
      return clamp(0.75 - (x + y) * 1.8, 0.15, 0.95);
    }
    if (inRing) {
      if (Math.abs(r - 0.34) < line || Math.abs(r - 0.25) < line) return 1;
      return clamp(0.7 - (x + y) * 1.1, 0.15, 0.92);
    }
    if (inSpoke) {
      if (r > 0.41 && Math.hypot(r - 0.415, across) < 0.028) return 0.95;
      return clamp(0.82 - across * 16, 0.2, 0.95);
    }
    return 0.28 * clamp(1 - r * 1.6);
  };
}

/** A diagonal warded key for Account & Security. */
function keyPlate(cell: number): Tone {
  const line = cell * 0.85;
  return (x, y0) => {
    const y = y0 - 0.5;
    const rx = (x + y) * 0.7071;
    const ry = (-x + y) * 0.7071;
    const br = Math.hypot(rx + 0.2, ry);
    if (br < 0.18 && br > 0.09) {
      if (br > 0.18 - line || br < 0.09 + line) return 1;
      return clamp(0.78 - ry * 2.4, 0.18, 0.95);
    }
    if (Math.abs(rx + 0.01) < 0.032 && Math.abs(ry) < 0.07) return 0.92;
    if (rx >= -0.02 && rx < 0.35 && Math.abs(ry) < 0.036) {
      if (0.036 - Math.abs(ry) < line) return 1;
      return ry < 0 ? 0.88 : 0.3;
    }
    if (rx >= 0.18 && rx < 0.33 && ry >= 0.03 && ry < 0.16) {
      if (rx > 0.235 && rx < 0.275 && ry > 0.075) return 0.05;
      if (ry > 0.16 - line || rx < 0.18 + line || rx > 0.33 - line) return 1;
      return 0.75;
    }
    return 0.3 * clamp(1 - Math.hypot(x, y) * 1.45);
  };
}

function toneFor(variant: DitherVariant, width: number, height: number, phase: number): Tone {
  const cell = 1 / height;
  if (variant === "mast") return width / height > 1.5 ? ship(cell, phase) : mast(cell);
  return { compass, lock, seal, sextant, lantern, ledger, helm, key: keyPlate }[variant](cell);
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
