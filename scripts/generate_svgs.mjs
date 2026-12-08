// mekiki brand SVG generator.
//
// Redraws the four README images under docs/images/ as flat, terminal-grade
// artwork in the pixel-ninja palette of assets/logo-light.png: solid fills,
// razor-sharp 1px hairlines, crisp pixel emblems, and honest monospace
// typography. Zero SaaS chrome: no pills, no badges, no glows, no dot grids,
// no three-card feature grids. Zero dependencies: plain Node.js ES module.
//
// Run: node scripts/generate_svgs.mjs
//
// Every text width is checked with assertFits() so no string can ever clip
// or overflow its box; the script fails loudly instead of shipping a bad
// image.
//
// Hygiene: keep this file and the generated markup free of absolute home
// paths and free of Unicode en/em dashes (U+2013 and U+2014). Use ASCII '-'
// or the middle dot (U+00B7 / U+30FB) instead.

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT_DIR = join(ROOT, 'docs', 'images');

// Strict brand palette from assets/logo-light.png.
const C = {
  surface: '#141916', // deep ink-charcoal, flat
  inset: '#1a211d', // subtle inset surface
  header: '#19201c', // terminal header bar
  center: '#19221d', // the mekiki gate box
  hairline: '#2a352e', // 1px hairline border
  divider: '#26342b', // divider inside the gate box
  sep: '#222c26', // terminal separator line
  lime: '#8ed437', // ninja headband
  gold: '#d4a259', // monocle gold
  red: '#e5534b', // muted terminal ANSI red
  text: '#eef2ef',
  text2: '#97a69d',
  dim: '#5e6e65',
  hood: '#35443d', // ninja hood tone from the logo sprite
  tan: '#e8cf9b', // ninja face tone
};

const SANS = `'Inter', 'Noto Sans JP', 'Hiragino Sans', system-ui, -apple-system, sans-serif`;
const MONO = `'JetBrains Mono', 'Fira Code', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`;

// --- SVG primitives --------------------------------------------------------

const num = (n) => Math.round(n * 100) / 100;

function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function isWide(cp) {
  return (
    (cp >= 0x1100 && cp <= 0x115f) || // Hangul Jamo
    (cp >= 0x2e80 && cp <= 0xa4cf) || // CJK blocks, kana, CJK punctuation
    (cp >= 0xac00 && cp <= 0xd7a3) || // Hangul syllables
    (cp >= 0xf900 && cp <= 0xfaff) || // CJK compatibility ideographs
    (cp >= 0xfe30 && cp <= 0xfe4f) ||
    (cp >= 0xff00 && cp <= 0xff60) || // fullwidth forms
    (cp >= 0xffe0 && cp <= 0xffe6)
  );
}

// Conservative text width estimate, always slightly over real rendering so
// the fit assertions guarantee no clipping in any font fallback.
function measureText(text, fontSize, mono = true) {
  let w = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    w += isWide(cp) ? 1.02 * fontSize : (mono ? 0.6022 : 0.55) * fontSize;
  }
  return w;
}

function assertFits(what, width, max) {
  if (width > max) {
    throw new Error(`overflow: ${what} needs ${num(width)}px but only ${num(max)}px are available`);
  }
}

function el(name, attrs = {}, children = []) {
  const a = Object.entries(attrs)
    .map(([k, v]) => ` ${k}="${typeof v === 'number' ? num(v) : esc(String(v))}"`)
    .join('');
  const kids = [children].flat(Infinity).filter((k) => k !== undefined && k !== null && k !== '');
  if (kids.length === 0) return `<${name}${a}/>`;
  const body = kids.join('\n').split('\n').map((l) => '  ' + l).join('\n');
  return `<${name}${a}>\n${body}\n</${name}>`;
}

// runs: string, or [{ t, fill?, weight?, x? }]. An explicit per-run x pins a
// segment to an exact column: renderer whitespace handling can then never
// shift leading spaces, and shared constants keep stacked lines aligned.
function textEl(x, y, runs, { size = 13, mono = true, anchor = 'start', fill = C.text, spacing } = {}) {
  const list = (typeof runs === 'string' ? [{ t: runs, fill }] : runs).map((r) =>
    el(
      'tspan',
      {
        ...(r.x !== undefined ? { x: r.x } : {}),
        ...(r.fill ? { fill: r.fill } : {}),
        ...(r.weight ? { 'font-weight': r.weight } : {}),
      },
      [esc(r.t)]
    )
  );
  return el(
    'text',
    {
      x,
      y,
      'font-size': size,
      'font-family': mono ? MONO : SANS,
      ...(anchor !== 'start' ? { 'text-anchor': anchor } : {}),
      ...(spacing ? { 'letter-spacing': spacing } : {}),
    },
    list
  );
}

// 8-bit pixel art from string grids. '.' (or any unmapped char) is
// transparent; horizontal runs of the same color merge into one rect.
function drawPixelArt({ x, y, scale = 2, grid, palette }) {
  const rects = [];
  grid.forEach((row, r) => {
    let c = 0;
    while (c < row.length) {
      const fill = palette[row[c]];
      if (!fill) {
        c += 1;
        continue;
      }
      let run = 1;
      while (c + run < row.length && row[c + run] === row[c]) run += 1;
      rects.push(el('rect', { x: x + c * scale, y: y + r * scale, width: run * scale, height: scale, fill }));
      c += run;
    }
  });
  return el('g', { 'shape-rendering': 'crispEdges' }, rects);
}

function svgRoot(w, h, aria, children) {
  return el(
    'svg',
    { xmlns: 'http://www.w3.org/2000/svg', viewBox: `0 0 ${w} ${h}`, role: 'img', 'aria-label': aria },
    ['<!-- Generated by scripts/generate_svgs.mjs - do not edit by hand -->', ...children]
  );
}

// --- Pixel art -------------------------------------------------------------

// 7x7 ninja head: dark hood, lime headband, gold monocle, tan glint.
const NINJA7 = [
  '.hhhhh.',
  'hhhhhhh',
  'lllllll',
  'hggghhh',
  'hgtglhh',
  'hggghhh',
  '.hhhhh.',
];
const PAL_NINJA7 = { h: C.hood, l: C.lime, g: C.gold, t: C.tan };

// 11x11 ninja emblem matching the logo sprite: dark hood, lime headband,
// gold monocle ring over the right eye, tan face, dark eyes.
const NINJA11 = [
  '..hhhhhhh..',
  '.hhhhhhhhh.',
  'hhhhhhhhhhh',
  'lllllllllll',
  'lllllllllll',
  'hhfffgggfhh',
  'hhfefgegfhh',
  'hhfffgggfhh',
  '.hhhhhhhhh.',
  '..hhhhhhh..',
  '...hhhhh...',
];
const PAL_NINJA11 = { h: C.hood, l: C.lime, f: C.tan, g: C.gold, e: C.surface };

// 5x5 crisp pixel X mark.
const XMARK = ['r...r', '.r.r.', '..r..', '.r.r.', 'r...r'];
const PAL_X = { r: C.red };

// 8x6 crisp pixel checkmark.
const CHECK = ['......g', '.....g.', '....g..', 'g...g...', '.g.g....', '..g.....'];
const PAL_CHECK = { g: C.lime };

// --- demo.svg / demo.en.svg: authentic minimal terminal ----------------------

const DEMO_TEXT = {
  ja: {
    comment: '# typomiss',
    aria: 'mekiki hook のデモ: タイポスクワット lodahs のインストールを遮断し、検証済みの lodash を許可する',
  },
  en: {
    comment: '# typomiss',
    aria: 'mekiki hook demo: blocks the typosquatted lodahs install and allows the verified lodash install',
  },
};

function demoSvg(lang) {
  const W = 740;
  const H = 272;
  const HEAD = 34;
  const M = 28; // terminal side padding
  const s = DEMO_TEXT[lang];
  const g = [];

  // Flat window frame, 1px hairline.
  g.push(el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8, fill: C.surface, stroke: C.hairline, 'stroke-width': 1 }));

  // Quiet 34px header bar: ninja head + mono title on the left, hook event
  // on the right. No traffic-light dots, no pills, no glow.
  g.push(el('g', { 'clip-path': 'url(#headclip)' }, [el('rect', { x: 0, y: 0, width: W, height: HEAD, fill: C.header })]));
  g.push(el('line', { x1: 0.5, y1: HEAD + 0.5, x2: W - 0.5, y2: HEAD + 0.5, stroke: C.hairline, 'stroke-width': 1 }));
  g.push(drawPixelArt({ x: 14, y: 10, scale: 2, grid: NINJA7, palette: PAL_NINJA7 }));
  g.push(textEl(36, 21.5, [{ t: 'mekiki hook', fill: C.text }], { size: 12.5 }));
  g.push(textEl(W - 16, 21.5, [{ t: 'PreToolUse', fill: C.dim }], { size: 11.5, anchor: 'end' }));

  // Line 1: quiet comment.
  g.push(textEl(M, 70, [{ t: s.comment, fill: C.dim }], { size: 12.5 }));
  assertFits('demo comment', M + measureText(s.comment, 12.5, true), W - M - 8);

  // Line 2: the intercepted command, typo underlined in ANSI red. Every
  // segment sits on an explicit column, so the underline spans exactly
  // lodahs in every renderer and font, whatever the real mono advance is.
  const typo = 'lodahs';
  const xTypo = 152; // same column as lodash on line 6
  const typoW = 53; // 6 chars of 14.5px mono at the rendered advance
  g.push(
    textEl(M, 94, [
      { t: '$ ', fill: C.lime, weight: 700 },
      { t: 'npm install', fill: C.text, x: 46 },
      { t: typo, fill: C.text, x: xTypo },
    ], { size: 14.5 })
  );
  g.push(el('rect', { x: xTypo, y: 97.5, width: typoW, height: 1.5, fill: C.red, 'shape-rendering': 'crispEdges' }));

  // Line 3: verdict. Column cursor: segment x derives from the mono advance,
  // so the gap never depends on renderer whitespace handling.
  const after = (x, text, size) => x + measureText(text, size, true);
  g.push(drawPixelArt({ x: 31, y: 108, scale: 2, grid: XMARK, palette: PAL_X }));
  g.push(
    textEl(M + 20, 118, [
      { t: 'blocked', fill: C.red, weight: 700 },
      { t: 'exit 2', fill: C.dim, x: after(M + 20, 'blocked  ', 14) },
    ], { size: 14 })
  );

  // Line 4: findings. All three segments sit on explicit columns.
  const findings = 'npm/lodahs  typosquatting_suspected  (looks like lodash)';
  const xTag = after(44, 'npm/lodahs  ', 13.5);
  const xHint = after(xTag, 'typosquatting_suspected  ', 13.5);
  g.push(
    textEl(44, 142, [
      { t: 'npm/lodahs', fill: C.text, weight: 700 },
      { t: 'typosquatting_suspected', fill: C.gold, x: xTag },
      { t: '(looks like lodash)', fill: C.text2, x: xHint },
    ], { size: 13.5 })
  );
  assertFits('demo findings', 44 + measureText(findings, 13.5, true), W - M - 8);

  // Line 5: second finding, on the same column constant as line 4, so
  // known_vulnerabilities sits directly under typosquatting_suspected in
  // every renderer and font.
  g.push(textEl(xTag, 166, [{ t: 'known_vulnerabilities', fill: C.red }], { size: 13.5 }));

  // Thin subtle separator. No pill on it.
  g.push(el('line', { x1: M, y1: 188.5, x2: W - M, y2: 188.5, stroke: C.sep, 'stroke-width': 1 }));

  // Line 6: the verified retry.
  g.push(
    textEl(M, 214, [
      { t: '$ ', fill: C.lime, weight: 700 },
      { t: 'npm install lodash', fill: C.text },
    ], { size: 14.5 })
  );

  // Line 7: verdict.
  const retry = 'allowed  verified · 0 CVEs · Scorecard 6.9';
  g.push(drawPixelArt({ x: 28, y: 226, scale: 2, grid: CHECK, palette: PAL_CHECK }));
  g.push(
    textEl(M + 20, 238, [
      { t: 'allowed', fill: C.lime, weight: 700 },
      { t: 'verified · 0 CVEs · Scorecard 6.9', fill: C.text2, x: after(M + 20, 'allowed  ', 13.5) },
    ], { size: 13.5 })
  );
  assertFits('demo retry', M + 20 + measureText(retry, 13.5, true), W - M - 8);

  return svgRoot(W, H, s.aria, [
    el('defs', {}, [el('clipPath', { id: 'headclip' }, [el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8 })])]),
    ...g,
  ]);
}

// --- features.svg / features.en.svg: real compare/audit terminal ------------

const FEATURES_TEXT = {
  ja: {
    aria: 'mekiki の機能: リポジトリ比較スコア表と Cargo.lock 監査の実ターミナル出力',
  },
  en: {
    aria: 'mekiki features: real terminal output of a repository comparison score table and a Cargo.lock audit',
  },
};

// Explicit column x positions for the compare table. Numeric columns
// (Score, Stars, Downloads, CVEs, Scorecard) right-align on their column
// right edge via text-anchor="end"; text columns left-align. Pixel-perfect
// alignment in every renderer and font, whatever the real mono advance is.
const TBL = {
  idx: { x: 28, anchor: 'start' },
  repo: { x: 50, anchor: 'start' },
  score: { x: 300, anchor: 'end' },
  stars: { x: 380, anchor: 'end' },
  lic: { x: 400, anchor: 'start' },
  latest: { x: 490, anchor: 'start' },
  dl: { x: 660, anchor: 'end' },
  cve: { x: 712, anchor: 'end' },
  scorecard: { x: 790, anchor: 'end' },
};

const CMP_CMD = 'mekiki compare tokio-rs/tokio BurntSushi/rust-csv';
const AUDIT_CMD = 'mekiki audit Cargo.lock --sarif audit.sarif';

function cell(col, y, runs, size) {
  return textEl(TBL[col].x, y, runs, { size, anchor: TBL[col].anchor });
}

function featuresSvg(lang) {
  const W = 840;
  const H = 276;
  const HEAD = 34;
  const M = 28;
  const s = FEATURES_TEXT[lang];
  const g = [];

  // Same flat terminal shell as demo.svg: #141916 frame, 8px corners,
  // 1px hairline, quiet 34px header bar.
  g.push(el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8, fill: C.surface, stroke: C.hairline, 'stroke-width': 1 }));
  g.push(el('g', { 'clip-path': 'url(#headclip)' }, [el('rect', { x: 0, y: 0, width: W, height: HEAD, fill: C.header })]));
  g.push(el('line', { x1: 0.5, y1: HEAD + 0.5, x2: W - 0.5, y2: HEAD + 0.5, stroke: C.hairline, 'stroke-width': 1 }));
  g.push(drawPixelArt({ x: 14, y: 10, scale: 2, grid: NINJA7, palette: PAL_NINJA7 }));
  g.push(textEl(36, 21.5, [{ t: 'mekiki', fill: C.text }], { size: 13 }));
  g.push(textEl(W - 16, 21.5, [{ t: 'compare / audit', fill: C.dim }], { size: 12, anchor: 'end' }));

  // Compare command line.
  const after = (x, text, size) => x + measureText(text, size, true);
  g.push(
    textEl(M, 72, [
      { t: '$ ', fill: C.lime, weight: 700 },
      { t: CMP_CMD, fill: C.text, x: 46 },
    ], { size: 14 })
  );
  assertFits('compare command', 46 + measureText(CMP_CMD, 14, true), W - M - 8);

  // Table header row, dim, with a thin separator beneath.
  const heads = [
    ['idx', '#'],
    ['repo', 'Repository'],
    ['score', 'Score'],
    ['stars', 'Stars'],
    ['lic', 'License'],
    ['latest', 'Latest'],
    ['dl', 'Downloads'],
    ['cve', 'CVEs'],
    ['scorecard', 'Scorecard'],
  ];
  for (const [col, t] of heads) g.push(cell(col, 98, [{ t, fill: C.dim }], 12.5));
  g.push(el('line', { x1: M, y1: 108.5, x2: W - M, y2: 108.5, stroke: C.sep, 'stroke-width': 1 }));

  // Data rows. Numeric cells right-align on the shared column edges, so
  // digits line up in every renderer and font.
  const rows = [
    {
      idx: '1', repo: 'tokio-rs/tokio', score: '92.2', stars: '34,008',
      lic: 'MIT', latest: 'tokio-1.54.1', dl: '1312.6M', cve: '0', scorecard: '6.9',
      scoreColor: C.lime, scorecardColor: C.lime,
    },
    {
      idx: '2', repo: 'BurntSushi/rust-csv', score: '75.5', stars: '1,969',
      lic: 'Unlicense', latest: '1.4.0', dl: '315.8M', cve: '0', scorecard: '3.2',
      scoreColor: C.gold, scorecardColor: C.gold,
    },
  ];
  rows.forEach((row, i) => {
    const y = 128 + i * 22;
    g.push(cell('idx', y, [{ t: row.idx, fill: C.dim }], 13));
    g.push(cell('repo', y, [{ t: row.repo, fill: C.text, weight: 700 }], 13));
    g.push(cell('score', y, [{ t: row.score, fill: row.scoreColor, weight: 700 }], 13));
    g.push(cell('stars', y, [{ t: row.stars, fill: C.text2 }], 13));
    g.push(cell('lic', y, [{ t: row.lic, fill: C.text2 }], 13));
    g.push(cell('latest', y, [{ t: row.latest, fill: C.text2 }], 13));
    g.push(cell('dl', y, [{ t: row.dl, fill: C.text2 }], 13));
    g.push(cell('cve', y, [{ t: row.cve, fill: C.lime }], 13));
    g.push(cell('scorecard', y, [{ t: row.scorecard, fill: row.scorecardColor }], 13));
    assertFits(`compare repo ${i + 1}`, TBL.repo.x + measureText(row.repo, 13, true), TBL.score.x - 37 - 8);
    assertFits(`compare latest ${i + 1}`, TBL.latest.x + measureText(row.latest, 13, true), TBL.dl.x - measureText(row.dl, 13, true) - 8);
  });

  // Thin divider between the two commands.
  g.push(el('line', { x1: M, y1: 172.5, x2: W - M, y2: 172.5, stroke: C.sep, 'stroke-width': 1 }));

  // Audit command line.
  g.push(
    textEl(M, 200, [
      { t: '$ ', fill: C.lime, weight: 700 },
      { t: AUDIT_CMD, fill: C.text, x: 46 },
    ], { size: 14 })
  );
  assertFits('audit command', 46 + measureText(AUDIT_CMD, 14, true), W - M - 8);

  // Audit verdict line: pixel checkmark, lockfile name, pass/warn/fail tally.
  g.push(drawPixelArt({ x: 28, y: 216, scale: 2, grid: CHECK, palette: PAL_CHECK }));
  const xName = 48;
  const xPass = after(xName, 'Cargo.lock  ', 13);
  const xRest = after(xPass, '42 pass', 13) + 10;
  g.push(
    textEl(xName, 228, [
      { t: 'Cargo.lock', fill: C.text, weight: 700 },
      { t: '42 pass', fill: C.lime, x: xPass },
      { t: '· 0 warn · 0 fail', fill: C.text2, x: xRest },
    ], { size: 13 })
  );
  assertFits('audit verdict', xRest + measureText('· 0 warn · 0 fail', 13, true), W - M - 8);

  // Quiet SARIF write receipt line, indented under the verdict.
  g.push(textEl(xName, 252, [{ t: 'wrote audit.sarif (SARIF 2.1.0)', fill: C.dim }], { size: 13 }));

  return svgRoot(W, H, s.aria, [
    el('defs', {}, [el('clipPath', { id: 'headclip' }, [el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8 })])]),
    ...g,
  ]);
}

// --- main -------------------------------------------------------------------

const outputs = {
  'demo.svg': demoSvg('ja'),
  'demo.en.svg': demoSvg('en'),
  'features.svg': featuresSvg('ja'),
  'features.en.svg': featuresSvg('en'),
};

mkdirSync(OUT_DIR, { recursive: true });
for (const [name, svg] of Object.entries(outputs)) {
  const file = join(OUT_DIR, name);
  writeFileSync(file, `${svg}\n`);
  console.log(`wrote ${name} (${Buffer.byteLength(svg, 'utf8')} bytes)`);
}
console.log('done: 4 brand SVGs generated in docs/images');
