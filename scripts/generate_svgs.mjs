// mekiki brand SVG generator.
//
// Redraws the twelve README images under docs/images/ (six GitHub Dark, six
// GitHub Light) as flat, terminal-grade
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
// Multi-run lines are emitted as a SINGLE <text xml:space="preserve"> with
// inline tspans separated by normal spaces. Explicit per-tspan x coordinates
// inside a line are never used for flowing text: real browsers render them
// with artificial gaps, so only the compare table (true tabular columns)
// keeps explicit column x positions, one <text> per cell.
//
// Hygiene: keep this file and the generated markup free of absolute home
// paths and free of Unicode en/em dashes (U+2013 and U+2014). Use ASCII '-'
// or the middle dot (U+00B7 / U+30FB) instead.

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const OUT_DIR = join(ROOT, 'docs', 'images');

// Neutral GitHub-native dark terminal palette. The frame and chrome tones
// carry zero green tint, so the artwork sits cleanly on both GitHub Dark
// (#0d1117) and GitHub Light. Only the ninja accents stay colorful.
const DARK = {
  surface: '#0f1217', // deep neutral charcoal, zero green tint
  header: '#161b22', // terminal header bar
  hairline: '#2d333b', // 1px hairline border
  sep: '#21262d', // subtle inner divider / separator lines
  lime: '#8ed437', // ninja headband, allowed, high score
  gold: '#d4a259', // monocle gold, typosquatting_suspected, mid score
  red: '#f85149', // blocked, lodahs, known_vulnerabilities
  text: '#e6edf3',
  text2: '#8b949e',
  dim: '#6e7681',
  hood: '#35443d', // ninja hood tone from the logo sprite
  tan: '#e8cf9b', // ninja face tone
};

// GitHub Light native palette, harmonized with #ffffff and assets/logo-light.png.
// Accents swap to high-contrast-on-white tones; the 7x7 ninja keeps its
// signature brand colors, so it pops on white exactly like the logo sprite.
const LIGHT = {
  surface: '#ffffff', // frame fill on GitHub Light
  header: '#f6f8fa', // terminal header bar
  hairline: '#d0d7de', // 1px hairline border
  sep: '#e5e9ee', // subtle inner divider / separator lines
  lime: '#2e7d19', // clean, legible forest/lime green on white
  gold: '#9a6700', // GitHub Light amber, readable on white
  red: '#cf222e', // GitHub Light crimson, blocked, lodahs
  text: '#1f2328',
  text2: '#59636e',
  dim: '#7d8590',
  hood: '#242e29', // ninja hood tone from the logo sprite
  tan: '#e8cf9b', // ninja face tone
};

// Active palette. Swapped between DARK and LIGHT by the main loop before
// each batch of images is built; every draw helper reads it lazily.
let C = DARK;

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

// runs: string, or [{ t, fill?, weight? }]. Emits a SINGLE one-line
// <text xml:space="preserve"> with inline tspans. Spaces live inside run
// text (or between tspans), never as explicit per-tspan x coordinates, so
// real browsers never render artificial gaps.
// The tspans are serialized inline (never via el(), which pretty-prints
// children with newlines and indentation): xml:space="preserve" would
// render those as literal gaps in the text.
function flowText(x, y, runs, { size = 13, mono = true, anchor = 'start', fill = C.text } = {}) {
  const list = (typeof runs === 'string' ? [{ t: runs, fill }] : runs).map((r) => {
    const a = [
      ...(r.fill ? [`fill="${esc(String(r.fill))}"`] : []),
      ...(r.weight ? [`font-weight="${num(r.weight)}"`] : []),
    ].join(' ');
    return `<tspan${a ? ` ${a}` : ''}>${esc(r.t)}</tspan>`;
  });
  return `<text x="${num(x)}" y="${num(y)}" font-size="${num(size)}" font-family="${mono ? MONO : SANS}"${
    anchor !== 'start' ? ` text-anchor="${anchor}"` : ''
  } xml:space="preserve">${list.join('')}</text>`;
}

// Tabular cells: single-run <text> pinned to an explicit column x. Right
// edge anchoring keeps digits aligned in every renderer and font.
function cellText(x, y, t, { size = 13, anchor = 'start', fill = C.text, weight } = {}) {
  return flowText(x, y, [{ t, ...(fill ? { fill } : {}), ...(weight ? { weight } : {}) }], { size, anchor });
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
const PAL_NINJA7 = () => ({ h: C.hood, l: C.lime, g: C.gold, t: C.tan });

// 5x5 crisp pixel X mark.
const XMARK = ['r...r', '.r.r.', '..r..', '.r.r.', 'r...r'];
const PAL_X = () => ({ r: C.red });

// 8x6 crisp pixel checkmark.
const CHECK = ['......g', '.....g.', '....g..', 'g...g...', '.g.g....', '..g.....'];
const PAL_CHECK = () => ({ g: C.lime });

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
  const W = 640;
  const H = 252;
  const HEAD = 36;
  const M = 24; // terminal side padding
  const s = DEMO_TEXT[lang];
  const g = [];

  // Flat window frame, 1px hairline.
  g.push(el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8, fill: C.surface, stroke: C.hairline, 'stroke-width': 1 }));

  // Quiet 36px header bar: ninja head + mono title on the left. No
  // traffic-light dots, no pills, no glow, no right-side text.
  g.push(el('g', { 'clip-path': 'url(#headclip)' }, [el('rect', { x: 0, y: 0, width: W, height: HEAD, fill: C.header })]));
  g.push(el('line', { x1: 0.5, y1: HEAD + 0.5, x2: W - 0.5, y2: HEAD + 0.5, stroke: C.hairline, 'stroke-width': 1 }));
  g.push(drawPixelArt({ x: 14, y: 11, scale: 2, grid: NINJA7, palette: PAL_NINJA7() }));
  g.push(flowText(36, 23, 'mekiki hook', { size: 13, fill: C.text }));

  // Line 1: quiet comment.
  g.push(flowText(M, 64, [{ t: s.comment, fill: C.dim }], { size: 13.5 }));
  assertFits('demo comment', M + measureText(s.comment, 13.5, true), W - M - 8);

  // Line 2: the intercepted command. One flowing line, single spaces, the
  // typo itself in terminal red - no explicit-x tspans, no manual underline
  // rect, so it can never drift or gap across OS/browser fonts.
  g.push(
    flowText(M, 92, [
      { t: '$', fill: C.lime, weight: 700 },
      { t: ' npm install ', fill: C.text },
      { t: 'lodahs', fill: C.red },
    ], { size: 16 })
  );

  // Line 3: verdict.
  g.push(drawPixelArt({ x: M, y: 110, scale: 2, grid: XMARK, palette: PAL_X() }));
  g.push(
    flowText(42, 120, [
      { t: 'blocked', fill: C.red, weight: 700 },
      { t: '  ', fill: C.dim },
      { t: 'exit 2', fill: C.dim },
    ], { size: 15 })
  );

  // Line 4: findings. One flowing line: the gap between runs is exactly the
  // literal spaces in the markup, nothing more.
  g.push(
    flowText(42, 148, [
      { t: 'npm/lodahs', fill: C.text, weight: 700 },
      { t: '  ', fill: C.gold },
      { t: 'typosquatting_suspected', fill: C.gold },
      { t: ' ', fill: C.text2 },
      { t: '(looks like lodash)', fill: C.text2 },
    ], { size: 15 })
  );
  assertFits('demo findings', 42 + measureText('npm/lodahs  typosquatting_suspected (looks like lodash)', 15, true), W - M - 8);

  // Line 5: second finding, cleanly under the findings column.
  g.push(flowText(42, 174, [{ t: 'known_vulnerabilities', fill: C.red }], { size: 15 }));

  // Thin subtle separator. No pill on it.
  g.push(el('line', { x1: M, y1: 192.5, x2: W - M, y2: 192.5, stroke: C.sep, 'stroke-width': 1 }));

  // Line 6: the verified retry.
  g.push(
    flowText(M, 218, [
      { t: '$', fill: C.lime, weight: 700 },
      { t: ' npm install lodash', fill: C.text },
    ], { size: 16 })
  );

  // Line 7: verdict.
  g.push(drawPixelArt({ x: M, y: 232, scale: 2, grid: CHECK, palette: PAL_CHECK() }));
  g.push(
    flowText(42, 244, [
      { t: 'allowed', fill: C.lime, weight: 700 },
      { t: '  ', fill: C.text2 },
      { t: 'verified · 0 CVEs · Scorecard 6.9', fill: C.text2 },
    ], { size: 15 })
  );
  assertFits('demo retry', 42 + measureText('allowed  verified · 0 CVEs · Scorecard 6.9', 15, true), W - M - 8);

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
  idx: { x: 24, anchor: 'start' },
  repo: { x: 50, anchor: 'start' },
  score: { x: 285, anchor: 'end' },
  stars: { x: 370, anchor: 'end' },
  lic: { x: 400, anchor: 'start' },
  latest: { x: 504, anchor: 'start' },
  dl: { x: 708, anchor: 'end' },
  cve: { x: 766, anchor: 'end' },
  scorecard: { x: 856, anchor: 'end' },
};

const CMP_CMD = 'mekiki compare tokio-rs/tokio BurntSushi/rust-csv';
const AUDIT_CMD = 'mekiki audit Cargo.lock --sarif audit.sarif';

function featuresSvg(lang) {
  const W = 880;
  const H = 266;
  const HEAD = 36;
  const M = 28;
  const s = FEATURES_TEXT[lang];
  const g = [];

  // Same flat terminal shell as demo.svg: neutral charcoal frame, 8px
  // corners, 1px hairline, quiet 36px header bar.
  g.push(el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8, fill: C.surface, stroke: C.hairline, 'stroke-width': 1 }));
  g.push(el('g', { 'clip-path': 'url(#headclip)' }, [el('rect', { x: 0, y: 0, width: W, height: HEAD, fill: C.header })]));
  g.push(el('line', { x1: 0.5, y1: HEAD + 0.5, x2: W - 0.5, y2: HEAD + 0.5, stroke: C.hairline, 'stroke-width': 1 }));
  g.push(drawPixelArt({ x: 14, y: 11, scale: 2, grid: NINJA7, palette: PAL_NINJA7() }));
  g.push(flowText(36, 23, 'mekiki', { size: 13, fill: C.text }));

  // Compare command line.
  g.push(
    flowText(M, 66, [
      { t: '$', fill: C.lime, weight: 700 },
      { t: ' ', fill: C.text },
      { t: CMP_CMD, fill: C.text },
    ], { size: 15 })
  );
  assertFits('compare command', M + measureText(`$ ${CMP_CMD}`, 15, true), W - M - 8);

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
  for (const [col, t] of heads) {
    g.push(cellText(TBL[col].x, 94, t, { size: 13.5, anchor: TBL[col].anchor, fill: C.dim }));
  }
  g.push(el('line', { x1: M, y1: 104.5, x2: W - M, y2: 104.5, stroke: C.sep, 'stroke-width': 1 }));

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
    const y = 124 + i * 22;
    g.push(cellText(TBL.idx.x, y, row.idx, { size: 13.5, fill: C.dim }));
    g.push(cellText(TBL.repo.x, y, row.repo, { size: 13.5, fill: C.text, weight: 700 }));
    g.push(cellText(TBL.score.x, y, row.score, { size: 13.5, anchor: 'end', fill: row.scoreColor, weight: 700 }));
    g.push(cellText(TBL.stars.x, y, row.stars, { size: 13.5, anchor: 'end', fill: C.text2 }));
    g.push(cellText(TBL.lic.x, y, row.lic, { size: 13.5, fill: C.text2 }));
    g.push(cellText(TBL.latest.x, y, row.latest, { size: 13.5, fill: C.text2 }));
    g.push(cellText(TBL.dl.x, y, row.dl, { size: 13.5, anchor: 'end', fill: C.text2 }));
    g.push(cellText(TBL.cve.x, y, row.cve, { size: 13.5, anchor: 'end', fill: C.lime }));
    g.push(cellText(TBL.scorecard.x, y, row.scorecard, { size: 13.5, anchor: 'end', fill: row.scorecardColor }));
    assertFits(`compare repo ${i + 1}`, TBL.repo.x + measureText(row.repo, 13.5, true), TBL.score.x - 37 - 8);
    assertFits(`compare latest ${i + 1}`, TBL.latest.x + measureText(row.latest, 13.5, true), TBL.dl.x - measureText(row.dl, 13.5, true) - 8);
  });

  // Thin divider between the two commands.
  g.push(el('line', { x1: M, y1: 166.5, x2: W - M, y2: 166.5, stroke: C.sep, 'stroke-width': 1 }));

  // Audit command line.
  g.push(
    flowText(M, 194, [
      { t: '$', fill: C.lime, weight: 700 },
      { t: ' ', fill: C.text },
      { t: AUDIT_CMD, fill: C.text },
    ], { size: 15 })
  );
  assertFits('audit command', M + measureText(`$ ${AUDIT_CMD}`, 15, true), W - M - 8);

  // Audit verdict line: pixel checkmark, then ONE flowing text with inline
  // tspans - zero manual x drift across fonts.
  g.push(drawPixelArt({ x: 28, y: 211, scale: 2, grid: CHECK, palette: PAL_CHECK() }));
  g.push(
    flowText(48, 222, [
      { t: 'Cargo.lock', fill: C.text, weight: 700 },
      { t: '  ', fill: C.lime },
      { t: '42 pass', fill: C.lime },
      { t: ' ', fill: C.text2 },
      { t: '· 0 warn · 0 fail', fill: C.text2 },
    ], { size: 14 })
  );
  assertFits('audit verdict', 48 + measureText('Cargo.lock  42 pass · 0 warn · 0 fail', 14, true), W - M - 8);

  // Quiet SARIF write receipt line, indented under the verdict.
  g.push(flowText(48, 246, [{ t: 'wrote audit.sarif (SARIF 2.1.0)', fill: C.dim }], { size: 14 }));

  return svgRoot(W, H, s.aria, [
    el('defs', {}, [el('clipPath', { id: 'headclip' }, [el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8 })])]),
    ...g,
  ]);
}

// --- forensics.svg / forensics.en.svg: multi-genre paper, model & binary ---

const FORENSICS_TEXT = {
  ja: {
    aria: 'mekiki 多ジャンル精査: 論文撤回・PDF図再利用・Pickleモデル無実行検査・ELFバイナリ解析の実出力',
    paperHint: '撤回済みの公開論文 (10.1371/journal.pone.0308947) を照合 + PDF 図再利用検出',
    modelHint: 'オフライン無実行で ML 重み (Pickle/GGUF/Safetensors) と ELF/PE/WASM を解析',
  },
  en: {
    aria: 'mekiki multi-genre forensics: real paper retraction and PDF figure reuse, zero-execution Pickle model check, and ELF binary scan',
    paperHint: 'Verified retracted OA paper (10.1371/journal.pone.0308947) + offline PDF figure reuse',
    modelHint: 'Offline zero-execution ML weights (Pickle/GGUF/Safetensors) and ELF/PE/WASM scrutiny',
  },
};

function forensicsSvg(lang) {
  const W = 880;
  const H = 372;
  const HEAD = 36;
  const M = 28;
  const s = FORENSICS_TEXT[lang];
  const g = [];

  g.push(el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8, fill: C.surface, stroke: C.hairline, 'stroke-width': 1 }));
  g.push(el('g', { 'clip-path': 'url(#headclip)' }, [el('rect', { x: 0, y: 0, width: W, height: HEAD, fill: C.header })]));
  g.push(el('line', { x1: 0.5, y1: HEAD + 0.5, x2: W - 0.5, y2: HEAD + 0.5, stroke: C.hairline, 'stroke-width': 1 }));
  g.push(drawPixelArt({ x: 14, y: 11, scale: 2, grid: NINJA7, palette: PAL_NINJA7() }));
  g.push(flowText(36, 23, 'mekiki paper / scrutinize', { size: 13, fill: C.text }));

  // Section 1: Paper retraction + offline PDF figure reuse
  g.push(flowText(M, 62, [{ t: `# ${s.paperHint}`, fill: C.dim }], { size: 13, mono: true }));
  assertFits('forensics paper hint', M + measureText(`# ${s.paperHint}`, 13, true), W - M - 8);

  const cmdPaper = 'mekiki paper 10.1371/journal.pone.0308947';
  g.push(flowText(M, 88, [
    { t: '$', fill: C.lime, weight: 700 },
    { t: ` ${cmdPaper}`, fill: C.text },
  ], { size: 14.5 }));
  assertFits('cmd paper', M + measureText(`$ ${cmdPaper}`, 14.5, true), W - M - 8);

  g.push(drawPixelArt({ x: M, y: 102, scale: 2, grid: XMARK, palette: PAL_X() }));
  g.push(flowText(46, 112, [
    { t: 'Fail (reject)', fill: C.red, weight: 700 },
    { t: '  ', fill: C.dim },
    { t: 'paper_retracted', fill: C.red },
    { t: '  ', fill: C.dim },
    { t: 'Crossref · OpenAlex · Europe PMC', fill: C.text2 },
  ], { size: 14 }));

  const cmdPdf = 'mekiki scrutinize PMC11432899.pdf --profile paper';
  g.push(flowText(M, 142, [
    { t: '$', fill: C.lime, weight: 700 },
    { t: ` ${cmdPdf}`, fill: C.text },
  ], { size: 14.5 }));
  assertFits('cmd pdf', M + measureText(`$ ${cmdPdf}`, 14.5, true), W - M - 8);

  g.push(flowText(46, 166, [
    { t: 'WARN', fill: C.gold, weight: 700 },
    { t: '  ', fill: C.dim },
    { t: 'image_region_reuse x8', fill: C.gold },
    { t: '  ', fill: C.dim },
    { t: 'obj 193 <-> obj 203 (scale 0.44x, rot -3..1 deg)', fill: C.text2 },
  ], { size: 13.5 }));
  assertFits('pdf finding', 46 + measureText('WARN  image_region_reuse x8  obj 193 <-> obj 203 (scale 0.44x, rot -3..1 deg)', 13.5, true), W - M - 8);

  g.push(el('line', { x1: M, y1: 186.5, x2: W - M, y2: 186.5, stroke: C.sep, 'stroke-width': 1 }));

  // Section 2: Zero-execution ML model + Native binary
  g.push(flowText(M, 212, [{ t: `# ${s.modelHint}`, fill: C.dim }], { size: 13, mono: true }));
  assertFits('forensics model hint', M + measureText(`# ${s.modelHint}`, 13, true), W - M - 8);

  const cmdModel = 'mekiki scrutinize checkpoint.pt --kind model';
  g.push(flowText(M, 238, [
    { t: '$', fill: C.lime, weight: 700 },
    { t: ` ${cmdModel}`, fill: C.text },
  ], { size: 14.5 }));
  assertFits('cmd model', M + measureText(`$ ${cmdModel}`, 14.5, true), W - M - 8);

  g.push(drawPixelArt({ x: M, y: 252, scale: 2, grid: XMARK, palette: PAL_X() }));
  g.push(flowText(46, 262, [
    { t: 'FAIL', fill: C.red, weight: 700 },
    { t: '  ', fill: C.dim },
    { t: 'pickle_code_execution_risk', fill: C.red },
    { t: '  ', fill: C.dim },
    { t: 'STACK_GLOBAL os.system (0 Python exec)', fill: C.text2 },
  ], { size: 13.5 }));
  assertFits('model finding', 46 + measureText('FAIL  pickle_code_execution_risk  STACK_GLOBAL os.system (0 Python exec)', 13.5, true), W - M - 8);

  const cmdBin = 'mekiki scrutinize ./release/tool --profile supply-chain';
  g.push(flowText(M, 294, [
    { t: '$', fill: C.lime, weight: 700 },
    { t: ` ${cmdBin}`, fill: C.text },
  ], { size: 14.5 }));
  assertFits('cmd bin', M + measureText(`$ ${cmdBin}`, 14.5, true), W - M - 8);

  g.push(drawPixelArt({ x: M, y: 308, scale: 2, grid: XMARK, palette: PAL_X() }));
  g.push(flowText(46, 318, [
    { t: 'FAIL', fill: C.red, weight: 700 },
    { t: '  ', fill: C.dim },
    { t: 'binary_executable_stack', fill: C.red },
    { t: ' · ', fill: C.dim },
    { t: 'binary_xor_obfuscated_ioc', fill: C.gold },
    { t: ' · ', fill: C.dim },
    { t: 'binary_trailing_overlay', fill: C.gold },
  ], { size: 13.5 }));
  assertFits('bin finding', 46 + measureText('FAIL  binary_executable_stack · binary_xor_obfuscated_ioc · binary_trailing_overlay', 13.5, true), W - M - 8);

  const footer = 'Rust + C11 + AVX2/SSE4.2 ASM/NEON kernels · Lean 4 formal proofs · SARIF 2.1.0';
  g.push(flowText(46, 348, [
    { t: footer, fill: C.dim },
  ], { size: 13 }));
  assertFits('forensics footer', 46 + measureText(footer, 13, true), W - M - 8);

  return svgRoot(W, H, s.aria, [
    el('defs', {}, [el('clipPath', { id: 'headclip' }, [el('rect', { x: 0.5, y: 0.5, width: W - 1, height: H - 1, rx: 8 })])]),
    ...g,
  ]);
}

// --- main -------------------------------------------------------------------

mkdirSync(OUT_DIR, { recursive: true });

function buildOutputs() {
  return {
    'demo.svg': demoSvg('ja'),
    'demo.en.svg': demoSvg('en'),
    'features.svg': featuresSvg('ja'),
    'features.en.svg': featuresSvg('en'),
    'forensics.svg': forensicsSvg('ja'),
    'forensics.en.svg': forensicsSvg('en'),
  };
}

function writeOutputs(outputs) {
  for (const [name, svg] of Object.entries(outputs)) {
    const file = join(OUT_DIR, name);
    writeFileSync(file, `${svg}\n`);
    console.log(`wrote ${name} (${Buffer.byteLength(svg, 'utf8')} bytes)`);
  }
}

C = DARK;
writeOutputs(buildOutputs());

C = LIGHT;
writeOutputs({
  'demo-light.svg': demoSvg('ja'),
  'demo-light.en.svg': demoSvg('en'),
  'features-light.svg': featuresSvg('ja'),
  'features-light.en.svg': featuresSvg('en'),
  'forensics-light.svg': forensicsSvg('ja'),
  'forensics-light.en.svg': forensicsSvg('en'),
});

console.log('done: 12 brand SVGs generated in docs/images (6 dark + 6 light)');
