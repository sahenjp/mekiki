//! Detects image regions reused within or across figures.
//!
//! Scale-invariant keypoints propose a similarity transform (rotation, scale,
//! mirroring, translation), and pixel blocks must then correlate under it.

use crate::forensics::{ForensicFinding, ForensicSeverity};
use image::{DynamicImage, ImageReader, Limits, RgbImage, imageops};
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_PIXELS: usize = 16 * 1024 * 1024;
const BATCH_BYTES: usize = 1024 * 1024 * 1024;
thread_local! {
    // Nested PDF jobs must charge the same budget as the enclosing corpus.
    static BUDGET: std::cell::RefCell<Option<std::sync::Arc<AtomicUsize>>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) fn reserve_bytes(bytes: usize) -> Option<()> {
    if bytes > BATCH_BYTES {
        return None;
    }
    BUDGET.with_borrow(|budget| {
        if let Some(left) = budget {
            let mut current = left.load(Ordering::Relaxed);
            loop {
                match left.compare_exchange_weak(
                    current,
                    current.checked_sub(bytes)?,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => current = actual,
                }
            }
        }
        Some(())
    })
}

fn pixels(width: u32, height: u32) -> Option<usize> {
    let n = (width as usize).checked_mul(height as usize)?;
    (width.min(height) >= MIN_SIDE && width.max(height) <= 20000 && n <= MAX_PIXELS).then_some(n)
}

pub(crate) fn reserve_image(width: u32, height: u32) -> Option<()> {
    // Include high bit depth input, compositing and working copies.
    reserve_bytes(pixels(width, height)?.checked_mul(24)?)
}

const MAX_SIDE: u32 = 1600;
const MIN_SIDE: u32 = 48;
const MAX_KEYPOINTS: usize = 2500;
const MAX_KEYPOINTS_LARGE_SET: usize = 700;
const LARGE_SET: usize = 40;
const MAX_FIGURES: usize = 400;
const INTERVALS: usize = 3;
const BASE_SIGMA: f32 = 1.6;
const CONTRAST: f32 = 0.8;
/// Images up to this side are doubled first, which finds finer detail.
const UPSAMPLE_SIDE: usize = 1000;
const DESCRIPTOR: usize = 128;
const RATIO: f32 = 0.8;
const MIN_INLIERS: usize = 5;
const MIN_BLOCKS: usize = 10;
const MIN_EXTENT: f32 = 30.0;
/// Similar blot bands share smooth shapes but not grain.
const MIN_GRAIN: f32 = 0.27;
const BLOCK: i32 = 12;
const CHANNEL_ZNCC: f32 = 0.95;
const CELL: usize = 8;
const BLOCK_ZNCC: f32 = 0.6;
const MAX_REGIONS_PER_PAIR: usize = 3;

/// A decoded raster with the label used in findings.
pub struct Figure {
    label: String,
    width: u32,
    height: u32,
    /// Working-image pixels per original pixel.
    scale: f32,
    gray: Raster,
    /// Cells near pure black next to pure white: rulers, dashes, and labels.
    annotated: Vec<bool>,
    /// Quarter-size color copy, enough to compare color casts.
    color: RgbImage,
    keypoints: Vec<Keypoint>,
}

#[derive(Clone)]
struct Plane {
    w: usize,
    h: usize,
    px: Vec<f32>,
}

/// Compact grayscale copy kept after detection.
struct Raster {
    w: usize,
    h: usize,
    px: Vec<u8>,
}

impl Raster {
    fn at(&self, x: usize, y: usize) -> f32 {
        f32::from(self.px[y * self.w + x])
    }

    fn sample(&self, x: f32, y: f32) -> Option<f32> {
        if !(x >= 0.0 && y >= 0.0 && x < (self.w - 1) as f32 && y < (self.h - 1) as f32) {
            return None;
        }
        let (ix, iy) = (x as usize, y as usize);
        let (fx, fy) = (x - ix as f32, y - iy as f32);
        let top = self.at(ix, iy) * (1.0 - fx) + self.at(ix + 1, iy) * fx;
        let bottom = self.at(ix, iy + 1) * (1.0 - fx) + self.at(ix + 1, iy + 1) * fx;
        Some(top * (1.0 - fy) + bottom * fy)
    }
}

struct Keypoint {
    x: f32,
    y: f32,
    size: f32,
    angle: f32,
    descriptor: Box<[f32; DESCRIPTOR]>,
}

impl Plane {
    fn at(&self, x: usize, y: usize) -> f32 {
        self.px[y * self.w + x]
    }

    fn blur(&self, sigma: f32) -> Plane {
        let radius = (sigma * 3.0).ceil().max(1.0) as usize;
        let mut kernel: Vec<f32> = (0..=2 * radius)
            .map(|i| {
                let d = i as f32 - radius as f32;
                (-d * d / (2.0 * sigma * sigma)).exp()
            })
            .collect();
        let sum: f32 = kernel.iter().sum();
        kernel.iter_mut().for_each(|k| *k /= sum);
        let (w, h) = (self.w, self.h);
        let mut rows = vec![0.0f32; w * h];
        let mut padded = vec![0.0f32; w + 2 * radius];
        for (src, dst) in self.px.chunks(w).zip(rows.chunks_mut(w)) {
            for (i, p) in padded.iter_mut().enumerate() {
                *p = src[i.saturating_sub(radius).min(w - 1)];
            }
            for (window, out) in padded.windows(2 * radius + 1).zip(dst) {
                *out = window.iter().zip(&kernel).map(|(a, b)| a * b).sum();
            }
        }
        let mut px = vec![0.0f32; w * h];
        for (y, dst) in px.chunks_mut(w).enumerate() {
            for (k, weight) in kernel.iter().enumerate() {
                let sy = (y + k).saturating_sub(radius).min(h - 1);
                for (out, value) in dst.iter_mut().zip(&rows[sy * w..(sy + 1) * w]) {
                    *out += weight * value;
                }
            }
        }
        Plane { w, h, px }
    }

    fn double(&self) -> Plane {
        let (w, h) = (2 * self.w, 2 * self.h);
        let mut px = Vec::with_capacity(w * h);
        for y in 0..h {
            let (y0, y1) = (y / 2, y.div_ceil(2).min(self.h - 1));
            for x in 0..w {
                let (x0, x1) = (x / 2, x.div_ceil(2).min(self.w - 1));
                px.push(
                    0.25 * (self.at(x0, y0) + self.at(x1, y0) + self.at(x0, y1) + self.at(x1, y1)),
                );
            }
        }
        Plane { w, h, px }
    }

    fn halve(&self) -> Plane {
        let (w, h) = (self.w / 2, self.h / 2);
        let px = (0..h)
            .flat_map(|y| (0..w).map(move |x| (x, y)))
            .map(|(x, y)| self.at(2 * x, 2 * y))
            .collect();
        Plane { w, h, px }
    }

    fn gradient(&self, x: usize, y: usize) -> (f32, f32) {
        (
            self.at(x + 1, y) - self.at(x - 1, y),
            self.at(x, y + 1) - self.at(x, y - 1),
        )
    }
}

/// Summed-area table of the pixels in one tone range.
struct ToneMask {
    w: usize,
    h: usize,
    sums: Vec<u32>,
}

impl ToneMask {
    fn new(plane: &Plane, tone: impl Fn(f32) -> bool) -> Self {
        let stride = plane.w + 1;
        let mut sums = vec![0u32; stride * (plane.h + 1)];
        for y in 0..plane.h {
            let mut row = 0;
            for x in 0..plane.w {
                row += u32::from(tone(plane.at(x, y)));
                sums[(y + 1) * stride + x + 1] = sums[y * stride + x + 1] + row;
            }
        }
        Self {
            w: plane.w,
            h: plane.h,
            sums,
        }
    }

    fn fraction(&self, x: f32, y: f32, radius: f32) -> f32 {
        let clamp = |v: f32, max: usize| (v.max(0.0) as usize).min(max);
        let (x0, x1) = (clamp(x - radius, self.w), clamp(x + radius + 1.0, self.w));
        let (y0, y1) = (clamp(y - radius, self.h), clamp(y + radius + 1.0, self.h));
        let area = (x1 - x0) * (y1 - y0);
        if area == 0 {
            return 1.0;
        }
        let at = |x: usize, y: usize| self.sums[y * (self.w + 1) + x];
        let count = at(x1, y1) + at(x0, y0) - at(x0, y1) - at(x1, y0);
        count as f32 / area as f32
    }
}

impl Figure {
    fn is_annotated(&self, x: f32, y: f32) -> bool {
        let cell = y as usize / CELL * self.gray.w.div_ceil(CELL) + x as usize / CELL;
        self.annotated.get(cell).copied().unwrap_or(false)
    }

    /// Decodes raster bytes, or returns `None` for unsupported or tiny images.
    pub fn decode(label: &str, bytes: &[u8]) -> Option<Self> {
        Self::decode_checked(label, bytes, None)
    }

    pub(crate) fn decode_checked(
        label: &str,
        bytes: &[u8],
        expected: Option<(u32, u32)>,
    ) -> Option<Self> {
        let reader = || {
            let mut reader = ImageReader::new(Cursor::new(bytes))
                .with_guessed_format()
                .ok()?;
            let mut limits = Limits::default();
            limits.max_image_width = Some(20000);
            limits.max_image_height = Some(20000);
            limits.max_alloc = Some(256 * 1024 * 1024);
            reader.limits(limits);
            Some(reader)
        };
        let dims = reader()?.into_dimensions().ok()?;
        if expected.is_some_and(|e| e != dims) {
            return None;
        }
        reserve_image(dims.0, dims.1)?;
        let image = reader()?.decode().ok()?;
        if (image.width(), image.height()) != dims {
            return None;
        }
        Self::from_image(label, image)
    }

    pub(crate) fn from_image(label: &str, image: DynamicImage) -> Option<Self> {
        let (width, height) = (image.width(), image.height());
        pixels(width, height)?;
        let rgb = if image.color().has_alpha() {
            let rgba = image.into_rgba8();
            RgbImage::from_fn(width, height, |x, y| {
                let [r, g, b, a] = rgba.get_pixel(x, y).0.map(u32::from);
                image::Rgb([r, g, b].map(|v| ((v * a + 255 * (255 - a) + 127) / 255) as u8))
            })
        } else {
            image.into_rgb8()
        };
        let long = width.max(height);
        let (scale, rgb) = if long > MAX_SIDE {
            let scale = MAX_SIDE as f32 / long as f32;
            let size = |v: u32| ((v as f32 * scale).round() as u32).max(1);
            let small = imageops::resize(
                &rgb,
                size(width),
                size(height),
                imageops::FilterType::Triangle,
            );
            (scale, small)
        } else {
            (1.0, rgb)
        };
        if rgb.width().min(rgb.height()) < 32 {
            return None;
        }
        let plane = Plane {
            w: rgb.width() as usize,
            h: rgb.height() as usize,
            px: rgb.pixels().map(|p| intensity(p.0)).collect(),
        };
        let white = ToneMask::new(&plane, |v| v >= 245.0);
        let black = ToneMask::new(&plane, |v| v <= 10.0);
        let keypoints = detect(&plane, &white);
        let (columns, rows) = (plane.w.div_ceil(CELL), plane.h.div_ceil(CELL));
        let annotated = (0..columns * rows)
            .map(|i| {
                let x = ((i % columns) * CELL + CELL / 2) as f32;
                let y = ((i / columns) * CELL + CELL / 2) as f32;
                let radius = 1.5 * CELL as f32;
                white.fraction(x, y, radius) > 0.03 && black.fraction(x, y, radius) > 0.08
            })
            .collect();
        let gray = Raster {
            w: plane.w,
            h: plane.h,
            px: plane.px.iter().map(|&v| v.round() as u8).collect(),
        };
        let color = imageops::thumbnail(&rgb, rgb.width() / 4, rgb.height() / 4);
        Some(Self {
            label: label.to_owned(),
            width,
            height,
            scale,
            gray,
            annotated,
            color,
            keypoints,
        })
    }
}

/// Returns luma, except that dark fluorescence keeps its brightest channel.
fn intensity(rgb: [u8; 3]) -> f32 {
    let [r, g, b] = rgb.map(f32::from);
    let (min, max) = (r.min(g).min(b), r.max(g).max(b));
    let luma = 0.299 * r + 0.587 * g + 0.114 * b;
    let fluorescence = ((80.0 - min) / 80.0).max(0.0);
    luma + ((0.9 * max).max(luma) - luma) * fluorescence
}

fn detect(gray: &Plane, white: &ToneMask) -> Vec<Keypoint> {
    let (mut base, mut factor) = if gray.w.max(gray.h) <= UPSAMPLE_SIDE {
        let blur = (BASE_SIGMA * BASE_SIGMA - 1.0).sqrt();
        (gray.double().blur(blur), 0.5f32)
    } else {
        (gray.blur((BASE_SIGMA * BASE_SIGMA - 0.25).sqrt()), 1.0)
    };
    let step = 2f32.powf(1.0 / INTERVALS as f32);
    let mut candidates: Vec<(f32, Keypoint)> = Vec::new();
    while base.w.min(base.h) >= 24 {
        let mut levels = vec![base];
        for i in 1..INTERVALS + 3 {
            let previous = BASE_SIGMA * step.powi(i as i32 - 1);
            let next = levels[i - 1].blur(previous * (step * step - 1.0).sqrt());
            levels.push(next);
        }
        let dogs: Vec<Plane> = levels
            .windows(2)
            .map(|pair| Plane {
                w: pair[0].w,
                h: pair[0].h,
                px: pair[1]
                    .px
                    .iter()
                    .zip(&pair[0].px)
                    .map(|(a, b)| a - b)
                    .collect(),
            })
            .collect();
        for (level, plane) in levels.iter().enumerate().take(INTERVALS + 1).skip(1) {
            let sigma = BASE_SIGMA * step.powi(level as i32);
            for (x, y, response) in extrema(&dogs, level) {
                let (fx, fy) = (x as f32 * factor, y as f32 * factor);
                if white.fraction(fx, fy, 6.0 * sigma * factor) > 0.35 {
                    continue;
                }
                for angle in orientations(plane, x, y, sigma) {
                    if let Some(descriptor) = describe(plane, x, y, sigma, angle) {
                        candidates.push((
                            response,
                            Keypoint {
                                x: fx,
                                y: fy,
                                size: sigma * factor,
                                angle,
                                descriptor,
                            },
                        ));
                    }
                }
            }
        }
        base = levels[INTERVALS].halve();
        factor *= 2.0;
    }
    candidates.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then(a.1.y.total_cmp(&b.1.y))
            .then(a.1.x.total_cmp(&b.1.x))
    });
    spread(candidates, gray.w, gray.h)
}

/// Keeps strong keypoints from every area so one busy panel cannot use them all.
fn spread(candidates: Vec<(f32, Keypoint)>, w: usize, h: usize) -> Vec<Keypoint> {
    const GRID: usize = 12;
    let cell = |k: &Keypoint| {
        let cx = (k.x as usize * GRID / w).min(GRID - 1);
        let cy = (k.y as usize * GRID / h).min(GRID - 1);
        cy * GRID + cx
    };
    let quota = MAX_KEYPOINTS / (GRID * GRID) + 1;
    let mut used = vec![0usize; GRID * GRID];
    let mut first = Vec::new();
    let mut rest = Vec::new();
    for (_, keypoint) in candidates {
        let slot = &mut used[cell(&keypoint)];
        *slot += 1;
        if *slot <= quota {
            first.push(keypoint);
        } else if rest.len() < MAX_KEYPOINTS {
            rest.push(keypoint);
        }
    }
    first.extend(rest);
    first.truncate(MAX_KEYPOINTS);
    first
}

fn extrema(dogs: &[Plane], level: usize) -> Vec<(usize, usize, f32)> {
    let current = &dogs[level];
    let mut found = Vec::new();
    for y in 5..current.h.saturating_sub(5) {
        for x in 5..current.w.saturating_sub(5) {
            let v = current.at(x, y);
            if v.abs() < CONTRAST {
                continue;
            }
            let sign = v.signum();
            let is_peak = dogs[level - 1..=level + 1]
                .iter()
                .enumerate()
                .all(|(l, d)| {
                    (y - 1..=y + 1).all(|ny| {
                        (x - 1..=x + 1).all(|nx| {
                            (l == 1 && nx == x && ny == y) || sign * d.at(nx, ny) < sign * v
                        })
                    })
                });
            if !is_peak {
                continue;
            }
            // Points on straight edges slide along them and do not localize.
            let dxx = current.at(x + 1, y) + current.at(x - 1, y) - 2.0 * v;
            let dyy = current.at(x, y + 1) + current.at(x, y - 1) - 2.0 * v;
            let dxy = (current.at(x + 1, y + 1) + current.at(x - 1, y - 1)
                - current.at(x + 1, y - 1)
                - current.at(x - 1, y + 1))
                / 4.0;
            let (trace, det) = (dxx + dyy, dxx * dyy - dxy * dxy);
            if det > 0.0 && trace * trace / det < 12.1 {
                found.push((x, y, v.abs()));
            }
        }
    }
    found
}

fn orientations(plane: &Plane, x: usize, y: usize, sigma: f32) -> Vec<f32> {
    const BINS: usize = 36;
    let window = 1.5 * sigma;
    let radius = (3.0 * window).round() as isize;
    let mut histogram = [0.0f32; BINS];
    for dy in -radius..=radius {
        for dx in -radius..=radius {
            let (px, py) = (x as isize + dx, y as isize + dy);
            if px < 1 || py < 1 || px >= plane.w as isize - 1 || py >= plane.h as isize - 1 {
                continue;
            }
            let (gx, gy) = plane.gradient(px as usize, py as usize);
            let weight = (-((dx * dx + dy * dy) as f32) / (2.0 * window * window)).exp();
            let turn = gy.atan2(gx).rem_euclid(std::f32::consts::TAU) / std::f32::consts::TAU;
            histogram[(turn * BINS as f32) as usize % BINS] += weight * gx.hypot(gy);
        }
    }
    for _ in 0..2 {
        let copy = histogram;
        for i in 0..BINS {
            histogram[i] =
                0.25 * copy[(i + BINS - 1) % BINS] + 0.5 * copy[i] + 0.25 * copy[(i + 1) % BINS];
        }
    }
    let max = histogram.iter().copied().fold(0.0, f32::max);
    if max <= 0.0 {
        return Vec::new();
    }
    let mut peaks: Vec<(f32, f32)> = (0..BINS)
        .filter_map(|i| {
            let (l, c, r) = (
                histogram[(i + BINS - 1) % BINS],
                histogram[i],
                histogram[(i + 1) % BINS],
            );
            (c >= 0.8 * max && c > l && c >= r).then(|| {
                let offset = 0.5 * (l - r) / (l - 2.0 * c + r);
                let turn = (i as f32 + 0.5 + offset) / BINS as f32;
                (c, turn * std::f32::consts::TAU)
            })
        })
        .collect();
    peaks.sort_by(|a, b| b.0.total_cmp(&a.0));
    peaks.truncate(2);
    peaks.into_iter().map(|(_, angle)| angle).collect()
}

fn describe(
    plane: &Plane,
    x: usize,
    y: usize,
    sigma: f32,
    angle: f32,
) -> Option<Box<[f32; DESCRIPTOR]>> {
    let cell = 3.0 * sigma;
    let radius = (cell * 2.5 * std::f32::consts::SQRT_2).round() as isize;
    let (sin, cos) = angle.sin_cos();
    let mut bins = Box::new([0.0f32; DESCRIPTOR]);
    for dy in -radius..=radius {
        for dx in -radius..=radius {
            let (px, py) = (x as isize + dx, y as isize + dy);
            if px < 1 || py < 1 || px >= plane.w as isize - 1 || py >= plane.h as isize - 1 {
                continue;
            }
            let (fx, fy) = (dx as f32, dy as f32);
            let u = (cos * fx + sin * fy) / cell;
            let v = (-sin * fx + cos * fy) / cell;
            let (bu, bv) = (u + 1.5, v + 1.5);
            if bu <= -1.0 || bv <= -1.0 || bu >= 4.0 || bv >= 4.0 {
                continue;
            }
            let (gx, gy) = plane.gradient(px as usize, py as usize);
            let magnitude = gx.hypot(gy) * (-(u * u + v * v) / 8.0).exp();
            let turn = (gy.atan2(gx) - angle).rem_euclid(std::f32::consts::TAU);
            let bo = turn / std::f32::consts::TAU * 8.0;
            let (iu, iv, io) = (bu.floor(), bv.floor(), bo.floor());
            for (cu, wu) in [(iu, 1.0 - (bu - iu)), (iu + 1.0, bu - iu)] {
                for (cv, wv) in [(iv, 1.0 - (bv - iv)), (iv + 1.0, bv - iv)] {
                    if !(0.0..4.0).contains(&cu) || !(0.0..4.0).contains(&cv) {
                        continue;
                    }
                    for (co, wo) in [(io, 1.0 - (bo - io)), (io + 1.0, bo - io)] {
                        let index = (cv as usize * 4 + cu as usize) * 8 + co as usize % 8;
                        bins[index] += magnitude * wu * wv * wo;
                    }
                }
            }
        }
    }
    let norm = |bins: &[f32]| bins.iter().map(|b| b * b).sum::<f32>().sqrt();
    let first = norm(&bins[..]);
    if first <= 1e-3 {
        return None;
    }
    bins.iter_mut().for_each(|b| *b = (*b / first).min(0.2));
    let second = norm(&bins[..]);
    bins.iter_mut().for_each(|b| *b /= second);
    Some(bins)
}

/// Returns the descriptor the same patch would have after a mirror flip.
fn mirrored(descriptor: &[f32; DESCRIPTOR]) -> Box<[f32; DESCRIPTOR]> {
    let mut out = Box::new([0.0; DESCRIPTOR]);
    for v in 0..4 {
        for u in 0..4 {
            for o in 0..8 {
                out[((3 - v) * 4 + u) * 8 + (8 - o) % 8] = descriptor[(v * 4 + u) * 8 + o];
            }
        }
    }
    out
}

/// Maps working coordinates of the first figure into the second.
#[derive(Clone, Copy, Debug)]
struct Similarity {
    a: f32,
    b: f32,
    tx: f32,
    ty: f32,
    mirror: bool,
}

impl Similarity {
    fn apply(&self, x: f32, y: f32) -> (f32, f32) {
        let y = if self.mirror { -y } else { y };
        (
            self.a * x - self.b * y + self.tx,
            self.b * x + self.a * y + self.ty,
        )
    }

    fn scale(&self) -> f32 {
        self.a.hypot(self.b)
    }

    fn degrees(&self) -> f32 {
        self.b.atan2(self.a).to_degrees()
    }

    fn inverse(&self) -> Self {
        let s2 = self.a * self.a + self.b * self.b;
        let (a, b) = (self.a / s2, -self.b / s2);
        let (a, b) = if self.mirror { (a, -b) } else { (a, b) };
        let mut inverse = Self {
            a,
            b,
            tx: 0.0,
            ty: 0.0,
            mirror: self.mirror,
        };
        let (x, y) = inverse.apply(self.tx, self.ty);
        (inverse.tx, inverse.ty) = (-x, -y);
        inverse
    }

    fn from_pair(p: &Keypoint, q: &Keypoint, mirror: bool) -> Self {
        let scale = q.size / p.size;
        let source = if mirror { -p.angle } else { p.angle };
        let (sin, cos) = (q.angle - source).sin_cos();
        let mut t = Self {
            a: scale * cos,
            b: scale * sin,
            tx: 0.0,
            ty: 0.0,
            mirror,
        };
        let (x, y) = t.apply(p.x, p.y);
        (t.tx, t.ty) = (q.x - x, q.y - y);
        t
    }

    /// Fits the least-squares similarity to matched points.
    fn fit(pairs: &[(&Keypoint, &Keypoint)], mirror: bool) -> Option<Self> {
        let n = pairs.len() as f32;
        let flip = |y: f32| if mirror { -y } else { y };
        let (mut px, mut py, mut qx, mut qy) = (0.0, 0.0, 0.0, 0.0);
        for (p, q) in pairs {
            px += p.x / n;
            py += flip(p.y) / n;
            qx += q.x / n;
            qy += q.y / n;
        }
        let (mut re, mut im, mut norm) = (0.0, 0.0, 0.0);
        for (p, q) in pairs {
            let (x, y) = (p.x - px, flip(p.y) - py);
            let (u, v) = (q.x - qx, q.y - qy);
            re += x * u + y * v;
            im += x * v - y * u;
            norm += x * x + y * y;
        }
        if norm <= 1.0 {
            return None;
        }
        let (a, b) = (re / norm, im / norm);
        Some(Self {
            a,
            b,
            tx: qx - (a * px - b * py),
            ty: qy - (b * px + a * py),
            mirror,
        })
    }
}

fn dot(a: &[f32; DESCRIPTOR], b: &[f32; DESCRIPTOR]) -> f32 {
    let mut lanes = [0.0f32; 16];
    for (x, y) in a.as_chunks::<16>().0.iter().zip(b.as_chunks::<16>().0) {
        for i in 0..16 {
            lanes[i] += x[i] * y[i];
        }
    }
    lanes.iter().sum()
}

/// Matches descriptors, keeping up to two candidates so repeated copies survive.
fn match_keypoints(
    a: &Figure,
    b: &Figure,
    same: bool,
    mirror: bool,
    cap: usize,
) -> Vec<(usize, usize)> {
    let left = &a.keypoints[..a.keypoints.len().min(cap)];
    let right = &b.keypoints[..b.keypoints.len().min(cap)];
    let mut matches = Vec::new();
    for (i, p) in left.iter().enumerate() {
        let flipped;
        let query = if mirror {
            flipped = mirrored(&p.descriptor);
            &flipped
        } else {
            &p.descriptor
        };
        let mut best = [(f32::MIN, usize::MAX); 3];
        for (j, q) in right.iter().enumerate() {
            if same && (p.x - q.x).hypot(p.y - q.y) < 24.0f32.max(4.0 * p.size) {
                continue;
            }
            let score = dot(query, &q.descriptor);
            if score <= best[2].0 {
                continue;
            }
            // Extra orientations of one point are not independent evidence.
            if let Some(slot) = best.iter().position(|&(_, k)| {
                k != usize::MAX && (right[k].x - q.x).hypot(right[k].y - q.y) < 4.0
            }) {
                if score > best[slot].0 {
                    best[slot] = (score, j);
                }
            } else {
                best[2] = (score, j);
            }
            best.sort_by(|x, y| y.0.total_cmp(&x.0));
        }
        let distance = |score: f32| (2.0 - 2.0 * score).max(0.0).sqrt();
        let reference = distance(best[2].0.max(-1.0));
        for &(score, j) in &best[..2] {
            if j != usize::MAX && distance(score) < RATIO * reference && distance(score) < 0.75 {
                let q = &right[j];
                matches.push(if same && (p.y, p.x) > (q.y, q.x) {
                    (j, i)
                } else {
                    (i, j)
                });
            }
        }
    }
    if same {
        let mut seen = std::collections::HashSet::new();
        matches.retain(|pair| seen.insert(*pair));
    }
    matches
}

#[derive(Debug)]
struct Reuse {
    transform: Similarity,
    inliers: usize,
    blocks: usize,
    textured: usize,
    zncc: f32,
    /// Mean correlation of fine detail such as grain and speckle.
    grain: f32,
    /// Working-pixel bounds in the first figure.
    bounds: [f32; 4],
}

fn accept_refit(
    best: &mut (Similarity, Vec<usize>),
    fitted: Similarity,
    inliers_of: impl Fn(&Similarity) -> Vec<usize>,
) -> bool {
    if !(0.2..5.0).contains(&fitted.scale()) {
        return false;
    }
    let indices = inliers_of(&fitted);
    if indices.len() < best.1.len().max(MIN_INLIERS) {
        return false;
    }
    let changed = indices != best.1;
    *best = (fitted, indices);
    changed
}

fn find_reuse(a: &Figure, b: &Figure, same: bool, cap: usize) -> Vec<Reuse> {
    let mut found: Vec<Reuse> = Vec::new();
    for mirror in [false, true] {
        let mut matches = match_keypoints(a, b, same, mirror, cap);
        for _ in 0..MAX_REGIONS_PER_PAIR {
            if matches.len() < MIN_INLIERS {
                break;
            }
            let inliers_of = |t: &Similarity| -> Vec<usize> {
                let mut seen = Vec::<(f32, f32)>::new();
                (0..matches.len())
                    .filter(|&m| {
                        let (p, q) = (&a.keypoints[matches[m].0], &b.keypoints[matches[m].1]);
                        let (x, y) = t.apply(p.x, p.y);
                        let tolerance = 3.0 + 0.5 * q.size;
                        let ratio = q.size / (p.size * t.scale());
                        let fits = (x - q.x).hypot(y - q.y) < tolerance
                            && (0.6..1.7).contains(&ratio)
                            && !seen.iter().any(|s| (s.0 - p.x).hypot(s.1 - p.y) < 3.0);
                        if fits {
                            seen.push((p.x, p.y));
                        }
                        fits
                    })
                    .collect()
            };
            let hypotheses = matches.len().min(600);
            let best = (0..hypotheses)
                .map(|m| {
                    let (i, j) = matches[m];
                    Similarity::from_pair(&a.keypoints[i], &b.keypoints[j], mirror)
                })
                .filter(|t| (0.2..5.0).contains(&t.scale()))
                .map(|t| (t, inliers_of(&t)))
                .max_by_key(|(_, indices)| indices.len());
            let Some(mut best) = best.filter(|(_, i)| i.len() >= MIN_INLIERS) else {
                break;
            };
            for _ in 0..3 {
                let pairs: Vec<_> = best
                    .1
                    .iter()
                    .map(|&m| (&a.keypoints[matches[m].0], &b.keypoints[matches[m].1]))
                    .collect();
                let Some(fitted) = Similarity::fit(&pairs, mirror) else {
                    break;
                };
                if !accept_refit(&mut best, fitted, inliers_of) {
                    break;
                }
            }
            let (transform, inliers) = best;
            if (0.2..5.0).contains(&transform.scale())
                && let Some(reuse) = verify(a, b, &transform, &inliers, &matches, same)
                && !found.iter().any(|f| duplicates(f, &reuse, same))
            {
                found.push(reuse);
            }
            let used: std::collections::HashSet<usize> = inliers.into_iter().collect();
            let mut index = 0;
            matches.retain(|_| {
                index += 1;
                !used.contains(&(index - 1))
            });
        }
    }
    found
}

/// Checks whether two results describe the same pair of regions.
fn duplicates(a: &Reuse, b: &Reuse, same: bool) -> bool {
    let (ta, tb) = (target_bounds(a), target_bounds(b));
    (overlaps(&a.bounds, &b.bounds) && overlaps(&ta, &tb))
        || (same && overlaps(&a.bounds, &tb) && overlaps(&ta, &b.bounds))
}

fn overlaps(a: &[f32; 4], b: &[f32; 4]) -> bool {
    let w = a[2].min(b[2]) - a[0].max(b[0]);
    let h = a[3].min(b[3]) - a[1].max(b[1]);
    let area = |r: &[f32; 4]| (r[2] - r[0]) * (r[3] - r[1]);
    w > 0.0 && h > 0.0 && w * h > 0.5 * area(a).min(area(b))
}

/// Confirms a proposed transform by correlating pixel blocks under it.
fn verify(
    a: &Figure,
    b: &Figure,
    transform: &Similarity,
    inliers: &[usize],
    matches: &[(usize, usize)],
    same: bool,
) -> Option<Reuse> {
    let mut bounds = [f32::INFINITY, f32::INFINITY, 0.0, 0.0];
    for &m in inliers {
        let p = &a.keypoints[matches[m].0];
        let r = 3.0 * p.size;
        bounds = [
            bounds[0].min(p.x - r),
            bounds[1].min(p.y - r),
            bounds[2].max(p.x + r),
            bounds[3].max(p.y + r),
        ];
    }
    let (w, h) = (bounds[2] - bounds[0], bounds[3] - bounds[1]);
    bounds = [
        (bounds[0] - 0.15 * w).max(0.0),
        (bounds[1] - 0.15 * h).max(0.0),
        (bounds[2] + 0.15 * w).min(a.gray.w as f32),
        (bounds[3] + 0.15 * h).min(a.gray.h as f32),
    ];
    // Walk the coarser image so every comparison has real detail on both sides.
    let inverse = transform.inverse();
    let forward = transform.scale() >= 1.0;
    let (source, target, map, area) = if forward {
        (a, b, transform, bounds)
    } else {
        let corners = [
            (bounds[0], bounds[1]),
            (bounds[2], bounds[1]),
            (bounds[0], bounds[3]),
            (bounds[2], bounds[3]),
        ]
        .map(|(x, y)| transform.apply(x, y));
        let area = corners
            .iter()
            .fold([f32::INFINITY, f32::INFINITY, 0.0f32, 0.0f32], |r, c| {
                [r[0].min(c.0), r[1].min(c.1), r[2].max(c.0), r[3].max(c.1)]
            });
        (b, a, &inverse, area)
    };
    let (from, to) = (&source.gray, &target.gray);
    let step = map.scale().max(1.0);
    let (mut textured, mut matched, mut total) = (0usize, 0usize, 0.0f32);
    let mut grain = 0.0f32;
    let mut hit = [f32::INFINITY, f32::INFINITY, 0.0f32, 0.0f32];
    let (x0, y0) = (area[0].max(0.0) as i32, area[1].max(0.0) as i32);
    let x1 = (area[2] as i32).min(from.w as i32) - BLOCK;
    let y1 = (area[3] as i32).min(from.h as i32) - BLOCK;
    // Cap the walk so one huge match cannot dominate the run time.
    let stride = (BLOCK as f32
        * (((x1 - x0).max(0) as f32 * (y1 - y0).max(0) as f32) / 400_000.0)
            .sqrt()
            .max(1.0)) as usize;
    let mut left = [0.0f32; (BLOCK * BLOCK) as usize];
    let mut right = left;
    for by in (y0..=y1).step_by(stride) {
        for bx in (x0..=x1).step_by(stride) {
            let middle = ((bx + BLOCK / 2) as f32, (by + BLOCK / 2) as f32);
            let (mx, my) = map.apply(middle.0, middle.1);
            if source.is_annotated(middle.0, middle.1) || target.is_annotated(mx, my) {
                continue;
            }
            let mut complete = true;
            'pixels: for dy in 0..BLOCK {
                for dx in 0..BLOCK {
                    let index = (dy * BLOCK + dx) as usize;
                    left[index] = from.at((bx + dx) as usize, (by + dy) as usize);
                    let (tx, ty) = map.apply((bx + dx) as f32, (by + dy) as f32);
                    let Some(value) = average(to, tx, ty, step) else {
                        complete = false;
                        break 'pixels;
                    };
                    right[index] = value;
                }
            }
            if !complete || !is_texture(&left) || !is_texture(&right) {
                continue;
            }
            textured += 1;
            let score = zncc(&left, &right);
            if score >= BLOCK_ZNCC {
                matched += 1;
                total += score;
                grain += zncc(&fine_detail(&left), &fine_detail(&right));
                let (cx, cy) = (
                    bx as f32 + BLOCK as f32 / 2.0,
                    by as f32 + BLOCK as f32 / 2.0,
                );
                let (cx, cy) = if forward { (cx, cy) } else { map.apply(cx, cy) };
                hit = [
                    hit[0].min(cx),
                    hit[1].min(cy),
                    hit[2].max(cx),
                    hit[3].max(cy),
                ];
            }
        }
    }
    // Drawn rulers and dashed lines repeat along a narrow band.
    let extent = (hit[2] - hit[0]).min(hit[3] - hit[1]);
    if extent < MIN_EXTENT || matched < MIN_BLOCKS || (matched as f32) < 0.5 * textured as f32 {
        return None;
    }
    if grain / (matched as f32) < MIN_GRAIN {
        return None;
    }
    let reuse = Reuse {
        transform: *transform,
        inliers: inliers.len(),
        blocks: matched,
        textured,
        zncc: total / matched as f32,
        grain: grain / matched as f32,
        bounds: hit,
    };
    // Regions sliding over themselves are periodic or symmetric, not reused.
    let target = target_bounds(&reuse);
    let shared = (hit[2].min(target[2]) - hit[0].max(target[0])).max(0.0)
        * (hit[3].min(target[3]) - hit[1].max(target[1])).max(0.0);
    (!same || shared < 0.25 * (hit[2] - hit[0]) * (hit[3] - hit[1])).then_some(reuse)
}

/// Samples with a small box filter when the target has finer resolution.
fn average(plane: &Raster, x: f32, y: f32, step: f32) -> Option<f32> {
    if step < 1.5 {
        return plane.sample(x, y);
    }
    let q = step / 4.0;
    let mut sum = 0.0;
    for (dx, dy) in [(-q, -q), (q, -q), (-q, q), (q, q)] {
        sum += plane.sample(x + dx, y + dy)?;
    }
    Some(sum / 4.0)
}

fn is_texture(block: &[f32]) -> bool {
    let n = block.len() as f32;
    let white = block.iter().filter(|&&v| v >= 245.0).count() as f32 / n;
    let black = block.iter().filter(|&&v| v <= 10.0).count() as f32 / n;
    // Text, axes, and overlaid labels are bimodal; photographs are not.
    if white > 0.35 || (white > 0.08 && (black > 0.08 || white + black > 0.6)) {
        return false;
    }
    let mean = block.iter().sum::<f32>() / n;
    let variance = block.iter().map(|v| (v - mean).powi(2)).sum::<f32>() / n;
    variance > 4.0
}

/// Subtracts each pixel's neighborhood mean, leaving only grain.
fn fine_detail(block: &[f32]) -> [f32; ((BLOCK - 2) * (BLOCK - 2)) as usize] {
    const SIDE: usize = BLOCK as usize;
    std::array::from_fn(|i| {
        let (x, y) = (i % (SIDE - 2) + 1, i / (SIDE - 2) + 1);
        let sum: f32 = (y - 1..=y + 1)
            .map(|row| {
                block[row * SIDE + x - 1..=row * SIDE + x + 1]
                    .iter()
                    .sum::<f32>()
            })
            .sum();
        block[y * SIDE + x] - sum / 9.0
    })
}

fn zncc(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len() as f32;
    let (ma, mb) = (a.iter().sum::<f32>() / n, b.iter().sum::<f32>() / n);
    let (mut ab, mut aa, mut bb) = (0.0, 0.0, 0.0);
    for (x, y) in a.iter().zip(b) {
        let (x, y) = (x - ma, y - mb);
        ab += x * y;
        aa += x * x;
        bb += y * y;
    }
    ab / (aa * bb).sqrt().max(1e-6)
}

/// Returns the mean color cast of a region, zero for grayscale content.
fn color_cast(figure: &Figure, bounds: &[f32; 4]) -> [f32; 3] {
    let (mut sum, mut count) = ([0.0f32; 3], 0.0f32);
    let quarter = bounds.map(|v| (v.max(0.0) / 4.0) as u32);
    for y in quarter[1]..quarter[3].min(figure.color.height()) {
        for x in quarter[0]..quarter[2].min(figure.color.width()) {
            let p = figure.color.get_pixel(x, y).0.map(f32::from);
            let min = p[0].min(p[1]).min(p[2]);
            for c in 0..3 {
                sum[c] += p[c] - min;
            }
            count += 1.0;
        }
    }
    sum.map(|s| s / count.max(1.0))
}

fn target_bounds(reuse: &Reuse) -> [f32; 4] {
    let b = &reuse.bounds;
    [(b[0], b[1]), (b[2], b[1]), (b[0], b[3]), (b[2], b[3])]
        .map(|(x, y)| reuse.transform.apply(x, y))
        .iter()
        .fold([f32::INFINITY, f32::INFINITY, 0.0, 0.0], |r, c| {
            [r[0].min(c.0), r[1].min(c.1), r[2].max(c.0), r[3].max(c.1)]
        })
}

fn report(a: &Figure, b: &Figure, same: bool, reuse: &Reuse) -> ForensicFinding {
    let t = &reuse.transform;
    let target = target_bounds(reuse);
    let original = |r: &[f32; 4], f: &Figure| r.map(|v| (v.max(0.0) / f.scale).round() as i64);
    let scale = t.scale() * a.scale / b.scale;
    let degrees = t.degrees();
    let upright = degrees.abs() < 2.0 && !t.mirror;
    let cast = |f: &Figure, r: &[f32; 4]| color_cast(f, r);
    let (ca, cb) = (cast(a, &reuse.bounds), cast(b, &target));
    let recolored = ca.iter().zip(&cb).any(|(x, y)| (x - y).abs() > 12.0);
    let shift = (
        (target[0] - reuse.bounds[0]).abs(),
        (target[1] - reuse.bounds[1]).abs(),
    );
    // Channels of one field sit in a row or column and correlate imperfectly.
    let channel_layout =
        shift.0.min(shift.1) < 4.0 && (0.97..1.03).contains(&scale) && reuse.zncc < CHANNEL_ZNCC;
    let (rule_id, severity, meaning) = if same && upright && (recolored || channel_layout) {
        (
            "image_channel_overlay",
            ForensicSeverity::Info,
            "The same field appears twice in a layout typical of split and merged channels",
        )
    } else if same && upright && !(0.8..1.25).contains(&scale) {
        (
            "image_magnified_inset",
            ForensicSeverity::Info,
            "The same field appears at another magnification, as in an inset",
        )
    } else {
        (
            "image_region_reuse",
            ForensicSeverity::Medium,
            "The same image region appears twice",
        )
    };
    let mut location = format!("{} {:?}", a.label, original(&reuse.bounds, a));
    location.push_str(&format!(", {} {:?}", b.label, original(&target, b)));
    ForensicFinding {
        rule_id: rule_id.to_owned(),
        category: "image_forensics".to_owned(),
        severity,
        location,
        detail: format!(
            "{meaning} (rotation {degrees:.0} degrees, scale {scale:.2}, mirrored: {}).",
            t.mirror
        ),
        evidence: serde_json::json!({
            "figures": [a.label, b.label],
            "regions_xyxy": [original(&reuse.bounds, a), original(&target, b)],
            "figure_sizes": [[a.width, a.height], [b.width, b.height]],
            "rotation_degrees": (degrees * 10.0).round() / 10.0,
            "scale": (scale * 1000.0).round() / 1000.0,
            "mirrored": t.mirror,
            "matched_keypoints": reuse.inliers,
            "matched_blocks": reuse.blocks,
            "textured_blocks": reuse.textured,
            "mean_grain_correlation": (reuse.grain * 1000.0).round() / 1000.0,
            "mean_block_correlation": (reuse.zncc * 1000.0).round() / 1000.0,
        }),
        remediation: "Compare both regions with the legend: shared controls, repeated fields, and insets are legitimate when disclosed.".to_owned(),
    }
}

pub struct Comparison {
    /// Findings with the indices of the two figures involved.
    pub findings: Vec<(usize, usize, ForensicFinding)>,
    pub compared: usize,
    pub limited: bool,
}

pub(crate) fn limit_finding() -> ForensicFinding {
    ForensicFinding {
        rule_id: "figure_limit_reached".to_owned(),
        category: "image_forensics".to_owned(),
        severity: ForensicSeverity::Low,
        location: "figures".to_owned(),
        detail: format!("Figure comparison was incomplete (limit {MAX_FIGURES} figures)."),
        evidence: serde_json::json!({ "limit": MAX_FIGURES }),
        remediation: "Split the material and scrutinize the parts separately.".to_owned(),
    }
}

/// Compares every figure with itself and every other one.
pub fn compare(figures: &[Figure]) -> Comparison {
    let limited = figures.len() > MAX_FIGURES;
    let figures = &figures[..figures.len().min(MAX_FIGURES)];
    let cap = if figures.len() > LARGE_SET {
        MAX_KEYPOINTS_LARGE_SET
    } else {
        MAX_KEYPOINTS
    };
    let pairs: Vec<(usize, usize)> = (0..figures.len())
        .flat_map(|i| (i..figures.len()).map(move |j| (i, j)))
        .collect();
    let results = parallel(pairs.len(), |index| {
        let (i, j) = pairs[index];
        let (a, b) = (&figures[i], &figures[j]);
        find_reuse(a, b, i == j, cap)
            .iter()
            .map(|reuse| (i, j, report(a, b, i == j, reuse)))
            .collect::<Vec<_>>()
    });
    let limited = limited || results.len() != pairs.len();
    Comparison {
        findings: results.into_iter().flatten().collect(),
        compared: figures.len(),
        limited,
    }
}

/// Returns successful jobs in index order with bounded decode concurrency.
pub(crate) fn parallel<T: Send>(count: usize, job: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let inherited = BUDGET.with_borrow(Clone::clone);
    let workers = if inherited.is_some() {
        1
    } else {
        std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(count)
            .min(4)
    };
    let budget = inherited.unwrap_or_else(|| std::sync::Arc::new(AtomicUsize::new(BATCH_BYTES)));
    let next = AtomicUsize::new(0);
    let mut results: Vec<(usize, T)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .filter_map(|_| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, || {
                        BUDGET.set(Some(budget.clone()));
                        let mut local = Vec::new();
                        loop {
                            let index = next.fetch_add(1, Ordering::Relaxed);
                            if index >= count {
                                return local;
                            }
                            if let Ok(result) =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    job(index)
                                }))
                            {
                                local.push((index, result));
                            }
                        }
                    })
                    .ok()
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .flatten()
            .collect()
    });
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, value)| value).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgb;

    fn hash(x: i64, y: i64, seed: i64) -> f32 {
        let mut n = (x * 374_761_393 + y * 668_265_263 + seed * 2_147_483_647) as u64;
        n = (n ^ (n >> 13)).wrapping_mul(1_274_126_177);
        ((n ^ (n >> 16)) & 0xffff) as f32 / 65535.0
    }

    /// Smooth random field that resembles stained tissue at several scales.
    fn tissue(x: f32, y: f32, seed: i64) -> f32 {
        let mut value = 0.0;
        for (octave, (size, weight)) in [(23.0, 90.0), (11.0, 60.0), (5.0, 35.0)]
            .into_iter()
            .enumerate()
        {
            let (u, v) = (x / size, y / size);
            let (iu, iv) = (u.floor(), v.floor());
            let smooth = |t: f32| t * t * (3.0 - 2.0 * t);
            let (fu, fv) = (smooth(u - iu), smooth(v - iv));
            let at =
                |dx: i64, dy: i64| hash(iu as i64 + dx, iv as i64 + dy, seed * 31 + octave as i64);
            let top = at(0, 0) * (1.0 - fu) + at(1, 0) * fu;
            let bottom = at(0, 1) * (1.0 - fu) + at(1, 1) * fu;
            value += weight * (top * (1.0 - fv) + bottom * fv);
        }
        value + 25.0
    }

    fn panel(w: u32, h: u32, seed: i64, map: impl Fn(f32, f32) -> (f32, f32)) -> RgbImage {
        RgbImage::from_fn(w, h, |x, y| {
            let (u, v) = map(x as f32, y as f32);
            Rgb([tissue(u, v, seed) as u8; 3])
        })
    }

    fn figure(label: &str, image: RgbImage) -> Figure {
        Figure::from_image(label, DynamicImage::ImageRgb8(image)).expect("figure")
    }

    fn rules(figures: &[Figure]) -> Vec<String> {
        compare(figures)
            .findings
            .into_iter()
            .map(|(_, _, f)| f.rule_id)
            .collect()
    }

    #[test]
    fn finds_rotated_scaled_mirrored_and_cropped_copies() {
        let base = || figure("a", panel(260, 260, 1, |x, y| (x, y)));
        let (sin, cos) = 0.6f32.sin_cos();
        let copies = [
            panel(260, 260, 1, |x, y| (x, y)),
            panel(260, 260, 1, |x, y| (259.0 - x, y)),
            panel(260, 260, 1, |x, y| (y, 259.0 - x)),
            panel(180, 180, 1, |x, y| (x * 1.4, y * 1.4)),
            panel(260, 260, 1, |x, y| {
                let (u, v) = (x - 130.0, y - 130.0);
                (130.0 + cos * u - sin * v, 130.0 + sin * u + cos * v)
            }),
            // Only the overlapping 45% strip is shared.
            panel(260, 260, 1, |x, y| (x + 143.0, y)),
        ];
        for (i, copy) in copies.into_iter().enumerate() {
            let found = rules(&[base(), figure("b", copy)]);
            assert_eq!(found, ["image_region_reuse"], "copy {i}");
        }
    }

    #[test]
    fn ignores_independent_fields_and_repeated_labels() {
        let labelled = |seed| {
            let mut image = panel(260, 260, seed, |x, y| (x, y));
            // The same bar pattern stands in for a repeated axis label.
            for y in 0..40 {
                for x in 0..160 {
                    let ink = hash(i64::from(x) / 4, i64::from(y) / 4, 99) > 0.6;
                    image.put_pixel(x, y, Rgb([if ink { 0 } else { 255 }; 3]));
                }
            }
            image
        };
        let figures = [figure("a", labelled(1)), figure("b", labelled(2))];
        assert!(rules(&figures).is_empty());
    }

    #[test]
    fn finds_copy_move_within_one_panel() {
        let mut image = panel(400, 300, 5, |x, y| (x, y));
        let patch = imageops::crop_imm(&image, 20, 30, 110, 110).to_image();
        imageops::replace(&mut image, &patch, 250, 150);
        let findings = compare(&[figure("a", image)]).findings;
        assert_eq!(findings.len(), 1, "{findings:?}");
        let regions = &findings[0].2.evidence["regions_xyxy"];
        let dx = regions[1][0].as_i64().unwrap() - regions[0][0].as_i64().unwrap();
        assert!((dx.abs() - 230).abs() <= 3, "{regions}");
    }

    #[test]
    fn grades_split_channels_as_informational() {
        let field = panel(200, 200, 3, |x, y| (x, y));
        let mut row = RgbImage::from_pixel(420, 200, Rgb([255; 3]));
        for (x, y, p) in field.enumerate_pixels() {
            row.put_pixel(x, y, Rgb([p.0[0], 0, 0]));
            row.put_pixel(x + 220, y, Rgb([0, p.0[0], 0]));
        }
        assert_eq!(rules(&[figure("a", row)]), ["image_channel_overlay"]);
    }

    #[test]
    fn inverse_transform_round_trips() {
        for mirror in [false, true] {
            let t = Similarity {
                a: 0.8,
                b: -0.7,
                tx: 13.0,
                ty: -4.0,
                mirror,
            };
            let (x, y) = t.apply(31.0, 17.0);
            let (x, y) = t.inverse().apply(x, y);
            assert!((x - 31.0).abs() < 1e-3 && (y - 17.0).abs() < 1e-3);
        }
    }

    #[test]
    fn composites_transparent_textures_before_matching() {
        let hidden = panel(180, 180, 4, |x, y| (x, y));
        let rgba = image::RgbaImage::from_fn(180, 180, |x, y| {
            let [r, g, b] = hidden.get_pixel(x, y).0;
            image::Rgba([r, g, b, 0])
        });
        let a = Figure::from_image("a", DynamicImage::ImageRgba8(rgba)).unwrap();
        assert!(a.gray.px.iter().all(|&v| v == 255));
        assert!(rules(&[a, figure("b", hidden)]).is_empty());
        let la = image::GrayAlphaImage::from_pixel(64, 64, image::LumaA([0, 128]));
        let f = Figure::from_image("la", DynamicImage::ImageLumaA8(la)).unwrap();
        assert_eq!(f.color.get_pixel(0, 0).0, [127; 3]);
    }

    #[test]
    fn canonicalizes_matches_independently_of_descriptor_order() {
        let mut f = figure("f", RgbImage::new(120, 120));
        f.keypoints.clear();
        for i in 0..MIN_INLIERS {
            let mut descriptor = [0.; DESCRIPTOR];
            descriptor[i] = 1.;
            for side in [i % 2, 1 - i % 2] {
                f.keypoints.push(Keypoint {
                    x: 10. + 70. * side as f32,
                    y: 10. + 15. * i as f32,
                    size: 2.,
                    angle: 0.,
                    descriptor: Box::new(descriptor),
                });
            }
        }
        let matches = match_keypoints(&f, &f, true, false, 100);
        assert_eq!(matches.len(), MIN_INLIERS);
        assert!(
            matches
                .iter()
                .all(|&(i, j)| f.keypoints[j].x - f.keypoints[i].x == 70.)
        );
    }

    #[test]
    fn refit_commits_only_consistent_support() {
        let t = Similarity {
            a: 1.,
            b: 0.,
            tx: 0.,
            ty: 0.,
            mirror: false,
        };
        let mut best = (t, vec![0, 1, 2, 3, 4]);
        let candidate = Similarity { tx: 1., ..t };
        assert!(!accept_refit(&mut best, candidate, |_| vec![1, 2, 3, 4]));
        assert_eq!(best.0.tx, 0.);
        assert_eq!(best.1, [0, 1, 2, 3, 4]);
        assert!(accept_refit(&mut best, candidate, |_| vec![1, 2, 3, 4, 5]));
        assert_eq!(best.0.tx, 1.);
        assert_eq!(best.1, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn nested_workers_share_budget_and_recover_from_failure() {
        assert!(reserve_image(16000, 16000).is_none());
        let results = parallel(8, |_| {
            parallel(1, |_| reserve_bytes(BATCH_BYTES / 4).is_some())
        });
        assert_eq!(results.into_iter().flatten().filter(|v| *v).count(), 4);
        let jobs = parallel(3, |i| {
            assert_ne!(i, 1);
            i
        });
        assert_eq!(jobs, [0, 2]);
    }

    #[test]
    fn rejects_undecodable_and_tiny_images() {
        assert!(Figure::decode("x", b"not an image").is_none());
        let tiny = DynamicImage::ImageRgb8(RgbImage::new(20, 20));
        assert!(Figure::from_image("x", tiny).is_none());
        assert!(compare(&[]).findings.is_empty());
    }
}
