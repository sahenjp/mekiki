#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ByteClasses {
    pub has_nul: bool,
    pub has_esc: bool,
    pub has_control: bool,
    pub has_non_ascii: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VecMoments {
    pub len: usize,
    pub mean: f64,
    pub sample_variance: f64,
    pub std_dev: f64,
    pub min: f64,
    pub max: f64,
}

/// Returns the best available byte-counting backend.
pub fn active_backend() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") {
            return "avx2";
        }
        if is_x86_feature_detected!("sse2") {
            return "sse2";
        }
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        return "neon";
    }
    "scalar"
}

pub fn hamming64_scalar(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

pub fn hamming64(a: u64, b: u64) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("popcnt") {
        let out: u64;
        // SAFETY: POPCNT was detected and both operands are registers.
        unsafe {
            core::arch::asm!("popcnt {out}, {x}", x = in(reg) (a ^ b),
                out = lateout(reg) out, options(pure, nomem, nostack));
        }
        return out as u32;
    }
    hamming64_scalar(a, b)
}

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut k = 0;
        while k < 8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
            k += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Computes Castagnoli CRC-32C using the scalar lookup table.
pub fn crc32c_scalar(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0;
    }
    let mut crc = u32::MAX;
    for &b in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ u32::from(b)) & 0xff) as usize];
    }
    !crc
}

/// Computes Castagnoli CRC-32C with x86_64 SSE4.2 inline assembly when available.
pub fn crc32c(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("sse4.2") {
        // SAFETY: SSE4.2 was detected at runtime.
        return unsafe { crc32c_x86_asm(data) };
    }
    crc32c_scalar(data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_x86_asm(data: &[u8]) -> u32 {
    let mut acc = u64::from(u32::MAX);
    let (chunks, tail) = data.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        // SAFETY: SSE4.2 is enabled on this function and operands are pure registers.
        unsafe {
            core::arch::asm!(
                "crc32 {acc:r}, {word:r}",
                acc = inout(reg) acc,
                word = in(reg) word,
                options(pure, nomem, nostack),
            );
        }
    }
    let mut crc = acc as u32;
    for &byte in tail {
        // SAFETY: SSE4.2 is enabled on this function and operands are pure registers.
        unsafe {
            core::arch::asm!(
                "crc32 {crc:e}, {byte}",
                crc = inout(reg) crc,
                byte = in(reg_byte) byte,
                options(pure, nomem, nostack),
            );
        }
    }
    !crc
}

pub fn count_ascii_printable_scalar(data: &[u8]) -> usize {
    data.iter()
        .filter(|&&b| matches!(b, 9 | 10 | 13 | 32..=126))
        .count()
}

pub fn xor_find_bytes_scalar(haystack: &[u8], needle: &[u8], key: u8) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0] ^ key;
    let last = needle[needle.len() - 1] ^ key;
    let starts = haystack.len() - needle.len() + 1;
    for pos in 0..starts {
        if haystack[pos] == first
            && haystack[pos + needle.len() - 1] == last
            && haystack[pos..pos + needle.len()]
                .iter()
                .zip(needle)
                .all(|(&h, &n)| (h ^ key) == n)
        {
            return Some(pos);
        }
    }
    None
}

/// Counts occurrences of each byte value using a 4-way unrolled loop.
pub fn byte_histogram256(data: &[u8]) -> [u64; 256] {
    let mut hist = [0u64; 256];
    let (chunks, tail) = data.as_chunks::<4>();
    for c in chunks {
        hist[usize::from(c[0])] += 1;
        hist[usize::from(c[1])] += 1;
        hist[usize::from(c[2])] += 1;
        hist[usize::from(c[3])] += 1;
    }
    for &b in tail {
        hist[usize::from(b)] += 1;
    }
    hist
}

/// Computes Shannon entropy in bits per byte in the range [0.0, 8.0].
pub fn shannon_entropy_bits(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let hist = byte_histogram256(data);
    let n = data.len() as f64;
    let mut entropy = Sum::default();
    for &count in &hist {
        if count == 0 {
            continue;
        }
        let p = count as f64 / n;
        entropy.add(-p * p.log2());
    }
    entropy.total().clamp(0.0, 8.0)
}

pub fn count_byte_scalar(data: &[u8], needle: u8) -> usize {
    data.iter().filter(|&&b| b == needle).count()
}

pub fn find_bytes_scalar(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn scan_byte_classes_scalar(data: &[u8]) -> ByteClasses {
    let mut flags = ByteClasses::default();
    for &b in data {
        flags.has_nul |= b == 0;
        flags.has_esc |= b == 27;
        flags.has_control |= matches!(b, 0..=8 | 11 | 12 | 14..=31 | 127);
        flags.has_non_ascii |= b >= 128;
    }
    flags
}

#[cfg(target_arch = "x86_64")]
macro_rules! dispatch_x86 {
    ($operation:ident, $($arg:expr),+) => {
        if is_x86_feature_detected!("avx2") {
            // SAFETY: The CPU supports the callee's target feature.
            return unsafe { avx2::$operation($($arg),+) };
        }
        if is_x86_feature_detected!("sse2") {
            // SAFETY: The CPU supports the callee's target feature.
            return unsafe { sse2::$operation($($arg),+) };
        }
    };
}

pub fn count_byte(data: &[u8], needle: u8) -> usize {
    #[cfg(target_arch = "x86_64")]
    dispatch_x86!(count, data, needle);
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        // SAFETY: The CPU supports NEON.
        return unsafe { count_neon(data, needle) };
    }
    count_byte_scalar(data, needle)
}

pub fn count_ascii_printable(data: &[u8]) -> usize {
    #[cfg(target_arch = "x86_64")]
    dispatch_x86!(count_printable, data);
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        // SAFETY: The CPU supports NEON.
        return unsafe { count_printable_neon(data) };
    }
    count_ascii_printable_scalar(data)
}

pub fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    dispatch_x86!(find, haystack, needle);
    find_bytes_scalar(haystack, needle)
}

/// Finds `needle` inside `haystack` XOR-decoded with `key` without allocating.
pub fn xor_find_bytes(haystack: &[u8], needle: &[u8], key: u8) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    dispatch_x86!(xor_find, haystack, needle, key);
    xor_find_bytes_scalar(haystack, needle, key)
}

pub fn scan_byte_classes(data: &[u8]) -> ByteClasses {
    #[cfg(target_arch = "x86_64")]
    dispatch_x86!(scan, data);
    scan_byte_classes_scalar(data)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn count_neon(data: &[u8], needle: u8) -> usize {
    use core::arch::aarch64::*;
    let target = vdupq_n_u8(needle);
    let (blocks, tail) = data.as_chunks::<16>();
    let mut count = 0;
    for block in blocks {
        // SAFETY: Each block contains exactly 16 readable bytes.
        let v = unsafe { vld1q_u8(block.as_ptr()) };
        count += vaddvq_u8(vshrq_n_u8::<7>(vceqq_u8(v, target))) as usize;
    }
    count + count_byte_scalar(tail, needle)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn count_printable_neon(data: &[u8]) -> usize {
    use core::arch::aarch64::*;
    let lo = vdupq_n_u8(32);
    let hi = vdupq_n_u8(126);
    let tab = vdupq_n_u8(9);
    let lf = vdupq_n_u8(10);
    let cr = vdupq_n_u8(13);
    let (blocks, tail) = data.as_chunks::<16>();
    let mut count = 0;
    for block in blocks {
        // SAFETY: Each block contains exactly 16 readable bytes.
        let v = unsafe { vld1q_u8(block.as_ptr()) };
        let range = vandq_u8(vcgeq_u8(v, lo), vcleq_u8(v, hi));
        let ws = vorrq_u8(vceqq_u8(v, tab), vorrq_u8(vceqq_u8(v, lf), vceqq_u8(v, cr)));
        count += vaddvq_u8(vshrq_n_u8::<7>(vorrq_u8(range, ws))) as usize;
    }
    count + count_ascii_printable_scalar(tail)
}

#[cfg(target_arch = "x86_64")]
macro_rules! x86_kernels {
    ($module:ident, $feature:literal, $width:literal, $load:ident, $splat:ident,
     $mask:ident, $eq:ident, $gt:ident, $and:ident, $or:ident) => {
        mod $module {
            use super::{
                ByteClasses, count_ascii_printable_scalar, count_byte_scalar, find_bytes_scalar,
                scan_byte_classes_scalar, xor_find_bytes_scalar,
            };
            use core::arch::x86_64::*;

            #[target_feature(enable = $feature)]
            pub(super) unsafe fn count(data: &[u8], needle: u8) -> usize {
                let target = $splat(needle as i8);
                let (blocks, tail) = data.as_chunks::<$width>();
                let mut count = 0;
                for block in blocks {
                    // SAFETY: Each block covers one unaligned vector load.
                    let v = unsafe { $load(block.as_ptr().cast()) };
                    count += $mask($eq(v, target)).count_ones() as usize;
                }
                count + count_byte_scalar(tail, needle)
            }

            #[target_feature(enable = $feature)]
            pub(super) unsafe fn count_printable(data: &[u8]) -> usize {
                let lo = $splat(31);
                let hi = $splat(127);
                let tab = $splat(9);
                let lf = $splat(10);
                let cr = $splat(13);
                let (blocks, tail) = data.as_chunks::<$width>();
                let mut count = 0;
                for block in blocks {
                    // SAFETY: Each block covers one unaligned vector load.
                    let v = unsafe { $load(block.as_ptr().cast()) };
                    let range = $and($gt(v, lo), $gt(hi, v));
                    let ws = $or($eq(v, tab), $or($eq(v, lf), $eq(v, cr)));
                    count += ($mask($or(range, ws)) as u32).count_ones() as usize;
                }
                count + count_ascii_printable_scalar(tail)
            }

            #[target_feature(enable = $feature)]
            pub(super) unsafe fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
                let Some(&first) = needle.first() else {
                    return Some(0);
                };
                let starts = haystack.len().checked_sub(needle.len())? + 1;
                let target = $splat(first as i8);
                let (blocks, tail) = haystack[..starts].as_chunks::<$width>();
                for (index, block) in blocks.iter().enumerate() {
                    // SAFETY: Every lane starts a complete needle-sized window.
                    let v = unsafe { $load(block.as_ptr().cast()) };
                    let mut hits = $mask($eq(v, target)) as u32;
                    while hits != 0 {
                        let pos = index * $width + hits.trailing_zeros() as usize;
                        if haystack[pos..].starts_with(needle) {
                            return Some(pos);
                        }
                        hits &= hits - 1;
                    }
                }
                let offset = starts - tail.len();
                find_bytes_scalar(&haystack[offset..], needle).map(|i| i + offset)
            }

            #[target_feature(enable = $feature)]
            pub(super) unsafe fn xor_find(
                haystack: &[u8],
                needle: &[u8],
                key: u8,
            ) -> Option<usize> {
                let Some(&first_plain) = needle.first() else {
                    return Some(0);
                };
                let starts = haystack.len().checked_sub(needle.len())? + 1;
                let first = first_plain ^ key;
                let last = needle[needle.len() - 1] ^ key;
                let target = $splat(first as i8);
                let (blocks, tail) = haystack[..starts].as_chunks::<$width>();
                for (index, block) in blocks.iter().enumerate() {
                    // SAFETY: Every lane starts a complete needle-sized window.
                    let v = unsafe { $load(block.as_ptr().cast()) };
                    let mut hits = $mask($eq(v, target)) as u32;
                    while hits != 0 {
                        let pos = index * $width + hits.trailing_zeros() as usize;
                        if haystack[pos + needle.len() - 1] == last
                            && haystack[pos..pos + needle.len()]
                                .iter()
                                .zip(needle)
                                .all(|(&h, &n)| (h ^ key) == n)
                        {
                            return Some(pos);
                        }
                        hits &= hits - 1;
                    }
                }
                let offset = starts - tail.len();
                xor_find_bytes_scalar(&haystack[offset..], needle, key).map(|i| i + offset)
            }

            #[target_feature(enable = $feature)]
            pub(super) unsafe fn scan(data: &[u8]) -> ByteClasses {
                let (blocks, tail) = data.as_chunks::<$width>();
                let mut flags = scan_byte_classes_scalar(tail);
                for block in blocks {
                    // SAFETY: Each block covers one unaligned vector load.
                    let v = unsafe { $load(block.as_ptr().cast()) };
                    let high = $mask(v);
                    let low = $mask($gt($splat(32), v)) & !high;
                    flags.has_non_ascii |= high != 0;
                    flags.has_control |= $mask($eq(v, $splat(127))) != 0;
                    if low != 0 {
                        let ws = $mask($eq(v, $splat(9)))
                            | $mask($eq(v, $splat(10)))
                            | $mask($eq(v, $splat(13)));
                        flags.has_control |= low & !ws != 0;
                        flags.has_nul |= $mask($eq(v, $splat(0))) != 0;
                        flags.has_esc |= $mask($eq(v, $splat(27))) != 0;
                    }
                    if flags.has_nul && flags.has_esc && flags.has_non_ascii {
                        break;
                    }
                }
                flags
            }
        }
    };
}

#[cfg(target_arch = "x86_64")]
x86_kernels!(
    avx2,
    "avx2",
    32,
    _mm256_loadu_si256,
    _mm256_set1_epi8,
    _mm256_movemask_epi8,
    _mm256_cmpeq_epi8,
    _mm256_cmpgt_epi8,
    _mm256_and_si256,
    _mm256_or_si256
);
#[cfg(target_arch = "x86_64")]
x86_kernels!(
    sse2,
    "sse2",
    16,
    _mm_loadu_si128,
    _mm_set1_epi8,
    _mm_movemask_epi8,
    _mm_cmpeq_epi8,
    _mm_cmpgt_epi8,
    _mm_and_si128,
    _mm_or_si128
);

#[derive(Default, Clone, Copy)]
struct Sum {
    sum: f64,
    correction: f64,
}

impl Sum {
    fn add(&mut self, x: f64) {
        let t = self.sum + x;
        self.correction += if self.sum.abs() >= x.abs() {
            (self.sum - t) + x
        } else {
            (x - t) + self.sum
        };
        self.sum = t;
    }

    fn total(&self) -> f64 {
        self.sum + self.correction
    }
}

struct ScaledMoments {
    scale: f64,
    // Reported mean in original units, kept apart from the variance scaling.
    true_mean: f64,
    mean: f64,
    residual: f64,
    variance: f64,
    min: f64,
    max: f64,
}

// Scaling every term down would flush small ones to zero when large ones cancel.
fn mixed_magnitude_mean(xs: &[f64], small: Sum, scale: f64) -> f64 {
    let n = xs.len() as f64;
    let mut large = Sum::default();
    for &x in xs {
        if x.abs() > 2.0_f64.powi(450) {
            large.add(x * scale);
        }
    }
    if large.total() == 0.0 {
        return small.total() / n;
    }
    large.add(small.sum * scale);
    large.add(small.correction * scale);
    large.total() / n / scale
}

fn scaled_moments(xs: &[f64]) -> Option<ScaledMoments> {
    let mut min = *xs.first()?;
    let mut max = min;
    let mut sum = Sum::default();
    for &x in xs {
        if !x.is_finite() {
            return None;
        }
        if x < min {
            min = x;
        }
        if x > max {
            max = x;
        }
        if x.abs() <= 2.0_f64.powi(450) {
            sum.add(x);
        }
    }

    // Exact powers of two preserve significant bits near the ends of the f64 range.
    let magnitude = min.abs().max(max.abs());
    let scale = if magnitude > 2.0_f64.powi(450) {
        2.0_f64.powi(-600)
    } else if magnitude > 0.0 && magnitude < 2.0_f64.powi(-450) {
        2.0_f64.powi(600)
    } else {
        1.0
    };
    let small = sum;
    if scale != 1.0 {
        sum = Sum::default();
        for &x in xs {
            sum.add(x * scale);
        }
    }
    if min == max {
        return Some(ScaledMoments {
            scale,
            true_mean: min,
            mean: min * scale,
            residual: 0.0,
            variance: 0.0,
            min,
            max,
        });
    }
    let n = xs.len() as f64;
    let mean = sum.total() / n;
    // A large offset can put the exact mean between adjacent floats.
    let residual = ((-mean).mul_add(n, sum.sum) + sum.correction) / n;
    let mut squares = Sum::default();
    for &x in xs {
        let d = (x * scale - mean) - residual;
        squares.add(d * d);
    }
    let variance = squares.total() / (xs.len() - 1) as f64;
    let true_mean = if scale < 1.0 {
        mixed_magnitude_mean(xs, small, scale)
    } else {
        mean / scale
    };
    Some(ScaledMoments {
        scale,
        true_mean,
        mean,
        residual,
        variance,
        min,
        max,
    })
}

/// Returns None for empty input, nonfinite values or variance overflow.
pub fn vec_moments(xs: &[f64]) -> Option<VecMoments> {
    let m = scaled_moments(xs)?;
    let sample_variance = m.variance / m.scale / m.scale;
    sample_variance.is_finite().then(|| VecMoments {
        len: xs.len(),
        mean: m.true_mean,
        sample_variance,
        std_dev: m.variance.sqrt() / m.scale,
        min: m.min,
        max: m.max,
    })
}

fn weight(i: usize, bit: usize) -> f64 {
    let mut z = (i as u64)
        .wrapping_mul(64)
        .wrapping_add(bit as u64)
        .wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    (z >> 11) as f64 * (1.0 / 4_503_599_627_370_496.0) - 1.0
}

/// Uses signed SplitMix64 weights indexed by sample and projection bit.
pub fn zscore_simhash64(xs: &[f64]) -> Option<u64> {
    let m = scaled_moments(xs)?;
    let std_dev = m.variance.sqrt();
    if xs.len() < 2 || m.min == m.max || std_dev / m.scale == 0.0 {
        return None;
    }
    let mut acc = [0.0; 64];
    for (i, &x) in xs.iter().enumerate() {
        let z = ((x * m.scale - m.mean) - m.residual) / std_dev;
        for (bit, a) in acc.iter_mut().enumerate() {
            *a += z * weight(i, bit);
        }
    }
    let mut hash = 0;
    for (bit, &a) in acc.iter().enumerate() {
        if a >= 0.0 {
            hash |= 1 << bit;
        }
    }
    Some(hash)
}

pub fn is_linear_ramp(xs: &[f64], rel_tol: f64) -> bool {
    if xs.len() < 5 || !rel_tol.is_finite() || rel_tol < 0.0 {
        return false;
    }
    let last = xs[xs.len() - 1];
    let steps = (xs.len() - 1) as f64;
    let span = last - xs[0];
    let d = if span.is_finite() {
        span / steps
    } else {
        last / steps - xs[0] / steps
    };
    if !d.is_finite() || d.abs() <= 1e-12 {
        return false;
    }
    let limit = rel_tol * d.abs() + 1e-12;
    xs.windows(2).all(|w| {
        let diff = w[1] - w[0];
        diff.is_finite() && (diff - d).abs() <= limit
    })
}

/// Sets low bits first for left-to-right drops on a nearest-sampled 9x8 grid.
pub fn dhash64_gray(pixels: &[u8], width: usize, height: usize) -> Option<u64> {
    if width < 9 || height < 8 || pixels.len() < width.checked_mul(height)? {
        return None;
    }
    // The checked area also bounds both coordinate products.
    let mut hash = 0;
    for y in 0..8 {
        let row = ((height - 1) * y + 3) / 7 * width;
        let sample = |x: usize| pixels[row + ((width - 1) * x + 4) / 8];
        let mut left = sample(0);
        for x in 0..8 {
            let right = sample(x + 1);
            if left > right {
                hash |= 1 << (y * 8 + x);
            }
            left = right;
        }
    }
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_bytes(data: &[u8], needle: &[u8]) {
        let byte = needle.first().copied().unwrap_or(0);
        let count = count_byte_scalar(data, byte);
        let printable = count_ascii_printable_scalar(data);
        let pos = find_bytes_scalar(data, needle);
        let xor_pos = xor_find_bytes_scalar(data, needle, 0x5a);
        let crc = crc32c_scalar(data);
        let flags = scan_byte_classes_scalar(data);
        assert_eq!(count_byte(data, byte), count);
        assert_eq!(count_ascii_printable(data), printable);
        assert_eq!(find_bytes(data, needle), pos);
        assert_eq!(xor_find_bytes(data, needle, 0x5a), xor_pos);
        assert_eq!(crc32c(data), crc);
        assert_eq!(scan_byte_classes(data), flags);
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("sse2") {
            // SAFETY: Exercise SSE2 explicitly even on AVX2 hosts.
            unsafe {
                assert_eq!(sse2::count(data, byte), count);
                assert_eq!(sse2::count_printable(data), printable);
                assert_eq!(sse2::find(data, needle), pos);
                assert_eq!(sse2::xor_find(data, needle, 0x5a), xor_pos);
                assert_eq!(sse2::scan(data), flags);
            }
        }
        #[cfg(feature = "native-c")]
        native::check_bytes(
            data, needle, byte, count, printable, pos, xor_pos, crc, flags,
        );
    }

    #[test]
    fn crc32c_and_entropy_vectors() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c_scalar(b"123456789"), 0xe306_9283);
        assert_eq!(shannon_entropy_bits(b""), 0.0);
        assert_eq!(shannon_entropy_bits(&[0x41; 1024]), 0.0);
        let all_bytes: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy_bits(&all_bytes) - 8.0).abs() < 1e-12);
        let encoded: Vec<u8> = b"prefix http://evil.test/sh suffix"
            .iter()
            .map(|&b| b ^ 0x37)
            .collect();
        assert_eq!(xor_find_bytes(&encoded, b"http://", 0x37), Some(7));
        assert_eq!(xor_find_bytes(&encoded, b"http://", 0x36), None);
    }

    #[test]
    fn byte_boundaries() {
        let bytes: Vec<_> = (0..150).map(|i| (i * 37 + 13) as u8).collect();
        for len in 0..=129 {
            let data = &bytes[1..=len];
            for needle in [
                &[][..],
                &[0],
                &[255],
                b"abc",
                data,
                &data[len.saturating_sub(5)..],
            ] {
                check_bytes(data, needle);
            }
            let mut repeated = vec![b'a'; len];
            if let Some(last) = repeated.last_mut() {
                *last = b'b';
            }
            check_bytes(&repeated, b"aaab");
            check_bytes(&repeated, b"aa");
        }
        assert_eq!(find_bytes(b"abcabc", b"bc"), Some(1));
        assert_eq!(find_bytes(b"", b""), Some(0));
        assert_eq!(find_bytes(b"abc", b"abcd"), None);
    }

    #[test]
    fn every_byte_class() {
        for byte in 0..=255 {
            let mut bytes = [b' '; 65];
            bytes[31] = byte;
            check_bytes(&bytes, &[byte]);
            assert_eq!(
                scan_byte_classes(&bytes),
                ByteClasses {
                    has_nul: byte == 0,
                    has_esc: byte == 27,
                    has_control: byte.is_ascii_control() && !matches!(byte, 9 | 10 | 13),
                    has_non_ascii: !byte.is_ascii(),
                }
            );
        }
    }

    #[test]
    fn bit_counts() {
        for i in 0..=64 {
            let x = u64::MAX.checked_shl(i).unwrap_or(0);
            let y = 0xa55a_0123_fedc_ba98;
            assert_eq!(hamming64(x, 0), 64 - i);
            assert_eq!(hamming64(x, y), hamming64_scalar(x, y));
            #[cfg(feature = "native-c")]
            native::check_hamming(x, y);
        }
    }

    #[test]
    fn sample_moments() {
        let m = vec_moments(&[1.0, 2.0, 3.0]).unwrap();
        assert_eq!(
            m,
            VecMoments {
                len: 3,
                mean: 2.0,
                sample_variance: 1.0,
                std_dev: 1.0,
                min: 1.0,
                max: 3.0
            }
        );
        assert_eq!(vec_moments(&[0.1; 3]).unwrap().sample_variance, 0.0);
        assert_eq!(vec_moments(&[f64::MAX]).unwrap().mean, f64::MAX);
        assert_eq!(vec_moments(&[2.0]).unwrap().sample_variance, 0.0);
        assert_eq!(vec_moments(&[1e20, 1.0, -1e20]).unwrap().mean, 1.0 / 3.0);
        let tiny = f64::from_bits(1);
        let small = vec_moments(&[tiny, 3.0 * tiny, 5.0 * tiny]).unwrap();
        assert_eq!(small.mean, 3.0 * tiny);
        assert_eq!(small.std_dev, 2.0 * tiny);
        assert_eq!(small.sample_variance, 0.0);
        let underflow = [0.0, 0.0, 0.0, 0.0, tiny];
        assert_eq!(vec_moments(&underflow).unwrap().std_dev, 0.0);
        assert!(zscore_simhash64(&underflow).is_none());
        assert!(vec_moments(&[-f64::MAX, f64::MAX]).is_none());
    }

    fn cancelling_magnitudes() -> [Vec<f64>; 4] {
        let p = |e: i32| 2.0_f64.powi(e);
        [
            vec![p(500), p(-500), -p(500)],
            vec![p(-500), p(500), -p(500)],
            vec![p(500), 3.0, -p(500)],
            vec![p(500), p(460), -p(500), 1.0],
        ]
    }

    #[test]
    fn small_terms_survive_cancelling_large_ones() {
        let [a, b, c, d] = cancelling_magnitudes();
        for xs in [a, b] {
            let m = vec_moments(&xs).unwrap();
            assert_eq!(m.mean, 1.0183121211665348e-151);
            assert_eq!(m.std_dev, 2.0_f64.powi(500));
        }
        assert_eq!(vec_moments(&c).unwrap().mean, 1.0);
        assert_eq!(vec_moments(&d).unwrap().mean, 2.0_f64.powi(458));
    }

    #[test]
    fn invalid_numbers() {
        assert!(vec_moments(&[]).is_none());
        assert!(zscore_simhash64(&[]).is_none());
        assert!(zscore_simhash64(&[4.0]).is_none());
        assert!(zscore_simhash64(&[0.1; 3]).is_none());
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            for i in 0..5 {
                let mut xs = [1.0, 2.0, 3.0, 4.0, 5.0];
                xs[i] = bad;
                assert!(vec_moments(&xs).is_none());
                assert!(zscore_simhash64(&xs).is_none());
                assert!(!is_linear_ramp(&xs, 0.01));
                #[cfg(feature = "native-c")]
                native::check_numbers(&xs);
            }
        }
    }

    #[test]
    fn hash_affine_invariance() {
        let shifted = [1e16, 1e16 + 2.0];
        assert_eq!(zscore_simhash64(&[0.0, 2.0]), Some(0x7803_8326_fef3_9e88));
        assert_eq!(vec_moments(&shifted).unwrap().sample_variance, 2.0);
        assert_eq!(zscore_simhash64(&shifted), zscore_simhash64(&[0.0, 2.0]));
        let xs = [-8.0, 7.0, -3.0, 0.0, 2.0, 1.0, 5.0];
        let hash = zscore_simhash64(&xs).unwrap();
        assert_eq!(zscore_simhash64(&xs.map(|x| 3.5 * x + 91.0)), Some(hash));
        assert_eq!(
            zscore_simhash64(&xs.map(|x| x * f64::from_bits(1))),
            Some(hash)
        );
        assert_eq!(zscore_simhash64(&xs.map(|x| -x)), Some(!hash));
    }

    #[test]
    fn ramps() {
        let ramp = [0.0, 1.0, 2.0, 3.0, 4.0];
        assert!(is_linear_ramp(&ramp, 0.0));
        assert!(is_linear_ramp(&ramp.map(|x| -x), 0.0));
        assert!(!is_linear_ramp(&ramp[..4], 0.0));
        assert!(!is_linear_ramp(&ramp.map(|x| 1e-12 * x), 0.0));
        assert!(!is_linear_ramp(&[1.0; 5], 1.0));
        let noisy = [0.0, 1.01, 2.0, 3.0, 4.0];
        assert!(is_linear_ramp(&noisy, 0.01));
        assert!(!is_linear_ramp(&noisy, 0.009));
        for tol in [-1.0, f64::NAN, f64::INFINITY] {
            assert!(!is_linear_ramp(&ramp, tol));
        }
    }

    #[test]
    fn gray_grid() {
        let mut pixels = [0; 72];
        assert_eq!(dhash64_gray(&pixels, 9, 8), Some(0));
        pixels[0] = 1;
        pixels[70] = 1;
        assert_eq!(dhash64_gray(&pixels, 9, 8), Some(1 | (1 << 63)));
        let wide: Vec<_> = (0..19 * 13).map(|i| (19 - i % 19) as u8).collect();
        assert_eq!(dhash64_gray(&wide, 19, 13), Some(u64::MAX));
        assert_eq!(dhash64_gray(&wide, 8, 9), None);
        assert_eq!(dhash64_gray(&wide, 9, 7), None);
        assert_eq!(dhash64_gray(&pixels[..71], 9, 8), None);
        assert_eq!(dhash64_gray(&pixels, usize::MAX, 8), None);
    }

    #[cfg(feature = "native-c")]
    mod native {
        use super::*;
        use core::ffi::c_int;

        unsafe extern "C" {
            fn mekiki_c_hamming64(a: u64, b: u64) -> u32;
            fn mekiki_c_crc32c(data: *const u8, len: usize) -> u32;
            fn mekiki_c_count_byte(data: *const u8, len: usize, needle: u8) -> usize;
            fn mekiki_c_count_ascii_printable(data: *const u8, len: usize) -> usize;
            fn mekiki_c_find_bytes(
                haystack: *const u8,
                hlen: usize,
                needle: *const u8,
                nlen: usize,
                out_pos: *mut usize,
            ) -> c_int;
            fn mekiki_c_xor_find_bytes(
                haystack: *const u8,
                hlen: usize,
                needle: *const u8,
                nlen: usize,
                key: u8,
                out_pos: *mut usize,
            ) -> c_int;
            fn mekiki_c_scan_byte_classes(data: *const u8, len: usize) -> u32;
            fn mekiki_c_byte_histogram256(data: *const u8, len: usize, out_hist: *mut u64);
            fn mekiki_c_shannon_entropy_bits(data: *const u8, len: usize) -> f64;
            fn mekiki_c_vec_moments(
                xs: *const f64,
                len: usize,
                mean: *mut f64,
                variance: *mut f64,
                min: *mut f64,
                max: *mut f64,
            ) -> c_int;
            fn mekiki_c_zscore_simhash64(xs: *const f64, len: usize, hash: *mut u64) -> c_int;
            fn mekiki_c_is_linear_ramp(xs: *const f64, len: usize, rel_tol: f64) -> c_int;
        }

        pub(super) fn check_hamming(x: u64, y: u64) {
            // SAFETY: The C function takes only integer values.
            assert_eq!(unsafe { mekiki_c_hamming64(x, y) }, hamming64_scalar(x, y));
        }

        #[allow(clippy::too_many_arguments)]
        pub(super) fn check_bytes(
            data: &[u8],
            needle: &[u8],
            byte: u8,
            count: usize,
            printable: usize,
            pos: Option<usize>,
            xor_pos: Option<usize>,
            crc: u32,
            flags: ByteClasses,
        ) {
            let mask = flags.has_nul as u32
                | (flags.has_esc as u32) << 1
                | (flags.has_control as u32) << 2
                | (flags.has_non_ascii as u32) << 3;
            let mut offset = usize::MAX;
            let mut xor_offset = usize::MAX;
            let mut hist = [0u64; 256];
            // SAFETY: Each input slice lives through the call and outputs are writable.
            unsafe {
                assert_eq!(mekiki_c_count_byte(data.as_ptr(), data.len(), byte), count);
                assert_eq!(
                    mekiki_c_count_ascii_printable(data.as_ptr(), data.len()),
                    printable
                );
                assert_eq!(mekiki_c_crc32c(data.as_ptr(), data.len()), crc);
                assert_eq!(mekiki_c_scan_byte_classes(data.as_ptr(), data.len()), mask);
                let ok = mekiki_c_find_bytes(
                    data.as_ptr(),
                    data.len(),
                    needle.as_ptr(),
                    needle.len(),
                    &mut offset,
                );
                assert_eq!(ok, i32::from(pos.is_some()));
                assert_eq!(offset, pos.unwrap_or(usize::MAX));
                let xok = mekiki_c_xor_find_bytes(
                    data.as_ptr(),
                    data.len(),
                    needle.as_ptr(),
                    needle.len(),
                    0x5a,
                    &mut xor_offset,
                );
                assert_eq!(xok, i32::from(xor_pos.is_some()));
                assert_eq!(xor_offset, xor_pos.unwrap_or(usize::MAX));
                mekiki_c_byte_histogram256(data.as_ptr(), data.len(), hist.as_mut_ptr());
                assert_eq!(hist, byte_histogram256(data));
                let ent = mekiki_c_shannon_entropy_bits(data.as_ptr(), data.len());
                assert!((ent - shannon_entropy_bits(data)).abs() < 1e-12);
            }
        }

        pub(super) fn check_numbers(xs: &[f64]) {
            let (p, n) = (xs.as_ptr(), xs.len());
            let (mut mean, mut var, mut min, mut max) = (0.0, 0.0, 0.0, 0.0);
            let mut hash = 0;
            // SAFETY: Inputs cover n doubles and all outputs are disjoint locals.
            unsafe {
                let status = mekiki_c_vec_moments(p, n, &mut mean, &mut var, &mut min, &mut max);
                if let Some(m) = vec_moments(xs) {
                    assert_eq!(status, 0);
                    assert_eq!(
                        [mean, var, min, max].map(f64::to_bits),
                        [m.mean, m.sample_variance, m.min, m.max].map(f64::to_bits)
                    );
                } else {
                    assert_eq!(status, -1);
                }
                let status = mekiki_c_zscore_simhash64(p, n, &mut hash);
                if let Some(expected) = zscore_simhash64(xs) {
                    assert_eq!((status, hash), (0, expected));
                } else {
                    assert_eq!(status, -1);
                }
                for tol in [0.0, 0.01, -1.0, f64::NAN, f64::INFINITY] {
                    assert_eq!(
                        mekiki_c_is_linear_ramp(p, n, tol),
                        i32::from(is_linear_ramp(xs, tol))
                    );
                }
            }
        }

        #[test]
        fn number_parity() {
            let tiny = f64::from_bits(1);
            for xs in [
                &[tiny, 3.0 * tiny, -tiny][..],
                &[f64::MAX, -f64::MAX],
                &[f64::MAX; 5],
                &[1e16, 1e16 + 2.0],
                &[0.0, 0.0, 0.0, 0.0, tiny],
                &[0.1; 3],
                &[-0.0, 0.0],
                &[1e20, 1.0, -1e20],
                &[0.0, 1.01, 2.0, 3.0, 4.0],
            ] {
                check_numbers(xs);
            }
            for xs in cancelling_magnitudes() {
                check_numbers(&xs);
            }
            let ramp: Vec<_> = (0..129).map(|i| 5.5 - 0.5 * i as f64).collect();
            let mixed: Vec<_> = (0..129).map(|i| weight(i, 13) * 91.7).collect();
            for len in 0..=129 {
                check_numbers(&ramp[..len]);
                check_numbers(&mixed[..len]);
            }
        }

        #[test]
        fn null_inputs() {
            use core::ptr::{null, null_mut};
            let mut offset = 1;
            let mut hash = 1;
            let mut outputs = [1.0; 4];
            let mut hist = [7u64; 256];
            let [mean, var, min, max] = &mut outputs;
            // SAFETY: The C API checks null pointers before accessing a buffer.
            unsafe {
                assert_eq!(mekiki_c_crc32c(null(), 10), 0);
                assert_eq!(mekiki_c_count_ascii_printable(null(), 10), 0);
                assert_eq!(mekiki_c_shannon_entropy_bits(null(), 10), 0.0);
                mekiki_c_byte_histogram256(null(), 10, hist.as_mut_ptr());
                assert_eq!(hist, [0u64; 256]);
                mekiki_c_byte_histogram256(null(), 10, null_mut());
                assert_eq!(mekiki_c_find_bytes(null(), 0, null(), 0, &mut offset), 1);
                assert_eq!(offset, 0);
                assert_eq!(mekiki_c_find_bytes(null(), 0, null(), 0, null_mut()), 0);
                assert_eq!(
                    mekiki_c_xor_find_bytes(null(), 0, null(), 0, 0x5a, &mut offset),
                    1
                );
                assert_eq!(offset, 0);
                assert_eq!(
                    mekiki_c_xor_find_bytes(null(), 0, null(), 0, 0x5a, null_mut()),
                    0
                );
                assert_eq!(mekiki_c_vec_moments(null(), 3, mean, var, min, max), -1);
                assert_eq!(mekiki_c_zscore_simhash64(null(), 3, &mut hash), -1);
                assert_eq!(mekiki_c_is_linear_ramp(null(), 5, 0.0), 0);
            }
            assert_eq!(outputs, [1.0; 4]);
            assert_eq!(hash, 1);
        }
    }
}
