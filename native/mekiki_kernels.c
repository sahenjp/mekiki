#include "mekiki_kernels.h"

#include <math.h>
#include <string.h>

/* Keep projection products rounded separately, as in Rust. */
#if defined(__clang__)
#pragma clang fp contract(off)
#elif defined(__GNUC__)
#pragma GCC optimize ("fp-contract=off")
#elif defined(_MSC_VER)
#pragma fp_contract(off)
#else
#pragma STDC FP_CONTRACT OFF
#endif

#if defined(__AVX2__) || defined(__SSE4_2__)
#include <immintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

uint32_t mekiki_c_hamming64(uint64_t a, uint64_t b) {
    uint64_t x = a ^ b;
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcountll(x);
#else
    x -= (x >> 1) & UINT64_C(0x5555555555555555);
    x = (x & UINT64_C(0x3333333333333333)) + ((x >> 2) & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4)) & UINT64_C(0x0f0f0f0f0f0f0f0f);
    return (uint32_t)((x * UINT64_C(0x0101010101010101)) >> 56);
#endif
}

#if defined(__ARM_NEON)
static int any_lane(uint8x16_t mask) {
    uint8x8_t v = vorr_u8(vget_low_u8(mask), vget_high_u8(mask));
    return vget_lane_u64(vreinterpret_u64_u8(v), 0) != 0;
}
#endif

size_t mekiki_c_count_byte(const uint8_t *data, size_t len, uint8_t needle) {
    size_t count = 0;
    if (!data) return 0;
#if defined(__AVX2__)
    const __m256i target = _mm256_set1_epi8((char)needle);
    while (len >= 32) {
        __m256i v = _mm256_loadu_si256((const __m256i *)data);
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, target));
        count += mekiki_c_hamming64(mask, 0);
        data += 32;
        len -= 32;
    }
#elif defined(__ARM_NEON)
    const uint8x16_t target = vdupq_n_u8(needle);
    while (len >= 16) {
        uint8x16_t hits = vshrq_n_u8(vceqq_u8(vld1q_u8(data), target), 7);
        uint64x2_t sums = vpaddlq_u32(vpaddlq_u16(vpaddlq_u8(hits)));
        count += (size_t)(vgetq_lane_u64(sums, 0) + vgetq_lane_u64(sums, 1));
        data += 16;
        len -= 16;
    }
#endif
    while (len--) count += *data++ == needle;
    return count;
}

int mekiki_c_find_bytes(const uint8_t *haystack, size_t hlen,
                        const uint8_t *needle, size_t nlen, size_t *out_pos) {
    if (!out_pos) return 0;
    if (!nlen) {
        *out_pos = 0;
        return 1;
    }
    if (!haystack || !needle || nlen > hlen) return 0;

    const size_t starts = hlen - nlen + 1;
    size_t pos = 0;
    while (pos < starts) {
        const uint8_t *hit = memchr(haystack + pos, needle[0], starts - pos);
        if (!hit) return 0;
        pos = (size_t)(hit - haystack);
        if (hit[nlen - 1] == needle[nlen - 1] && memcmp(hit, needle, nlen) == 0) {
            *out_pos = pos;
            return 1;
        }
        ++pos;
    }
    return 0;
}

uint32_t mekiki_c_scan_byte_classes(const uint8_t *data, size_t len) {
    uint32_t flags = 0;
    if (!data) return 0;
#if defined(__AVX2__)
    while (len >= 32) {
        __m256i v = _mm256_loadu_si256((const __m256i *)data);
        __m256i low = _mm256_cmpgt_epi8(_mm256_set1_epi8(32), v);
        __m256i del = _mm256_cmpeq_epi8(v, _mm256_set1_epi8(127));
        int high = _mm256_movemask_epi8(v);
        int ctrl = _mm256_movemask_epi8(low) & ~high;
        if (high) flags |= MEKIKI_BYTE_NON_ASCII;
        if (ctrl) {
            __m256i ws = _mm256_or_si256(_mm256_cmpeq_epi8(v, _mm256_set1_epi8(9)),
                                         _mm256_cmpeq_epi8(v, _mm256_set1_epi8(10)));
            ws = _mm256_or_si256(ws, _mm256_cmpeq_epi8(v, _mm256_set1_epi8(13)));
            ctrl &= ~_mm256_movemask_epi8(ws);
            if (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, _mm256_setzero_si256())))
                flags |= MEKIKI_BYTE_NUL;
            if (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, _mm256_set1_epi8(27))))
                flags |= MEKIKI_BYTE_ESC;
        }
        if (ctrl || _mm256_movemask_epi8(del)) flags |= MEKIKI_BYTE_CTRL;
        data += 32;
        len -= 32;
    }
#elif defined(__ARM_NEON)
    while (len >= 16) {
        uint8x16_t v = vld1q_u8(data);
        uint8x16_t ctrl = vcltq_u8(v, vdupq_n_u8(32));
        if (any_lane(vcgeq_u8(v, vdupq_n_u8(128)))) flags |= MEKIKI_BYTE_NON_ASCII;
        if (any_lane(ctrl)) {
            uint8x16_t ws = vorrq_u8(vceqq_u8(v, vdupq_n_u8(9)), vceqq_u8(v, vdupq_n_u8(10)));
            ctrl = vbicq_u8(ctrl, vorrq_u8(ws, vceqq_u8(v, vdupq_n_u8(13))));
            if (any_lane(vceqq_u8(v, vdupq_n_u8(0)))) flags |= MEKIKI_BYTE_NUL;
            if (any_lane(vceqq_u8(v, vdupq_n_u8(27)))) flags |= MEKIKI_BYTE_ESC;
        }
        if (any_lane(vorrq_u8(ctrl, vceqq_u8(v, vdupq_n_u8(127))))) flags |= MEKIKI_BYTE_CTRL;
        data += 16;
        len -= 16;
    }
#endif
    while (len--) {
        uint8_t b = *data++;
        if (b == 0) flags |= MEKIKI_BYTE_NUL;
        if (b == 27) flags |= MEKIKI_BYTE_ESC;
        if ((b < 32 && b != 9 && b != 10 && b != 13) || b == 127) flags |= MEKIKI_BYTE_CTRL;
        if (b >= 128) flags |= MEKIKI_BYTE_NON_ASCII;
    }
    return flags;
}

typedef struct {
    double sum, correction;
} compensated_sum;

static void add_term(compensated_sum *s, double x) {
    double t = s->sum + x;
    s->correction += fabs(s->sum) >= fabs(x) ? (s->sum - t) + x : (x - t) + s->sum;
    s->sum = t;
}

typedef struct {
    double scale, true_mean, mean, residual, variance, min, max;
} moments;

/* Scaling every term down would flush small ones to zero when large ones cancel. */
static double mixed_magnitude_mean(const double *xs, size_t len, compensated_sum small,
                                   double scale) {
    double n = (double)len;
    compensated_sum large = {0.0, 0.0};
    for (size_t i = 0; i < len; ++i) {
        if (fabs(xs[i]) > ldexp(1.0, 450)) add_term(&large, xs[i] * scale);
    }
    if (large.sum + large.correction == 0.0) return (small.sum + small.correction) / n;
    add_term(&large, small.sum * scale);
    add_term(&large, small.correction * scale);
    return (large.sum + large.correction) / n / scale;
}

/* Power-of-two scaling keeps squared deviations in range without rounding normals. */
static int scaled_moments(const double *xs, size_t len, moments *m) {
    if (!xs || !len) return -1;
    compensated_sum sum = {0.0, 0.0};
    m->min = m->max = xs[0];
    for (size_t i = 0; i < len; ++i) {
        double x = xs[i];
        if (!isfinite(x)) return -1;
        if (x < m->min) m->min = x;
        if (x > m->max) m->max = x;
        if (fabs(x) <= ldexp(1.0, 450)) add_term(&sum, x);
    }
    double magnitude = fmax(fabs(m->min), fabs(m->max));
    m->scale = 1.0;
    if (magnitude > ldexp(1.0, 450)) m->scale = ldexp(1.0, -600);
    if (magnitude > 0.0 && magnitude < ldexp(1.0, -450)) m->scale = ldexp(1.0, 600);
    const compensated_sum small = sum;
    if (m->scale != 1.0) {
        sum.sum = sum.correction = 0.0;
        for (size_t i = 0; i < len; ++i) add_term(&sum, xs[i] * m->scale);
    }
    if (m->min == m->max) {
        m->true_mean = m->min;
        m->mean = m->min * m->scale;
        m->variance = m->residual = 0.0;
        return 0;
    }
    double n = (double)len;
    m->mean = (sum.sum + sum.correction) / n;
    /* A large offset can put the exact mean between adjacent doubles. */
    m->residual = (fma(-m->mean, n, sum.sum) + sum.correction) / n;
    compensated_sum squares = {0.0, 0.0};
    for (size_t i = 0; i < len; ++i) {
        double d = (xs[i] * m->scale - m->mean) - m->residual;
        add_term(&squares, d * d);
    }
    m->variance = (squares.sum + squares.correction) / (double)(len - 1);
    m->true_mean = m->scale < 1.0 ? mixed_magnitude_mean(xs, len, small, m->scale)
                                  : m->mean / m->scale;
    return 0;
}

int mekiki_c_vec_moments(const double *xs, size_t len, double *out_mean,
                         double *out_var_sample, double *out_min, double *out_max) {
    moments m;
    if (!out_mean || !out_var_sample || !out_min || !out_max || scaled_moments(xs, len, &m))
        return -1;
    double variance = m.variance / m.scale / m.scale;
    if (!isfinite(variance)) return -1;
    *out_mean = m.true_mean;
    *out_var_sample = variance;
    *out_min = m.min;
    *out_max = m.max;
    return 0;
}

static double weight(size_t i, unsigned bit) {
    uint64_t z = (uint64_t)i * 64 + bit + UINT64_C(0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    z ^= z >> 31;
    return (double)(z >> 11) * (1.0 / 4503599627370496.0) - 1.0;
}

int mekiki_c_zscore_simhash64(const double *xs, size_t len, uint64_t *out_hash) {
    moments m;
    if (!out_hash || len < 2 || scaled_moments(xs, len, &m) || m.min == m.max)
        return -1;
    double std_dev = sqrt(m.variance);
    if (std_dev / m.scale == 0.0) return -1;
    double acc[64] = {0.0};
    for (size_t i = 0; i < len; ++i) {
        double z = ((xs[i] * m.scale - m.mean) - m.residual) / std_dev;
        for (unsigned bit = 0; bit < 64; ++bit) {
            acc[bit] += z * weight(i, bit);
        }
    }
    uint64_t hash = 0;
    for (unsigned bit = 0; bit < 64; ++bit) {
        if (acc[bit] >= 0.0) hash |= UINT64_C(1) << bit;
    }
    *out_hash = hash;
    return 0;
}

int mekiki_c_is_linear_ramp(const double *xs, size_t len, double rel_tol) {
    if (!xs || len < 5 || !isfinite(rel_tol) || rel_tol < 0.0) return 0;
    double span = xs[len - 1] - xs[0];
    double steps = (double)(len - 1);
    double d = isfinite(span) ? span / steps : xs[len - 1] / steps - xs[0] / steps;
    if (!isfinite(d) || fabs(d) <= 1e-12) return 0;
    double limit = rel_tol * fabs(d) + 1e-12;
    for (size_t i = 1; i < len; ++i) {
        double diff = xs[i] - xs[i - 1];
        if (!isfinite(diff) || fabs(diff - d) > limit) return 0;
    }
    return 1;
}

uint32_t mekiki_c_crc32c(const uint8_t *data, size_t len) {
    if (!data || !len) return 0u;
    uint32_t crc = UINT32_C(0xFFFFFFFF);
#if defined(__SSE4_2__)
#if defined(__x86_64__) || defined(_M_X64)
    uint64_t acc = crc;
    while (len >= 8) {
        uint64_t word;
        memcpy(&word, data, sizeof(word));
        acc = _mm_crc32_u64(acc, word);
        data += 8;
        len -= 8;
    }
    crc = (uint32_t)acc;
#endif
    while (len--) {
        crc = _mm_crc32_u8(crc, *data++);
    }
#else
    while (len--) {
        crc ^= (uint32_t)(*data++);
        for (int k = 0; k < 8; ++k) {
            crc = (crc >> 1) ^ (UINT32_C(0x82F63B78) & (0u - (crc & 1u)));
        }
    }
#endif
    return ~crc;
}

size_t mekiki_c_count_ascii_printable(const uint8_t *data, size_t len) {
    if (!data) return 0;
    size_t count = 0;
#if defined(__AVX2__)
    const __m256i lo = _mm256_set1_epi8(31);
    const __m256i hi = _mm256_set1_epi8(127);
    const __m256i tab = _mm256_set1_epi8(9);
    const __m256i lf = _mm256_set1_epi8(10);
    const __m256i cr = _mm256_set1_epi8(13);
    while (len >= 32) {
        __m256i v = _mm256_loadu_si256((const __m256i *)data);
        __m256i range = _mm256_and_si256(_mm256_cmpgt_epi8(v, lo), _mm256_cmpgt_epi8(hi, v));
        __m256i ws = _mm256_or_si256(_mm256_cmpeq_epi8(v, tab),
                                     _mm256_or_si256(_mm256_cmpeq_epi8(v, lf),
                                                     _mm256_cmpeq_epi8(v, cr)));
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_or_si256(range, ws));
        count += mekiki_c_hamming64(mask, 0);
        data += 32;
        len -= 32;
    }
#elif defined(__ARM_NEON)
    const uint8x16_t lo = vdupq_n_u8(32);
    const uint8x16_t hi = vdupq_n_u8(126);
    const uint8x16_t tab = vdupq_n_u8(9);
    const uint8x16_t lf = vdupq_n_u8(10);
    const uint8x16_t cr = vdupq_n_u8(13);
    while (len >= 16) {
        uint8x16_t v = vld1q_u8(data);
        uint8x16_t range = vandq_u8(vcgeq_u8(v, lo), vcleq_u8(v, hi));
        uint8x16_t ws = vorrq_u8(vceqq_u8(v, tab), vorrq_u8(vceqq_u8(v, lf), vceqq_u8(v, cr)));
        uint8x16_t hits = vshrq_n_u8(vorrq_u8(range, ws), 7);
        uint64x2_t sums = vpaddlq_u32(vpaddlq_u16(vpaddlq_u8(hits)));
        count += (size_t)(vgetq_lane_u64(sums, 0) + vgetq_lane_u64(sums, 1));
        data += 16;
        len -= 16;
    }
#endif
    while (len--) {
        uint8_t b = *data++;
        count += (size_t)((b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13);
    }
    return count;
}

int mekiki_c_xor_find_bytes(const uint8_t *haystack, size_t hlen,
                            const uint8_t *needle, size_t nlen, uint8_t key,
                            size_t *out_pos) {
    if (!out_pos) return 0;
    if (!nlen) {
        *out_pos = 0;
        return 1;
    }
    if (!haystack || !needle || nlen > hlen) return 0;

    const size_t starts = hlen - nlen + 1;
    const uint8_t first = (uint8_t)(needle[0] ^ key);
    const uint8_t last = (uint8_t)(needle[nlen - 1] ^ key);
    size_t pos = 0;
    while (pos < starts) {
        const uint8_t *hit = memchr(haystack + pos, first, starts - pos);
        if (!hit) return 0;
        pos = (size_t)(hit - haystack);
        if (hit[nlen - 1] == last) {
            size_t j = 1;
            while (j + 1 < nlen && (uint8_t)(hit[j] ^ key) == needle[j]) ++j;
            if (j + 1 >= nlen) {
                *out_pos = pos;
                return 1;
            }
        }
        ++pos;
    }
    return 0;
}

void mekiki_c_byte_histogram256(const uint8_t *data, size_t len, uint64_t out_hist[256]) {
    if (!out_hist) return;
    memset(out_hist, 0, sizeof(uint64_t) * 256);
    if (!data) return;
    while (len >= 4) {
        out_hist[data[0]]++;
        out_hist[data[1]]++;
        out_hist[data[2]]++;
        out_hist[data[3]]++;
        data += 4;
        len -= 4;
    }
    while (len--) {
        out_hist[*data++]++;
    }
}

double mekiki_c_shannon_entropy_bits(const uint8_t *data, size_t len) {
    if (!data || !len) return 0.0;
    uint64_t hist[256];
    mekiki_c_byte_histogram256(data, len, hist);
    double n = (double)len;
    compensated_sum entropy = {0.0, 0.0};
    for (size_t i = 0; i < 256; ++i) {
        if (hist[i] == 0) continue;
        double p = (double)hist[i] / n;
        add_term(&entropy, -p * log2(p));
    }
    double total = entropy.sum + entropy.correction;
    if (total < 0.0) return 0.0;
    if (total > 8.0) return 8.0;
    return total;
}
