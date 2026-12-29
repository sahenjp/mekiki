use crate::forensics::{ForensicFinding, ForensicSeverity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Result of an exact GRIM integer-total check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrimResult {
    pub n: u64,
    pub mean_str: String,
    pub mean_value: f64,
    pub decimal_places: u32,
    pub scale: u64,
    pub mean_scaled: i64,
    pub possible: bool,
    pub closest_integer_sum: i64,
    pub residual: i64,
    pub tolerance_n: u64,
    pub nearest_integer_sums: Vec<i64>,
    pub nearest_achievable_means: Vec<String>,
}

/// Necessary integer moment conditions, exact for solved samples up to four.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrimmerResult {
    pub n: u64,
    pub mean_str: String,
    pub sd_str: String,
    pub possible: bool,
    pub candidate_sums_checked: usize,
    pub matching_sum: Option<i64>,
    pub matching_sum_of_squares: Option<i64>,
}

fn pow10(exp: u32) -> Option<i128> {
    10i128.checked_pow(exp)
}

fn scale_to_f64(scale: i128) -> f64 {
    // Scales are capped at 10^9 by the decimal parser.
    scale as f64
}

fn parse_decimal_scaled(input: &str, max_digits: usize, max_decimals: u32) -> Option<(i128, u32)> {
    let mut s = input.trim();
    if s.is_empty() {
        return None;
    }
    let negative = match s.as_bytes()[0] {
        b'-' => {
            s = &s[1..];
            true
        }
        b'+' => {
            s = &s[1..];
            false
        }
        _ => false,
    };
    if s.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, f),
        None => (s, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if frac_part.len() > max_decimals as usize {
        return None;
    }
    let digits = format!(
        "{}{}",
        if int_part.is_empty() { "0" } else { int_part },
        frac_part
    );
    if digits.len() > max_digits {
        return None;
    }
    let mut value: i128 = digits.parse().ok()?;
    if negative {
        value = -value;
    }
    Some((value, frac_part.len() as u32))
}

fn div_floor(a: i128, b: i128) -> i128 {
    a.div_euclid(b)
}

fn div_ceil(a: i128, b: i128) -> i128 {
    -((-a).div_euclid(b))
}

fn format_scaled_mean(sum: i128, n: u64, decimals: u32) -> String {
    let value = sum as f64 / n as f64;
    format!("{:.*}", decimals as usize, value)
}

/// Exact GRIM check using integer totals and the reported rounded mean.
pub fn check_grim(n: u64, mean_str: &str) -> Option<GrimResult> {
    if n == 0 {
        return None;
    }
    let (mean_scaled, decimals) = parse_decimal_scaled(mean_str, 12, 9)?;
    let scale = pow10(decimals)?;
    let n_i = i128::from(n);
    if n_i > scale {
        return None;
    }
    let step = scale.checked_mul(2)?;
    let target = mean_scaled.checked_mul(n_i)?.checked_mul(2)?;

    let s_floor = div_floor(target, step);
    let candidates = [s_floor, s_floor + 1];
    let mut best_sum = s_floor;
    let mut best_residual = i128::MAX;
    for s in candidates {
        let residual = (step.checked_mul(s)? - target).abs();
        if residual < best_residual {
            best_residual = residual;
            best_sum = s;
        }
    }
    let possible = best_residual <= n_i;
    let mut nearest_sums: Vec<i64> = Vec::new();
    for s in candidates {
        if let Ok(v) = i64::try_from(s)
            && !nearest_sums.contains(&v)
        {
            nearest_sums.push(v);
        }
    }
    let nearest_means = nearest_sums
        .iter()
        .map(|s| format_scaled_mean(i128::from(*s), n, decimals))
        .collect::<Vec<_>>();

    Some(GrimResult {
        n,
        mean_str: mean_str.trim().to_owned(),
        mean_value: mean_scaled as f64 / scale_to_f64(scale),
        decimal_places: decimals,
        scale: u64::try_from(scale).ok()?,
        mean_scaled: i64::try_from(mean_scaled).ok()?,
        possible,
        closest_integer_sum: i64::try_from(best_sum).ok()?,
        residual: i64::try_from(best_residual).unwrap_or(i64::MAX),
        tolerance_n: n,
        nearest_integer_sums: nearest_sums,
        nearest_achievable_means: nearest_means,
    })
}

// Exhaust the small samples within a fixed work budget. None means inconclusive.
fn small_sample(n: i128, total: i128, squares: i128, work: &mut usize) -> Option<bool> {
    *work = work.checked_sub(1)?;
    let spread = n * squares - total * total;
    if spread < 0 {
        return Some(false);
    }
    match n {
        2 => Some(spread.isqrt().pow(2) == spread),
        3 => {
            let center = total.div_euclid(3);
            for x in center - spread.isqrt()..=center {
                if small_sample(2, total - x, squares - x * x, work)? {
                    return Some(true);
                }
            }
            Some(false)
        }
        // The four-way Hadamard transform leaves three squares after fixing
        // the sum. Matching parity permits an integral inverse by choosing signs.
        4 => {
            let mut d = spread;
            while d != 0 && d % 4 == 0 {
                d /= 4;
            }
            Some(d % 8 != 7)
        }
        _ => Some(true),
    }
}

/// Checks necessary integer moment conditions, exact for up to four observations.
pub fn check_grimmer(n: u64, mean_str: &str, sd_str: &str) -> Option<GrimmerResult> {
    if !(2..=1000).contains(&n) {
        return None;
    }
    let (mean_scaled, mean_dec) = parse_decimal_scaled(mean_str, 9, 6)?;
    let (sd_scaled, sd_dec) = parse_decimal_scaled(sd_str, 9, 6)?;
    if sd_scaled < 0 {
        return None;
    }
    let mean_scale = pow10(mean_dec)?;
    let sd_scale = pow10(sd_dec)?;
    let n_i = i128::from(n);

    let t_min = div_ceil(
        n_i.checked_mul(mean_scaled.checked_mul(2)?.checked_sub(1)?)?,
        mean_scale.checked_mul(2)?,
    );
    let t_max = div_floor(
        n_i.checked_mul(mean_scaled.checked_mul(2)?.checked_add(1)?)?,
        mean_scale.checked_mul(2)?,
    );
    if t_min > t_max {
        return Some(GrimmerResult {
            n,
            mean_str: mean_str.trim().to_owned(),
            sd_str: sd_str.trim().to_owned(),
            possible: false,
            candidate_sums_checked: 0,
            matching_sum: None,
            matching_sum_of_squares: None,
        });
    }

    let lower_num = (sd_scaled * 2 - 1).max(0);
    let upper_num = sd_scaled * 2 + 1;
    let sd_scale_sq = sd_scale.checked_mul(sd_scale)?;
    let denom = n_i.checked_mul(sd_scale_sq)?.checked_mul(4)?;
    let n_minus_one = n_i - 1;
    let mut checked = 0usize;
    let mut work = 50_000;
    let mut range = t_min..=t_max;
    if (t_max - t_min) > 1000 {
        range = t_min..=t_min;
    }
    for t in range {
        checked += 1;
        let t_sq = t.checked_mul(t)?;
        let base = sd_scale_sq.checked_mul(t_sq)?.checked_mul(4)?;
        let low_extra = n_i
            .checked_mul(n_minus_one)?
            .checked_mul(lower_num.checked_mul(lower_num)?)?;
        let high_extra = n_i
            .checked_mul(n_minus_one)?
            .checked_mul(upper_num.checked_mul(upper_num)?)?;
        let q_low = div_ceil(base.checked_add(low_extra)?, denom);
        let q_high = div_floor(base.checked_add(high_extra)?, denom);
        if q_low > q_high {
            continue;
        }
        let parity_t = t.rem_euclid(2);
        let first = if q_low.rem_euclid(2) == parity_t {
            q_low
        } else {
            q_low + 1
        };
        let mut first = first;
        while first <= q_high && n <= 4 && !small_sample(n_i, t, first, &mut work)? {
            first += 2;
        }
        if first <= q_high {
            return Some(GrimmerResult {
                n,
                mean_str: mean_str.trim().to_owned(),
                sd_str: sd_str.trim().to_owned(),
                possible: true,
                candidate_sums_checked: checked,
                matching_sum: i64::try_from(t).ok(),
                matching_sum_of_squares: i64::try_from(first).ok(),
            });
        }
    }

    Some(GrimmerResult {
        n,
        mean_str: mean_str.trim().to_owned(),
        sd_str: sd_str.trim().to_owned(),
        possible: false,
        candidate_sums_checked: checked,
        matching_sum: None,
        matching_sum_of_squares: None,
    })
}

/// Exact rounding check for a reported percentage `k / n` at the stated precision.
pub fn check_percentage_closure(k: u64, n: u64, pct_str: &str) -> Option<bool> {
    if n == 0 {
        return None;
    }
    if k > n {
        return None;
    }
    let trimmed = pct_str.trim().trim_end_matches('%').trim();
    let (pct_scaled, decimals) = parse_decimal_scaled(trimmed, 12, 9)?;
    if pct_scaled < 0 {
        return None;
    }
    let scale = pow10(decimals)?;
    let n_i = i128::from(n);
    let k_i = i128::from(k);
    let left = n_i.checked_mul(pct_scaled)?.checked_mul(2)?;
    let right = k_i.checked_mul(scale)?.checked_mul(200)?;
    Some((left - right).abs() <= n_i)
}

/// Lanczos log-gamma approximation for positive and non-integer real inputs.
pub fn ln_gamma(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    if x <= 0.0 && x.fract() == 0.0 {
        return f64::INFINITY;
    }
    if x < 0.5 {
        let sin = (std::f64::consts::PI * x).sin();
        if sin == 0.0 {
            return f64::INFINITY;
        }
        return (std::f64::consts::PI / sin).ln() - ln_gamma(1.0 - x);
    }
    const G: f64 = 7.0;
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let z = x - 1.0;
    let mut a = COEFFS[0];
    for (i, coeff) in COEFFS.iter().enumerate().skip(1) {
        a += coeff / (z + i as f64);
    }
    let t = z + G + 0.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + a.ln()
}

fn beta_cf(a: f64, b: f64, x: f64) -> f64 {
    const MAX_ITER: usize = 500;
    const EPS: f64 = 3e-14;
    const FPMIN: f64 = 1e-300;
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=MAX_ITER {
        let m_f = m as f64;
        let m2 = 2.0 * m_f;
        let aa = m_f * (b - m_f) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        let aa = -(a + m_f) * (qab + m_f) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

/// Regularized incomplete beta function I_x(a, b).
pub fn reg_incomplete_beta(a: f64, b: f64, x: f64) -> f64 {
    if a.is_nan() || b.is_nan() || x.is_nan() {
        return f64::NAN;
    }
    if a <= 0.0 || b <= 0.0 || !a.is_finite() || !b.is_finite() {
        return f64::NAN;
    }
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let log_front = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    let front = log_front.exp();
    let threshold = (a + 1.0) / (a + b + 2.0);
    if x < threshold {
        if front == 0.0 {
            return 0.0;
        }
        let cf = beta_cf(a, b, x);
        if !cf.is_finite() {
            return f64::NAN;
        }
        (front * cf / a).clamp(0.0, 1.0)
    } else {
        if front == 0.0 {
            return 1.0;
        }
        let cf = beta_cf(b, a, 1.0 - x);
        if !cf.is_finite() {
            return f64::NAN;
        }
        (1.0 - front * cf / b).clamp(0.0, 1.0)
    }
}

/// Regularized upper incomplete gamma function Q(a, x).
pub fn reg_upper_gamma(a: f64, x: f64) -> f64 {
    if a.is_nan() || x.is_nan() {
        return f64::NAN;
    }
    if a <= 0.0 || !a.is_finite() {
        return f64::NAN;
    }
    if x <= 0.0 {
        return 1.0;
    }
    if x == f64::INFINITY {
        return 0.0;
    }
    if !x.is_finite() {
        return f64::NAN;
    }
    if a >= 10_000.0 {
        // Wilson-Hilferty avoids slow convergence near the large-shape mean.
        let z = ((x / a).cbrt() - 1.0 + 1.0 / (9.0 * a)) * (3.0 * a.sqrt());
        return 0.5 * erfc_approx(z / std::f64::consts::SQRT_2);
    }
    if x < a + 1.0 {
        let mut ap = a;
        let mut sum = 1.0 / a;
        let mut del = sum;
        for _ in 0..1000 {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if del.abs() < sum.abs() * 3e-15 {
                let front = -x + a * x.ln() - ln_gamma(a);
                return (1.0 - sum * front.exp()).clamp(0.0, 1.0);
            }
        }
        f64::NAN
    } else {
        const FPMIN: f64 = 1e-300;
        let mut b = x + 1.0 - a;
        if b.abs() < FPMIN {
            b = FPMIN;
        }
        let mut c = 1.0 / FPMIN;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..=1000 {
            let i_f = i as f64;
            let an = -i_f * (i_f - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < FPMIN {
                d = FPMIN;
            }
            c = b + an / c;
            if c.abs() < FPMIN {
                c = FPMIN;
            }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < 3e-15 {
                let front = -x + a * x.ln() - ln_gamma(a);
                return (front.exp() * h).clamp(0.0, 1.0);
            }
        }
        f64::NAN
    }
}

/// Complement of the error function via the regularized upper incomplete gamma.
pub fn erfc_approx(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x == f64::INFINITY {
        return 0.0;
    }
    if x == f64::NEG_INFINITY {
        return 2.0;
    }
    if x == 0.0 {
        return 1.0;
    }
    if x > 0.0 {
        reg_upper_gamma(0.5, x * x).clamp(0.0, 1.0)
    } else {
        (2.0 - reg_upper_gamma(0.5, x * x)).clamp(0.0, 2.0)
    }
}

/// Two-tailed Student t p-value.
pub fn p_value_t(t: f64, df: f64) -> Option<f64> {
    if t.is_nan() || df.is_nan() || df <= 0.0 {
        return None;
    }
    if t.is_infinite() {
        return Some(0.0);
    }
    if df == f64::INFINITY {
        return p_value_z(t);
    }
    if !df.is_finite() {
        return None;
    }
    let x = df / (df + t * t);
    let p = reg_incomplete_beta(df / 2.0, 0.5, x);
    p.is_finite().then_some(p.clamp(0.0, 1.0))
}

/// Upper-tail F distribution p-value.
pub fn p_value_f(f: f64, df1: f64, df2: f64) -> Option<f64> {
    if f.is_nan() || df1.is_nan() || df2.is_nan() || f < 0.0 {
        return None;
    }
    if df1 <= 0.0 || df2 <= 0.0 || !df1.is_finite() || !df2.is_finite() {
        return None;
    }
    if f.is_infinite() {
        return Some(0.0);
    }
    if f == 0.0 {
        return Some(1.0);
    }
    let x = df2 / (df2 + df1 * f);
    let p = reg_incomplete_beta(df2 / 2.0, df1 / 2.0, x);
    p.is_finite().then_some(p.clamp(0.0, 1.0))
}

/// Upper-tail chi-squared p-value.
pub fn p_value_chi2(chi2: f64, df: f64) -> Option<f64> {
    if chi2.is_nan() || df.is_nan() || chi2 < 0.0 || df <= 0.0 || !df.is_finite() {
        return None;
    }
    if chi2.is_infinite() {
        return Some(0.0);
    }
    let p = reg_upper_gamma(df / 2.0, chi2 / 2.0);
    p.is_finite().then_some(p.clamp(0.0, 1.0))
}

/// Two-tailed standard normal p-value.
pub fn p_value_z(z: f64) -> Option<f64> {
    if z.is_nan() {
        return None;
    }
    if z.is_infinite() {
        return Some(0.0);
    }
    let p = erfc_approx(z.abs() / std::f64::consts::SQRT_2);
    p.is_finite().then_some(p.clamp(0.0, 1.0))
}

/// Two-tailed Pearson correlation p-value.
pub fn p_value_r(r: f64, df: f64) -> Option<f64> {
    if r.is_nan() || df.is_nan() || df <= 0.0 || !r.is_finite() {
        return None;
    }
    if r.abs() > 1.0 {
        return None;
    }
    if r.abs() == 1.0 {
        return Some(0.0);
    }
    let t = r * (df / (1.0 - r * r)).sqrt();
    p_value_t(t, df)
}

/// Maps byte offsets to line numbers without rescanning the text per match.
pub(crate) struct LineIndex(Vec<usize>);

impl LineIndex {
    pub(crate) fn new(text: &str) -> Self {
        Self(text.match_indices('\n').map(|(i, _)| i).collect())
    }

    pub(crate) fn line(&self, offset: usize) -> usize {
        self.0.partition_point(|&newline| newline < offset) + 1
    }
}

pub(crate) fn rounding_delta(raw: &str) -> f64 {
    let s = raw.trim().trim_start_matches(['+', '-']);
    let decimals = s.split_once('.').map(|(_, frac)| frac.len()).unwrap_or(0);
    let d = decimals.min(12) as i32;
    0.5 * 10f64.powi(-d)
}

pub(crate) fn parse_reported_p(raw: &str) -> Option<(f64, f64)> {
    let normalized = raw
        .replace(char::is_whitespace, "")
        .replace("×10^", "e")
        .replace('\u{2212}', "-");
    let number = normalized.trim_end_matches('%');
    let scale = if normalized.ends_with('%') { 0.01 } else { 1.0 };
    let (mantissa, exponent) = match number.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().ok()?),
        None => (number, 0),
    };
    let value = number.parse::<f64>().ok()? * scale;
    let delta = rounding_delta(mantissa) * 10f64.powi(exponent) * scale;
    (value.is_finite() && delta.is_finite() && delta > 0.0).then_some((value, delta))
}

struct StatRegexes {
    t: Regex,
    f: Regex,
    chi2: Regex,
    r: Regex,
    z: Regex,
    mean_n: Regex,
    mean_sd_n: Regex,
    pct: Regex,
    integer: Regex,
    continuous: Regex,
    negated_prefix: Regex,
    one_tail: Regex,
    two_tail: Regex,
    upper_tail: Regex,
    lower_tail: Regex,
}

fn stat_regexes() -> &'static StatRegexes {
    static RE: OnceLock<StatRegexes> = OnceLock::new();
    RE.get_or_init(|| {
        let num = r"[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)";
        let df = r"[0-9]+(?:\.[0-9]+)?";
        let p_part = r"(?:[;,]?\s*p\s*(<=|>=|=|<|>|\x{2264}|\x{2265})\s*([+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:(?:e|\s*×\s*10\s*\^\s*)[+\x{2212}-]?[0-9]+)?\b(?:\s*%)?))?";
        let sample = r"([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)\b";
        let t = Regex::new(&format!(
            r"(?i)\bt\s*\(\s*({df})\s*\)\s*=\s*({num})\s*{p_part}"
        ))
        .expect("valid t regex");
        let f = Regex::new(&format!(
            r"(?i)\bF\s*\(\s*({df})\s*,\s*({df})\s*\)\s*=\s*({num})\s*{p_part}"
        ))
        .expect("valid f regex");
        let chi2 = Regex::new(&format!(
            r"(?i)(?:\b(?:chi|x)\s*(?:2|\x{{00B2}}|\^2)|\x{{03C7}}\s*(?:2|\x{{00B2}}|\^2)?)\s*\(\s*({df})\s*\)\s*=\s*({num})\s*{p_part}"
        ))
        .expect("valid chi2 regex");
        let r = Regex::new(&format!(
            r"(?i)\br\s*\(\s*({df})\s*\)\s*=\s*({num})\s*{p_part}"
        ))
        .expect("valid r regex");
        let z = Regex::new(&format!(
            r"(?i)\bz\s*=\s*({num})\s*{p_part}"
        ))
        .expect("valid z regex");
        let mean_n = Regex::new(&format!(
            r"(?i)\b(?:mean|m)\b\s*[=:]\s*({num})\s*[,\s;(]*\s*\bn\b\s*[=:]\s*{sample}"
        ))
        .expect("valid mean n regex");
        let mean_sd_n = Regex::new(&format!(
            r"(?i)\b(?:mean|m)\b\s*[=:]\s*({num})\s*[,\s;(]*\s*(?:sd|s)\b\s*[=:]\s*({num})\s*[,\s;(]*\s*\bn\b\s*[=:]\s*{sample}"
        ))
        .expect("valid grimmer regex");
        let pct = Regex::new(
            r"(?i)\b([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)\s*/\s*([0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)\s*\(\s*([0-9]+(?:\.[0-9]+)?)\s*%\s*\)",
        )
        .expect("valid percentage regex");
        StatRegexes {
            t,
            f,
            chi2,
            r,
            z,
            mean_n,
            mean_sd_n,
            pct,
            integer: Regex::new(r"(?i)\b(?:likert|integers?|counts?|whole[- ]number)\b").expect("integer scale"),
            continuous: Regex::new(r"(?i)\bcontinuous\b").expect("continuous scale"),
            negated_prefix: Regex::new(
                r"(?i)(?:\bnon[- ]?|\b(?:not(?:\s+an?)?|no|without|never)\s+)$",
            )
            .expect("negated prefix"),
            one_tail: Regex::new(r"(?i)\b(?:one|1)[- ](?:sided|tailed)\b").expect("one tail"),
            two_tail: Regex::new(r"(?i)\b(?:two|2)[- ](?:sided|tailed)\b").expect("two tails"),
            upper_tail: Regex::new(
                r"(?i)\b(?:upper|right)[- ]?(?:tail(?:ed)?|sided)\b|\bgreater[- ](?:tail(?:ed)?|sided)\b|\b(?:one|1)[- ](?:sided|tailed)\s*[,(:=\s]+\s*['\x22]?(?:upper|right|greater)\b|\b(?:alternative|alt|h1|ha|direction|tail)\s*(?:hypothesis)?\s*[:=\s(]+\s*['\x22]?greater\b|\(\s*greater\s*\)",
            )
            .expect("upper tail"),
            lower_tail: Regex::new(
                r"(?i)\b(?:lower|left)[- ]?(?:tail(?:ed)?|sided)\b|\bless[- ](?:tail(?:ed)?|sided)\b|\b(?:one|1)[- ](?:sided|tailed)\s*[,(:=\s]+\s*['\x22]?(?:lower|left|less)\b|\b(?:alternative|alt|h1|ha|direction|tail)\s*(?:hypothesis)?\s*[:=\s(]+\s*['\x22]?less\b|\(\s*less\s*\)",
            )
            .expect("lower tail"),
        }
    })
}

struct ClaimParts<'a> {
    kind: &'static str,
    statistic: f64,
    stat_raw: &'a str,
    df1: f64,
    df2: Option<f64>,
    p_op: Option<&'a str>,
    p_raw: Option<&'a str>,
}

struct StatFindingCtx<'a, 'b> {
    parts: &'a ClaimParts<'b>,
    line: usize,
    p: f64,
    p_lo: f64,
    p_hi: f64,
}

fn floor_boundary(text: &str, mut index: usize) -> usize {
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn nearby<'a>(text: &'a str, m: regex::Match<'_>) -> &'a str {
    let start = floor_boundary(text, m.start().saturating_sub(100));
    let end = floor_boundary(text, (m.end() + 100).min(text.len()));
    let left = &text[start..m.start()];
    let right = &text[m.end()..end];
    let left = left
        .rsplit([';', '\n'])
        .next()
        .unwrap_or("")
        .rsplit(". ")
        .next()
        .unwrap_or("");
    let right = right
        .split([';', '\n'])
        .next()
        .unwrap_or("")
        .split(". ")
        .next()
        .unwrap_or("");
    &text[m.start() - left.len()..m.end() + right.len()]
}

fn p_token<'a>(text: &str, token: Option<regex::Match<'a>>) -> Option<&'a str> {
    let token = token?;
    let rest = &text[token.end()..];
    // Avoid accepting a mantissa prefix when the exponent or fraction is malformed.
    if rest
        .strip_prefix('.')
        .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
        || rest.trim_start().starts_with('×')
    {
        return None;
    }
    Some(token.as_str())
}

fn evaluate_claim(
    context: &str,
    lines: &LineIndex,
    offset: usize,
    parts: &ClaimParts<'_>,
    findings: &mut Vec<ForensicFinding>,
) -> bool {
    let delta = rounding_delta(parts.stat_raw);
    let df2 = parts.df2.unwrap_or(f64::NAN);
    let symmetric = matches!(parts.kind, "t" | "z" | "r");
    let re = stat_regexes();
    let one = symmetric && re.one_tail.is_match(context);
    let two = symmetric && re.two_tail.is_match(context);
    let upper = symmetric && re.upper_tail.is_match(context);
    let lower = symmetric && re.lower_tail.is_match(context);
    let compute = |v: f64| match parts.kind {
        "t" => p_value_t(v, parts.df1),
        "F" => p_value_f(v, parts.df1, df2),
        "chi2" => p_value_chi2(v, parts.df1),
        "r" => p_value_r(v, parts.df1),
        "z" => p_value_z(v),
        _ => None,
    };
    let stat = parts.statistic;
    let Some(central) = compute(stat) else {
        return false;
    };
    let near = if symmetric {
        (stat.abs() - delta).max(0.0)
    } else {
        (stat - delta).max(0.0)
    };
    let far = if parts.kind == "r" {
        (stat.abs() + delta).min(1.0)
    } else {
        stat.abs() + delta
    };
    let (Some(lower_two), Some(upper_two)) = (compute(far), compute(near)) else {
        return false;
    };
    let (p, p_lo, p_hi, alt_range, decision_lo, decision_hi) =
        if symmetric && (upper ^ lower) && !two {
            let x_lo = if parts.kind == "r" {
                (stat - delta).max(-1.0)
            } else {
                stat - delta
            };
            let x_hi = if parts.kind == "r" {
                (stat + delta).min(1.0)
            } else {
                stat + delta
            };
            let (Some(p_at_lo), Some(p_at_hi)) = (compute(x_lo), compute(x_hi)) else {
                return false;
            };
            let upper_from = |v: f64, p2: f64| if v >= 0.0 { 0.5 * p2 } else { 1.0 - 0.5 * p2 };
            let lower_from = |v: f64, p2: f64| if v <= 0.0 { 0.5 * p2 } else { 1.0 - 0.5 * p2 };
            let (p, lo, hi) = if upper {
                (
                    upper_from(stat, central),
                    upper_from(x_hi, p_at_hi),
                    upper_from(x_lo, p_at_lo),
                )
            } else {
                (
                    lower_from(stat, central),
                    lower_from(x_lo, p_at_lo),
                    lower_from(x_hi, p_at_hi),
                )
            };
            (p, lo, hi, None, lo, hi)
        } else if symmetric && one && !two {
            let (s_lo, s_hi) = (0.5 * lower_two, 0.5 * upper_two);
            let (l_lo, l_hi) = (1.0 - 0.5 * upper_two, 1.0 - 0.5 * lower_two);
            (0.5 * central, s_lo, s_hi, Some((l_lo, l_hi)), s_lo, l_hi)
        } else if !symmetric || (two && !one && !upper && !lower) {
            (central, lower_two, upper_two, None, lower_two, upper_two)
        } else {
            let alt = (0.5 * lower_two, 0.5 * upper_two);
            (central, lower_two, upper_two, Some(alt), alt.0, upper_two)
        };
    let line = lines.line(offset);
    let alpha = 0.05;

    let Some(op_raw) = parts.p_op else {
        return true;
    };
    let op = match op_raw {
        "<=" | "\u{2264}" => "<=",
        ">=" | "\u{2265}" => ">=",
        "=" => "=",
        "<" => "<",
        ">" => ">",
        _ => return true,
    };
    let Some(p_raw) = parts.p_raw else {
        return true;
    };
    let Some((reported_p, half_ulp)) = parse_reported_p(p_raw) else {
        return true;
    };
    let invalid = !(0.0..=1.0).contains(&reported_p)
        || (op == ">" && reported_p == 1.0)
        || (op == "<" && reported_p == 0.0);
    let (lo, hi) = match op {
        "=" => (reported_p - half_ulp, reported_p + half_ulp),
        "<" | "<=" => (0.0, reported_p),
        _ => (reported_p, 1.0),
    };
    let overlaps = |a: f64, b: f64| match op {
        "<" => a < hi,
        ">" => b > lo,
        _ => a <= hi && b >= lo,
    };
    let ctx = StatFindingCtx {
        parts,
        line,
        p,
        p_lo,
        p_hi,
    };

    if invalid {
        let mut finding = pvalue_bound_finding(&ctx, op, p_raw, reported_p);
        finding.detail = format!("Reported p {op} {p_raw} is outside the probability domain.");
        findings.push(finding);
        return true;
    }
    if overlaps(p_lo, p_hi) || alt_range.is_some_and(|(a, b)| overlaps(a, b)) {
        return true;
    }
    let mut finding = pvalue_bound_finding(&ctx, op, p_raw, reported_p);
    finding.evidence["reported_p_interval"] = serde_json::json!([lo, hi]);
    finding.evidence["reported_p"] = reported_p.into();
    finding.evidence["rounding_tolerance"] = half_ulp.into();
    findings.push(finding);
    if (hi < alpha || (hi == alpha && op == "<")) && decision_lo >= alpha {
        findings.push(decision_error_finding(
            &ctx,
            p_raw,
            reported_p,
            "reported significant but recomputed p is at least 0.05",
        ));
    } else if lo >= alpha && decision_hi < alpha {
        findings.push(decision_error_finding(
            &ctx,
            p_raw,
            reported_p,
            "reported non-significant but recomputed p is below 0.05",
        ));
    }
    true
}

fn is_integer_scale(context: &str) -> bool {
    let re = stat_regexes();
    if re.continuous.is_match(context) {
        return false;
    }
    re.integer
        .find_iter(context)
        .any(|m| !re.negated_prefix.is_match(&context[..m.start()]))
}

fn decision_error_finding(
    ctx: &StatFindingCtx<'_, '_>,
    p_raw: &str,
    reported: f64,
    reason: &str,
) -> ForensicFinding {
    let parts = ctx.parts;
    ForensicFinding {
        rule_id: "stat_decision_error".to_owned(),
        category: "stats_closure".to_owned(),
        severity: ForensicSeverity::High,
        location: format!("line {}", ctx.line),
        detail: format!(
            "Significance decision contradicts recomputed {kind} p = {p:.6}: {reason}.",
            kind = parts.kind,
            p = ctx.p
        ),
        evidence: serde_json::json!({
            "test": parts.kind,
            "statistic": parts.statistic,
            "statistic_raw": parts.stat_raw,
            "df1": parts.df1,
            "df2": parts.df2,
            "reported_p_raw": p_raw,
            "reported_p_value": reported,
            "recomputed_p": ctx.p,
            "p_interval_from_stat_rounding": [ctx.p_lo, ctx.p_hi],
            "alpha": 0.05,
        }),
        remediation: "Recheck the reported test decision against the recomputed p-value."
            .to_owned(),
    }
}

fn pvalue_bound_finding(
    ctx: &StatFindingCtx<'_, '_>,
    op: &str,
    p_raw: &str,
    bound: f64,
) -> ForensicFinding {
    let parts = ctx.parts;
    ForensicFinding {
        rule_id: "stat_pvalue_mismatch".to_owned(),
        category: "stats_closure".to_owned(),
        severity: ForensicSeverity::Medium,
        location: format!("line {}", ctx.line),
        detail: format!(
            "Reported p {op} {p_raw} is inconsistent with recomputed {kind} p = {p:.6}.",
            kind = parts.kind,
            p = ctx.p
        ),
        evidence: serde_json::json!({
            "test": parts.kind,
            "statistic": parts.statistic,
            "statistic_raw": parts.stat_raw,
            "df1": parts.df1,
            "df2": parts.df2,
            "reported_p_operator": op,
            "reported_p_bound": bound,
            "reported_p_raw": p_raw,
            "recomputed_p": ctx.p,
            "p_interval_from_stat_rounding": [ctx.p_lo, ctx.p_hi],
        }),
        remediation: "Correct the reported p-value bound to match the test statistic.".to_owned(),
    }
}

/// Parse APA-style test statistics and mean/percentage claims, then recompute them.
pub fn scan_stat_claims(text: &str) -> (usize, Vec<ForensicFinding>) {
    let lines = LineIndex::new(text);
    let re = stat_regexes();
    let mut findings = Vec::new();
    let mut checked = 0usize;

    for caps in re.t.captures_iter(text) {
        let Some(whole) = caps.get(0) else { continue };
        let df1 = caps.get(1).and_then(|m| m.as_str().parse::<f64>().ok());
        let stat = caps.get(2).and_then(|m| m.as_str().parse::<f64>().ok());
        let (Some(df1), Some(stat)) = (df1, stat) else {
            continue;
        };
        let stat_raw = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let parts = ClaimParts {
            kind: "t",
            statistic: stat,
            stat_raw,
            df1,
            df2: None,
            p_op: caps.get(3).map(|m| m.as_str()),
            p_raw: p_token(text, caps.get(4)),
        };
        if evaluate_claim(
            nearby(text, whole),
            &lines,
            whole.start(),
            &parts,
            &mut findings,
        ) {
            checked += 1;
        }
    }
    for caps in re.f.captures_iter(text) {
        let Some(whole) = caps.get(0) else { continue };
        let df1 = caps.get(1).and_then(|m| m.as_str().parse::<f64>().ok());
        let df2 = caps.get(2).and_then(|m| m.as_str().parse::<f64>().ok());
        let stat = caps.get(3).and_then(|m| m.as_str().parse::<f64>().ok());
        let (Some(df1), Some(df2), Some(stat)) = (df1, df2, stat) else {
            continue;
        };
        let stat_raw = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let parts = ClaimParts {
            kind: "F",
            statistic: stat,
            stat_raw,
            df1,
            df2: Some(df2),
            p_op: caps.get(4).map(|m| m.as_str()),
            p_raw: p_token(text, caps.get(5)),
        };
        if evaluate_claim(
            nearby(text, whole),
            &lines,
            whole.start(),
            &parts,
            &mut findings,
        ) {
            checked += 1;
        }
    }
    for caps in re.chi2.captures_iter(text) {
        let Some(whole) = caps.get(0) else { continue };
        let df1 = caps.get(1).and_then(|m| m.as_str().parse::<f64>().ok());
        let stat = caps.get(2).and_then(|m| m.as_str().parse::<f64>().ok());
        let (Some(df1), Some(stat)) = (df1, stat) else {
            continue;
        };
        let stat_raw = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let parts = ClaimParts {
            kind: "chi2",
            statistic: stat,
            stat_raw,
            df1,
            df2: None,
            p_op: caps.get(3).map(|m| m.as_str()),
            p_raw: p_token(text, caps.get(4)),
        };
        if evaluate_claim(
            nearby(text, whole),
            &lines,
            whole.start(),
            &parts,
            &mut findings,
        ) {
            checked += 1;
        }
    }
    for caps in re.r.captures_iter(text) {
        let Some(whole) = caps.get(0) else { continue };
        let df1 = caps.get(1).and_then(|m| m.as_str().parse::<f64>().ok());
        let stat = caps.get(2).and_then(|m| m.as_str().parse::<f64>().ok());
        let (Some(df1), Some(stat)) = (df1, stat) else {
            continue;
        };
        let stat_raw = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let parts = ClaimParts {
            kind: "r",
            statistic: stat,
            stat_raw,
            df1,
            df2: None,
            p_op: caps.get(3).map(|m| m.as_str()),
            p_raw: p_token(text, caps.get(4)),
        };
        if evaluate_claim(
            nearby(text, whole),
            &lines,
            whole.start(),
            &parts,
            &mut findings,
        ) {
            checked += 1;
        }
    }
    for caps in re.z.captures_iter(text) {
        let Some(whole) = caps.get(0) else { continue };
        let stat = caps.get(1).and_then(|m| m.as_str().parse::<f64>().ok());
        let Some(stat) = stat else { continue };
        let stat_raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let parts = ClaimParts {
            kind: "z",
            statistic: stat,
            stat_raw,
            df1: 1.0,
            df2: None,
            p_op: caps.get(2).map(|m| m.as_str()),
            p_raw: p_token(text, caps.get(3)),
        };
        if evaluate_claim(
            nearby(text, whole),
            &lines,
            whole.start(),
            &parts,
            &mut findings,
        ) {
            checked += 1;
        }
    }

    for caps in re.mean_sd_n.captures_iter(text) {
        let Some(whole) = caps.get(0) else { continue };
        let Some(n) = caps
            .get(3)
            .and_then(|m| m.as_str().replace(',', "").parse::<u64>().ok())
        else {
            continue;
        };
        let (Some(mean_raw), Some(sd_raw)) = (
            caps.get(1).map(|m| m.as_str()),
            caps.get(2).map(|m| m.as_str()),
        ) else {
            continue;
        };
        if let Some(result) = check_grimmer(n, mean_raw, sd_raw) {
            checked += 1;
            if !result.possible {
                let line = lines.line(whole.start());
                findings.push(ForensicFinding {
                    rule_id: "stat_grimmer_inconsistency".to_owned(),
                    category: "stats_closure".to_owned(),
                    severity: if is_integer_scale(nearby(text, whole)) { ForensicSeverity::High } else { ForensicSeverity::Low },
                    location: format!("line {line}"),
                    detail: format!(
                        "GRIMMER: assuming an integer scale, N = {n}, mean = {mean_raw}, SD = {sd_raw} fail necessary integer moment conditions."
                    ),
                    evidence: serde_json::json!({
                        "n": result.n,
                        "mean": result.mean_str,
                        "sd": result.sd_str,
                        "candidate_sums_checked": result.candidate_sums_checked,
                    }),
                    remediation: "Verify the reported mean, SD, and sample size against raw integer observations.".to_owned(),
                });
            }
        }
    }
    for caps in re.mean_n.captures_iter(text) {
        let Some(whole) = caps.get(0) else { continue };
        let Some(n) = caps
            .get(2)
            .and_then(|m| m.as_str().replace(',', "").parse::<u64>().ok())
        else {
            continue;
        };
        let Some(mean_raw) = caps.get(1).map(|m| m.as_str()) else {
            continue;
        };
        if let Some(result) = check_grim(n, mean_raw) {
            checked += 1;
            if !result.possible {
                let line = lines.line(whole.start());
                findings.push(ForensicFinding {
                    rule_id: "stat_grim_inconsistency".to_owned(),
                    category: "stats_closure".to_owned(),
                    severity: if is_integer_scale(nearby(text, whole)) { ForensicSeverity::High } else { ForensicSeverity::Low },
                    location: format!("line {line}"),
                    detail: format!(
                        "GRIM: assuming an integer scale, N = {n}, mean = {mean_raw} fail the integer total condition."
                    ),
                    evidence: serde_json::json!({
                        "n": result.n,
                        "mean": result.mean_str,
                        "decimal_places": result.decimal_places,
                        "scale": result.scale,
                        "mean_scaled": result.mean_scaled,
                        "residual": result.residual,
                        "tolerance_n": result.tolerance_n,
                        "nearest_integer_sums": result.nearest_integer_sums,
                        "nearest_achievable_means": result.nearest_achievable_means,
                    }),
                    remediation: "Check the reported mean and sample size; recompute from the integer observations.".to_owned(),
                });
            }
        }
    }
    for caps in re.pct.captures_iter(text) {
        let Some(whole) = caps.get(0) else { continue };
        let Some(k) = caps
            .get(1)
            .and_then(|m| m.as_str().replace(',', "").parse::<u64>().ok())
        else {
            continue;
        };
        let Some(n) = caps
            .get(2)
            .and_then(|m| m.as_str().replace(',', "").parse::<u64>().ok())
        else {
            continue;
        };
        let Some(pct_raw) = caps.get(3).map(|m| m.as_str()) else {
            continue;
        };
        if (1..=12).contains(&k) && (1900..=2100).contains(&n) {
            continue;
        }
        if let Some(possible) = check_percentage_closure(k, n, pct_raw) {
            checked += 1;
            if !possible {
                let line = lines.line(whole.start());
                let exact = if n > 0 {
                    100.0 * k as f64 / n as f64
                } else {
                    0.0
                };
                findings.push(ForensicFinding {
                    rule_id: "stat_percentage_closure_mismatch".to_owned(),
                    category: "stats_closure".to_owned(),
                    severity: ForensicSeverity::Medium,
                    location: format!("line {line}"),
                    detail: format!(
                        "Reported percentage {pct_raw}% does not round from {k}/{n} ({exact:.6}%)."
                    ),
                    evidence: serde_json::json!({
                        "numerator": k,
                        "denominator": n,
                        "reported_pct": pct_raw,
                        "exact_pct": exact,
                    }),
                    remediation: "Correct the reported percentage or the numerator/denominator."
                        .to_owned(),
                });
            }
        }
    }

    let (closure_checked, closure_findings) =
        crate::forensics::closure::scan_closure_claims(text, &lines);
    checked += closure_checked;
    findings.extend(closure_findings);

    (checked, findings)
}

fn leading_digit(value: f64) -> Option<u8> {
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    let text = format!("{:e}", value.abs());
    let first = text.as_bytes().first().copied()?;
    if first.is_ascii_digit() && first != b'0' {
        Some(first - b'0')
    } else {
        None
    }
}

/// Advisory Benford leading-digit check; fires only for large, wide-spanning data.
pub fn check_benford(values: &[f64]) -> Option<ForensicFinding> {
    let finite: Vec<f64> = values
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .collect();
    if finite.len() < 50 {
        return None;
    }
    let min = finite.iter().copied().fold(f64::INFINITY, f64::min);
    let max = finite.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if min <= 0.0 || max.log10() - min.log10() < 2.0 - 1e-9 {
        return None;
    }
    let mut observed = [0u64; 9];
    for value in &finite {
        if let Some(d) = leading_digit(*value) {
            observed[(d - 1) as usize] += 1;
        }
    }
    let total = observed.iter().sum::<u64>();
    if total < 50 {
        return None;
    }
    let n = total as f64;
    let mut expected = [0.0f64; 9];
    let mut chi2 = 0.0f64;
    for d in 1..=9 {
        let prob = (1.0 + 1.0 / d as f64).log10();
        let exp = n * prob;
        expected[d - 1] = exp;
        let diff = observed[d - 1] as f64 - exp;
        chi2 += diff * diff / exp;
    }
    let p = p_value_chi2(chi2, 8.0)?;
    if p >= 0.001 {
        return None;
    }
    let severity = if p < 1e-6 {
        ForensicSeverity::Medium
    } else {
        ForensicSeverity::Low
    };
    Some(ForensicFinding {
        rule_id: "benford_deviation".to_owned(),
        category: "spreadsheet".to_owned(),
        severity,
        location: "numeric column".to_owned(),
        detail: format!(
            "Leading digits deviate from Benford's law (chi2 = {chi2:.6}, df = 8, p = {p:.8}); advisory only."
        ),
        evidence: serde_json::json!({
            "n": total,
            "chi_square": chi2,
            "df": 8,
            "p_value": p,
            "observed": observed,
            "expected": expected,
            "min": min,
            "max": max,
        }),
        remediation: "Check whether the measurement process is expected to satisfy Benford's law before drawing conclusions.".to_owned(),
    })
}

fn finite_series(values: &[f64]) -> bool {
    values.iter().all(|v| v.is_finite())
}

fn max_abs(values: &[f64]) -> f64 {
    values.iter().map(|v| v.abs()).fold(0.0, f64::max)
}

fn series_mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

fn series_variance(values: &[f64], mean: f64) -> f64 {
    if values.len() < 2 {
        return 0.0;
    }
    values
        .iter()
        .map(|v| {
            let d = v - mean;
            d * d
        })
        .sum::<f64>()
        / (values.len() - 1) as f64
}

/// Detect cloned columns, linear ramps, duplicates, and identical variances.
pub fn scan_numeric_columns(columns: &[(String, Vec<f64>)]) -> Vec<ForensicFinding> {
    scan_aligned_columns(columns, &[])
}

pub(super) fn scan_aligned_columns(
    columns: &[(String, Vec<f64>)],
    rows: &[Vec<u32>],
) -> Vec<ForensicFinding> {
    let mut findings = Vec::new();

    for (idx, (name, values)) in columns.iter().enumerate() {
        if values.len() >= 5 && finite_series(values) {
            let step = values[1] - values[0];
            if step.abs() > 1e-12 {
                let scale = max_abs(values);
                let tol = 1e-9 * step.abs().max(1.0) + 32.0 * f64::EPSILON * scale.max(1.0);
                let is_ramp = values
                    .windows(2)
                    .all(|w| ((w[1] - w[0]) - step).abs() <= tol);
                if is_ramp {
                    findings.push(ForensicFinding {
                        rule_id: "column_linear_ramp".to_owned(),
                        category: "spreadsheet".to_owned(),
                        severity: ForensicSeverity::Medium,
                        location: format!("column {name}"),
                        detail: format!(
                            "Column {name} is an exact constant-step arithmetic progression of length {} (step {step:.6}).",
                            values.len()
                        ),
                        evidence: serde_json::json!({
                            "column": name,
                            "column_index": idx,
                            "length": values.len(),
                            "first": values[0],
                            "last": values[values.len() - 1],
                            "step": step,
                            "tolerance": tol,
                        }),
                        remediation: "Confirm whether the column is an intentional index/sequence or generated data.".to_owned(),
                    });
                }
            }
        }
    }

    // Cap pairwise comparisons to prevent O(C^2) CPU exhaustion on wide crafted sheets.
    const MAX_PAIRWISE_COLUMNS: usize = 256;
    let pair_limit = columns.len().min(MAX_PAIRWISE_COLUMNS);
    for i in 0..pair_limit {
        for j in (i + 1)..pair_limit {
            let (name_a, a) = &columns[i];
            let (name_b, b) = &columns[j];
            if a.len() < 5 || a.len() != b.len() || !finite_series(a) || !finite_series(b) {
                continue;
            }
            if rows.get(i) != rows.get(j) {
                continue;
            }
            if a == b {
                let max_diff = a
                    .iter()
                    .zip(b.iter())
                    .map(|(x, y)| (x - y).abs())
                    .fold(0.0, f64::max);
                findings.push(ForensicFinding {
                    rule_id: "column_exact_duplicate".to_owned(),
                    category: "spreadsheet".to_owned(),
                    severity: ForensicSeverity::High,
                    location: format!("columns {name_a}, {name_b}"),
                    detail: format!(
                        "Columns {name_a} and {name_b} contain identical numeric series across {} rows.",
                        a.len()
                    ),
                    evidence: serde_json::json!({
                        "columns": [name_a, name_b],
                        "column_indices": [i, j],
                        "length": a.len(),
                        "max_abs_difference": max_diff,
                        "sample_prefix": a.iter().take(3).collect::<Vec<_>>(),
                    }),
                    remediation: "Verify whether the duplicate column is intentional or copied data.".to_owned(),
                });
                continue;
            }
            let mean_a = series_mean(a);
            let mean_b = series_mean(b);
            let var_a = series_variance(a, mean_a);
            let var_b = series_variance(b, mean_b);
            if var_a <= 1e-24 || var_b <= 1e-24 {
                continue;
            }
            let cov: f64 = a
                .iter()
                .zip(b.iter())
                .map(|(x, y)| (x - mean_a) * (y - mean_b))
                .sum();
            let corr = (cov / ((a.len() - 1) as f64 * (var_a * var_b).sqrt())).clamp(-1.0, 1.0);
            if corr > 0.9999 {
                let sd_a = var_a.sqrt();
                let sd_b = var_b.sqrt();
                let mut hamming = 0usize;
                for (x, y) in a.iter().zip(b.iter()) {
                    let z_a = (x - mean_a) / sd_a;
                    let z_b = (y - mean_b) / sd_b;
                    if (z_a - z_b).abs() > 1e-2 {
                        hamming += 1;
                    }
                }
                if hamming <= 2 {
                    let slope = corr * sd_b / sd_a;
                    let intercept = mean_b - slope * mean_a;
                    findings.push(ForensicFinding {
                        rule_id: "column_cloned_zscore".to_owned(),
                        category: "spreadsheet".to_owned(),
                        severity: ForensicSeverity::High,
                        location: format!("columns {name_a}, {name_b}"),
                        detail: format!(
                            "Columns {name_a} and {name_b} share a z-score-normalized shape (r = {corr:.6}, Hamming = {hamming}) despite differing scale or offset."
                        ),
                        evidence: serde_json::json!({
                            "columns": [name_a, name_b],
                            "column_indices": [i, j],
                            "length": a.len(),
                            "correlation": corr,
                            "hamming_distance": hamming,
                            "slope": slope,
                            "intercept": intercept,
                        }),
                        remediation: "Check whether one series was derived by rescaling the other.".to_owned(),
                    });
                }
            }
        }
    }

    let mut variances: Vec<_> = columns
        .iter()
        .enumerate()
        .filter_map(|(idx, (_, values))| {
            if values.len() < 5 || !finite_series(values) {
                return None;
            }
            let variance = series_variance(values, series_mean(values));
            (variance.is_finite() && variance > 0.0).then_some((variance, idx))
        })
        .collect();
    variances.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut rest = variances.as_slice();
    while let Some(&(variance, first)) = rest.first() {
        let count = rest.partition_point(|(v, _)| (*v - variance) <= 1e-9 * variance);
        let mut members: Vec<_> = rest[..count].iter().map(|&(_, i)| i).collect();
        rest = &rest[count..];
        if members.iter().all(|&i| columns[i].1 == columns[first].1) {
            continue;
        }
        members.sort_unstable();
        let names: Vec<&str> = members.iter().map(|&i| columns[i].0.as_str()).collect();
        findings.push(ForensicFinding {
            rule_id: "column_identical_variance".to_owned(),
            category: "spreadsheet".to_owned(),
            severity: ForensicSeverity::Medium,
            location: format!("columns {}", names.join(", ")),
            detail: format!(
                "Distinct columns share an identical sample variance of {variance:.10}."
            ),
            evidence: serde_json::json!({
                "columns": names,
                "column_indices": members,
                "sample_variance": variance,
                "sample_sd": variance.sqrt(),
                "relative_tolerance": 1e-9,
            }),
            remediation:
                "Confirm that identical variances are expected from independent measurements."
                    .to_owned(),
        });
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rounding_tails_and_probability_domains() {
        for claim in [
            "z = 1.970, p = .05",
            "z = 4.417, p = 1.5e-4x",
            "t(60) = 2.01, p = .05",
            "z = 4.417, p = 1e-5",
            "z = 1.96, p = 5%",
            "z = 0.00, p >= 1.00",
            "z = 1.750, p = .040",
            "z = 3.79, p = 1.5×10^-4",
        ] {
            assert_eq!(scan_stat_claims(claim), (1, vec![]), "{claim}");
        }
        for tail in ["one-sided", "1-sided", "one-tailed", "1-tailed"] {
            assert_eq!(
                scan_stat_claims(&format!("z = 1.750, p = .040 ({tail})")),
                (1, vec![])
            );
        }
        for claim in [
            "z = 2, p = .001",
            "z = 0.00, p > 1.00",
            "z=1.750, p=.040 (two-tailed)",
            "z=2.00, p=2.3e-4",
        ] {
            assert!(!scan_stat_claims(claim).1.is_empty(), "{claim}");
        }
        assert!((parse_reported_p("2.3e-4").unwrap().1 - 5e-6).abs() < 1e-15);
        assert!((p_value_chi2(2e6, 2e6).unwrap() - 0.499867).abs() < 1e-5);
    }
    #[test]
    fn conditional_integer_checks_and_dates() {
        for claim in ["Weight M=2.1, N=5", "Weight M=0.0, SD=2.00, N=2"] {
            let (_, f) = scan_stat_claims(claim);
            assert_eq!(f[0].severity, ForensicSeverity::Low);
            assert!(f[0].detail.contains("integer scale"));
        }
        let (_, f) = scan_stat_claims("Likert M=2.1001, N=1,000");
        assert_eq!(f[0].evidence["n"], 1000);
        assert_eq!(f[0].severity, ForensicSeverity::High);
        assert_eq!(
            scan_stat_claims("12/2024 (60%) 150/100 (150%)"),
            (0, vec![])
        );
        assert!(!check_grimmer(2, "0.0", "2.00").unwrap().possible);
        assert!(check_grimmer(3, "0.0", "1.00").unwrap().possible);
        assert!(!check_grimmer(4, "0.0", "3.055").unwrap().possible);
    }
    #[test]
    fn distinct_scales_do_not_imply_equality() {
        for (base, delta, scale, rule) in [
            (1e12, 1.0, 1.0, "column_exact_duplicate"),
            (0.0, 0.0, 10.0, "column_identical_variance"),
        ] {
            let a: Vec<_> = [1.0, 4.0, 2.0, 3.0, 2.0]
                .into_iter()
                .map(|x| base + x * if base == 0.0 { 1e-6 } else { 1.0 })
                .collect();
            let b = a.iter().map(|v| v * scale + delta).collect();
            assert!(
                !scan_numeric_columns(&[("a".into(), a), ("b".into(), b)])
                    .iter()
                    .any(|f| f.rule_id == rule)
            );
        }
    }

    #[test]
    fn grim_exact_cases() {
        let ok = check_grim(10, "3.2").expect("valid input");
        assert!(ok.possible);
        assert_eq!(ok.closest_integer_sum, 32);
        assert_eq!(ok.residual, 0);

        let bad = check_grim(5, "2.1").expect("valid input");
        assert!(!bad.possible);
        assert_eq!(bad.residual, 10);

        let bad2 = check_grim(10, "3.25").expect("valid input");
        assert!(!bad2.possible);

        let possible_rounding = check_grim(11, "3.18").expect("valid input");
        assert!(possible_rounding.possible);

        assert!(check_grim(0, "3.2").is_none());
        assert!(check_grim(2, "3").is_none());
        assert!(check_grim(10, "nan").is_none());
    }

    #[test]
    fn grimmer_exact_cases() {
        let ok = check_grimmer(4, "2.5", "1.0").expect("valid input");
        assert!(ok.possible);
        assert_eq!(ok.matching_sum, Some(10));
        assert_eq!(ok.matching_sum_of_squares, Some(28));

        let bad = check_grimmer(2, "1.0", "0.1").expect("valid input");
        assert!(!bad.possible);

        let bad2 = check_grimmer(3, "2.0", "0.5").expect("valid input");
        assert!(!bad2.possible);

        assert!(check_grimmer(1, "1.0", "0.5").is_none());
        assert!(check_grimmer(2, "1.0", "-0.5").is_none());
    }

    #[test]
    fn percentage_closure_exact() {
        assert_eq!(check_percentage_closure(1, 3, "33.3"), Some(true));
        assert_eq!(check_percentage_closure(1, 3, "33.4"), Some(false));
        assert_eq!(check_percentage_closure(1, 3, "33.3%"), Some(true));
        assert_eq!(check_percentage_closure(2, 3, "66.7"), Some(true));
        assert_eq!(check_percentage_closure(1, 2, "50"), Some(true));
        assert_eq!(check_percentage_closure(1, 0, "50"), None);
        assert_eq!(check_percentage_closure(4, 3, "100"), None);
    }

    #[test]
    fn probability_distributions_known_values() {
        assert!((ln_gamma(5.0) - 24.0f64.ln()).abs() < 1e-12);
        assert!((ln_gamma(0.5) - std::f64::consts::PI.sqrt().ln()).abs() < 1e-12);
        assert!((erfc_approx(0.0) - 1.0).abs() < 1e-12);
        assert!((erfc_approx(1.0) - 0.157_299_207_050_285_13).abs() < 1e-9);
        assert!((erfc_approx(-1.0) - (2.0 - 0.157_299_207_050_285_13)).abs() < 1e-9);

        let p_t = p_value_t(2.0, 10.0).expect("finite");
        assert!((p_t - 0.073_388_034_770_740_37).abs() < 1e-8, "p_t={p_t}");
        let p_f = p_value_f(4.0, 1.0, 10.0).expect("finite");
        assert!((p_f - 0.073_388_034_770_740_37).abs() < 1e-8, "p_f={p_f}");
        let p_chi = p_value_chi2(3.841_458_820_694_4, 1.0).expect("finite");
        assert!((p_chi - 0.05).abs() < 1e-4, "p_chi={p_chi}");
        let p_z = p_value_z(1.959_963_984_540_054).expect("finite");
        assert!((p_z - 0.05).abs() < 1e-8, "p_z={p_z}");
        let p_r = p_value_r(0.5, 10.0).expect("finite");
        assert!((p_r - 0.097_854_614_257_812_5).abs() < 1e-6, "p_r={p_r}");

        assert!(p_value_t(1.0, 0.0).is_none());
        assert!(p_value_f(-1.0, 1.0, 2.0).is_none());
        assert!(p_value_chi2(1.0, -1.0).is_none());
        assert!(p_value_z(f64::NAN).is_none());
        assert_eq!(p_value_t(f64::INFINITY, 5.0), Some(0.0));
        assert_eq!(p_value_z(0.0), Some(1.0));
    }

    #[test]
    fn stat_claim_findings_and_clean_controls() {
        let clean = "Participants scored M = 3.2 (N = 10). The effect was t(38) = 2.10, p = 0.042. \
                     A replication found F(1, 10) = 4.00, p = 0.073. Response rate was 1/3 (33.3%).";
        let (checked, findings) = scan_stat_claims(clean);
        assert!(checked >= 4);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");

        let decision = "The effect was significant, t(10) = 1.50, p = 0.02.";
        let (_, findings) = scan_stat_claims(decision);
        assert!(findings.iter().any(|f| f.rule_id == "stat_decision_error"));
        assert!(
            findings
                .iter()
                .any(|f| f.severity == ForensicSeverity::High)
        );

        let mismatch = "Result: z = 1.96, p = .20.";
        let (_, findings) = scan_stat_claims(mismatch);
        assert!(findings.iter().any(|f| f.rule_id == "stat_pvalue_mismatch"));

        let grim_bad = "Mean = 2.1, N = 5 in condition A.";
        let (_, findings) = scan_stat_claims(grim_bad);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "stat_grim_inconsistency")
        );

        let grimmer_ok = "M = 2.5 (SD = 1.0, N = 4).";
        let (_, findings) = scan_stat_claims(grimmer_ok);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");

        let grimmer_bad = "M = 2.0, SD = 0.5, N = 3.";
        let (_, findings) = scan_stat_claims(grimmer_bad);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "stat_grimmer_inconsistency")
        );

        let pct_bad = "Observed 1/3 (33.4%) responses.";
        let (_, findings) = scan_stat_claims(pct_bad);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "stat_percentage_closure_mismatch")
        );
    }

    #[test]
    fn benford_advisory_gate() {
        assert!(check_benford(&[1.0; 10]).is_none());
        let ramp: Vec<f64> = (1..=200).map(|v| v as f64).collect();
        let finding = check_benford(&ramp);
        assert!(finding.is_some());
        let finding = finding.expect("finding");
        assert_eq!(finding.rule_id, "benford_deviation");
        assert!(finding.severity <= ForensicSeverity::Medium);
    }

    #[test]
    fn directional_tails_negated_integers_and_comma_fractions() {
        for pass in [
            "One-sided upper-tail z = -1.750, p = .9599",
            "One-sided lower-tail z = -1.750, p = .0401",
            "One-sided lower-tail z = 1.750, p = .9599",
            "One-sided right-tail t(30) = -2.042, p = .975",
            "One-sided left-tail r(28) = 0.361, p = .975",
            "One-sided z = -1.750, p = .9599",
            "One-sided z = -1.750, p = .0401",
            "Scores were greater in group A, z = 1.96, p = .050",
            "Observed 1,234/2000 (61.7%) and 1,234/2,000 (61.7%) responses.",
        ] {
            let (_, f) = scan_stat_claims(pass);
            assert!(f.is_empty(), "{pass}: {f:?}");
        }

        for fail in [
            "One-sided upper-tail z = -1.750, p = .0401",
            "One-sided lower-tail z = 1.750, p = .0401",
        ] {
            let (_, f) = scan_stat_claims(fail);
            assert!(
                f.iter().any(|x| x.rule_id == "stat_pvalue_mismatch")
                    && f.iter().any(|x| x.rule_id == "stat_decision_error"),
                "{fail}: {f:?}"
            );
        }

        let (_, f) = scan_stat_claims("Observed 1,234/2000 (10.0%) responses.");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "stat_percentage_closure_mismatch");
        assert_eq!(f[0].evidence["numerator"], 1234);
        assert_eq!(f[0].evidence["denominator"], 2000);

        for low in [
            "Weights in kg (non-integer) had Mean = 2.1, N = 5.",
            "Weights in kg (not integer) had Mean = 2.1, N = 5.",
            "Weights in kg (not integers) had Mean = 2.1, N = 5.",
            "Weights in kg (continuous) had Mean = 2.1, N = 5.",
            "Weights in kg (non-integer) had Mean = 2.1, SD = 1.00, N = 3.",
        ] {
            let (_, f) = scan_stat_claims(low);
            assert_eq!(f.len(), 1, "{low}");
            assert_eq!(f[0].severity, ForensicSeverity::Low, "{low}");
        }
    }

    #[test]
    fn numeric_column_detections() {
        let ramp = ("a".to_owned(), vec![1.0, 2.0, 3.0, 4.0, 5.0]);
        let findings = scan_numeric_columns(&[ramp]);
        assert!(findings.iter().any(|f| f.rule_id == "column_linear_ramp"));

        let a = ("x".to_owned(), vec![1.0, 4.2, 2.7, 8.1, 5.5, 3.3]);
        let b = ("y".to_owned(), vec![1.0, 4.2, 2.7, 8.1, 5.5, 3.3]);
        let findings = scan_numeric_columns(&[a, b]);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "column_exact_duplicate")
        );

        let base = vec![1.0, 2.0, 4.0, 8.0, 16.0, 32.0];
        let scaled: Vec<f64> = base.iter().map(|v| v * 3.0 + 7.5).collect();
        let findings = scan_numeric_columns(&[("u".to_owned(), base), ("v".to_owned(), scaled)]);
        assert!(findings.iter().any(|f| f.rule_id == "column_cloned_zscore"));

        let findings =
            scan_numeric_columns(&[("c1".to_owned(), vec![1.0, 5.0, 2.0, 8.0, 3.0, 9.0])]);
        assert!(findings.is_empty());

        let same_var_a = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        let same_var_b = vec![10.0, 11.0, 12.0, 13.0, 14.0, 15.0];
        let findings =
            scan_numeric_columns(&[("p".to_owned(), same_var_a), ("q".to_owned(), same_var_b)]);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "column_identical_variance")
        );
    }
}
