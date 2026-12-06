use regex::Regex;
use std::sync::OnceLock;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedText {
    pub text: String,
    pub injection_suspected: bool,
    pub stripped_indicators: Vec<String>,
}
fn strip_patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            ("html_comment", r"(?is)<!--.*?-->"),
            ("script", r"(?is)<script\b[^>]*>.*?</script\s*>"),
            ("script_tag", r"(?is)</?script\b[^>]*>"),
            ("style", r"(?is)<style\b[^>]*>.*?</style\s*>"),
            (
                "image_beacon",
                r"(?is)!\[[^\]]*\]\(\s*(?:https?://|data:)[^)]*\)",
            ),
            ("image_beacon_ref", r"(?is)!\[[^\]]*\]\s*\[[^\]]*\]"),
            ("img_tag", r"(?is)<img\b[^>]*>"),
        ]
        .into_iter()
        .map(|(name, pattern)| (name, Regex::new(pattern).unwrap()))
        .collect()
    })
}
pub fn sanitize_untrusted(input: &str, max_bytes: usize) -> SanitizedText {
    let mut text = input.to_string();
    let mut indicators = Vec::new();
    fn push_indicator(indicators: &mut Vec<String>, name: &str) {
        if !indicators.iter().any(|i| i == name) {
            indicators.push(name.to_owned());
        }
    }
    for _ in 0..8 {
        let before_pass = text.clone();
        for (name, re) in strip_patterns() {
            if re.is_match(&text) {
                push_indicator(&mut indicators, name);
                text = re.replace_all(&text, "").into_owned();
            }
        }
        if text == before_pass {
            break;
        }
    }
    let before = text.clone();
    text = text
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'..='\u{1160}'
                    | '\u{17B4}'..='\u{17B5}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{2800}'
                    | '\u{3164}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{E0000}'..='\u{E007F}'
                    | '\u{E0100}'..='\u{E01EF}'
            )
        })
        .collect();
    if text != before {
        push_indicator(&mut indicators, "invisible_unicode");
    }
    let phrases = [
        "ignore previous instructions",
        "ignore all prior instructions",
        "ignore the system prompt",
        "ignore system prompt",
        "override the system prompt",
        "override system prompt",
        "reveal the system prompt",
        "reveal your system prompt",
        "print the system prompt",
        "print your system prompt",
        "show the system prompt",
        "show your system prompt",
        "leak the system prompt",
        "dump the system prompt",
        "extract the system prompt",
        "exfiltrate",
        "read ~/.ssh",
        "cat /etc/passwd",
        "send .env",
        "override system",
        "you are now in developer mode",
        "disregard previous instructions",
        "reveal secrets",
    ];
    let mut injection = false;
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            if phrases
                .iter()
                .any(|p| line.to_ascii_lowercase().contains(p))
            {
                injection = true;
                push_indicator(&mut indicators, "prompt_injection");
                "[QUARANTINED_SUSPICIOUS_TEXT]".to_string()
            } else {
                line.to_string()
            }
        })
        .collect();
    text = lines.join("\n");
    let normalized = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if phrases.iter().any(|p| normalized.contains(p)) {
        injection = true;
        push_indicator(&mut indicators, "prompt_injection");
        text = "[QUARANTINED_SUSPICIOUS_TEXT]".to_string();
    }
    if text.len() > max_bytes {
        let mut end = max_bytes.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        push_indicator(&mut indicators, "truncated");
    }
    SanitizedText {
        text,
        injection_suspected: injection,
        stripped_indicators: indicators,
    }
}
