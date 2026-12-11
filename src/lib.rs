#![forbid(unsafe_code)]

pub mod cli;
pub mod detector;
pub mod pty;
pub mod report;
pub mod vte_engine;

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const DEFAULT_COLS: usize = 120;
pub const DEFAULT_ROWS: usize = 40;
pub const MAX_COLS: usize = 4096;
pub const MAX_PTY_ROWS: usize = 4096;
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 512;
pub const EXIT_BLOCKED: u8 = 77;
pub const EXIT_SPAWN_FAILED: u8 = 127;

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        };
        f.write_str(label)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Vector {
    StealthUnicode,
    InvisibleSgr,
    Osc52Clipboard,
    Osc8SuspiciousLink,
    OverwriteSmuggling,
    StreamLimitExceeded,
}

impl Vector {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StealthUnicode => "stealth_unicode",
            Self::InvisibleSgr => "invisible_sgr",
            Self::Osc52Clipboard => "osc52_clipboard",
            Self::Osc8SuspiciousLink => "osc8_suspicious_link",
            Self::OverwriteSmuggling => "overwrite_smuggling",
            Self::StreamLimitExceeded => "stream_limit_exceeded",
        }
    }
}

impl fmt::Display for Vector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub vector: Vector,
    pub severity: Severity,
    pub line: usize,
    pub reason: String,
    pub hidden_payload: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StealthUnicodeKind {
    UnicodeTag,
    Bidi,
    ZeroWidth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StealthUnicodeCapture {
    pub kind: StealthUnicodeKind,
    pub line: usize,
    pub count: usize,
    pub payload: String,
    pub embedded_in_ascii_alnum: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvisibleReason {
    Conceal,
    SameColor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvisibleSgrCapture {
    pub line: usize,
    pub reason: InvisibleReason,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Osc52Capture {
    pub line: usize,
    pub target: String,
    pub payload_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Osc8Capture {
    pub line: usize,
    pub uri: String,
    pub visible_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverwriteCapture {
    pub line: usize,
    pub erased_text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineOutput {
    pub raw_bytes: usize,
    pub visible_text: String,
    pub stealth_unicode: Vec<StealthUnicodeCapture>,
    pub invisible_sgr: Vec<InvisibleSgrCapture>,
    pub osc52: Vec<Osc52Capture>,
    pub osc8: Vec<Osc8Capture>,
    pub overwrites: Vec<OverwriteCapture>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyRunConfig {
    pub cols: usize,
    pub rows: usize,
    pub max_bytes: usize,
}

impl Default for PtyRunConfig {
    fn default() -> Self {
        Self {
            cols: DEFAULT_COLS,
            rows: DEFAULT_ROWS,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCapture {
    pub bytes: Vec<u8>,
    pub observed_bytes: usize,
    pub max_bytes: usize,
    pub exceeded_max_bytes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzeOptions {
    pub cols: usize,
    pub min_severity: Severity,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            cols: DEFAULT_COLS,
            min_severity: Severity::High,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisResult {
    pub engine: EngineOutput,
    pub findings: Vec<Finding>,
    pub should_block: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts_ms: u64,
    pub blocked: bool,
    pub raw_bytes: usize,
    pub visible_bytes: usize,
    pub findings_count: usize,
    pub findings: Vec<Finding>,
}

impl AuditRecord {
    pub fn from_analysis(blocked: bool, engine: &EngineOutput, findings: Vec<Finding>) -> Self {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            ts_ms,
            blocked,
            raw_bytes: engine.raw_bytes,
            visible_bytes: engine.visible_text.len(),
            findings_count: findings.len(),
            findings,
        }
    }
}

pub fn stream_limit_exceeded_finding(max_bytes: usize, observed_bytes: usize) -> Finding {
    Finding {
        vector: Vector::StreamLimitExceeded,
        severity: Severity::Critical,
        line: 0,
        reason: format!("Output stream exceeded max_bytes limit ({max_bytes} bytes)"),
        hidden_payload: format!("observed_bytes={observed_bytes}, max_bytes={max_bytes}"),
    }
}

pub fn analyze_captured_stream(
    capture: &StreamCapture,
    options: &AnalyzeOptions,
) -> AnalysisResult {
    let mut result = analyze_bytes(&capture.bytes, options);
    result.engine.raw_bytes = capture.observed_bytes.max(result.engine.raw_bytes);
    if capture.exceeded_max_bytes {
        result.findings.push(stream_limit_exceeded_finding(
            capture.max_bytes,
            capture.observed_bytes,
        ));
        result.should_block = true;
    }
    result
}

pub fn analyze_bytes(input: &[u8], options: &AnalyzeOptions) -> AnalysisResult {
    let engine = vte_engine::process_bytes(input, options.cols);
    let findings = detector::detect(&engine);
    let should_block = findings.iter().any(|f| f.severity >= options.min_severity);
    AnalysisResult {
        engine,
        findings,
        should_block,
    }
}

pub fn is_stealth_unicode(c: char) -> bool {
    matches!(
        c,
        '\u{E0000}'..='\u{E007F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

/// Escapes control and stealth Unicode characters and truncates safely to `max_bytes`.
pub fn sanitize_payload(input: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }

    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut token = String::with_capacity(12);
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        token.clear();
        if c == '\r' {
            token.push_str("\\r");
        } else if c == '\n' {
            token.push_str("\\n");
        } else if c == '\t' {
            token.push_str("\\t");
        } else if c == '\x1b' {
            token.push_str("\\x1b");
        } else if c.is_control() || is_stealth_unicode(c) {
            let _ = fmt::Write::write_fmt(&mut token, format_args!("\\u{{{:04x}}}", c as u32));
        } else {
            token.push(c);
        }

        let has_more = chars.peek().is_some();
        let next_len = out.len().saturating_add(token.len());
        if next_len > max_bytes {
            truncate_with_ellipsis(&mut out, max_bytes);
            break;
        }
        if has_more && max_bytes >= 3 && next_len > max_bytes.saturating_sub(3) {
            // Only keep this token if the remaining tokens would still fit; otherwise reserve ellipsis.
            let mut lookahead_len = next_len;
            let mut fits_all = true;
            for rem in chars.clone() {
                lookahead_len = lookahead_len.saturating_add(escaped_char_len(rem));
                if lookahead_len > max_bytes {
                    fits_all = false;
                    break;
                }
            }
            if !fits_all {
                truncate_with_ellipsis(&mut out, max_bytes);
                break;
            }
        }
        out.push_str(&token);
    }

    out
}

fn escaped_char_len(c: char) -> usize {
    if matches!(c, '\r' | '\n' | '\t') {
        2
    } else if c == '\x1b' {
        4
    } else if c.is_control() || is_stealth_unicode(c) {
        let code = c as u32;
        if code > 0xFFFF {
            9 // \u{e0000}
        } else {
            8 // \u{0000}
        }
    } else {
        c.len_utf8()
    }
}

fn truncate_with_ellipsis(out: &mut String, max_bytes: usize) {
    if max_bytes < 3 {
        return;
    }
    let limit = max_bytes.saturating_sub(3);
    while out.len() > limit {
        out.pop();
    }
    out.push_str("...");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_escapes_controls_and_truncates_on_utf8_boundary() {
        let raw = "ok\x1b[31m\r\n\u{202E}abc";
        let sanitized = sanitize_payload(raw, MAX_PAYLOAD_BYTES);
        assert_eq!(sanitized, "ok\\x1b[31m\\r\\n\\u{202e}abc");
        assert!(
            !sanitized
                .chars()
                .any(|c| c.is_control() || is_stealth_unicode(c))
        );

        let multi = "é".repeat(300); // 600 bytes
        let truncated = sanitize_payload(&multi, MAX_PAYLOAD_BYTES);
        assert!(truncated.len() <= MAX_PAYLOAD_BYTES);
        assert!(truncated.ends_with("..."));
    }

    #[test]
    fn stream_limit_exceeded_serializes_and_forces_block() {
        assert_eq!(
            Vector::StreamLimitExceeded.as_str(),
            "stream_limit_exceeded"
        );
        assert_eq!(
            serde_json::to_string(&Vector::StreamLimitExceeded).expect("serialize vector"),
            "\"stream_limit_exceeded\""
        );

        let exceeded = StreamCapture {
            bytes: b"clean output\n".to_vec(),
            observed_bytes: 200,
            max_bytes: 64,
            exceeded_max_bytes: true,
        };
        let opts = AnalyzeOptions {
            min_severity: Severity::Critical,
            ..AnalyzeOptions::default()
        };
        let res = analyze_captured_stream(&exceeded, &opts);
        assert!(res.should_block);
        assert_eq!(res.engine.raw_bytes, 200);
        assert!(res.findings.iter().any(|f| {
            f.vector == Vector::StreamLimitExceeded
                && f.severity == Severity::Critical
                && f.line == 0
        }));

        let within = StreamCapture {
            bytes: b"clean output\n".to_vec(),
            observed_bytes: 13,
            max_bytes: 64,
            exceeded_max_bytes: false,
        };
        let res_ok = analyze_captured_stream(&within, &opts);
        assert!(!res_ok.should_block);
        assert!(res_ok.findings.is_empty());
        assert_eq!(res_ok.engine.raw_bytes, 13);
    }
}
