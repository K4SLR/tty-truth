use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::Path;

use crate::{AuditRecord, Finding, MAX_PAYLOAD_BYTES, sanitize_payload};

pub fn format_stderr_summary(findings: &[Finding], blocked: bool) -> String {
    if findings.is_empty() {
        return String::new();
    }

    let status = if blocked { "BLOCKED" } else { "DETECTED" };
    let noun = if findings.len() == 1 {
        "finding"
    } else {
        "findings"
    };

    let mut out = String::new();
    let _ = writeln!(out, "tty-truth: {status} ({} {noun})", findings.len());
    for finding in findings {
        let reason = sanitize_payload(&finding.reason, MAX_PAYLOAD_BYTES);
        let payload = sanitize_payload(&finding.hidden_payload, MAX_PAYLOAD_BYTES);
        if finding.line == 0 {
            let _ = writeln!(
                out,
                "  [{}] {} (stream): {} | payload: \"{}\"",
                finding.severity, finding.vector, reason, payload
            );
        } else {
            let _ = writeln!(
                out,
                "  [{}] {} (line {}): {} | payload: \"{}\"",
                finding.severity, finding.vector, finding.line, reason, payload
            );
        }
    }
    out
}

pub fn print_stderr_summary(findings: &[Finding], blocked: bool) {
    let summary = format_stderr_summary(findings, blocked);
    if summary.is_empty() {
        return;
    }
    let _ = io::stderr().lock().write_all(summary.as_bytes());
}

pub fn append_jsonl(path: &Path, record: &AuditRecord) -> io::Result<()> {
    let mut line = serde_json::to_string(record).map_err(io::Error::from)?;
    line.push('\n');
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::{EngineOutput, MAX_PAYLOAD_BYTES, Severity, Vector, is_stealth_unicode};

    fn sample_finding(reason: &str, payload: &str) -> Finding {
        Finding {
            vector: Vector::OverwriteSmuggling,
            severity: Severity::Critical,
            line: 7,
            reason: reason.to_string(),
            hidden_payload: payload.to_string(),
        }
    }

    #[test]
    fn format_stderr_summary_is_empty_when_no_findings() {
        assert_eq!(format_stderr_summary(&[], false), "");
    }

    #[test]
    fn format_stderr_summary_shows_status_and_defensively_sanitizes() {
        let findings = vec![sample_finding(
            "bad\x1b[31m\nreason",
            "hidden\r\n\x1b]52;c;dGVzdA==\x07\u{202E}abc",
        )];

        let blocked_out = format_stderr_summary(&findings, true);
        assert!(blocked_out.contains("BLOCKED"));
        assert!(blocked_out.contains("critical"));
        assert!(blocked_out.contains("overwrite_smuggling"));
        assert!(blocked_out.contains("line 7"));
        assert!(blocked_out.contains("bad\\x1b[31m\\nreason"));
        assert!(blocked_out.contains("\\u{202e}"));
        assert!(
            !blocked_out
                .chars()
                .any(|c| (c.is_control() && c != '\n') || is_stealth_unicode(c))
        );

        let detected_out = format_stderr_summary(&findings, false);
        assert!(detected_out.contains("DETECTED"));
        assert!(!detected_out.contains("BLOCKED"));
    }

    #[test]
    fn format_stderr_summary_truncates_oversized_untrusted_fields() {
        let huge = "A".repeat(MAX_PAYLOAD_BYTES + 200);
        let findings = vec![sample_finding(&huge, &huge)];
        let out = format_stderr_summary(&findings, true);
        assert!(out.contains("..."));
        assert!(out.len() < (MAX_PAYLOAD_BYTES * 2) + 256);
    }

    #[test]
    fn append_jsonl_creates_and_appends_valid_json_lines() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "tty_truth_report_test_{}_{}.jsonl",
            std::process::id(),
            nanos
        ));

        let engine = EngineOutput {
            raw_bytes: 42,
            visible_text: "hello".to_string(),
            ..EngineOutput::default()
        };
        let rec1 = AuditRecord::from_analysis(true, &engine, vec![sample_finding("r1", "p1")]);
        let rec2 = AuditRecord::from_analysis(false, &engine, vec![]);

        append_jsonl(&path, &rec1).expect("first append should succeed");
        append_jsonl(&path, &rec2).expect("second append should succeed");

        let content = fs::read_to_string(&path).expect("jsonl file should exist");
        let _ = fs::remove_file(&path);

        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(content.ends_with('\n'));

        let parsed1: AuditRecord = serde_json::from_str(lines[0]).expect("line 1 valid json");
        let parsed2: AuditRecord = serde_json::from_str(lines[1]).expect("line 2 valid json");
        assert_eq!(parsed1, rec1);
        assert_eq!(parsed2, rec2);
    }

    #[test]
    fn format_stderr_summary_formats_stream_limit_exceeded_and_sanitizes() {
        let findings = vec![Finding {
            vector: Vector::StreamLimitExceeded,
            severity: Severity::Critical,
            line: 0,
            reason: "Output stream exceeded\x1b[31m\nlimit".to_string(),
            hidden_payload: "observed_bytes=200\r\n\u{202E}max=64".to_string(),
        }];

        let blocked_out = format_stderr_summary(&findings, true);
        assert!(blocked_out.contains("tty-truth: BLOCKED (1 finding)"));
        assert!(blocked_out.contains("  [critical] stream_limit_exceeded (stream): "));
        assert!(!blocked_out.contains("(line 0)"));
        assert!(blocked_out.contains("Output stream exceeded\\x1b[31m\\nlimit"));
        assert!(blocked_out.contains("observed_bytes=200\\r\\n\\u{202e}max=64"));
        assert!(
            !blocked_out
                .chars()
                .any(|c| (c.is_control() && c != '\n') || is_stealth_unicode(c))
        );

        let detected_out = format_stderr_summary(&findings, false);
        assert!(detected_out.contains("tty-truth: DETECTED (1 finding)"));
        assert!(detected_out.contains("  [critical] stream_limit_exceeded (stream): "));
        assert!(!detected_out.contains("BLOCKED"));
    }

    #[test]
    fn append_jsonl_roundtrips_stream_limit_exceeded_record() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "tty_truth_stream_limit_test_{}_{}.jsonl",
            std::process::id(),
            nanos
        ));

        let engine = EngineOutput {
            raw_bytes: 200,
            visible_text: "partial".to_string(),
            ..EngineOutput::default()
        };
        let finding = crate::stream_limit_exceeded_finding(64, 200);
        let record = AuditRecord::from_analysis(true, &engine, vec![finding]);

        append_jsonl(&path, &record).expect("append should succeed");
        let content = fs::read_to_string(&path).expect("jsonl file should exist");
        let _ = fs::remove_file(&path);

        let line = content.lines().next().expect("one jsonl line");
        assert!(line.contains("\"vector\":\"stream_limit_exceeded\""));
        assert!(line.contains("\"severity\":\"critical\""));
        let parsed: AuditRecord = serde_json::from_str(line).expect("valid json");
        assert_eq!(parsed, record);
    }
}
