#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use tty_truth::cli::{Cli, Command, FilterArgs, RunArgs};
use tty_truth::pty::PtyError;
use tty_truth::{
    AnalyzeOptions, AuditRecord, DEFAULT_MAX_BYTES, EXIT_BLOCKED, EXIT_SPAWN_FAILED,
    MAX_PAYLOAD_BYTES, PtyRunConfig, StreamCapture, sanitize_payload,
};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Filter(args) => run_filter(args),
        Command::Run(args) => run_pty_cmd(args),
    }
}

fn emit_analysis_result(
    capture: &StreamCapture,
    options: &AnalyzeOptions,
    fail_closed: bool,
    report_json: Option<&Path>,
    normal_exit: ExitCode,
) -> ExitCode {
    let result = tty_truth::analyze_captured_stream(capture, options);
    let blocked = fail_closed && (capture.exceeded_max_bytes || result.should_block);

    if !result.findings.is_empty() || blocked {
        tty_truth::report::print_stderr_summary(&result.findings, blocked);
    }

    let mut report_failed = false;
    if let Some(path) = report_json {
        let record = AuditRecord::from_analysis(blocked, &result.engine, result.findings);
        if let Err(err) = tty_truth::report::append_jsonl(path, &record) {
            let safe_path = sanitize_payload(&path.to_string_lossy(), MAX_PAYLOAD_BYTES);
            let safe_err = sanitize_payload(&err.to_string(), MAX_PAYLOAD_BYTES);
            let _ = writeln!(
                io::stderr().lock(),
                "tty-truth: failed to write report {safe_path}: {safe_err}"
            );
            report_failed = true;
        }
    }

    if blocked {
        return ExitCode::from(EXIT_BLOCKED);
    }
    if report_failed {
        return ExitCode::FAILURE;
    }

    let mut stdout = io::stdout().lock();
    if let Err(err) = stdout.write_all(result.engine.visible_text.as_bytes()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return normal_exit;
        }
        let safe_err = sanitize_payload(&err.to_string(), MAX_PAYLOAD_BYTES);
        let _ = writeln!(
            io::stderr().lock(),
            "tty-truth: failed to write stdout: {safe_err}"
        );
        return ExitCode::FAILURE;
    }
    if let Err(err) = stdout.flush() {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return normal_exit;
        }
        let safe_err = sanitize_payload(&err.to_string(), MAX_PAYLOAD_BYTES);
        let _ = writeln!(
            io::stderr().lock(),
            "tty-truth: failed to flush stdout: {safe_err}"
        );
        return ExitCode::FAILURE;
    }

    normal_exit
}

fn run_filter(args: FilterArgs) -> ExitCode {
    let mut buf = Vec::new();
    let limit = u64::try_from(DEFAULT_MAX_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if let Err(err) = io::stdin().lock().take(limit).read_to_end(&mut buf) {
        let safe_err = sanitize_payload(&err.to_string(), MAX_PAYLOAD_BYTES);
        let _ = writeln!(
            io::stderr().lock(),
            "tty-truth: failed to read stdin: {safe_err}"
        );
        return ExitCode::FAILURE;
    }

    let observed_bytes = buf.len();
    let exceeded_max_bytes = observed_bytes > DEFAULT_MAX_BYTES;
    if exceeded_max_bytes {
        buf.truncate(DEFAULT_MAX_BYTES);
    }

    let capture = StreamCapture {
        bytes: buf,
        observed_bytes,
        max_bytes: DEFAULT_MAX_BYTES,
        exceeded_max_bytes,
    };
    let options = AnalyzeOptions {
        cols: args.cols,
        min_severity: args.min_severity,
    };
    emit_analysis_result(
        &capture,
        &options,
        args.fail_closed,
        args.report_json.as_deref(),
        ExitCode::SUCCESS,
    )
}

fn run_pty_cmd(args: RunArgs) -> ExitCode {
    let Some((program, child_args)) = args.command.split_first() else {
        let _ = writeln!(io::stderr().lock(), "tty-truth: missing command to run");
        return ExitCode::FAILURE;
    };

    let config = PtyRunConfig {
        cols: args.cols,
        rows: args.rows,
        max_bytes: args.max_bytes,
    };

    let output = match tty_truth::pty::run_pty(program, child_args, &config) {
        Ok(output) => output,
        Err(PtyError::SpawnFailed(err)) => {
            let safe_program = sanitize_payload(program, MAX_PAYLOAD_BYTES);
            let safe_err = sanitize_payload(&err, MAX_PAYLOAD_BYTES);
            let _ = writeln!(
                io::stderr().lock(),
                "tty-truth: failed to spawn '{safe_program}': {safe_err}"
            );
            return ExitCode::from(EXIT_SPAWN_FAILED);
        }
        Err(err) => {
            let safe_err = sanitize_payload(&err.to_string(), MAX_PAYLOAD_BYTES);
            let _ = writeln!(io::stderr().lock(), "tty-truth: {safe_err}");
            return ExitCode::FAILURE;
        }
    };

    let options = AnalyzeOptions {
        cols: args.cols,
        min_severity: args.min_severity,
    };
    emit_analysis_result(
        &output.capture,
        &options,
        args.fail_closed,
        args.report_json.as_deref(),
        ExitCode::from(output.exit_code),
    )
}
