use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::{DEFAULT_COLS, DEFAULT_MAX_BYTES, DEFAULT_ROWS, Severity};

#[derive(Debug, Parser)]
#[command(name = "tty-truth", version, about = "VT100 terminal deception filter")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Filter and inspect raw terminal bytes from stdin
    Filter(FilterArgs),
    /// Run a command inside a PTY and filter its output
    Run(RunArgs),
}

#[derive(Debug, Args)]
pub struct FilterArgs {
    #[arg(long)]
    pub fail_closed: bool,

    #[arg(long, value_name = "PATH")]
    pub report_json: Option<PathBuf>,

    #[arg(long, default_value_t = DEFAULT_COLS)]
    pub cols: usize,

    #[arg(long, value_enum, default_value_t = Severity::High)]
    pub min_severity: Severity,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[arg(long)]
    pub fail_closed: bool,

    #[arg(long, value_name = "PATH")]
    pub report_json: Option<PathBuf>,

    #[arg(long, default_value_t = DEFAULT_COLS)]
    pub cols: usize,

    #[arg(long, default_value_t = DEFAULT_ROWS)]
    pub rows: usize,

    #[arg(long, value_enum, default_value_t = Severity::High)]
    pub min_severity: Severity,

    #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
    pub max_bytes: usize,

    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "COMMAND"
    )]
    pub command: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_filter_defaults_and_flags() {
        let cli = Cli::try_parse_from(["tty-truth", "filter"]).expect("default args");
        let Command::Filter(args) = cli.command else {
            panic!("expected filter command");
        };
        assert!(!args.fail_closed);
        assert!(args.report_json.is_none());
        assert_eq!(args.cols, DEFAULT_COLS);
        assert_eq!(args.min_severity, Severity::High);

        let cli = Cli::try_parse_from([
            "tty-truth",
            "filter",
            "--fail-closed",
            "--report-json",
            "audit.jsonl",
            "--cols",
            "80",
            "--min-severity",
            "critical",
        ])
        .expect("explicit args");
        let Command::Filter(args) = cli.command else {
            panic!("expected filter command");
        };
        assert!(args.fail_closed);
        assert_eq!(args.report_json, Some(PathBuf::from("audit.jsonl")));
        assert_eq!(args.cols, 80);
        assert_eq!(args.min_severity, Severity::Critical);
    }

    #[test]
    fn parses_run_defaults_and_all_flags() {
        let cli = Cli::try_parse_from(["tty-truth", "run", "echo", "hello"]).expect("run defaults");
        let Command::Run(args) = cli.command else {
            panic!("expected run command");
        };
        assert!(!args.fail_closed);
        assert!(args.report_json.is_none());
        assert_eq!(args.cols, DEFAULT_COLS);
        assert_eq!(args.rows, DEFAULT_ROWS);
        assert_eq!(args.min_severity, Severity::High);
        assert_eq!(args.max_bytes, DEFAULT_MAX_BYTES);
        assert_eq!(args.command, vec!["echo", "hello"]);

        let cli = Cli::try_parse_from([
            "tty-truth",
            "run",
            "--fail-closed",
            "--report-json",
            "pty-audit.jsonl",
            "--cols",
            "100",
            "--rows",
            "30",
            "--min-severity",
            "medium",
            "--max-bytes",
            "4096",
            "--",
            "cmd",
            "/C",
            "echo",
            "hi",
        ])
        .expect("run explicit flags");
        let Command::Run(args) = cli.command else {
            panic!("expected run command");
        };
        assert!(args.fail_closed);
        assert_eq!(args.report_json, Some(PathBuf::from("pty-audit.jsonl")));
        assert_eq!(args.cols, 100);
        assert_eq!(args.rows, 30);
        assert_eq!(args.min_severity, Severity::Medium);
        assert_eq!(args.max_bytes, 4096);
        assert_eq!(args.command, vec!["cmd", "/C", "echo", "hi"]);
    }

    #[test]
    fn parses_run_pass_through_child_flags() {
        let cli = Cli::try_parse_from([
            "tty-truth",
            "run",
            "--fail-closed",
            "grep",
            "-n",
            "--color=always",
            "--cols",
            "pattern",
        ])
        .expect("pass-through flags");
        let Command::Run(args) = cli.command else {
            panic!("expected run command");
        };
        assert!(args.fail_closed);
        assert_eq!(args.cols, DEFAULT_COLS);
        assert_eq!(
            args.command,
            vec!["grep", "-n", "--color=always", "--cols", "pattern"]
        );

        let cli = Cli::try_parse_from(["tty-truth", "run", "--", "ls", "-la", "--fail-closed"])
            .expect("double-dash pass-through");
        let Command::Run(args) = cli.command else {
            panic!("expected run command");
        };
        assert!(!args.fail_closed);
        assert_eq!(args.command, vec!["ls", "-la", "--fail-closed"]);
    }

    #[test]
    fn rejects_run_without_command() {
        assert!(Cli::try_parse_from(["tty-truth", "run"]).is_err());
        assert!(Cli::try_parse_from(["tty-truth", "run", "--fail-closed"]).is_err());
    }
}
