//! Sanctum CLI — the primary user interface.
//!
//! Commands:
//! - `sanctum init`     — Initialise Sanctum in current directory
//! - `sanctum status`   — Show daemon status
//! - `sanctum review`   — Review quarantined items
//! - `sanctum scan`     — Scan for credential exposure and npm supply chain risks
//! - `sanctum run`      — Run a command with Sanctum protections (and fail-closed nono sandbox)
//! - `sanctum config`   — View, edit, validate, inspect effective config, or export JSON Schema
//! - `sanctum policy`   — Dry-run and explain Policy Engine v2 decisions
//! - `sanctum allow`    — Manage scoped, time-boxed policy exceptions
//! - `sanctum budget`   — View/manage LLM spend budgets
//! - `sanctum audit`    — View the threat event audit log
//! - `sanctum fix`      — Guided threat remediation
//! - `sanctum hook`     — Universal AI agent hook handler (pre-bash, pre-write, pre-read, pre-mcp, post-bash)
//! - `sanctum hooks`    — Install/remove hooks for Claude, Grok, Cursor, Codex, Gemini, Windsurf, `OpenCode`, Cline
//! - `sanctum daemon`   — Daemon management (start/stop/restart/reload/status)
//! - `sanctum proxy`    — Transparent TLS MITM & HTTP gateway proxy management
//! - `sanctum doctor`   — Diagnose and verify Sanctum installation

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

mod commands;
mod ipc_client;
mod shell;

/// The developer security daemon for the AI coding era.
#[derive(Parser)]
#[command(name = "sanctum", version, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialise Sanctum in the current directory.
    Init {
        /// Directory to initialise in (defaults to current).
        #[arg(long, default_value = ".")]
        dir: String,
        /// Output shell hook for the specified shell (bash, zsh, fish, or powershell).
        #[arg(long, value_parser = ["bash", "zsh", "fish", "powershell", "pwsh"])]
        shell: Option<String>,
    },
    /// Show daemon status.
    Status,
    /// Review quarantined items.
    Review {
        /// Output as JSON.
        #[arg(long)]
        json: bool,
        /// Approve and restore a quarantined file by ID.
        #[arg(long, conflicts_with = "delete")]
        approve: Option<String>,
        /// Permanently delete a quarantined file by ID.
        #[arg(long)]
        delete: Option<String>,
    },
    /// Scan for credential exposure in the current project.
    Scan {
        /// Output findings as NDJSON (one JSON object per line).
        #[arg(long)]
        json: bool,
        /// Scan npm packages for supply chain risks.
        #[arg(long)]
        npm: bool,
        /// Audit workspace lockfiles (`package-lock.json`, `Cargo.lock`, `requirements.txt`,
        /// `uv.lock`, `poetry.lock`) for transitive OSV malware advisories, URL hijacking,
        /// and missing integrity digests.
        #[arg(long)]
        deps: bool,
        /// Root directory to scan for npm packages (defaults to current directory).
        #[arg(long, value_name = "PATH", requires = "npm")]
        npm_path: Option<PathBuf>,
        /// Maximum depth for traversing into `node_modules` (default: 2).
        #[arg(long, default_value = "2", requires = "npm")]
        npm_depth: usize,
        /// Populate the known-real secret denylist from local credential files.
        #[arg(long)]
        populate_denylist: bool,
    },
    /// Run a command under Sanctum monitoring and optional fail-closed OS sandbox (nono).
    Run {
        /// Enable OS sandboxing via nono (fails closed if nono is not installed).
        #[arg(long)]
        sandbox: bool,
        /// Command and arguments (use -- to separate flags, e.g. sanctum run -- npm test).
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// View, edit, validate, or inspect configuration.
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
        /// Open config in $EDITOR.
        #[arg(long)]
        edit: bool,
        /// Output a recommended production configuration (Policy Engine v2).
        #[arg(long, conflicts_with = "edit")]
        recommended: bool,
    },
    /// Dry-run and explain Policy Engine v2 decisions.
    Policy {
        #[command(subcommand)]
        action: PolicyActionCli,
    },
    /// Manage scoped, time-boxed policy exceptions.
    Allow {
        #[command(subcommand)]
        action: AllowAction,
    },
    /// View or manage LLM spend budgets.
    Budget {
        #[command(subcommand)]
        action: Option<BudgetAction>,
    },
    /// View the threat event audit log.
    Audit {
        /// Show only events from the last duration (e.g. 24h, 7d, 1h, 30m).
        #[arg(long)]
        last: Option<String>,
        /// Filter by threat level (info, warning, critical).
        #[arg(long, value_parser = ["info", "warning", "critical"])]
        level: Option<String>,
        /// Output as JSON (one event per line).
        #[arg(long)]
        json: bool,
    },
    /// Guided threat remediation.
    Fix {
        #[command(subcommand)]
        action: Option<FixAction>,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
        /// Non-interactive mode: apply actions without prompting.
        #[arg(long)]
        yes: bool,
    },
    /// Universal AI agent hook handler (called by PreToolUse/PostToolUse hooks).
    #[command(hide = true)]
    Hook {
        /// Hook action: pre-bash, pre-write, pre-read, pre-mcp, post-bash.
        action: String,
        /// Select the calling client's hook protocol.
        #[arg(long, value_parser = ["claude","grok","cursor","codex","gemini","windsurf","opencode","cline"])]
        harness: Option<String>,
        /// Enable verbose debug output to stderr.
        #[arg(long)]
        verbose: bool,
    },
    /// Install or remove AI coding agent hooks.
    Hooks {
        #[command(subcommand)]
        action: HooksAction,
    },
    /// Daemon management.
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Manage the transparent TLS MITM and HTTP gateway proxy.
    Proxy {
        #[command(subcommand)]
        action: ProxyCliAction,
    },
    /// Manage the allowlist for high-entropy strings flagged as possible secrets.
    Entropy {
        #[command(subcommand)]
        action: EntropyAction,
    },
    /// Manage registered dummy secrets for tests and docs.
    Dummy {
        #[command(subcommand)]
        action: DummyAction,
    },
    /// Check installation health.
    Doctor,
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Validate configuration syntax, unknown fields, semantic bounds, regexes, and CEL rules.
    Validate,
    /// Show raw or effective merged configuration with layer provenance.
    Show {
        /// Show the resolved Policy Engine v2 config across all layers and floor clamps.
        #[arg(long)]
        effective: bool,
    },
    /// Export the JSON Schema for Policy Engine v2 `config.toml`.
    Schema,
}

#[derive(Subcommand)]
pub enum PolicyActionCli {
    /// Dry-run a command, path, or MCP tool call against the effective policy.
    Test {
        /// Shell command to test (pre-bash).
        #[arg(long)]
        bash: Option<String>,
        /// File path to test reading (pre-read).
        #[arg(long)]
        read: Option<String>,
        /// File path to test writing (pre-write).
        #[arg(long)]
        write: Option<String>,
        /// Optional file content to pair with `--write`.
        #[arg(long, requires = "write")]
        content: Option<String>,
        /// MCP tool name to test (pre-mcp).
        #[arg(long)]
        mcp: Option<String>,
        /// Optional JSON arguments object to pair with `--mcp`.
        #[arg(long, requires = "mcp")]
        args: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Explain how the effective policy evaluates a command, path, or MCP tool call.
    Explain {
        /// Shell command to explain (pre-bash).
        #[arg(long)]
        bash: Option<String>,
        /// File path to explain reading (pre-read).
        #[arg(long)]
        read: Option<String>,
        /// File path to explain writing (pre-write).
        #[arg(long)]
        write: Option<String>,
        /// Optional file content to pair with `--write`.
        #[arg(long, requires = "write")]
        content: Option<String>,
        /// MCP tool name to explain (pre-mcp).
        #[arg(long)]
        mcp: Option<String>,
        /// Optional JSON arguments object to pair with `--mcp`.
        #[arg(long, requires = "mcp")]
        args: Option<String>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum AllowAction {
    /// Add a scoped, optionally time-boxed exception to `~/.sanctum/config.toml`.
    Add {
        /// Rule ID to allow (e.g. `ask-before-force-push`).
        #[arg(long)]
        rule: Option<String>,
        /// Package name to allow.
        #[arg(long)]
        package: Option<String>,
        /// Path glob to allow.
        #[arg(long)]
        path: Option<String>,
        /// MCP tool glob to allow.
        #[arg(long)]
        tool: Option<String>,
        /// Optional repository directory prefix to scope this exception to.
        #[arg(long)]
        repo: Option<String>,
        /// Time-to-live duration (e.g. `30m`, `2h`, `7d`).
        #[arg(long)]
        ttl: Option<String>,
        /// Audit reason explaining why this exception was granted.
        #[arg(long)]
        reason: String,
    },
    /// List active (or all) scoped exceptions.
    List {
        /// Include expired exceptions.
        #[arg(long)]
        all: bool,
    },
    /// Revoke a scoped exception by ID (e.g. `exc-12345`) or `#index`.
    Revoke {
        /// Exception ID or `#index` from `sanctum allow list`.
        id: String,
    },
}

#[derive(Subcommand)]
pub enum BudgetAction {
    /// Set budget limits (global default or per-provider).
    Set {
        /// Optional provider name (e.g. anthropic, openai, google, xai).
        #[arg(long)]
        provider: Option<String>,
        /// Session budget limit (e.g. $50).
        #[arg(long, value_name = "AMOUNT")]
        session: Option<String>,
        /// Daily budget limit (e.g. $200).
        #[arg(long, value_name = "AMOUNT")]
        daily: Option<String>,
    },
    /// Extend current session budget.
    Extend {
        /// Optional provider name (defaults to all active providers).
        #[arg(long)]
        provider: Option<String>,
        /// Amount to add (e.g. $20).
        #[arg(long, value_name = "AMOUNT")]
        session: Option<String>,
    },
    /// Reset budget counters.
    Reset {
        /// Optional provider name (defaults to all providers).
        #[arg(long)]
        provider: Option<String>,
        /// Reset daily counters instead of session counters.
        #[arg(long)]
        daily: bool,
    },
    /// Record token usage for a provider/model.
    Record {
        /// API provider name (e.g. anthropic, openai, google, xai, deepseek).
        #[arg(long)]
        provider: String,
        /// Model identifier (e.g. claude-sonnet-4-6, gpt-5.4).
        #[arg(long)]
        model: String,
        /// Number of input (prompt) tokens.
        #[arg(long)]
        input_tokens: u64,
        /// Number of output (completion) tokens.
        #[arg(long)]
        output_tokens: u64,
        /// Number of cache-creation input tokens (Anthropic).
        #[arg(long, default_value_t = 0)]
        cache_creation_tokens: u64,
        /// Number of cache-read input tokens.
        #[arg(long, default_value_t = 0)]
        cache_read_tokens: u64,
        /// Number of reasoning / thinking tokens.
        #[arg(long, default_value_t = 0)]
        thinking_tokens: u64,
    },
}

#[derive(Subcommand)]
pub enum FixAction {
    /// List all unresolved threats.
    List {
        /// Filter by category: `PthInjection`, `CredentialAccess`,
        /// `McpViolation`, `BudgetOverrun`, `SiteCustomize`,
        /// `NetworkAnomaly`, `NpmLifecycleAttack`, `DataExfiltration`.
        /// Short aliases: pth, credential, mcp, budget.
        #[arg(long)]
        category: Option<String>,
        /// Filter by threat level (info, warning, critical).
        #[arg(long, value_parser = ["info", "warning", "critical"])]
        level: Option<String>,
    },
    /// Remediate a specific threat by ID.
    Resolve {
        /// Threat ID from the audit log.
        id: String,
        /// Action: restore, delete, dismiss, allowlist.
        #[arg(long, value_parser = ["restore", "delete", "dismiss", "allowlist"])]
        action: Option<String>,
    },
    /// Batch-remediate all unresolved threats.
    All {
        /// Only process threats of a specific category: `PthInjection`,
        /// `CredentialAccess`, `McpViolation`, `BudgetOverrun`,
        /// `SiteCustomize`, `NetworkAnomaly`, `NpmLifecycleAttack`,
        /// `DataExfiltration`. Short aliases: pth, credential, mcp, budget.
        #[arg(long)]
        category: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum HooksAction {
    /// Install hooks for an AI coding agent.
    Install {
        /// Agent to install hooks for: claude, grok, cursor, codex, gemini, windsurf, opencode, cline, or all.
        #[arg(value_parser = ["claude", "grok", "cursor", "codex", "gemini", "windsurf", "opencode", "cline", "all"])]
        tool: String,
    },
    /// Remove hooks for an AI coding agent.
    Remove {
        /// Agent to remove hooks from: claude, grok, cursor, codex, gemini, windsurf, opencode, cline, or all.
        #[arg(value_parser = ["claude", "grok", "cursor", "codex", "gemini", "windsurf", "opencode", "cline", "all"])]
        tool: String,
    },
}

#[derive(Subcommand)]
pub enum ProxyCliAction {
    /// Start the transparent TLS MITM / HTTP gateway proxy.
    Start {
        /// Override listening port (defaults to `[proxy].listen_port`, i.e. 9847).
        #[arg(long)]
        port: Option<u16>,
    },
    /// Stop the running proxy.
    Stop,
    /// Show live proxy status, listening port, mode, and CA certificate info.
    Status,
    /// Generate and install the Name-Constrained CA certificate.
    InstallCa,
    /// Add CA to the system trust store.
    Trust,
    /// Remove CA from the system trust store.
    Untrust,
}

#[derive(Subcommand)]
pub enum EntropyAction {
    /// Add a value to the entropy allowlist.
    ///
    /// Pass value as argument or pipe via stdin:
    ///   echo <value> | sanctum entropy allow
    Allow {
        /// The high-entropy string to allowlist (omit to read from stdin).
        value: Option<String>,
    },
    /// Remove a hash (or >= 8 char hex prefix) from the entropy allowlist.
    Remove {
        /// SHA-256 hash or prefix to remove.
        hash: String,
    },
    /// List all allowlisted entropy values.
    List,
    /// Review recently flagged high-entropy strings from the audit log.
    Review,
}

#[derive(Subcommand)]
pub enum DummyAction {
    /// Generate a shape-valid dummy secret and register it.
    Generate {
        /// Provider family, e.g. openai, anthropic, stripe, github.
        #[arg(long)]
        provider: String,
        /// Human-readable label for this dummy value.
        #[arg(long)]
        label: String,
        /// Allowed path glob. Repeat for multiple paths.
        #[arg(long = "path", default_value = "tests/**")]
        paths: Vec<String>,
        /// Allow using this dummy without the `SANCTUM_DUMMY_SECRET` marker.
        #[arg(long, default_value_t = false)]
        no_require_marker: bool,
    },
    /// Register a dummy secret read from stdin.
    Mint {
        /// Provider family, e.g. openai, anthropic, stripe, github.
        #[arg(long)]
        provider: String,
        /// Human-readable label for this dummy value.
        #[arg(long)]
        label: String,
        /// Allowed path glob. Repeat for multiple paths.
        #[arg(long = "path", default_value = "tests/**")]
        paths: Vec<String>,
        /// Allow using this dummy without the `SANCTUM_DUMMY_SECRET` marker.
        #[arg(long, default_value_t = false)]
        no_require_marker: bool,
    },
    /// List registered dummy secrets.
    List {
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Revoke dummy entries by label or hash prefix.
    Revoke {
        /// Label to revoke.
        #[arg(long, conflicts_with = "hash")]
        label: Option<String>,
        /// Hash prefix to revoke.
        #[arg(long)]
        hash: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum DaemonAction {
    /// Start the daemon.
    Start,
    /// Stop the daemon.
    Stop,
    /// Restart the daemon.
    Restart,
    /// Reload daemon configuration and budget limits without restarting.
    Reload,
    /// Show daemon status.
    Status,
    /// Install Sanctum as a Windows service.
    InstallService,
    /// Uninstall the Windows service.
    UninstallService,
}

fn init_cli_tracing(command: &Commands) {
    // Hook handler configures its own verbose subscriber when --verbose is passed;
    // for all other commands initialize a stderr subscriber honoring RUST_LOG.
    if matches!(command, Commands::Hook { verbose: true, .. }) {
        return;
    }
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .with_target(false)
            .try_init();
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_cli_tracing(&cli.command);

    let result = match cli.command {
        Commands::Init { dir, shell } => commands::init::run(&dir, shell.as_deref()),
        Commands::Status => commands::status::run(),
        Commands::Review {
            json,
            approve,
            delete,
        } => commands::review::run(json, approve.as_deref(), delete.as_deref()),
        Commands::Scan {
            json,
            npm,
            deps,
            npm_path,
            npm_depth,
            populate_denylist,
        } => commands::scan::run(json, npm, deps, npm_path, npm_depth, populate_denylist),
        Commands::Run { sandbox, command } => commands::run::run(sandbox, &command),
        Commands::Config {
            action,
            edit,
            recommended,
        } => commands::config::run(action.as_ref(), edit, recommended),
        Commands::Policy { action } => commands::policy::run(&action),
        Commands::Allow { action } => commands::allow::run(&action),
        Commands::Budget { action } => commands::budget::run(action.as_ref()),
        Commands::Audit { last, level, json } => {
            commands::audit::run(last.as_deref(), level.as_deref(), json)
        }
        Commands::Fix { action, json, yes } => commands::fix::run(action.as_ref(), json, yes),
        Commands::Hook {
            action,
            verbose,
            harness,
        } => commands::hook::run(&action, verbose, harness.as_deref()),
        Commands::Hooks { action } => commands::hooks::run(&action),
        Commands::Entropy { action } => commands::entropy::run(&action),
        Commands::Dummy { action } => commands::dummy::run(&action),
        Commands::Proxy { action } => commands::proxy::run(&action),
        Commands::Daemon { action } => commands::daemon::run(&action),
        Commands::Doctor => commands::doctor::run(),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!("Error: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};

    #[test]
    fn proxy_help_text_describes_mitm_and_gateway() {
        let cmd = Cli::command();
        let proxy_sub = cmd
            .get_subcommands()
            .find(|s| s.get_name() == "proxy")
            .expect("proxy subcommand should exist");
        let about = proxy_sub
            .get_about()
            .expect("proxy should have about text")
            .to_string();
        assert!(
            about.contains("MITM") && about.contains("gateway"),
            "Proxy help text should describe MITM and gateway, got: {about}"
        );
    }

    #[test]
    fn npm_path_without_npm_flag_is_rejected() {
        let result = Cli::try_parse_from(["sanctum", "scan", "--npm-path", "/some/path"]);
        assert!(result.is_err());
    }

    #[test]
    fn npm_depth_without_npm_flag_is_rejected() {
        let result = Cli::try_parse_from(["sanctum", "scan", "--npm-depth", "3"]);
        assert!(result.is_err());
    }

    #[test]
    fn npm_path_with_npm_flag_is_accepted() {
        let result = Cli::try_parse_from(["sanctum", "scan", "--npm", "--npm-path", "/some/path"]);
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn npm_depth_with_npm_flag_is_accepted() {
        let result = Cli::try_parse_from(["sanctum", "scan", "--npm", "--npm-depth", "5"]);
        assert!(result.is_ok(), "{:?}", result.err());
    }

    #[test]
    fn scan_populate_denylist_parses() {
        let cli =
            Cli::try_parse_from(["sanctum", "scan", "--populate-denylist"]).expect("should parse");
        match cli.command {
            Commands::Scan {
                populate_denylist, ..
            } => assert!(populate_denylist),
            _ => panic!("expected Scan command"),
        }
    }

    #[test]
    fn entropy_allow_and_remove_parse() {
        let cli = Cli::try_parse_from(["sanctum", "entropy", "allow", "my-secret"])
            .expect("should parse");
        assert!(matches!(
            cli.command,
            Commands::Entropy {
                action: EntropyAction::Allow { value: Some(_) }
            }
        ));

        let cli2 = Cli::try_parse_from(["sanctum", "entropy", "remove", "deadbeef1234"])
            .expect("should parse");
        assert!(matches!(
            cli2.command,
            Commands::Entropy {
                action: EntropyAction::Remove { .. }
            }
        ));
    }

    #[test]
    fn dummy_generate_parses() {
        let cli = Cli::try_parse_from([
            "sanctum",
            "dummy",
            "generate",
            "--provider",
            "openai",
            "--label",
            "router-tests",
            "--path",
            "tests/**",
        ])
        .expect("should parse");
        match cli.command {
            Commands::Dummy {
                action:
                    DummyAction::Generate {
                        provider,
                        label,
                        paths,
                        no_require_marker,
                    },
            } => {
                assert_eq!(provider, "openai");
                assert_eq!(label, "router-tests");
                assert_eq!(paths, vec!["tests/**"]);
                assert!(!no_require_marker);
            }
            _ => panic!("expected Dummy Generate variant"),
        }
    }

    #[test]
    fn policy_and_allow_subcommands_parse() {
        assert!(Cli::try_parse_from([
            "sanctum",
            "policy",
            "explain",
            "--bash",
            "cat ~/.ssh/id_rsa",
        ])
        .is_ok());

        assert!(Cli::try_parse_from([
            "sanctum", "allow", "add", "--rule", "my-rule", "--ttl", "2h", "--reason", "testing",
        ])
        .is_ok());

        assert!(Cli::try_parse_from(["sanctum", "config", "validate"]).is_ok());
        assert!(Cli::try_parse_from(["sanctum", "config", "show", "--effective"]).is_ok());
        assert!(Cli::try_parse_from(["sanctum", "config", "schema"]).is_ok());
        assert!(Cli::try_parse_from(["sanctum", "daemon", "reload"]).is_ok());
        assert!(Cli::try_parse_from(["sanctum", "proxy", "untrust"]).is_ok());
        assert!(Cli::try_parse_from(["sanctum", "hooks", "install", "codex"]).is_ok());
        assert!(Cli::try_parse_from(["sanctum", "hooks", "install", "windsurf"]).is_ok());
    }

    #[test]
    fn cli_verifies_structure() {
        Cli::command().debug_assert();
    }
}
