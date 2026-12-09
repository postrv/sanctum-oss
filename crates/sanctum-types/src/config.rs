//! Configuration types for Sanctum.
//!
//! All configuration is loaded from TOML files, validated at parse time,
//! and uses sensible defaults for omitted fields.

use serde::{Deserialize, Serialize};

/// Supported configuration schema versions.
pub const MAX_SUPPORTED_CONFIG_VERSION: u32 = 2;

/// Security posture profile — provides a one-line baseline that individual
/// fields can refine.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityProfile {
    /// Observe-only posture: logs and warns without blocking workflows (good for initial rollout).
    Audit,
    /// Sensible default posture: blocks high-confidence threats, warns/asks on gray areas.
    #[default]
    Balanced,
    /// Hardened posture: fail-closed registry checks, `--ignore-scripts` & `--only-binary` required, strict MCP.
    Strict,
    /// Maximum containment posture: fails closed on all errors, denies unknown MCP & new packages, requires sandbox.
    Paranoid,
}

/// Unified enforcement action ordered from least strict to most strict.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    /// Explicitly allow the action.
    Allow,
    /// Allow and record an audit log entry silently.
    Log,
    /// Allow and surface a warning to the agent/user.
    Warn,
    /// Pause and ask the user for interactive confirmation (supported by Claude Code & Cursor).
    Ask,
    /// Redact sensitive data in-flight while allowing the request to continue.
    Redact,
    /// Block execution (fail-closed, exit code 2 / HTTP 403/429).
    #[default]
    Block,
    /// Quarantine offending file and replace with a safe empty stub.
    Quarantine,
}

impl PolicyAction {
    /// Return the stricter of two actions (`Allow < Log < Warn < Ask < Redact < Block < Quarantine`).
    #[must_use]
    pub fn strictest(self, other: Self) -> Self {
        self.max(other)
    }

    /// Returns `true` if this action prevents normal unprompted execution.
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Block | Self::Quarantine)
    }
}

/// Explicit failure-boundary policy — eliminates silent fail-opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FailModeConfig {
    /// Action when a configuration file fails to parse (`block` or `warn`).
    pub on_config_error: PolicyAction,
    /// Action when hook stdin / payload fails to parse (`block` or `warn`).
    pub on_parse_error: PolicyAction,
    /// Action when a package registry check times out (`block`, `ask`, `warn`, `allow`).
    pub on_registry_timeout: PolicyAction,
    /// Action when a package registry returns an unexpected error or invalid package name.
    pub on_registry_error: PolicyAction,
    /// Action when the background daemon cannot be reached over IPC.
    pub on_daemon_unavailable: PolicyAction,
    /// Action when `sanctum run --sandbox` cannot invoke the configured sandbox backend (`nono`).
    pub on_sandbox_unavailable: PolicyAction,
    /// Action when a monitored `.pth` / `sitecustomize.py` / `package.json` exceeds max scan size.
    pub on_oversized_file: PolicyAction,
    /// Action when a CEL rule fails to compile or raises a runtime evaluation error.
    pub on_cel_error: PolicyAction,
}

impl Default for FailModeConfig {
    fn default() -> Self {
        Self {
            on_config_error: PolicyAction::Block,
            on_parse_error: PolicyAction::Block,
            on_registry_timeout: PolicyAction::Ask,
            on_registry_error: PolicyAction::Ask,
            on_daemon_unavailable: PolicyAction::Warn,
            on_sandbox_unavailable: PolicyAction::Block,
            on_oversized_file: PolicyAction::Quarantine,
            on_cel_error: PolicyAction::Block,
        }
    }
}

/// Additive list modifier so users can extend or exclude defaults without copy-pasting them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListModifier {
    /// Entries added on top of built-in defaults.
    pub add: Vec<String>,
    /// Entries excluded from built-in defaults (ignored in untrusted repo configs).
    pub exclude: Vec<String>,
}

/// User-defined regex pattern for organization-specific secret detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomSecretPattern {
    /// Unique identifier for the pattern (e.g. `"acme-token"`).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Regular expression pattern (validated at config load).
    pub regex: String,
    /// Enforcement action when matched.
    #[serde(default)]
    pub action: PolicyAction,
}

/// Secret detection & redaction policy across hooks and proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsPolicyConfig {
    /// Action when a secret is detected in `pre-write` file content.
    pub action_on_write: PolicyAction,
    /// Action when a secret is detected in `pre-bash` command text.
    pub action_on_bash: PolicyAction,
    /// Action when a secret is detected in `pre-mcp` tool arguments.
    pub action_on_mcp_args: PolicyAction,
    /// Action when a secret is detected in outbound proxy request bodies.
    pub action_on_proxy_egress: PolicyAction,
    /// Action for mixed-script Unicode homoglyph detections (defaults to `Warn` so legitimate
    /// multilingual text such as CJK/Cyrillic commit messages is never falsely blocked).
    pub homoglyph_action: PolicyAction,
    /// Organization-specific custom secret patterns.
    pub custom_patterns: Vec<CustomSecretPattern>,
}

impl Default for SecretsPolicyConfig {
    fn default() -> Self {
        Self {
            action_on_write: PolicyAction::Block,
            action_on_bash: PolicyAction::Block,
            action_on_mcp_args: PolicyAction::Block,
            action_on_proxy_egress: PolicyAction::Redact,
            homoglyph_action: PolicyAction::Warn,
            custom_patterns: Vec::new(),
        }
    }
}

/// Custom sensitive read / protected write path modifiers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsPolicyConfig {
    /// Modifiers for sensitive read paths (blocks `pre-read` / `pre-bash` / `pre-mcp`).
    pub sensitive_read: ListModifier,
    /// Modifiers for high-risk protected write paths (`pre-write`).
    pub protected_write: ListModifier,
    /// Additional sensitive environment variable names or prefixes (`*_SECRET`).
    pub sensitive_env_vars: ListModifier,
}

/// Private package registry routing rule (Artifactory, Verdaccio, `CodeArtifact`, Nexus).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateRegistryConfig {
    /// Ecosystem name (`npm`, `pypi`, `cargo`, or `go`).
    pub ecosystem: String,
    /// Optional scope or package prefix (e.g. `"@acme/*"` or `"acme-"`).
    #[serde(default)]
    pub scope: Option<String>,
    /// Base registry URL (`https://...`).
    pub url: String,
}

/// Cross-ecosystem package supply-chain policy (age gating, caching, private registries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PackagesPolicyConfig {
    /// Minimum package publication age in hours before automatic installation is permitted
    /// (`0` disables age gating; `48` matches Aikido Safe Chain's cooldown window).
    pub min_age_hours: u64,
    /// Action when a package was published more recently than `min_age_hours`.
    pub action_on_new_package: PolicyAction,
    /// Action when a package does not exist in its registry (slopsquatting).
    pub action_on_missing_package: PolicyAction,
    /// Action when install-time lifecycle scripts are requested without disable flags.
    pub action_on_install_scripts: PolicyAction,
    /// Action when a package name is within edit-distance 1-2 of a popular package (typosquat).
    pub action_on_typosquat: PolicyAction,
    /// Action when a package version matches an `OpenSSF` Malicious Packages (`MAL-*`) advisory.
    pub action_on_malicious: PolicyAction,
    /// Action when a package version matches a known vulnerability advisory (CVE/GHSA).
    pub action_on_vulnerability: PolicyAction,
    /// Whether to query OSV.dev for malicious package (`MAL-*`) and vulnerability advisories.
    pub check_osv_advisories: bool,
    /// Whether `sanctum run` routes npm/yarn/pnpm/pip/uv through Sanctum's local Registry Firewall
    /// (`http://127.0.0.1:<proxy_port>/registry/...`) when `[proxy] enabled = true`.
    pub registry_proxy: bool,
    /// Local metadata cache TTL in seconds (`0` disables caching).
    pub cache_ttl_secs: u64,
    /// Private/internal package registries.
    pub private_registries: Vec<PrivateRegistryConfig>,
}

impl Default for PackagesPolicyConfig {
    fn default() -> Self {
        Self {
            min_age_hours: 0,
            action_on_new_package: PolicyAction::Warn,
            action_on_missing_package: PolicyAction::Block,
            action_on_install_scripts: PolicyAction::Warn,
            action_on_typosquat: PolicyAction::Ask,
            action_on_malicious: PolicyAction::Block,
            action_on_vulnerability: PolicyAction::Warn,
            check_osv_advisories: true,
            registry_proxy: false,
            cache_ttl_secs: 300,
            private_registries: Vec::new(),
        }
    }
}

/// First-class per-server MCP policy (replaces `restricted_paths = []` allowlist hacks).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpServerPolicyConfig {
    /// Tool names (or glob patterns like `read_*`) explicitly allowed on this server.
    pub allow_tools: Vec<String>,
    /// Tool names (or glob patterns) explicitly denied on this server.
    pub deny_tools: Vec<String>,
    /// Restricted path globs applied to tools on this server.
    pub restricted_paths: Vec<String>,
    /// Argument keys exempt from path scanning ONLY for this server (replaces global `CODE_VALUE_KEYS`).
    pub skip_path_keys: Vec<String>,
}

/// Enhanced MCP security controls (schema pinning, payload DLP, server-scoped policies).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpPolicyV2Config {
    /// Pin MCP tool schemas in `.sanctum/mcp-lock.json` to detect rug-pulls.
    pub pin_schemas: bool,
    /// Scan MCP tool arguments for credentials before invoking the server.
    pub scan_arguments_for_secrets: bool,
    /// Action when prompt-injection patterns are detected in MCP tool outputs/descriptions.
    pub scan_outputs_for_injection: PolicyAction,
    /// Per-server policies keyed by MCP server name (e.g. `"forgemax"`, `"github"`).
    pub servers: std::collections::HashMap<String, McpServerPolicyConfig>,
}

impl Default for McpPolicyV2Config {
    fn default() -> Self {
        Self {
            pin_schemas: false,
            scan_arguments_for_secrets: true,
            scan_outputs_for_injection: PolicyAction::Allow,
            servers: std::collections::HashMap::new(),
        }
    }
}

/// Hook / enforcement surface targeted by a unified [`PolicyRule`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleScope {
    /// Applies across all scopes.
    #[default]
    All,
    /// Shell execution (`pre-bash`).
    Bash,
    /// File read (`pre-read`).
    Read,
    /// File write / edit (`pre-write`).
    Write,
    /// MCP tool execution (`pre-mcp`).
    Mcp,
    /// Package install / manifest (`pre-bash` / `pre-write` / `sanctum pkg`).
    Package,
    /// Outbound network / proxy requests.
    Network,
    /// LLM proxy requests and responses.
    Proxy,
}

/// Unified declarative rule evaluated by the universal CEL engine across all surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Unique identifier for diagnostics, `policy explain`, and scoped exceptions.
    pub id: String,
    /// Scope where this rule runs.
    #[serde(default)]
    pub scope: RuleScope,
    /// CEL boolean expression evaluated against structured context for the scope.
    pub when: String,
    /// Enforcement action when `when` evaluates to `true`.
    #[serde(default)]
    pub action: PolicyAction,
    /// Optional custom message shown to the agent and developer.
    #[serde(default)]
    pub message: Option<String>,
}

/// Scoped, time-boxed policy exception (only honored in global / managed configs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedException {
    /// Unique exception identifier.
    pub id: String,
    /// Optional rule ID this exception applies to.
    #[serde(default)]
    pub rule_id: Option<String>,
    /// Optional package name/glob scope.
    #[serde(default)]
    pub package: Option<String>,
    /// Optional file path glob scope.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional MCP tool name scope.
    #[serde(default)]
    pub tool: Option<String>,
    /// Optional repository root path scope.
    #[serde(default)]
    pub repo: Option<String>,
    /// Optional RFC 3339 expiration timestamp; expired exceptions are ignored.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Human-readable audit reason for this exception.
    pub reason: String,
}

/// Trusted per-repository override stored inside the user's **global** config (`[repos."/abs/path"]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RepoOverrideConfig {
    /// Optional posture override for this trusted repository.
    pub profile: Option<SecurityProfile>,
    /// Additional MCP allowed tools for this trusted repository.
    pub mcp_allow_tools: Vec<String>,
    /// Additional package allowlist entries for this trusted repository.
    pub package_allowlist: Vec<String>,
    /// Additional read-path exclusions for this trusted repository.
    pub sensitive_read_exclude: Vec<String>,
}

/// Supported OS containment backends for `sanctum run --sandbox`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxBackend {
    /// Delegate OS-kernel containment to `nono` (Seatbelt on macOS, Landlock on Linux).
    #[default]
    Nono,
}

/// Configuration for `sanctum run --sandbox` containment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    /// Containment backend (`nono`).
    pub backend: SandboxBackend,
    /// Fail closed (refuse to run) if the sandbox backend is not installed or fails.
    pub fail_closed: bool,
    /// Optional named `nono` profile (e.g. `"default"`, `"rust-dev"`, or an installed pack
    /// such as `"nolabs-ai/claude"` via `nono pull`). When `None`, Sanctum compiles a
    /// strict profile automatically from the active Sanctum policy.
    pub profile: Option<String>,
    /// Extra hostnames allowed through the sandbox network boundary.
    pub allow_network_hosts: Vec<String>,
    /// Extra read-only filesystem paths granted inside the sandbox.
    pub extra_read_paths: Vec<String>,
    /// Extra read-write filesystem paths granted inside the sandbox (workspace cwd is granted automatically).
    pub extra_write_paths: Vec<String>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            backend: SandboxBackend::Nono,
            fail_closed: true,
            profile: None,
            allow_network_hosts: Vec::new(),
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
        }
    }
}

/// Proxy operating mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    /// Transparent HTTPS CONNECT TLS MITM (primary default for zero-SDK-change interception).
    #[default]
    Mitm,
    /// Explicit reverse-proxy gateway (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, etc.).
    Gateway,
    /// Support both transparent HTTPS CONNECT MITM and explicit gateway requests on the same port.
    Both,
}

/// Custom LLM host mapping for `sanctum-proxy` (Azure `OpenAI`, `OpenRouter`, Bedrock, Ollama, `LiteLLM`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomProxyHost {
    /// Logical provider name used for budget tracking (e.g. `"openrouter"`, `"xai"`, `"ollama"`).
    pub provider: String,
    /// API dialect (`"openai"`, `"openai_responses"`, `"anthropic"`, `"google"`).
    #[serde(default = "default_openai_dialect")]
    pub dialect: String,
    /// Allow routing to loopback/private IP (e.g. local Ollama/vLLM). Default `false` (SSRF-safe).
    #[serde(default)]
    pub allow_private_ip: bool,
}

fn default_openai_dialect() -> String {
    "openai".to_owned()
}

/// Custom per-model token pricing (in USD per 1 million tokens).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomModelPricing {
    /// Input token cost in USD per 1M tokens.
    pub input_per_million_usd: f64,
    /// Output token cost in USD per 1M tokens.
    pub output_per_million_usd: f64,
    /// Optional 5-minute cache creation input token cost in USD per 1M tokens.
    #[serde(default)]
    pub cache_creation_per_million_usd: Option<f64>,
    /// Optional 1-hour cache creation input token cost in USD per 1M tokens (Anthropic).
    #[serde(default)]
    pub cache_creation_1h_per_million_usd: Option<f64>,
    /// Optional cache read input token cost in USD per 1M tokens.
    #[serde(default)]
    pub cache_read_per_million_usd: Option<f64>,
}

/// Deserialise `config_version`, rejecting unsupported future versions.
fn deserialize_config_version<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let version = Option::<u32>::deserialize(deserializer)?;
    if let Some(v) = version {
        if v == 0 || v > MAX_SUPPORTED_CONFIG_VERSION {
            return Err(serde::de::Error::custom(format!(
                "unsupported config_version {v} (supported: 1..={MAX_SUPPORTED_CONFIG_VERSION})"
            )));
        }
    }
    Ok(version)
}

/// Deserialise `entropy_threshold`, rejecting `NaN`/`Inf` and clamping finite values to `3.5..=6.5`.
fn deserialize_entropy_threshold<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = f64::deserialize(deserializer)?;
    if !value.is_finite() {
        return Err(serde::de::Error::custom(
            "entropy_threshold must be a finite number (NaN and infinity are rejected)",
        ));
    }
    Ok(value.clamp(3.5, 6.5))
}

/// Deserialise `entropy_min_length`, clamping to `16..=128`.
fn deserialize_entropy_min_length<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = usize::deserialize(deserializer)?;
    Ok(value.clamp(16, 128))
}

/// Deserialise `package_check_timeout_ms`, clamping to `500..=30_000`.
fn deserialize_package_check_timeout<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u64::deserialize(deserializer)?;
    Ok(value.clamp(500, 30_000))
}

/// Top-level Sanctum configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
pub struct SanctumConfig {
    /// Configuration schema version (1 or 2).
    #[serde(default, deserialize_with = "deserialize_config_version")]
    pub config_version: Option<u32>,
    /// One-line security posture profile (`audit` | `balanced` | `strict` | `paranoid`).
    #[serde(default)]
    pub profile: SecurityProfile,
    /// Explicit fail-closed / fail-mode settings for every error boundary.
    #[serde(default)]
    pub fail_mode: FailModeConfig,
    /// Sentinel module configuration.
    pub sentinel: SentinelConfig,
    /// AI Firewall configuration.
    pub ai_firewall: AiFirewallConfig,
    /// Secret scanning and custom pattern configuration.
    #[serde(default)]
    pub secrets: SecretsPolicyConfig,
    /// Custom sensitive read / protected write path modifiers.
    #[serde(default)]
    pub paths: PathsPolicyConfig,
    /// Cross-ecosystem package supply-chain policy (age gate, typosquat, cache, private registries).
    #[serde(default)]
    pub packages: PackagesPolicyConfig,
    /// Enhanced MCP firewall configuration (schema pinning, server policies, payload DLP).
    #[serde(default)]
    pub mcp: McpPolicyV2Config,
    /// Unified CEL policy rules evaluated across all hooks and proxy surfaces.
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
    /// Scoped, time-boxed exceptions (honored only from global/managed config).
    #[serde(default)]
    pub exceptions: Vec<ScopedException>,
    /// Trusted per-repository overrides keyed by canonical repository path (global config only).
    #[serde(default)]
    pub repos: std::collections::HashMap<String, RepoOverrideConfig>,
    /// Containment sandbox configuration (`sanctum run --sandbox`, `nono` backend).
    #[serde(default)]
    pub sandbox: SandboxConfig,
    /// Budget controller configuration.
    pub budgets: BudgetConfig,
    /// Transparent TLS MITM & HTTP Budget Proxy configuration.
    pub proxy: ProxyConfig,
}

impl SanctumConfig {
    /// Apply baseline posture tightening implied by `self.profile`.
    ///
    /// - `Audit`: downgrades blocking package/MCP defaults to `Warn` (keeps credential & `.pth` visibility).
    /// - `Balanced`: leaves defaults as configured.
    /// - `Strict`: requires `--ignore-scripts`, `--only-binary :all:`, fail-closed registry checks and explicit MCP grants.
    /// - `Paranoid`: also blocks daemon/sandbox unavailability, typosquats and secrets on proxy egress.
    pub fn apply_profile_posture(&mut self) {
        match self.profile {
            SecurityProfile::Audit => {
                self.ai_firewall.default_mcp_policy = McpDefaultPolicy::Warn;
                self.fail_mode.on_registry_timeout = PolicyAction::Warn;
                self.fail_mode.on_registry_error = PolicyAction::Warn;
                self.packages.action_on_missing_package = PolicyAction::Warn;
                self.packages.action_on_install_scripts = PolicyAction::Warn;
            }
            SecurityProfile::Balanced => {}
            SecurityProfile::Strict => {
                self.sentinel.npm.ignore_scripts_required = true;
                self.sentinel.pip.require_binary_only = true;
                self.ai_firewall.default_mcp_policy = McpDefaultPolicy::Deny;
                self.fail_mode.on_registry_timeout = PolicyAction::Block;
                self.fail_mode.on_registry_error = PolicyAction::Block;
                self.fail_mode.on_cel_error = PolicyAction::Block;
                self.fail_mode.on_sandbox_unavailable = PolicyAction::Block;
                self.packages.action_on_install_scripts = self
                    .packages
                    .action_on_install_scripts
                    .strictest(PolicyAction::Block);
                self.mcp.scan_arguments_for_secrets = true;
            }
            SecurityProfile::Paranoid => {
                self.sentinel.npm.ignore_scripts_required = true;
                self.sentinel.pip.require_binary_only = true;
                self.sentinel.watch_pth = true;
                self.sentinel.watch_credentials = true;
                self.sentinel.pth_response = PthResponse::Quarantine;
                self.ai_firewall.default_mcp_policy = McpDefaultPolicy::Deny;
                self.fail_mode.on_config_error = PolicyAction::Block;
                self.fail_mode.on_parse_error = PolicyAction::Block;
                self.fail_mode.on_registry_timeout = PolicyAction::Block;
                self.fail_mode.on_registry_error = PolicyAction::Block;
                self.fail_mode.on_daemon_unavailable = PolicyAction::Block;
                self.fail_mode.on_sandbox_unavailable = PolicyAction::Block;
                self.fail_mode.on_oversized_file = PolicyAction::Quarantine;
                self.fail_mode.on_cel_error = PolicyAction::Block;
                self.packages.action_on_missing_package = PolicyAction::Block;
                self.packages.action_on_install_scripts = PolicyAction::Block;
                self.packages.action_on_typosquat = PolicyAction::Block;
                self.mcp.scan_arguments_for_secrets = true;
                self.secrets.action_on_proxy_egress = PolicyAction::Block;
                self.sandbox.fail_closed = true;
            }
        }
    }

    /// Perform semantic validation checks that serde alone cannot express.
    /// Returns a list of human-readable diagnostic errors (empty when valid).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn validate_semantics(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if !self.ai_firewall.entropy_threshold.is_finite() {
            errors.push("ai_firewall.entropy_threshold must be finite".to_owned());
        }
        if self.sentinel.network.exfiltration_warn_bytes
            > self.sentinel.network.exfiltration_block_bytes
        {
            errors.push(format!(
                "sentinel.network.exfiltration_warn_bytes ({}) exceeds exfiltration_block_bytes ({})",
                self.sentinel.network.exfiltration_warn_bytes,
                self.sentinel.network.exfiltration_block_bytes
            ));
        }
        for (provider, settings) in &self.budgets.providers {
            if let Some(ref fmt) = settings.api_format {
                if !matches!(
                    fmt.as_str(),
                    "openai" | "openai_responses" | "anthropic" | "google"
                ) {
                    errors.push(format!(
                        "budgets.providers.{provider}.api_format has unsupported dialect '{fmt}' \
                         (expected one of: openai, openai_responses, anthropic, google)"
                    ));
                }
            }
        }
        for (host, settings) in &self.proxy.custom_hosts {
            if !matches!(
                settings.dialect.as_str(),
                "openai" | "openai_responses" | "anthropic" | "google"
            ) {
                errors.push(format!(
                    "proxy.custom_hosts.{host}.dialect has unsupported dialect '{}' \
                     (expected one of: openai, openai_responses, anthropic, google)",
                    settings.dialect
                ));
            }
        }
        if !matches!(
            self.budgets.action_on_limit,
            PolicyAction::Block | PolicyAction::Warn | PolicyAction::Log
        ) {
            errors.push(format!(
                "budgets.action_on_limit '{:?}' is not supported for headless proxy enforcement \
                 (expected one of: block, warn, log)",
                self.budgets.action_on_limit
            ));
        }
        if self.mcp.pin_schemas {
            errors.push("mcp.pin_schemas requires MCP schema observations, which the current hooks do not supply".to_owned());
        }
        for (idx, reg) in self.packages.private_registries.iter().enumerate() {
            let eco = reg.ecosystem.to_ascii_lowercase();
            if !matches!(eco.as_str(), "npm" | "pypi" | "cargo" | "go") {
                errors.push(format!(
                    "packages.private_registries[{idx}]: unsupported ecosystem '{}'",
                    reg.ecosystem
                ));
            }
            let url_ok = url::Url::parse(&reg.url).is_ok_and(|url| {
                let loopback = match url.host() {
                    Some(url::Host::Domain(host)) => host == "localhost",
                    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                    None => false,
                };
                url.has_host()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && (url.scheme() == "https" || (url.scheme() == "http" && loopback))
            });
            if !url_ok {
                errors.push(format!(
                    "packages.private_registries[{idx}]: URL must use https:// (or loopback http://) without credentials, query or fragment"
                ));
            }
        }
        for (model, price) in &self.budgets.custom_pricing {
            if [
                Some(price.input_per_million_usd),
                Some(price.output_per_million_usd),
                price.cache_creation_per_million_usd,
                price.cache_creation_1h_per_million_usd,
                price.cache_read_per_million_usd,
            ]
            .into_iter()
            .flatten()
            .any(|rate| !rate.is_finite() || rate < 0.0)
            {
                errors.push(format!(
                    "budgets.custom_pricing.{model} must have finite non-negative prices"
                ));
            }
        }
        for pattern in &self.secrets.custom_patterns {
            if let Err(e) = regex::Regex::new(&pattern.regex) {
                errors.push(format!(
                    "secrets.custom_patterns[{}]: invalid regex: {e}",
                    pattern.id
                ));
            }
        }
        for rule in &self.rules {
            if rule.id.trim().is_empty() {
                errors.push("rules entry has an empty id".to_owned());
            }
            if rule.when.trim().is_empty() {
                errors.push(format!("rule '{}' has an empty 'when' expression", rule.id));
            }
        }
        for exc in &self.exceptions {
            if let Some(ref ts) = exc.expires_at {
                if time::OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339)
                    .is_err()
                {
                    errors.push(format!(
                        "exception '{}' has invalid RFC 3339 expires_at: {ts}",
                        exc.id
                    ));
                }
            }
        }
        errors
    }
}

/// How to respond when a suspicious `.pth` file is detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PthResponse {
    /// Move the file to quarantine and replace with empty stub.
    Quarantine,
    /// Send a desktop notification but leave the file in place.
    Alert,
    /// Log the event silently.
    Log,
}

/// Sentinel module configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct SentinelConfig {
    /// Whether to watch for `.pth` file modifications.
    pub watch_pth: bool,
    /// Whether to monitor credential file access.
    pub watch_credentials: bool,
    /// Whether to monitor for network anomalies (opt-in).
    pub watch_network: bool,
    /// Whether to monitor npm `node_modules` for malicious lifecycle scripts.
    pub watch_npm: bool,
    /// How to respond to suspicious `.pth` files.
    pub pth_response: PthResponse,
    /// Known-safe `.pth` files by package name and content hash.
    pub pth_allowlist: Vec<PthAllowlistEntry>,
    /// Executables allowed to access credential files without triggering alerts.
    pub credential_allowlist: Vec<String>,
    /// Network monitoring configuration.
    pub network: NetworkConfig,
    /// npm ecosystem monitoring settings.
    #[serde(default)]
    pub npm: NpmConfig,
    /// Go module ecosystem monitoring settings.
    #[serde(default)]
    pub go: GoConfig,
    /// Rust/Cargo ecosystem monitoring settings.
    #[serde(default)]
    pub cargo: CargoConfig,
    /// Python/pip ecosystem monitoring settings.
    #[serde(default)]
    pub pip: PipConfig,
    /// Homebrew ecosystem monitoring settings.
    #[serde(default)]
    pub homebrew: HomebrewConfig,
    /// NuGet/.NET ecosystem monitoring settings.
    #[serde(default)]
    pub nuget: NugetConfig,
    /// Maven ecosystem monitoring settings.
    #[serde(default)]
    pub maven: MavenConfig,
    /// Gradle ecosystem monitoring settings.
    #[serde(default)]
    pub gradle: GradleConfig,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            watch_pth: true,
            watch_credentials: true,
            watch_network: false,
            watch_npm: false,
            pth_response: PthResponse::Quarantine,
            pth_allowlist: Vec::new(),
            credential_allowlist: Vec::new(),
            network: NetworkConfig::default(),
            npm: NpmConfig::default(),
            go: GoConfig::default(),
            cargo: CargoConfig::default(),
            pip: PipConfig::default(),
            homebrew: HomebrewConfig::default(),
            nuget: NugetConfig::default(),
            maven: MavenConfig::default(),
            gradle: GradleConfig::default(),
        }
    }
}

/// Serde default helper that returns `true`.
const fn default_true() -> bool {
    true
}

/// Configuration for npm ecosystem monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct NpmConfig {
    /// Monitor npm lifecycle scripts during install.
    #[serde(default = "default_true")]
    pub watch_lifecycle: bool,

    /// Warn when npm install is used without `--ignore-scripts`.
    #[serde(default = "default_true")]
    pub ignore_scripts_warning: bool,

    /// Block npm install commands that do not include `--ignore-scripts`.
    #[serde(default)]
    pub ignore_scripts_required: bool,

    /// Packages whose lifecycle scripts should be allowed without alerts.
    #[serde(default = "default_npm_allowlist")]
    pub allowlist: Vec<String>,

    /// Project directories containing `node_modules` to monitor.
    #[serde(default)]
    pub project_dirs: Vec<String>,
}

impl Default for NpmConfig {
    fn default() -> Self {
        Self {
            watch_lifecycle: true,
            ignore_scripts_warning: true,
            ignore_scripts_required: false,
            allowlist: default_npm_allowlist(),
            project_dirs: Vec::new(),
        }
    }
}

/// Default allowlist of npm packages whose lifecycle scripts are considered safe.
#[must_use]
pub fn default_npm_allowlist() -> Vec<String> {
    vec![
        "esbuild".to_owned(),
        "electron".to_owned(),
        "sharp".to_owned(),
        "node-sass".to_owned(),
        "fsevents".to_owned(),
        "grpc-tools".to_owned(),
        "sqlite3".to_owned(),
        "better-sqlite3".to_owned(),
        "bcrypt".to_owned(),
        "canvas".to_owned(),
        "cpu-features".to_owned(),
        "sodium-native".to_owned(),
        "swc".to_owned(),
        "@swc/core".to_owned(),
        "puppeteer".to_owned(),
        "playwright".to_owned(),
        "turbo".to_owned(),
        "prisma".to_owned(),
        "@prisma/client".to_owned(),
        "@prisma/engines".to_owned(),
        "protobufjs".to_owned(),
    ]
}

/// Configuration for Go module ecosystem monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct GoConfig {
    /// Go module paths whose slopsquatting checks are bypassed.
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Trusted module path prefixes that skip slopsquatting checks.
    /// Default includes `golang.org/x/`, `google.golang.org/`, etc.
    #[serde(default = "default_go_trusted_prefixes")]
    pub trusted_prefixes: Vec<String>,
}

impl Default for GoConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            trusted_prefixes: default_go_trusted_prefixes(),
        }
    }
}

/// Default trusted Go module path prefixes.
///
/// First-party and well-known module paths that are considered trusted.
/// Standard library packages are not fetched via `go get` so they are
/// not listed here.
#[must_use]
pub fn default_go_trusted_prefixes() -> Vec<String> {
    vec![
        "golang.org/x/".to_owned(),
        "google.golang.org/".to_owned(),
        "cloud.google.com/go/".to_owned(),
        "github.com/golang/".to_owned(),
    ]
}

/// Configuration for Rust/Cargo ecosystem monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CargoConfig {
    /// Crate names that skip slopsquatting checks (exact match).
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Warn when cargo downloads new crates (build.rs may execute).
    #[serde(default = "default_true")]
    pub warn_build_scripts: bool,
}

impl Default for CargoConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            warn_build_scripts: true,
        }
    }
}

/// Configuration for Python/pip ecosystem monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PipConfig {
    /// Package names that skip slopsquatting checks (exact match).
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Warn when pip install runs without `--only-binary :all:` (setup.py risk).
    #[serde(default = "default_true")]
    pub warn_source_installs: bool,

    /// Block pip install commands that do not include `--only-binary :all:`.
    #[serde(default)]
    pub require_binary_only: bool,
}

impl Default for PipConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            warn_source_installs: true,
            require_binary_only: false,
        }
    }
}

/// Configuration for Homebrew ecosystem monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct HomebrewConfig {
    /// Formula or cask names that skip official Homebrew API existence checks.
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Taps considered trusted when installing tap-qualified packages.
    #[serde(default = "default_homebrew_trusted_taps")]
    pub trusted_taps: Vec<String>,

    /// Warn when `brew tap` or tap-qualified installs reference untrusted taps.
    #[serde(default = "default_true")]
    pub warn_untrusted_taps: bool,

    /// Warn when cask quarantine is bypassed with `--no-quarantine`.
    #[serde(default = "default_true")]
    pub warn_no_quarantine: bool,

    /// Block direct installs from URL/path formula files.
    #[serde(default = "default_true")]
    pub block_external_formula_installs: bool,

    /// Warn when `brew bundle` reads an unaudited Brewfile.
    #[serde(default = "default_true")]
    pub warn_brewfile: bool,
}

impl Default for HomebrewConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            trusted_taps: default_homebrew_trusted_taps(),
            warn_untrusted_taps: true,
            warn_no_quarantine: true,
            block_external_formula_installs: true,
            warn_brewfile: true,
        }
    }
}

/// Default Homebrew taps considered trusted.
#[must_use]
pub fn default_homebrew_trusted_taps() -> Vec<String> {
    vec![
        "homebrew/core".to_owned(),
        "homebrew/cask".to_owned(),
        "homebrew/services".to_owned(),
        "homebrew/bundle".to_owned(),
    ]
}

/// Configuration for NuGet/.NET ecosystem monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct NugetConfig {
    /// `NuGet` package IDs whose checks are bypassed.
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// `NuGet` sources considered trusted.
    #[serde(default = "default_nuget_trusted_sources")]
    pub trusted_sources: Vec<String>,

    /// Warn when dotnet/msbuild commands may implicitly restore packages.
    #[serde(default = "default_true")]
    pub warn_implicit_restore: bool,
}

impl Default for NugetConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            trusted_sources: default_nuget_trusted_sources(),
            warn_implicit_restore: true,
        }
    }
}

#[must_use]
pub fn default_nuget_trusted_sources() -> Vec<String> {
    vec!["https://api.nuget.org/v3/index.json".to_owned()]
}

/// Configuration for Maven ecosystem monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MavenConfig {
    /// Maven coordinates in `groupId:artifactId` format whose checks are bypassed.
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Trusted Maven groupId prefixes whose checks are skipped.
    #[serde(default = "default_java_trusted_prefixes")]
    pub trusted_prefixes: Vec<String>,

    /// Warn when Maven wrappers or repositories may download code.
    #[serde(default = "default_true")]
    pub warn_wrapper_download: bool,
}

impl Default for MavenConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            trusted_prefixes: default_java_trusted_prefixes(),
            warn_wrapper_download: true,
        }
    }
}

/// Configuration for Gradle ecosystem monitoring.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct GradleConfig {
    /// Gradle coordinates or plugin IDs whose checks are bypassed.
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Trusted Maven group/plugin prefixes whose checks are skipped.
    #[serde(default = "default_java_trusted_prefixes")]
    pub trusted_prefixes: Vec<String>,

    /// Warn when Gradle dynamic versions are used.
    #[serde(default = "default_true")]
    pub warn_dynamic_versions: bool,
}

impl Default for GradleConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            trusted_prefixes: default_java_trusted_prefixes(),
            warn_dynamic_versions: true,
        }
    }
}

#[must_use]
pub fn default_java_trusted_prefixes() -> Vec<String> {
    vec![
        "org.apache.".to_owned(),
        "com.google.".to_owned(),
        "org.springframework.".to_owned(),
        "org.jetbrains.".to_owned(),
        "io.micrometer.".to_owned(),
    ]
}

/// Configuration for Docker image safety checks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DockerConfig {
    /// Docker registries considered trusted. Images from other registries
    /// trigger warnings.
    #[serde(default = "default_docker_trusted_registries")]
    pub trusted_registries: Vec<String>,

    /// Warn on `:latest` or untagged images in docker commands.
    #[serde(default = "default_true")]
    pub warn_latest: bool,

    /// Warn on `ADD` with remote URLs in Dockerfiles (pre\_write).
    #[serde(default = "default_true")]
    pub warn_remote_add: bool,

    /// Warn on `curl|sh` / `wget|bash` patterns in Dockerfile `RUN` instructions.
    #[serde(default = "default_true")]
    pub warn_pipe_install: bool,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            trusted_registries: default_docker_trusted_registries(),
            warn_latest: true,
            warn_remote_add: true,
            warn_pipe_install: true,
        }
    }
}

/// Default trusted Docker registries.
#[must_use]
pub fn default_docker_trusted_registries() -> Vec<String> {
    vec![
        "docker.io".to_owned(),
        "ghcr.io".to_owned(),
        "gcr.io".to_owned(),
        "public.ecr.aws".to_owned(),
        "registry.k8s.io".to_owned(),
    ]
}

/// Deserialise `alert_at_percent`, clamping to a maximum of 100.
fn deserialize_alert_at_percent<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u8::deserialize(deserializer)?;
    Ok(value.min(100))
}

/// Deserialise a poll interval, clamping to 1..=3600.
/// `tokio::time::interval(Duration::ZERO)` panics, so we enforce a minimum of 1.
/// Values above 3600 (1 hour) effectively disable monitoring, so we cap there.
fn deserialize_poll_interval<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u64::deserialize(deserializer)?;
    Ok(value.clamp(1, 3600))
}

/// Deserialise the exfiltration window, clamping to 1..=3600.
/// A value of 0 would silently disable detection, so we enforce a minimum of 1.
fn deserialize_exfil_window<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u64::deserialize(deserializer)?;
    Ok(value.clamp(1, 3600))
}

/// Network monitoring configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Polling interval in seconds (clamped to 1..=3600).
    #[serde(deserialize_with = "deserialize_poll_interval")]
    pub poll_interval_secs: u64,
    /// Processes to exclude from monitoring.
    pub process_allowlist: Vec<String>,
    /// Known-safe destination IP addresses (CIDR ranges are not currently supported).
    pub destination_allowlist: Vec<String>,
    /// Known-bad destination IP addresses (CIDR ranges are not currently supported).
    pub destination_blocklist: Vec<String>,
    /// Ports that should never trigger "unusual port" alerts.
    pub safe_ports: Vec<u16>,
    /// Outbound bytes to a single host within `exfiltration_window_secs` that
    /// trigger a **warning**-level exfiltration alert. Default: 5 MB.
    pub exfiltration_warn_bytes: u64,
    /// Outbound bytes to a single host within `exfiltration_window_secs` that
    /// trigger a **critical**-level exfiltration alert. Default: 20 MB.
    pub exfiltration_block_bytes: u64,
    /// Time window in seconds over which per-host byte counters accumulate
    /// before resetting (clamped to 1..=3600). Default: 60 seconds.
    #[serde(deserialize_with = "deserialize_exfil_window")]
    pub exfiltration_window_secs: u64,
    /// Destination IPs exempt from exfiltration volume checks.
    /// LLM API hosts, package registries, etc. should be listed here.
    pub exfiltration_host_allowlist: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: 30,
            process_allowlist: vec![
                "Dropbox".to_owned(),
                "rsync".to_owned(),
                "rclone".to_owned(),
                "TimeMachine".to_owned(),
                "backupd".to_owned(),
            ],
            destination_allowlist: Vec::new(),
            destination_blocklist: Vec::new(),
            safe_ports: vec![80, 443, 22, 53, 8080, 8443, 3000, 5000, 5432, 3306, 6379],
            exfiltration_warn_bytes: 5 * 1024 * 1024, // 5 MB
            exfiltration_block_bytes: 20 * 1024 * 1024, // 20 MB
            exfiltration_window_secs: 60,
            exfiltration_host_allowlist: Vec::new(),
        }
    }
}

/// Deserialise `ca_validity_days`, clamping to 1..=3650.
fn deserialize_ca_validity_days<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u32::deserialize(deserializer)?;
    Ok(value.clamp(1, 3650))
}

/// Deserialise `max_response_body_bytes`, clamping to 1..=100MB.
fn deserialize_max_response_body_bytes<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = usize::deserialize(deserializer)?;
    Ok(value.clamp(1, 100 * 1024 * 1024)) // 1 byte to 100MB
}

/// An entry in the `.pth` allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PthAllowlistEntry {
    /// Package name (e.g., "setuptools").
    pub package: String,
    /// SHA-256 hash of the known-safe `.pth` content.
    pub hash: String,
}

/// Default policy for MCP tools that do not match any explicit rule.
///
/// Ordered from least strict to most strict (`Allow < Warn < Ask < Deny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum McpDefaultPolicy {
    /// Allow unmatched MCP tools.
    Allow,
    /// Allow but emit a warning for unmatched MCP tools.
    Warn,
    /// Prompt the developer interactively for confirmation.
    Ask,
    /// Block unmatched MCP tools entirely (secure default).
    #[default]
    Deny,
}

/// Configuration for a single MCP policy rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPolicyRuleConfig {
    /// The MCP tool name this rule applies to.
    pub tool: String,
    /// Glob patterns for paths that are restricted for this tool.
    pub restricted_paths: Vec<String>,
}

/// A CEL (Common Expression Language) policy rule for MCP tools.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpCelRule {
    /// Optional rule identifier for diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// A CEL expression that evaluates to a boolean.
    pub expression: String,
    /// Action to take when the expression evaluates to `true`.
    #[serde(default)]
    pub action: CelRuleAction,
    /// Optional custom message shown when this rule fires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Action taken when a CEL rule expression matches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CelRuleAction {
    /// Allow the MCP tool invocation.
    Allow,
    /// Warn but allow the MCP tool invocation.
    Warn,
    /// Prompt the developer interactively for confirmation.
    Ask,
    /// Block the MCP tool invocation.
    #[default]
    Deny,
}

/// Additional MCP policy evaluated independently and combined with the trusted decision.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpRestrictions {
    /// Matching paths are denied. Other paths inherit the trusted decision.
    pub rules: Vec<McpPolicyRuleConfig>,
    /// Matching CEL rules can only increase the severity of the trusted decision.
    pub cel_rules: Vec<McpCelRule>,
}

impl McpRestrictions {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.cel_rules.is_empty()
    }
}

/// AI Firewall configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct AiFirewallConfig {
    /// Whether to redact credentials from outbound prompts.
    pub redact_credentials: bool,
    /// Whether to install Claude Code hooks.
    pub claude_hooks: bool,
    /// Whether to audit MCP tool calls.
    pub mcp_audit: bool,
    /// Enable slopsquatting detection (registry existence check before install).
    #[serde(default = "default_true")]
    pub check_package_existence: bool,
    /// Timeout in milliseconds for package registry lookups (clamped to 500..=30000).
    #[serde(
        default = "default_package_check_timeout",
        deserialize_with = "deserialize_package_check_timeout"
    )]
    pub package_check_timeout_ms: u64,
    /// MCP tool policy rules. Each rule restricts specific tools from accessing certain paths.
    pub mcp_rules: Vec<McpPolicyRuleConfig>,
    /// Default policy for MCP tools that do not match any explicit rule.
    #[serde(default)]
    pub default_mcp_policy: McpDefaultPolicy,
    /// CEL expression rules for advanced MCP policy logic.
    #[serde(default)]
    pub mcp_cel_rules: Vec<McpCelRule>,
    /// Supplemental MCP restrictions, including those contributed by project-local policy.
    #[serde(default, skip_serializing_if = "McpRestrictions::is_empty")]
    pub mcp_restrictions: McpRestrictions,
    /// Shannon entropy threshold for high-entropy secret detection (bits/char, finite 3.5..=6.5).
    #[serde(
        default = "default_entropy_threshold",
        deserialize_with = "deserialize_entropy_threshold"
    )]
    pub entropy_threshold: f64,
    /// Minimum string length for entropy-based secret detection (clamped 16..=128).
    #[serde(
        default = "default_entropy_min_length",
        deserialize_with = "deserialize_entropy_min_length"
    )]
    pub entropy_min_length: usize,
    /// Docker image safety configuration.
    #[serde(default)]
    pub docker: DockerConfig,
}

/// Default timeout for package registry lookups (3 seconds).
const fn default_package_check_timeout() -> u64 {
    3000
}

/// Default entropy threshold (5.0 bits/char).
const fn default_entropy_threshold() -> f64 {
    5.0
}

/// Default minimum length for entropy-based detection (20 characters).
const fn default_entropy_min_length() -> usize {
    20
}

impl Default for AiFirewallConfig {
    fn default() -> Self {
        Self {
            redact_credentials: true,
            claude_hooks: true,
            mcp_audit: true,
            check_package_existence: true,
            package_check_timeout_ms: default_package_check_timeout(),
            mcp_rules: Vec::new(),
            default_mcp_policy: McpDefaultPolicy::Deny,
            mcp_cel_rules: Vec::new(),
            mcp_restrictions: McpRestrictions::default(),
            entropy_threshold: default_entropy_threshold(),
            entropy_min_length: default_entropy_min_length(),
            docker: DockerConfig::default(),
        }
    }
}

/// Default listen port for the HTTP budget proxy.
///
/// Used by both [`ProxyConfig::default()`] and the CLI `--port` argument
/// to ensure consistent defaults across the codebase.
pub const DEFAULT_PROXY_PORT: u16 = 9847;

/// Transparent TLS MITM & HTTP Budget Proxy configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// Whether the proxy is enabled.
    pub enabled: bool,
    /// Operating mode (`mitm` [default], `gateway`, or `both`).
    pub mode: ProxyMode,
    /// Listen port (binds to 127.0.0.1 only).
    pub listen_port: u16,
    /// Whether to block requests when budget is exceeded.
    pub enforce_budget: bool,
    /// Whether to enforce model allowlists.
    pub enforce_allowed_models: bool,
    /// CA certificate validity in days (clamped to 1..=3650).
    #[serde(deserialize_with = "deserialize_ca_validity_days")]
    pub ca_validity_days: u32,
    /// Maximum response body size to buffer for usage extraction (bytes, clamped to 1..=100MB).
    #[serde(deserialize_with = "deserialize_max_response_body_bytes")]
    pub max_response_body_bytes: usize,
    /// Allowed destination ports for non-LLM CONNECT blind tunnels (default: `[443]`).
    pub allow_blind_tunnel_ports: Vec<u16>,
    /// Keep-alive idle timeout in seconds.
    pub idle_timeout_secs: u64,
    /// Upstream request timeout in seconds (0 disables per-stream total timeout; connect stays bounded).
    pub upstream_timeout_secs: u64,
    /// Additional LLM hostnames (e.g. `OpenRouter`, Azure `OpenAI`, Ollama, `LiteLLM`) to intercept.
    pub custom_hosts: std::collections::HashMap<String, CustomProxyHost>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ProxyMode::Mitm,
            listen_port: DEFAULT_PROXY_PORT,
            enforce_budget: true,
            enforce_allowed_models: true,
            ca_validity_days: 365,
            max_response_body_bytes: 10 * 1024 * 1024, // 10 MB
            allow_blind_tunnel_ports: vec![443],
            idle_timeout_secs: 60,
            upstream_timeout_secs: 300,
            custom_hosts: std::collections::HashMap::new(),
        }
    }
}

/// Budget controller configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetConfig {
    /// Default per-session budget (e.g., "$50").
    pub default_session: Option<BudgetAmount>,
    /// Default per-day budget (e.g., "$200").
    pub default_daily: Option<BudgetAmount>,
    /// Optional aggregate daily spend cap across all providers.
    pub total_daily: Option<BudgetAmount>,
    /// Optional aggregate monthly spend cap across all providers.
    pub total_monthly: Option<BudgetAmount>,
    /// Action taken when a budget limit is exceeded (`block`, `warn`, `ask`).
    pub action_on_limit: PolicyAction,
    /// Percentage at which to send an alert notification (clamped to 0..=100).
    #[serde(deserialize_with = "deserialize_alert_at_percent")]
    pub alert_at_percent: u8,
    /// Per-provider budget and model restrictions.
    pub providers: std::collections::HashMap<String, ProviderBudgetConfig>,
    /// User-defined per-model pricing overrides (USD per 1M tokens).
    pub custom_pricing: std::collections::HashMap<String, CustomModelPricing>,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            default_session: None,
            default_daily: None,
            total_daily: None,
            total_monthly: None,
            action_on_limit: PolicyAction::Block,
            alert_at_percent: 75,
            providers: std::collections::HashMap::new(),
            custom_pricing: std::collections::HashMap::new(),
        }
    }
}

/// Per-provider budget and model restrictions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderBudgetConfig {
    /// Per-session budget override for this provider.
    pub session: Option<BudgetAmount>,
    /// Per-day budget override for this provider.
    pub daily: Option<BudgetAmount>,
    /// Allowed model identifiers (supports prefix/glob `*` and exact match).
    /// If `None`, all models are allowed.
    pub allowed_models: Option<Vec<String>>,
    /// Optional custom upstream base URL for gateway mode.
    pub base_url: Option<String>,
    /// Optional API dialect (`openai`, `openai_responses`, `anthropic`, `google`).
    pub api_format: Option<String>,
}

/// A monetary budget amount, parsed from strings like "$50" or "$200.00".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetAmount {
    /// Amount in cents to avoid floating-point issues.
    pub cents: u64,
}

impl Serialize for BudgetAmount {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for BudgetAmount {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let s = s.trim().trim_start_matches('$');
        if s.is_empty() {
            return Err(serde::de::Error::custom("empty budget amount"));
        }

        // Parse as float, then convert to cents
        let amount: f64 = s
            .parse()
            .map_err(|_| serde::de::Error::custom(format!("invalid budget format: {s}")))?;

        if !amount.is_finite() {
            return Err(serde::de::Error::custom("budget must be a finite number"));
        }

        if amount < 0.0 {
            return Err(serde::de::Error::custom("budget cannot be negative"));
        }

        let cents_f = (amount * 100.0).round();
        // u64::MAX as f64 rounds up to 2^64, so any cents_f at or above
        // that value would overflow the u64 cast.
        #[allow(clippy::cast_precision_loss)]
        if cents_f >= u64::MAX as f64 {
            return Err(serde::de::Error::custom("budget amount too large"));
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let cents = cents_f as u64;
        Ok(Self { cents })
    }
}

impl BudgetAmount {
    /// Return the budget as a dollar amount.
    #[must_use]
    #[allow(clippy::cast_precision_loss)] // cents values are small enough that f64 is exact
    pub fn dollars(&self) -> f64 {
        self.cents as f64 / 100.0
    }
}

impl std::fmt::Display for BudgetAmount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "${:.2}", self.dollars())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn config_deserialises_from_minimal_toml() {
        let toml_str = r"
            [sentinel]
            watch_pth = true
        ";
        let config: SanctumConfig = toml::from_str(toml_str).expect("minimal config should parse");
        assert!(config.sentinel.watch_pth);
        assert_eq!(config.sentinel.pth_response, PthResponse::Quarantine);
    }

    #[test]
    fn config_rejects_invalid_budget_format() {
        let toml_str = r#"
            [budgets]
            default_session = "fifty dollars"
        "#;
        let result: Result<SanctumConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn config_rejects_negative_budget() {
        let toml_str = r#"
            [budgets]
            default_session = "$-50"
        "#;
        let result: Result<SanctumConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn budget_amount_parses_dollar_string() {
        let toml_str = r#"
            [budgets]
            default_session = "$50"
        "#;
        let config: SanctumConfig = toml::from_str(toml_str).expect("dollar string should parse");
        let budget = config.budgets.default_session.expect("should have budget");
        assert_eq!(budget.cents, 5000);
        assert_eq!(budget.to_string(), "$50.00");
    }

    #[test]
    fn budget_amount_parses_decimal() {
        let toml_str = r#"
            [budgets]
            default_session = "$99.99"
        "#;
        let config: SanctumConfig = toml::from_str(toml_str).expect("decimal should parse");
        let budget = config.budgets.default_session.expect("should have budget");
        assert_eq!(budget.cents, 9999);
    }

    #[test]
    fn config_uses_defaults_for_omitted_fields() {
        let toml_str = "";
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("empty config should use defaults");
        assert!(config.sentinel.watch_pth);
        assert!(!config.sentinel.watch_network);
        assert_eq!(config.budgets.alert_at_percent, 75);
    }

    #[test]
    fn config_version_defaults_to_none() {
        let toml_str = "";
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("empty config should use defaults");
        assert!(config.config_version.is_none());
    }

    #[test]
    fn config_version_parses_from_toml() {
        let toml_str = "config_version = 1\n";
        let config: SanctumConfig = toml::from_str(toml_str).expect("config_version should parse");
        assert_eq!(config.config_version, Some(1));
    }

    #[test]
    fn credential_allowlist_deserialises_from_toml() {
        let toml_str = r#"
            [sentinel]
            watch_pth = true
            credential_allowlist = ["/usr/bin/git", "/usr/bin/ssh"]
        "#;
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("credential_allowlist config should parse");
        assert_eq!(config.sentinel.credential_allowlist.len(), 2);
        assert_eq!(config.sentinel.credential_allowlist[0], "/usr/bin/git");
        assert_eq!(config.sentinel.credential_allowlist[1], "/usr/bin/ssh");
    }

    #[test]
    fn credential_allowlist_defaults_to_empty() {
        let toml_str = "";
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("empty config should use defaults");
        assert!(config.sentinel.credential_allowlist.is_empty());
    }

    #[test]
    fn network_config_defaults_are_correct() {
        let config = NetworkConfig::default();
        assert_eq!(config.poll_interval_secs, 30);
        assert_eq!(config.process_allowlist.len(), 5);
        assert!(config.process_allowlist.contains(&"Dropbox".to_owned()));
        assert!(config.destination_allowlist.is_empty());
        assert!(config.destination_blocklist.is_empty());
        assert_eq!(config.safe_ports.len(), 11);
        assert!(config.safe_ports.contains(&443));
        assert!(config.safe_ports.contains(&22));
        assert_eq!(config.exfiltration_warn_bytes, 5 * 1024 * 1024);
        assert_eq!(config.exfiltration_block_bytes, 20 * 1024 * 1024);
        assert_eq!(config.exfiltration_window_secs, 60);
        assert!(config.exfiltration_host_allowlist.is_empty());
    }

    #[test]
    fn network_config_deserialises_from_toml() {
        let toml_str = r#"
            [sentinel.network]
            poll_interval_secs = 10
            process_allowlist = ["myapp"]
            destination_blocklist = ["10.0.0.1"]
            safe_ports = [80, 443]
            exfiltration_warn_bytes = 1000000
            exfiltration_block_bytes = 5000000
            exfiltration_window_secs = 30
            exfiltration_host_allowlist = ["1.2.3.4"]
        "#;
        let config: SanctumConfig = toml::from_str(toml_str).expect("network config should parse");
        assert_eq!(config.sentinel.network.poll_interval_secs, 10);
        assert_eq!(config.sentinel.network.process_allowlist, vec!["myapp"]);
        assert_eq!(
            config.sentinel.network.destination_blocklist,
            vec!["10.0.0.1"]
        );
        assert_eq!(config.sentinel.network.safe_ports, vec![80, 443]);
        assert_eq!(config.sentinel.network.exfiltration_warn_bytes, 1_000_000);
        assert_eq!(config.sentinel.network.exfiltration_block_bytes, 5_000_000);
        assert_eq!(config.sentinel.network.exfiltration_window_secs, 30);
        assert_eq!(
            config.sentinel.network.exfiltration_host_allowlist,
            vec!["1.2.3.4"]
        );
    }

    #[test]
    fn network_config_uses_defaults_when_omitted() {
        let toml_str = "";
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("empty config should use defaults");
        assert_eq!(config.sentinel.network.poll_interval_secs, 30);
        assert!(!config.sentinel.network.safe_ports.is_empty());
    }

    #[test]
    fn test_mcp_rules_default_empty() {
        assert!(AiFirewallConfig::default().mcp_rules.is_empty());
    }

    #[test]
    fn test_mcp_default_policy_is_deny() {
        let config = AiFirewallConfig::default();
        assert_eq!(config.default_mcp_policy, McpDefaultPolicy::Deny);
    }

    #[test]
    fn test_default_mcp_policy_omitted_is_deny() {
        let toml_str = "";
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("empty config should use defaults");
        assert_eq!(
            config.ai_firewall.default_mcp_policy,
            McpDefaultPolicy::Deny
        );
    }

    #[test]
    fn test_default_mcp_policy_warn_deserialises() {
        let toml_str = r#"
            [ai_firewall]
            default_mcp_policy = "warn"
        "#;
        let config: SanctumConfig = toml::from_str(toml_str).expect("warn policy should parse");
        assert_eq!(
            config.ai_firewall.default_mcp_policy,
            McpDefaultPolicy::Warn
        );
    }

    #[test]
    fn test_default_mcp_policy_deny_deserialises() {
        let toml_str = r#"
            [ai_firewall]
            default_mcp_policy = "deny"
        "#;
        let config: SanctumConfig = toml::from_str(toml_str).expect("deny policy should parse");
        assert_eq!(
            config.ai_firewall.default_mcp_policy,
            McpDefaultPolicy::Deny
        );
    }

    #[test]
    fn test_mcp_rules_deserialize() {
        let toml_str = r#"
            [ai_firewall]
            redact_credentials = true

            [[ai_firewall.mcp_rules]]
            tool = "read_file"
            restricted_paths = ["/home/user/.ssh/**", "/home/user/.aws/**"]

            [[ai_firewall.mcp_rules]]
            tool = "write_file"
            restricted_paths = ["**/*.pth"]
        "#;
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("mcp_rules config should parse");
        assert_eq!(config.ai_firewall.mcp_rules.len(), 2);

        let rule0 = &config.ai_firewall.mcp_rules[0];
        assert_eq!(rule0.tool, "read_file");
        assert_eq!(rule0.restricted_paths.len(), 2);
        assert_eq!(rule0.restricted_paths[0], "/home/user/.ssh/**");
        assert_eq!(rule0.restricted_paths[1], "/home/user/.aws/**");

        let rule1 = &config.ai_firewall.mcp_rules[1];
        assert_eq!(rule1.tool, "write_file");
        assert_eq!(rule1.restricted_paths.len(), 1);
        assert_eq!(rule1.restricted_paths[0], "**/*.pth");
    }

    #[test]
    fn test_mcp_cel_rules_deserialize() {
        let toml_str = r#"
            [ai_firewall]
            redact_credentials = true

            [[ai_firewall.mcp_cel_rules]]
            expression = 'tool_name == "write_file" && payload_size > 10240'
            action = "deny"

            [[ai_firewall.mcp_cel_rules]]
            expression = 'tool_name.startsWith("database_")'
            action = "warn"
        "#;
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("mcp_cel_rules config should parse");
        assert_eq!(config.ai_firewall.mcp_cel_rules.len(), 2);

        let rule0 = &config.ai_firewall.mcp_cel_rules[0];
        assert!(rule0.expression.contains("write_file"));
        assert_eq!(rule0.action, CelRuleAction::Deny);

        let rule1 = &config.ai_firewall.mcp_cel_rules[1];
        assert!(rule1.expression.contains("database_"));
        assert_eq!(rule1.action, CelRuleAction::Warn);
    }

    #[test]
    fn cel_rule_action_defaults_to_deny() {
        let toml_str = r#"
            [ai_firewall]

            [[ai_firewall.mcp_cel_rules]]
            expression = 'tool_name == "test"'
        "#;
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("cel rule without action should parse");
        assert_eq!(config.ai_firewall.mcp_cel_rules.len(), 1);
        assert_eq!(
            config.ai_firewall.mcp_cel_rules[0].action,
            CelRuleAction::Deny
        );
    }

    #[test]
    fn proxy_config_defaults_are_correct() {
        let config = ProxyConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.listen_port, 9847);
        assert!(config.enforce_budget);
        assert!(config.enforce_allowed_models);
        assert_eq!(config.ca_validity_days, 365);
        assert_eq!(config.max_response_body_bytes, 10 * 1024 * 1024);
    }

    #[test]
    fn proxy_config_deserialises_from_toml() {
        let toml_str = r"
            [proxy]
            enabled = true
            listen_port = 8080
            enforce_budget = false
            enforce_allowed_models = false
            ca_validity_days = 30
            max_response_body_bytes = 5242880
        ";
        let config: SanctumConfig = toml::from_str(toml_str).expect("proxy config should parse");
        assert!(config.proxy.enabled);
        assert_eq!(config.proxy.listen_port, 8080);
        assert!(!config.proxy.enforce_budget);
        assert!(!config.proxy.enforce_allowed_models);
        assert_eq!(config.proxy.ca_validity_days, 30);
        assert_eq!(config.proxy.max_response_body_bytes, 5_242_880);
    }

    #[test]
    fn proxy_config_uses_defaults_when_omitted() {
        let toml_str = "";
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("empty config should use defaults");
        assert!(!config.proxy.enabled);
        assert_eq!(config.proxy.listen_port, 9847);
        assert!(config.proxy.enforce_budget);
    }

    #[test]
    fn budget_rejects_infinity() {
        let toml_str = r#"
            [budgets]
            default_session = "$inf"
        "#;
        let result: Result<SanctumConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err(), "infinity should be rejected");
    }

    #[test]
    fn budget_rejects_nan() {
        let toml_str = r#"
            [budgets]
            default_session = "$NaN"
        "#;
        let result: Result<SanctumConfig, _> = toml::from_str(toml_str);
        assert!(result.is_err(), "NaN should be rejected");
    }

    #[test]
    fn budget_rejects_overflow() {
        let toml_str = r#"
            [budgets]
            default_session = "$184467440737095517.00"
        "#;
        let result: Result<SanctumConfig, _> = toml::from_str(toml_str);
        assert!(
            result.is_err(),
            "amount that overflows u64 cents should be rejected"
        );
    }

    #[test]
    fn ca_validity_days_clamped_to_bounds() {
        let toml_str = "[proxy]\nca_validity_days = 0\n";
        let config: SanctumConfig = toml::from_str(toml_str).expect("valid toml");
        assert_eq!(config.proxy.ca_validity_days, 1);

        let toml_str = "[proxy]\nca_validity_days = 999999\n";
        let config: SanctumConfig = toml::from_str(toml_str).expect("valid toml");
        assert_eq!(config.proxy.ca_validity_days, 3650);
    }

    #[test]
    fn max_response_body_bytes_clamped() {
        let toml_str = "[proxy]\nmax_response_body_bytes = 0\n";
        let config: SanctumConfig = toml::from_str(toml_str).expect("valid toml");
        assert_eq!(config.proxy.max_response_body_bytes, 1);
    }

    #[test]
    fn alert_at_percent_clamped_to_100() {
        let toml_str = r"
            [budgets]
            alert_at_percent = 200
        ";
        let config: SanctumConfig = toml::from_str(toml_str).expect("config should parse");
        assert_eq!(
            config.budgets.alert_at_percent, 100,
            "alert_at_percent > 100 should be clamped to 100"
        );
    }

    #[test]
    fn poll_interval_zero_clamped_to_minimum() {
        let toml_str = r"
            [sentinel]
            watch_network = true

            [sentinel.network]
            poll_interval_secs = 0
        ";
        let config: SanctumConfig = toml::from_str(toml_str).expect("config should parse");
        // Zero interval would panic tokio — must be clamped to at least 1
        assert!(
            config.sentinel.network.poll_interval_secs >= 1,
            "poll_interval_secs must be at least 1 to avoid tokio panic"
        );
    }

    #[test]
    fn poll_interval_clamped_to_upper_bound() {
        let toml_str = r"
            [sentinel.network]
            poll_interval_secs = 86400
        ";
        let config: SanctumConfig = toml::from_str(toml_str).expect("config should parse");
        assert_eq!(
            config.sentinel.network.poll_interval_secs, 3600,
            "poll_interval_secs above 3600 should be clamped to 3600"
        );
    }

    #[test]
    fn npm_config_default() {
        let npm = NpmConfig::default();
        assert!(npm.watch_lifecycle);
        assert!(npm.ignore_scripts_warning);
        assert!(!npm.allowlist.is_empty());
        assert!(npm.project_dirs.is_empty());
    }

    #[test]
    fn config_without_npm_section_deserializes() {
        let toml_str = r"
            [sentinel]
            watch_pth = true
        ";
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("config without npm should parse");
        // npm should have defaults when section is absent
        assert!(config.sentinel.npm.watch_lifecycle);
    }

    #[test]
    fn config_with_npm_section_deserializes() {
        let toml_str = r"
            [sentinel.npm]
            watch_lifecycle = false
            ignore_scripts_warning = true
        ";
        let config: SanctumConfig = toml::from_str(toml_str).expect("config with npm should parse");
        assert!(!config.sentinel.npm.watch_lifecycle);
        assert!(config.sentinel.npm.ignore_scripts_warning);
    }

    #[test]
    fn npm_config_serializes_correctly() {
        let npm = NpmConfig::default();
        let toml_str = toml::to_string(&npm).expect("should serialize");
        assert!(toml_str.contains("watch_lifecycle = true"));
        assert!(toml_str.contains("ignore_scripts_warning = true"));
    }

    #[test]
    fn npm_allowlist_has_expected_packages() {
        let allowlist = default_npm_allowlist();
        assert!(allowlist.contains(&"esbuild".to_owned()));
        assert!(allowlist.contains(&"puppeteer".to_owned()));
        assert!(allowlist.contains(&"sharp".to_owned()));
    }

    #[test]
    fn homebrew_config_default() {
        let homebrew = HomebrewConfig::default();
        assert!(homebrew.allowlist.is_empty());
        assert!(homebrew.trusted_taps.contains(&"homebrew/core".to_owned()));
        assert!(homebrew.trusted_taps.contains(&"homebrew/cask".to_owned()));
        assert!(homebrew.warn_untrusted_taps);
        assert!(homebrew.warn_no_quarantine);
        assert!(homebrew.block_external_formula_installs);
        assert!(homebrew.warn_brewfile);
    }

    #[test]
    fn config_with_homebrew_section_deserializes() {
        let toml_str = r#"
            [sentinel.homebrew]
            allowlist = ["internal-tool"]
            trusted_taps = ["homebrew/core", "my-org/tap"]
            warn_untrusted_taps = false
            warn_no_quarantine = false
            block_external_formula_installs = false
            warn_brewfile = false
        "#;
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("config with Homebrew should parse");
        assert_eq!(config.sentinel.homebrew.allowlist, vec!["internal-tool"]);
        assert_eq!(
            config.sentinel.homebrew.trusted_taps,
            vec!["homebrew/core", "my-org/tap"]
        );
        assert!(!config.sentinel.homebrew.warn_untrusted_taps);
        assert!(!config.sentinel.homebrew.warn_no_quarantine);
        assert!(!config.sentinel.homebrew.block_external_formula_installs);
        assert!(!config.sentinel.homebrew.warn_brewfile);
    }

    #[test]
    fn exfiltration_window_zero_clamped_to_one() {
        let toml_str = r"
            [sentinel.network]
            exfiltration_window_secs = 0
        ";
        let config: SanctumConfig = toml::from_str(toml_str).expect("config should parse");
        assert_eq!(
            config.sentinel.network.exfiltration_window_secs, 1,
            "exfiltration_window_secs = 0 should be clamped to 1"
        );
    }

    #[test]
    fn go_config_defaults_have_trusted_prefixes() {
        let go = GoConfig::default();
        assert!(go.allowlist.is_empty());
        assert!(go.trusted_prefixes.contains(&"golang.org/x/".to_owned()));
        assert!(go
            .trusted_prefixes
            .contains(&"google.golang.org/".to_owned()));
    }

    #[test]
    fn config_with_go_section_deserializes() {
        let toml_str = r#"
            [sentinel.go]
            allowlist = ["github.com/my-org/internal"]
            trusted_prefixes = ["github.com/my-org/"]
        "#;
        let config: SanctumConfig = toml::from_str(toml_str).expect("config with go should parse");
        assert_eq!(
            config.sentinel.go.allowlist,
            vec!["github.com/my-org/internal"]
        );
        assert_eq!(
            config.sentinel.go.trusted_prefixes,
            vec!["github.com/my-org/"]
        );
    }

    #[test]
    fn config_without_go_section_uses_defaults() {
        let toml_str = r"
            [sentinel]
            watch_pth = true
        ";
        let config: SanctumConfig =
            toml::from_str(toml_str).expect("config without go should parse");
        assert!(config.sentinel.go.allowlist.is_empty());
        assert!(!config.sentinel.go.trusted_prefixes.is_empty());
    }

    #[test]
    fn exfiltration_window_clamped_to_upper_bound() {
        let toml_str = r"
            [sentinel.network]
            exfiltration_window_secs = 86400
        ";
        let config: SanctumConfig = toml::from_str(toml_str).expect("config should parse");
        assert_eq!(
            config.sentinel.network.exfiltration_window_secs, 3600,
            "exfiltration_window_secs above 3600 should be clamped to 3600"
        );
    }
}
