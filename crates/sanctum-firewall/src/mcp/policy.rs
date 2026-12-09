//! MCP policy engine.
//!
//! Evaluates MCP tool invocations against a set of configurable rules.
//! Rules use simple glob-style matching to restrict which paths a tool
//! may access.

use sanctum_types::config::{McpCelRule, McpDefaultPolicy};
use serde::{Deserialize, Serialize};

use super::cel::{CelContext, CelDecision, CelEvaluator};
use crate::hooks::protocol::HookDecision;

/// A single policy rule that restricts a tool's access to certain paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    /// The tool name this rule applies to (exact match).
    pub tool: String,
    /// Glob patterns for paths that are restricted.
    /// If a tool's arguments reference a path matching any of these globs,
    /// the invocation is blocked.
    pub restricted_paths: Vec<String>,
}

/// MCP policy configuration.
///
/// Combines glob-based rules (simple path restrictions), per-server policies,
/// and CEL expression rules (advanced logic: payload sizes, tool name patterns, etc.).
#[derive(Debug)]
pub struct McpPolicy {
    rules: Vec<PolicyRule>,
    /// Tracks rules whose `restricted_paths` contained unsupported globs so that
    /// stripping an invalid glob NEVER turns a restriction rule into an unconditional Allow!
    invalid_glob_tools: Vec<String>,
    cel_evaluator: CelEvaluator,
    server_policies:
        std::collections::HashMap<String, sanctum_types::config::McpServerPolicyConfig>,
    fail_closed_on_cel_error: bool,
}

impl McpPolicy {
    /// Create an MCP policy from configuration.
    ///
    /// Normalises all `restricted_paths` globs (expanding `~`/`$HOME`, normalizing
    /// backslashes, and lowercasing so rules match normalized paths on all OSes).
    /// If a rule had non-empty `restricted_paths` and any pattern is unsupported,
    /// that tool is marked fail-closed rather than silently downgraded to an Allow!
    #[must_use]
    pub fn from_config(rules: Vec<PolicyRule>) -> Self {
        let mut invalid_glob_tools = Vec::new();
        let validated_rules = rules
            .into_iter()
            .map(|rule| {
                let mut valid_paths = Vec::with_capacity(rule.restricted_paths.len());
                for pattern in rule.restricted_paths {
                    let norm_pattern = normalize_glob_pattern(&pattern);
                    if is_supported_glob(&norm_pattern) {
                        valid_paths.push(norm_pattern);
                    } else {
                        tracing::warn!(
                            tool = rule.tool,
                            pattern = pattern.as_str(),
                            "unsupported glob pattern in MCP policy — marking tool fail-closed"
                        );
                        invalid_glob_tools.push(rule.tool.clone());
                    }
                }
                PolicyRule {
                    tool: rule.tool,
                    restricted_paths: valid_paths,
                }
            })
            .collect();
        Self {
            rules: validated_rules,
            invalid_glob_tools,
            cel_evaluator: CelEvaluator::new(&[]),
            server_policies: std::collections::HashMap::new(),
            fail_closed_on_cel_error: true,
        }
    }

    /// Create an MCP policy from configuration rules, including optional CEL rules.
    #[must_use]
    pub fn from_config_rules(
        rules: &[sanctum_types::config::McpPolicyRuleConfig],
        cel_rules: &[McpCelRule],
    ) -> Self {
        let policy_rules = rules
            .iter()
            .map(|r| PolicyRule {
                tool: r.tool.clone(),
                restricted_paths: r.restricted_paths.clone(),
            })
            .collect();
        let mut policy = Self::from_config(policy_rules);
        policy.cel_evaluator = CelEvaluator::new(cel_rules);
        policy
    }

    /// Attach Policy Engine v2 server policies and fail-closed CEL behavior.
    #[must_use]
    pub fn with_v2_config(
        mut self,
        servers: std::collections::HashMap<String, sanctum_types::config::McpServerPolicyConfig>,
        fail_closed_on_cel_error: bool,
    ) -> Self {
        self.server_policies = servers;
        self.fail_closed_on_cel_error = fail_closed_on_cel_error;
        self
    }

    /// Evaluate a tool invocation against the policy.
    ///
    /// First checks all path arguments against built-in sensitive path
    /// restrictions (`.ssh/`, `.aws/`, `.gnupg/`, `.env`, `.pth`, etc.).
    /// Then inspects against user-defined rules. Finally, if no rules match,
    /// falls back to `default_policy`.
    #[must_use]
    pub fn evaluate(
        &self,
        tool: &str,
        args: &serde_json::Value,
        default_policy: McpDefaultPolicy,
    ) -> HookDecision {
        self.evaluate_with_reason(tool, args, default_policy).0
    }

    /// Evaluate a tool invocation and report *why* the policy decided as it did.
    ///
    /// The reason is what makes a block actionable: "this tool is not on your
    /// allowlist" and "this tool tried to read `~/.ssh/id_rsa`" call for
    /// completely different responses from the user, and a single generic
    /// message sends them looking in the wrong place.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn evaluate_with_reason(
        &self,
        tool: &str,
        args: &serde_json::Value,
        default_policy: McpDefaultPolicy,
    ) -> (HookDecision, McpDecisionReason) {
        let names = tool_name_aliases(tool);
        let (server_name, short_tool) = extract_mcp_server_and_tool(tool);

        // Determine per-server skipped path keys (no global `source`/`script` blindspot!).
        let skip_keys: Vec<String> = server_name
            .as_deref()
            .and_then(|s| self.server_policies.get(s))
            .map(|sp| sp.skip_path_keys.clone())
            .unwrap_or_default();

        // Extract path-like string values from arguments; fail-closed if JSON exceeds max depth!
        let (raw_paths, depth_exceeded) = extract_path_values_checked(args, &skip_keys);
        if depth_exceeded {
            return (HookDecision::Block, McpDecisionReason::SensitivePath);
        }

        // Normalize paths (expand ~/$HOME, collapse `..`, canonicalize existing symlinks, lowercase).
        let paths: Vec<String> = raw_paths
            .iter()
            .flat_map(|p| normalize_mcp_path_with_symlink(p))
            .collect();

        // Phase 1: Check built-in sensitive path restrictions.
        // These apply to ALL MCP tools regardless of user rules.
        for path in &paths {
            if matches_builtin_restriction(path) {
                return (HookDecision::Block, McpDecisionReason::SensitivePath);
            }
        }

        // Phase 1.5: Fail-closed if any matching rule had an unsupported glob stripped.
        if self.invalid_glob_tools.iter().any(|t| names.contains(t)) {
            return (HookDecision::Block, McpDecisionReason::RestrictedPath);
        }

        // Phase 2: Check per-server Policy v2 rules (`[mcp.servers.<name>]`) AND legacy `mcp_rules`.
        let mut explicit_allow = false;

        let matches_tool = |pattern: &str| {
            let pattern = pattern.to_lowercase();
            glob_matches(&pattern, &short_tool.to_lowercase())
                || names
                    .iter()
                    .any(|name| glob_matches(&pattern, &name.to_lowercase()))
        };
        for sp in self.server_policies.get("*").into_iter().chain(
            server_name
                .as_deref()
                .and_then(|server| self.server_policies.get(server)),
        ) {
            if sp.deny_tools.iter().any(|pat| matches_tool(pat)) {
                return (HookDecision::Block, McpDecisionReason::RestrictedPath);
            }
            for rp in &sp.restricted_paths {
                let pattern = normalize_glob_pattern(rp);
                if !is_supported_glob(&pattern)
                    || paths.iter().any(|path| glob_matches(&pattern, path))
                {
                    return (HookDecision::Block, McpDecisionReason::RestrictedPath);
                }
            }
            if sp.allow_tools.iter().any(|pat| matches_tool(pat)) {
                explicit_allow = true;
            }
        }

        let applicable_rules: Vec<&PolicyRule> = self
            .rules
            .iter()
            .filter(|r| names.contains(&r.tool))
            .collect();

        if !applicable_rules.is_empty() {
            for rule in &applicable_rules {
                for path in &paths {
                    for pattern in &rule.restricted_paths {
                        if glob_matches(pattern, path) {
                            return (HookDecision::Block, McpDecisionReason::RestrictedPath);
                        }
                    }
                }
            }
            // Mark explicitly allowed, but STILL evaluate Phase 3 CEL rules so global
            // CEL deny/warn/ask rules cannot be short-circuited by an mcp_rule!
            explicit_allow = true;
        }

        // Phase 3: CEL expression rules (ALWAYS evaluated, even when Phase 2 matched!).
        if !self.cel_evaluator.is_empty() || self.cel_evaluator.has_compile_errors() {
            let payload_size = serde_json::to_string(args)
                .map(|s| i64::try_from(s.len()).unwrap_or(i64::MAX))
                .unwrap_or(0);

            let mut verdict = CelDecision::NoMatch;
            for name in &names {
                let cel_ctx = CelContext {
                    tool_name: name.clone(),
                    paths: paths.clone(),
                    payload_size,
                };
                match self
                    .cel_evaluator
                    .evaluate_with_fail_mode(&cel_ctx, self.fail_closed_on_cel_error)
                {
                    CelDecision::Deny => {
                        verdict = CelDecision::Deny;
                        break;
                    }
                    CelDecision::Ask => {
                        if verdict != CelDecision::Deny {
                            verdict = CelDecision::Ask;
                        }
                    }
                    CelDecision::Warn => {
                        if matches!(verdict, CelDecision::NoMatch | CelDecision::Allow) {
                            verdict = CelDecision::Warn;
                        }
                    }
                    CelDecision::Allow => {
                        if verdict == CelDecision::NoMatch {
                            verdict = CelDecision::Allow;
                        }
                    }
                    CelDecision::NoMatch => {}
                }
            }

            match verdict {
                CelDecision::Deny => return (HookDecision::Block, McpDecisionReason::CelRule),
                CelDecision::Ask => return (HookDecision::Ask, McpDecisionReason::CelRule),
                CelDecision::Warn => return (HookDecision::Warn, McpDecisionReason::CelRule),
                CelDecision::Allow => return (HookDecision::Allow, McpDecisionReason::CelRule),
                CelDecision::NoMatch => {}
            }
        }

        if explicit_allow {
            return (HookDecision::Allow, McpDecisionReason::ExplicitRule);
        }

        // No glob or CEL rule produced a definitive match — apply default policy.
        let decision = match default_policy {
            McpDefaultPolicy::Allow => HookDecision::Allow,
            McpDefaultPolicy::Warn => HookDecision::Warn,
            McpDefaultPolicy::Ask => HookDecision::Ask,
            McpDefaultPolicy::Deny => HookDecision::Block,
        };
        (decision, McpDecisionReason::DefaultPolicy)
    }
}

/// Why an MCP policy reached its decision.
///
/// A block message built from this tells the user which knob to reach for; a
/// generic "violates path restriction policy" sends someone auditing their
/// tool's arguments when the real answer is that nothing allowlisted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpDecisionReason {
    /// A built-in sensitive path (`~/.ssh/`, `~/.aws/`, a dotenv, …) appeared
    /// in the tool's arguments.
    SensitivePath,
    /// A user-configured rule's `restricted_paths` matched an argument.
    RestrictedPath,
    /// A user-configured rule named this tool and nothing restricted it.
    ExplicitRule,
    /// A CEL rule matched.
    CelRule,
    /// No rule matched; `default_mcp_policy` decided.
    DefaultPolicy,
}

/// Prefix Claude Code puts in front of every MCP tool name.
const CLAUDE_MCP_PREFIX: &str = "mcp__";

/// Every spelling a harness may use for the same MCP tool.
///
/// Claude Code namespaces MCP tools as `mcp__<server>__<tool>`; Grok and Cursor
/// expose the same tool as `<server>__<tool>`, and Cursor sometimes as
/// `<server>.<tool>`. A policy rule is written once, in whichever spelling the
/// user happened to see, and must govern the tool in every harness — otherwise
/// an allowlist silently stops allowing and a denylist silently stops denying
/// the moment the same tool is called from a different agent.
///
/// The first entry is always the name as invoked.
fn tool_name_aliases(tool: &str) -> Vec<String> {
    let mut names = vec![tool.to_owned()];
    let mut push = |name: String| {
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    };

    let dotted = tool.replace('.', "__");
    push(dotted.clone());

    for base in [tool.to_owned(), dotted] {
        match base.strip_prefix(CLAUDE_MCP_PREFIX) {
            Some(stripped) => push(stripped.to_owned()),
            None => push(format!("{CLAUDE_MCP_PREFIX}{base}")),
        }
    }
    names
}

/// Built-in sensitive directory names that are always restricted for MCP tools.
///
/// Matched as path segments — both `/.ssh/` (within path) and paths ending
/// with `/.ssh` (the directory itself) are blocked.
const BUILTIN_SENSITIVE_DIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gcloud",
    ".config/gh",
    ".config/op",
    ".age",
];

/// Built-in sensitive filename suffixes / exact names that are always restricted.
///
/// Entries ending in `/` are treated as directory prefixes: any path that
/// *contains* the entry (i.e., is inside or equal to the directory) is blocked.
/// All other entries use suffix matching.
const BUILTIN_SENSITIVE_FILENAMES: &[&str] = &[
    "/.kube/config",
    "/.npmrc",
    "/.pypirc",
    "/.docker/config.json",
    "/.netrc",
    "/.pgpass",
    "/.my.cnf",
    "/.vault-token",
    "/.terraform.d/credentials.tfrc.json",
    // AI assistant config dotfiles (prompt injection / MCP config poisoning)
    "/.claude.json",
    "/.claude/settings.json",
    "/.claude/settings.local.json",
    "/.claude/commands/",
    "/.cursor/mcp.json",
    "/.cursor/rules/",
    "/.continue/config.json",
    "/.windsurf/mcp.json",
    "/.github/copilot-instructions.md",
    // AI coding assistant config directories — may contain API keys,
    // custom instructions, or session data that should not be exfiltrated.
    "/.copilot/",
    "/.aider/",
    "/.cline/",
    "/.roo/",
    "/.codeium/",
];

/// Check whether a path matches any built-in sensitive restriction.
///
/// Uses direct substring/suffix matching rather than glob patterns for
/// reliability. This is strictly more conservative than glob matching —
/// it blocks more paths, which is the safe direction for security.
fn matches_builtin_restriction(path: &str) -> bool {
    // Normalise to lowercase for case-insensitive matching. On macOS (APFS/HFS+),
    // the filesystem is case-insensitive, so /.SSH/ and /.ssh/ resolve to the
    // same directory. We must block both.
    let path_lower = path.to_lowercase();

    // Check directory segments — match absolute (`/.ssh/`, ends with `/.ssh`)
    // AND relative (`.ssh/...` or bare `.ssh`).
    for dir in BUILTIN_SENSITIVE_DIRS {
        let with_trailing = format!("/{dir}/");
        let as_suffix = format!("/{dir}");
        let rel_prefix = format!("{dir}/");
        if path_lower.contains(&with_trailing)
            || path_lower.ends_with(&as_suffix)
            || path_lower == *dir
            || path_lower.starts_with(&rel_prefix)
        {
            return true;
        }
    }

    // Check filename / directory matches (case-insensitive), including relative forms.
    for name in BUILTIN_SENSITIVE_FILENAMES {
        let rel_name = name.trim_start_matches('/');
        if let Some(without_trailing) = name.strip_suffix('/') {
            let rel_without = without_trailing.trim_start_matches('/');
            if path_lower.contains(name)
                || path_lower.ends_with(without_trailing)
                || path_lower == rel_without
                || path_lower.starts_with(rel_name)
            {
                return true;
            }
        } else if path_lower.ends_with(name) || path_lower == rel_name {
            return true;
        }
    }

    // Protect Sanctum's own config/hooks directory from MCP tampering.
    if path_lower.contains("/.sanctum/")
        || path_lower.ends_with("/.sanctum")
        || path_lower == ".sanctum"
        || path_lower.starts_with(".sanctum/")
    {
        return true;
    }

    // Check bare sensitive filenames (e.g., `id_rsa`, `credentials.json`, `.netrc`)
    // whether passed bare or at the end of a path.
    if let Some(filename) = path_lower.rsplit('/').next() {
        if SENSITIVE_BARE_FILENAMES.contains(&filename) {
            return true;
        }
    }

    // Check .env files: must match exactly "/.env" or "/.env." followed by variant
    // but NOT "/.envrc" or other non-dotenv files.
    // Also handle bare filenames and .env-backup / .env_old variants.
    if let Some(filename) = path_lower.rsplit('/').next() {
        if filename == ".env"
            || filename.starts_with(".env.")
            || filename.starts_with(".env-")
            || filename.starts_with(".env_")
        {
            return true;
        }
    }
    // Handle bare ".env" with no path separator
    if path_lower == ".env"
        || path_lower.starts_with(".env.")
        || path_lower.starts_with(".env-")
        || path_lower.starts_with(".env_")
    {
        return true;
    }

    // Check .pth files (already lowercased, so this catches .PTH too)
    #[allow(clippy::case_sensitive_file_extension_comparisons)]
    if path_lower.ends_with(".pth") {
        return true;
    }
    if let Some(filename) = path_lower.rsplit('/').next() {
        if filename == "sitecustomize.py" || filename == "usercustomize.py" {
            return true;
        }
    }

    false
}

/// Normalise an MCP path for policy matching.
///
/// Performs the following transformations:
/// 1. Expands `~` and `$HOME` at the start of the path to the user's home
///    directory (using `std::env::var("HOME")`). If `HOME` is not set,
///    expansion is skipped.
/// 2. Collapses `.` and `..` segments.
/// 3. Lowercases the result (for case-insensitive matching on macOS).
///
/// This ensures that user-defined MCP rules using `~` patterns correctly
/// match absolute paths supplied by MCP tools.
#[must_use]
pub fn normalize_mcp_path(path: &str) -> String {
    // Step 1: Expand ~ and $HOME
    let expanded = expand_home_mcp(path);

    // Step 1.5: Normalise backslashes to forward slashes (Windows-style paths).
    let expanded = expanded.replace('\\', "/");

    // Step 2: Collapse . and .. segments
    let (root, rest) = split_mcp_path_root(&expanded);
    let mut components: Vec<&str> = Vec::new();
    for component in rest.split('/') {
        match component {
            ".." => {
                components.pop();
            }
            "." | "" => {}
            _ => components.push(component),
        }
    }

    let collapsed = match root {
        Some("/") => format!("/{}", components.join("/")),
        Some(root) if components.is_empty() => format!("{root}/"),
        Some(root) => format!("{root}/{}", components.join("/")),
        None => components.join("/"),
    };

    // Step 3: Lowercase for case-insensitive matching
    collapsed.to_lowercase()
}

fn split_mcp_path_root(path: &str) -> (Option<&str>, &str) {
    let bytes = path.as_bytes();
    if path.starts_with('/') {
        return (Some("/"), path.trim_start_matches('/'));
    }
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        return (Some(&path[..2]), path[3..].trim_start_matches('/'));
    }
    (None, path)
}

/// Expand `~` and `$HOME` to the actual home directory path for MCP paths.
///
/// Falls back to leaving the path unchanged if `HOME` is not set.
fn expand_home_mcp(path: &str) -> String {
    let Some(home) = home_for_mcp_expansion() else {
        return path.to_owned();
    };

    if path == "~" {
        return home;
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return format!("{home}/{rest}");
    }
    if path == "$HOME" {
        return home;
    }
    if let Some(rest) = path.strip_prefix("$HOME/") {
        return format!("{home}/{rest}");
    }

    path.to_owned()
}

fn home_for_mcp_expansion() -> Option<String> {
    std::env::var("HOME")
        .ok()
        .filter(|home| !home.is_empty())
        .or_else(|| {
            std::env::var("USERPROFILE")
                .ok()
                .filter(|home| !home.is_empty())
        })
}

/// Extract string values from a JSON value that look like file paths.
///
/// Recurses into objects and arrays, collecting any string that contains
/// a path separator.
/// Known-sensitive bare filenames that should be detected even without path
/// separators. Catches MCP tool arguments like `{"filename": ".env"}`.
const SENSITIVE_BARE_FILENAMES: &[&str] = &[
    ".env",
    ".netrc",
    ".pgpass",
    ".npmrc",
    ".pypirc",
    ".my.cnf",
    ".vault-token",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials.json",
    "service_account.json",
    "keyfile.json",
    "token.json",
];

/// Extract `(server_name, tool_name)` from `mcp__<server>__<tool>`, `<server>__<tool>`, or `<server>.<tool>`.
#[must_use]
pub fn extract_mcp_server_and_tool(tool: &str) -> (Option<String>, String) {
    let stripped = tool.strip_prefix(CLAUDE_MCP_PREFIX).unwrap_or(tool);
    if let Some((srv, rest)) = stripped.split_once("__") {
        if !srv.is_empty() && !rest.is_empty() {
            return (Some(srv.to_owned()), rest.to_owned());
        }
    }
    if let Some((srv, rest)) = stripped.split_once('.') {
        if !srv.is_empty() && !rest.is_empty() {
            return (Some(srv.to_owned()), rest.to_owned());
        }
    }
    (None, stripped.to_owned())
}

/// Normalise a user-supplied glob pattern: expand `~`/`$HOME`, normalize `\` to `/`,
/// and lowercase so it matches [`normalize_mcp_path`] outputs consistently.
fn normalize_glob_pattern(pattern: &str) -> String {
    expand_home_mcp(pattern).replace('\\', "/").to_lowercase()
}

/// Normalise an MCP path and, if the path exists on disk as a symlink, also return
/// its canonical resolved target so symlinked credential paths cannot bypass policy!
fn normalize_mcp_path_with_symlink(path: &str) -> Vec<String> {
    let norm = normalize_mcp_path(path);
    let mut results = vec![norm];
    let expanded = expand_home_mcp(path);
    if let Ok(canon) = std::fs::canonicalize(&expanded) {
        let canon_norm = normalize_mcp_path(&canon.to_string_lossy());
        if !results.contains(&canon_norm) {
            results.push(canon_norm);
        }
    }
    results
}

fn extract_path_values_checked(
    value: &serde_json::Value,
    skip_keys: &[String],
) -> (Vec<String>, bool) {
    let mut paths = Vec::new();
    let mut depth_exceeded = false;
    collect_path_strings(value, &mut paths, skip_keys, 0, &mut depth_exceeded);
    (paths, depth_exceeded)
}

/// Maximum recursion depth for JSON traversal (defense against stack overflow / evasion).
const MAX_JSON_DEPTH: usize = 32;

fn collect_path_strings(
    value: &serde_json::Value,
    out: &mut Vec<String>,
    skip_keys: &[String],
    depth: usize,
    depth_exceeded: &mut bool,
) {
    if depth > MAX_JSON_DEPTH {
        *depth_exceeded = true;
        return;
    }
    match value {
        serde_json::Value::String(s) => {
            if s.contains('/') || s.contains('\\') {
                out.push(s.clone());
            }
            let s_lower = s.to_lowercase();
            if SENSITIVE_BARE_FILENAMES.iter().any(|f| s_lower == *f)
                || s_lower == ".env"
                || s_lower.starts_with(".env.")
                || s_lower.starts_with(".env-")
                || s_lower.starts_with(".env_")
            {
                out.push(s.clone());
            }
        }
        serde_json::Value::Object(map) => {
            for (key, v) in map {
                // Only skip keys explicitly configured for THIS server via `mcp.servers.<name>.skip_path_keys`.
                if skip_keys.iter().any(|k| k == key) {
                    continue;
                }
                collect_path_strings(v, out, skip_keys, depth + 1, depth_exceeded);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                collect_path_strings(v, out, skip_keys, depth + 1, depth_exceeded);
            }
        }
        _ => {}
    }
}

/// Check whether a glob pattern uses only supported syntax.
///
/// Supported forms: `prefix/**`, `**/suffix`, `prefix*suffix` (single `*`),
/// and exact match (no wildcards). Patterns with multiple `*` characters that
/// don't fit these forms are unsupported.
fn is_supported_glob(pattern: &str) -> bool {
    if !pattern.contains('*') {
        return true; // Exact match — always valid.
    }
    if pattern.ends_with("/**") {
        return true; // prefix/**
    }
    if let Some(suffix) = pattern.strip_prefix("**/") {
        // **/suffix or **/*.ext — the suffix may contain at most one *
        return suffix.chars().filter(|&c| c == '*').count() <= 1;
    }
    // Single * only
    pattern.chars().filter(|&c| c == '*').count() == 1
}

/// Simple glob matching supporting `*` (any sequence within a segment) and
/// `**` (any number of path segments).
///
/// This is intentionally minimal — not a full glob implementation — to avoid
/// `ReDoS` and keep the attack surface small.
fn glob_matches(pattern: &str, path: &str) -> bool {
    // Handle the common case of prefix glob: "/foo/bar/**"
    // Enforce segment boundary so "/etc/ssh/**" does NOT match "/etc/ssh_other/file"!
    if let Some(prefix) = pattern.strip_suffix("/**") {
        let trimmed = prefix.trim_end_matches('/');
        if trimmed.is_empty() {
            return path.starts_with('/');
        }
        return path == trimmed
            || path
                .strip_prefix(trimmed)
                .is_some_and(|rest| rest.starts_with('/'));
    }

    // Handle the common case of extension glob: "**/*.pth"
    if let Some(suffix) = pattern.strip_prefix("**/") {
        // The suffix may itself contain a wildcard (e.g., "*.pth").
        if suffix.contains('*') {
            // Split on '*' and check that the last path component matches.
            let star_parts: Vec<&str> = suffix.split('*').collect();
            if star_parts.len() == 2 {
                let before_star = star_parts.first().copied().unwrap_or("");
                let after_star = star_parts.get(1).copied().unwrap_or("");
                // Match any path component ending with the extension
                // AND whose filename starts with the prefix before the '*'.
                if !path.ends_with(after_star) {
                    return false;
                }
                // Extract the filename (last path component) and verify the prefix.
                let filename = path.rsplit('/').next().unwrap_or(path);
                return before_star.is_empty() || filename.starts_with(before_star);
            }
        }
        return path.ends_with(&format!("/{suffix}")) || path == suffix;
    }

    // Handle single-star within a pattern: "/foo/*/bar"
    if pattern.contains('*') {
        let parts: Vec<&str> = pattern.split('*').collect();
        if parts.len() == 2 {
            let prefix = parts.first().copied().unwrap_or("");
            let suffix = parts.get(1).copied().unwrap_or("");
            return path.len() >= prefix.len() + suffix.len()
                && path.starts_with(prefix)
                && path.ends_with(suffix);
        }
        // Multiple wildcards beyond the supported single-star form.
        // Return false rather than falling through to exact match, which would
        // silently fail to glob-match anything. This is a security-relevant
        // correctness issue: a pattern like "/foo/*/bar/*.txt" should never
        // match only the literal string "/foo/*/bar/*.txt".
        // Kani cannot compile tracing's subscriber unwind handling. The
        // verification target is the matching decision returned below.
        #[cfg(not(kani))]
        tracing::warn!(
            pattern = pattern,
            path = path,
            "glob pattern with multiple wildcards is not supported; treating as non-match"
        );
        return false;
    }

    // Exact match fallback — only reached for patterns without any wildcards.
    pattern == path
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn empty_policy_allows_everything() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "any_tool",
            &json!({"path": "/etc/passwd"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Allow);
    }

    #[test]
    fn blocks_restricted_path() {
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/home/user/.ssh/**".to_owned()],
        }]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.ssh/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn allows_unrestricted_path() {
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/home/user/.ssh/**".to_owned()],
        }]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/project/src/main.rs"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Allow);
    }

    #[test]
    fn allows_different_tool() {
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/tmp/restricted/**".to_owned()],
        }]);
        // Rule is for read_file, not write_file — write_file should be allowed
        // (using a non-sensitive path to avoid built-in restrictions)
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/tmp/restricted/secret.dat"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Allow);
    }

    #[test]
    fn blocks_extension_glob() {
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "write_file".to_owned(),
            restricted_paths: vec!["**/*.pth".to_owned()],
        }]);
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/usr/lib/python3/site-packages/evil.pth"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn blocks_exact_path() {
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/etc/shadow".to_owned()],
        }]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/etc/shadow"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn multiple_rules_for_same_tool() {
        let policy = McpPolicy::from_config(vec![
            PolicyRule {
                tool: "read_file".to_owned(),
                restricted_paths: vec!["/home/user/.ssh/**".to_owned()],
            },
            PolicyRule {
                tool: "read_file".to_owned(),
                restricted_paths: vec!["/home/user/.aws/**".to_owned()],
            },
        ]);
        let decision1 = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.ssh/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        let decision2 = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.aws/credentials"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision1, HookDecision::Block);
        assert_eq!(decision2, HookDecision::Block);
    }

    #[test]
    fn extracts_paths_from_nested_json() {
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "complex_tool".to_owned(),
            restricted_paths: vec!["/secret/**".to_owned()],
        }]);
        let decision = policy.evaluate(
            "complex_tool",
            &json!({"nested": {"deep": {"path": "/secret/key.pem"}}}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn glob_prefix_match_works() {
        assert!(glob_matches("/home/user/.ssh/**", "/home/user/.ssh/id_rsa"));
        assert!(glob_matches(
            "/home/user/.ssh/**",
            "/home/user/.ssh/known_hosts"
        ));
        assert!(!glob_matches(
            "/home/user/.ssh/**",
            "/home/user/project/file.txt"
        ));
    }

    #[test]
    fn glob_suffix_match_works() {
        assert!(glob_matches("**/*.pth", "/usr/lib/python3/evil.pth"));
        assert!(glob_matches("**/*.pth", "/some/deep/path/file.pth"));
        assert!(!glob_matches("**/*.pth", "/some/path/file.py"));
    }

    #[test]
    fn test_from_config_rules() {
        use sanctum_types::config::McpPolicyRuleConfig;

        let config_rules = vec![
            McpPolicyRuleConfig {
                tool: "read_file".to_owned(),
                restricted_paths: vec!["/home/user/.ssh/**".to_owned()],
            },
            McpPolicyRuleConfig {
                tool: "write_file".to_owned(),
                restricted_paths: vec!["**/*.pth".to_owned()],
            },
        ];

        let policy = McpPolicy::from_config_rules(&config_rules, &[]);

        // read_file accessing .ssh should be blocked
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.ssh/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);

        // write_file writing a .pth should be blocked
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/usr/lib/python3/evil.pth"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);

        // read_file accessing a normal file should be allowed
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/project/main.rs"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Allow);
    }

    #[test]
    fn multi_star_pattern_does_not_silently_match_exact() {
        // Patterns with multiple wildcards (beyond the supported forms) must NOT
        // silently fall through to exact-match. Before the fix, "/foo/*/bar/*.txt"
        // would only match the literal string "/foo/*/bar/*.txt" — never a real path.
        assert!(!glob_matches("/foo/*/bar/*.txt", "/foo/*/bar/*.txt"));
        assert!(!glob_matches("/foo/*/bar/*.txt", "/foo/x/bar/baz.txt"));
        assert!(!glob_matches("/a/*/b/*", "/a/x/b/y"));
    }

    #[test]
    fn single_star_pattern_still_works() {
        // Single-star matches any substring between prefix and suffix.
        // This is intentionally broader than segment-only matching — for a security
        // blocklist, matching too broadly (blocking more paths) is the safe direction.
        assert!(glob_matches("/foo/*/bar", "/foo/anything/bar"));
        assert!(glob_matches("/usr/*/bin", "/usr/local/bin"));
        assert!(glob_matches("/etc/*", "/etc/passwd"));
        assert!(!glob_matches("/foo/*/bar", "/baz/anything/bar"));
    }

    #[test]
    fn glob_double_star_with_prefix_wildcard() {
        // Pattern **/config*.json should match files whose name starts with "config"
        // and ends with ".json", but NOT arbitrary .json files.
        assert!(glob_matches("**/config*.json", "/home/config-dev.json"));
        assert!(glob_matches("**/config*.json", "/home/user/config.json"));
        assert!(glob_matches(
            "**/config*.json",
            "/home/user/config_prod.json"
        ));
        assert!(!glob_matches("**/config*.json", "/home/random.json"));
        assert!(!glob_matches("**/config*.json", "/home/user/settings.json"));
    }

    #[test]
    fn glob_double_star_env_does_not_match_envrc() {
        assert!(!glob_matches("**/.env", "/home/user/.envrc"));
        assert!(glob_matches("**/.env", "/home/user/.env"));
    }

    #[test]
    fn unsupported_patterns_are_rejected_at_load_time() {
        // Patterns with multiple wildcards that don't match /**  or **/
        // should be stripped from the policy at load time with a warning,
        // not silently ignored at match time.
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec![
                "/home/user/.ssh/**".to_owned(), // valid — kept
                "/foo/*/bar/*.txt".to_owned(),   // invalid — stripped
                "**/*.pth".to_owned(),           // valid — kept
            ],
        }]);
        // The invalid pattern should have been removed
        assert_eq!(policy.rules[0].restricted_paths.len(), 2);
        assert_eq!(policy.rules[0].restricted_paths[0], "/home/user/.ssh/**");
        assert_eq!(policy.rules[0].restricted_paths[1], "**/*.pth");
    }

    // ---- built-in sensitive path restriction tests ----

    #[test]
    fn builtin_blocks_ssh_with_no_rules() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "any_tool",
            &json!({"path": "/home/user/.ssh/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            "built-in should block .ssh paths even with no rules"
        );
    }

    #[test]
    fn builtin_blocks_aws_credentials() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.aws/credentials"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_blocks_gnupg() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.gnupg/secring.gpg"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_blocks_env_file() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/app/project/.env"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_blocks_env_dotfile_variants() {
        let policy = McpPolicy::from_config(vec![]);
        for env_file in &[".env.local", ".env.production", ".env.staging"] {
            let decision = policy.evaluate(
                "read_file",
                &json!({"path": format!("/app/{env_file}")}),
                McpDefaultPolicy::Allow,
            );
            assert_eq!(decision, HookDecision::Block, "should block {env_file}");
        }
    }

    #[test]
    fn builtin_blocks_pth_files() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/usr/lib/python3/site-packages/evil.pth"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_blocks_sitecustomize() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/usr/lib/python3/site-packages/sitecustomize.py"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_blocks_kube_config() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.kube/config"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_allows_normal_paths() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/project/src/main.rs"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Allow,
            "normal paths should not be blocked by built-in restrictions"
        );
    }

    #[test]
    fn builtin_blocks_before_user_rules() {
        // Even with user rules that would allow a path, built-in restrictions
        // take precedence.
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/tmp/**".to_owned()], // Only restricts /tmp
        }]);

        // .ssh should be blocked by built-in even though user rule doesn't mention it
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.ssh/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_blocks_ssh_directory_no_trailing_slash() {
        // Path to the directory itself (no trailing slash) should be blocked
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.ssh"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".ssh directory path without trailing slash should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_netrc() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.netrc"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_blocks_pgpass() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.pgpass"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_blocks_vault_token() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.vault-token"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_does_not_match_env_in_middle_of_filename() {
        // ".env" should only match the exact filename, not substrings like ".envrc"
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.envrc"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Allow,
            ".envrc should not be blocked by .env pattern"
        );
    }

    #[test]
    fn builtin_blocks_case_variations_on_macos() {
        // macOS APFS/HFS+ is case-insensitive. .SSH must be blocked.
        let policy = McpPolicy::from_config(vec![]);
        for path in &[
            "/home/user/.SSH/id_rsa",
            "/home/user/.Ssh/config",
            "/home/user/.AWS/credentials",
            "/home/user/.GNUPG/secring.gpg",
        ] {
            let decision =
                policy.evaluate("read_file", &json!({"path": path}), McpDefaultPolicy::Allow);
            assert_eq!(
                decision,
                HookDecision::Block,
                "case variation {path} should be blocked"
            );
        }
    }

    #[test]
    fn builtin_blocks_env_backup_variants() {
        let policy = McpPolicy::from_config(vec![]);
        for filename in &[".env-backup", ".env_old", ".env-production-bak"] {
            let decision = policy.evaluate(
                "read_file",
                &json!({"path": format!("/app/{filename}")}),
                McpDefaultPolicy::Allow,
            );
            assert_eq!(
                decision,
                HookDecision::Block,
                "{filename} should be blocked"
            );
        }
    }

    #[test]
    fn builtin_blocks_uppercase_pth() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/usr/lib/python3/evil.PTH"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".PTH (uppercase) should be blocked on case-insensitive filesystems"
        );
    }

    // ---- default MCP policy tests ----

    #[test]
    fn unmatched_tool_allowed_by_default() {
        // No rules at all, default policy is Allow — tool should be allowed.
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "some_tool",
            &json!({"arg": "value"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Allow);
    }

    #[test]
    fn unmatched_tool_warned_when_policy_warn() {
        // No rules at all, default policy is Warn — tool should get Warn.
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "some_tool",
            &json!({"arg": "value"}),
            McpDefaultPolicy::Warn,
        );
        assert_eq!(decision, HookDecision::Warn);
    }

    #[test]
    fn unmatched_tool_blocked_when_policy_deny() {
        // No rules at all, default policy is Deny — tool should be blocked.
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "some_tool",
            &json!({"arg": "value"}),
            McpDefaultPolicy::Deny,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn matched_tool_with_non_restricted_path_is_allowed() {
        // An explicit rule for a tool is an explicit allow for that tool.
        // Paths matching restricted patterns are blocked; non-matching paths
        // are allowed regardless of the default policy.  This enables the
        // pattern: `default_mcp_policy = "deny"` + explicit rules for
        // specific tools = "deny-by-default, allow configured tools."
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/home/user/.ssh/**".to_owned()],
        }]);

        // Path does NOT match restricted pattern — tool is explicitly configured → allow.
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/project/main.rs"}),
            McpDefaultPolicy::Deny,
        );
        assert_eq!(
            decision,
            HookDecision::Allow,
            "non-restricted path on configured tool should be allowed"
        );

        // Same with Allow default — also allowed.
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/project/main.rs"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Allow,
            "non-restricted path should be allowed"
        );

        // Path DOES match restricted pattern — should be blocked regardless of default.
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.ssh/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            "restricted path should be blocked even with Allow default"
        );
    }

    #[test]
    fn unmatched_tool_with_rules_for_other_tools_uses_default() {
        // Rules exist but for a different tool — the queried tool is unmatched.
        // Using non-sensitive paths to test default policy without built-in blocking.
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["/tmp/restricted/**".to_owned()],
        }]);

        // write_file has no rules, so default policy applies.
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/tmp/some/data.txt"}),
            McpDefaultPolicy::Warn,
        );
        assert_eq!(
            decision,
            HookDecision::Warn,
            "unmatched tool should use default policy (Warn)"
        );

        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/tmp/some/data.txt"}),
            McpDefaultPolicy::Deny,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            "unmatched tool should use default policy (Deny)"
        );
    }
}

#[cfg(kani)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(3)]
    fn glob_matches_exact_match_works() {
        // Symbolic strings make Rust's pattern-search internals too expensive
        // for the release gate. These representative exact-match cases protect
        // the security contract, while unit/property tests exercise breadth.
        assert!(glob_matches("a", "a"));
        assert!(!glob_matches("a", "b"));
        assert!(!glob_matches("a", "aa"));
    }

    #[test]
    fn extract_path_values_catches_bare_env_filename() {
        let val = serde_json::json!({"filename": ".env"});
        let paths = extract_path_values(&val);
        assert!(
            paths.iter().any(|p| p == ".env"),
            "should extract bare .env filename"
        );
    }

    #[test]
    fn extract_path_values_catches_bare_netrc() {
        let val = serde_json::json!({"file": ".netrc"});
        let paths = extract_path_values(&val);
        assert!(
            paths.iter().any(|p| p == ".netrc"),
            "should extract bare .netrc filename"
        );
    }

    #[test]
    fn extract_path_values_catches_bare_id_rsa() {
        let val = serde_json::json!({"filename": "id_rsa"});
        let paths = extract_path_values(&val);
        assert!(
            paths.iter().any(|p| p == "id_rsa"),
            "should extract bare id_rsa filename"
        );
    }

    #[test]
    fn extract_path_values_catches_bare_credentials_json() {
        let val = serde_json::json!({"file": "credentials.json"});
        let paths = extract_path_values(&val);
        assert!(
            paths.iter().any(|p| p == "credentials.json"),
            "should extract bare credentials.json filename"
        );
    }

    #[test]
    fn extract_path_values_ignores_normal_strings() {
        let val = serde_json::json!({"name": "hello.txt"});
        let paths = extract_path_values(&val);
        assert!(paths.is_empty(), "normal filenames should not be extracted");
    }

    #[test]
    fn extract_path_values_skips_code_key() {
        // The "code" key contains JavaScript source code, not file paths.
        // Scanning it for paths produces false positives from URL literals,
        // regex patterns, and division operators.
        let val = serde_json::json!({
            "code": "async () => { return forge.callTool('narsil', 'scan', { path: '/Users/test/.ssh/id_rsa' }); }"
        });
        let paths = extract_path_values(&val);
        assert!(
            paths.is_empty(),
            "code parameter should be skipped: {paths:?}"
        );
    }

    #[test]
    fn extract_path_values_still_checks_non_code_keys() {
        // Non-code keys containing paths should still be extracted
        let val = serde_json::json!({
            "file_path": "/home/user/.ssh/id_rsa",
            "code": "async () => { return 42; }"
        });
        let paths = extract_path_values(&val);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], "/home/user/.ssh/id_rsa");
    }

    #[test]
    fn collect_path_strings_respects_depth_limit() {
        // Build a deeply nested JSON structure
        let mut val = serde_json::json!("/secret/path");
        for _ in 0..50 {
            val = serde_json::json!({"nested": val});
        }
        let paths = extract_path_values(&val);
        // The path should NOT be found because it's deeper than MAX_JSON_DEPTH (32)
        assert!(
            paths.is_empty(),
            "paths beyond depth limit should not be extracted"
        );
    }

    #[test]
    fn collect_path_strings_finds_paths_within_depth_limit() {
        // Build JSON nested to depth 10 (within limit)
        let mut val = serde_json::json!("/secret/path");
        for _ in 0..10 {
            val = serde_json::json!({"nested": val});
        }
        let paths = extract_path_values(&val);
        assert!(
            paths.iter().any(|p| p == "/secret/path"),
            "paths within depth limit should be extracted"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod expanded_policy_tests {
    use super::*;
    use sanctum_types::config::McpDefaultPolicy;
    use serde_json::json;

    // ---- AI config dotfile builtin restriction tests ----

    #[test]
    fn builtin_blocks_claude_json() {
        assert!(
            matches_builtin_restriction("/home/user/.claude.json"),
            "/.claude.json should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_claude_settings_json() {
        assert!(
            matches_builtin_restriction("/home/user/.claude/settings.json"),
            "/.claude/settings.json should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_cursor_mcp_json() {
        assert!(
            matches_builtin_restriction("/home/user/.cursor/mcp.json"),
            "/.cursor/mcp.json should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_continue_config_json() {
        assert!(
            matches_builtin_restriction("/home/user/.continue/config.json"),
            "/.continue/config.json should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_windsurf_mcp_json() {
        assert!(
            matches_builtin_restriction("/home/user/.windsurf/mcp.json"),
            "/.windsurf/mcp.json should be blocked"
        );
    }

    #[test]
    fn path_traversal_blocked_by_builtin_ssh_restriction() {
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "read_file".to_owned(),
            restricted_paths: vec!["~/.ssh/**".to_owned()],
        }]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/project/../../.ssh/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            "path traversal containing /.ssh/ should be blocked by built-in restriction"
        );
    }

    #[test]
    fn path_normalization_collapses_traversal() {
        let normalized = normalize_mcp_path("/home/user/project/../../.ssh/id_rsa");
        assert_eq!(normalized, "/home/.ssh/id_rsa");
    }

    #[test]
    fn path_normalization_lowercases() {
        let normalized = normalize_mcp_path("/home/user/.SSH/id_rsa");
        assert_eq!(normalized, "/home/user/.ssh/id_rsa");
    }

    #[test]
    fn path_normalization_collapses_dot() {
        let normalized = normalize_mcp_path("/home/user/./project/./../.ssh/id_rsa");
        assert_eq!(normalized, "/home/user/.ssh/id_rsa");
    }

    #[test]
    fn builtin_blocks_claude_settings() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/home/user/.claude/settings.local.json"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".claude/settings.local.json should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_claude_commands() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/home/user/.claude/commands/evil.md"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".claude/commands/ should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_copilot_instructions() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/project/.github/copilot-instructions.md"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".github/copilot-instructions.md should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_cursor_rules() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/project/.cursor/rules/evil.mdc"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".cursor/rules/ should be blocked"
        );
    }

    #[test]
    fn case_insensitive_builtin_blocks_uppercase_ssh() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.SSH/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            "case-insensitive .SSH should be blocked"
        );
    }

    // ---- AI dotfile directory restriction tests ----

    #[test]
    fn builtin_blocks_copilot_config() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.copilot/settings.json"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".copilot/ directory should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_aider_config() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.aider/state"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".aider/ directory should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_cline_config() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.cline/settings.json"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".cline/ directory should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_roo_config() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.roo/keys.json"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".roo/ directory should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_codeium_config() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.codeium/config.json"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".codeium/ directory should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_ai_dotfile_dir_itself() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.copilot"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".copilot directory path (no trailing slash) should be blocked"
        );
    }

    #[test]
    fn builtin_blocks_ai_dotfile_case_insensitive() {
        let policy = McpPolicy::from_config(vec![]);
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.COPILOT/config.json"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            ".COPILOT (uppercase) should be blocked"
        );
    }

    // ---- normalize_mcp_path tests ----

    #[test]
    fn normalize_mcp_path_expands_tilde() {
        let result = normalize_mcp_path("~/docs/file.txt");
        if let Some(home) = home_for_mcp_expansion() {
            let home = home.replace('\\', "/").to_lowercase();
            let expected = format!("{home}/docs/file.txt");
            assert_eq!(result, expected);
        } else {
            assert_eq!(result, "~/docs/file.txt");
        }
    }

    #[test]
    fn normalize_mcp_path_expands_dollar_home() {
        let input = format!("{}{}", "$", "HOME/projects/code");
        let result = normalize_mcp_path(&input);
        if let Some(home) = home_for_mcp_expansion() {
            let home = home.replace('\\', "/").to_lowercase();
            let expected = format!("{home}/projects/code");
            assert_eq!(result, expected);
        } else {
            assert_eq!(result, "$home/projects/code");
        }
    }

    #[test]
    fn normalize_mcp_path_collapses_dot_segments() {
        let result = normalize_mcp_path("/home/user/./project/../data/key");
        assert_eq!(result, "/home/user/data/key");
    }

    #[test]
    fn normalize_mcp_path_lowercases() {
        let result = normalize_mcp_path("/Home/User/Data/Key");
        assert_eq!(result, "/home/user/data/key");
    }

    #[test]
    fn normalize_mcp_path_bare_tilde() {
        let result = normalize_mcp_path("~");
        if let Some(home) = home_for_mcp_expansion() {
            assert_eq!(result, home.replace('\\', "/").to_lowercase());
        } else {
            assert_eq!(result, "~");
        }
    }

    #[test]
    fn normalize_mcp_path_absolute_unchanged() {
        let result = normalize_mcp_path("/usr/local/bin");
        assert_eq!(result, "/usr/local/bin");
    }

    #[test]
    fn normalize_mcp_path_tilde_in_middle_not_expanded() {
        let result = normalize_mcp_path("/some/path/~file");
        assert_eq!(result, "/some/path/~file");
    }

    #[test]
    fn test_normalize_mcp_path_backslash() {
        // Windows-style backslashes should be normalised to forward slashes.
        let result = normalize_mcp_path("\\.ssh\\id_rsa");
        assert!(
            !result.contains('\\'),
            "backslashes should be converted to forward slashes, got: {result}"
        );
        assert_eq!(result, "/.ssh/id_rsa");
    }

    #[test]
    fn normalize_mcp_path_preserves_windows_drive_root() {
        let result = normalize_mcp_path(r"C:\Users\dev\..\..\Windows\System32");
        assert_eq!(result, "c:/windows/system32");
    }

    // ── CEL policy integration tests ──────────────────────────────────────

    #[test]
    fn cel_rule_blocks_matching_tool() {
        use sanctum_types::config::{CelRuleAction, McpCelRule};

        let cel_rules = vec![McpCelRule {
            expression: r#"tool_name == "dangerous_tool""#.to_owned(),
            action: CelRuleAction::Deny,
            ..Default::default()
        }];
        let policy = McpPolicy::from_config_rules(&[], &cel_rules);

        let decision = policy.evaluate(
            "dangerous_tool",
            &json!({"path": "/tmp/file"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn cel_rule_allows_non_matching_tool() {
        use sanctum_types::config::{CelRuleAction, McpCelRule};

        let cel_rules = vec![McpCelRule {
            expression: r#"tool_name == "dangerous_tool""#.to_owned(),
            action: CelRuleAction::Deny,
            ..Default::default()
        }];
        let policy = McpPolicy::from_config_rules(&[], &cel_rules);

        let decision = policy.evaluate(
            "safe_tool",
            &json!({"path": "/tmp/file"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Allow);
    }

    #[test]
    fn cel_rule_warns_on_match() {
        use sanctum_types::config::{CelRuleAction, McpCelRule};

        let cel_rules = vec![McpCelRule {
            expression: r#"tool_name.startsWith("database_")"#.to_owned(),
            action: CelRuleAction::Warn,
            ..Default::default()
        }];
        let policy = McpPolicy::from_config_rules(&[], &cel_rules);

        let decision = policy.evaluate("database_query", &json!({}), McpDefaultPolicy::Allow);
        assert_eq!(decision, HookDecision::Warn);
    }

    #[test]
    fn cel_payload_size_blocks_large_payloads() {
        use sanctum_types::config::{CelRuleAction, McpCelRule};

        let cel_rules = vec![McpCelRule {
            expression: "payload_size > 100".to_owned(),
            action: CelRuleAction::Deny,
            ..Default::default()
        }];
        let policy = McpPolicy::from_config_rules(&[], &cel_rules);

        // Large payload should be blocked
        let large_args = json!({"data": "x".repeat(200)});
        let decision = policy.evaluate("any_tool", &large_args, McpDefaultPolicy::Allow);
        assert_eq!(decision, HookDecision::Block);

        // Small payload should be allowed
        let small_args = json!({"data": "x"});
        let decision = policy.evaluate("any_tool", &small_args, McpDefaultPolicy::Allow);
        assert_eq!(decision, HookDecision::Allow);
    }

    #[test]
    fn glob_rules_evaluated_before_cel_rules() {
        use sanctum_types::config::{CelRuleAction, McpCelRule, McpPolicyRuleConfig};

        let glob_rules = vec![McpPolicyRuleConfig {
            tool: "write_file".to_owned(),
            restricted_paths: vec!["**/*.pth".to_owned()],
        }];
        let cel_rules = vec![McpCelRule {
            expression: r#"tool_name == "write_file""#.to_owned(),
            action: CelRuleAction::Allow,
            ..Default::default()
        }];
        let policy = McpPolicy::from_config_rules(&glob_rules, &cel_rules);

        // Glob block should take priority over CEL allow
        let decision = policy.evaluate(
            "write_file",
            &json!({"path": "/tmp/evil.pth"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn builtin_restrictions_override_cel_allow() {
        use sanctum_types::config::{CelRuleAction, McpCelRule};

        let cel_rules = vec![McpCelRule {
            expression: r#"tool_name == "read_file""#.to_owned(),
            action: CelRuleAction::Allow,
            ..Default::default()
        }];
        let policy = McpPolicy::from_config_rules(&[], &cel_rules);

        // Built-in .ssh block should override CEL allow
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/home/user/.ssh/id_rsa"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(decision, HookDecision::Block);
    }

    #[test]
    fn default_deny_applies_when_cel_rules_exist_but_dont_match() {
        // Regression test for the policy bypass bug:
        // Having CEL rules should NOT override the default deny policy
        // for tools that don't match any rule.
        use sanctum_types::config::{CelRuleAction, McpCelRule};

        let cel_rules = vec![McpCelRule {
            expression: r#"tool_name == "write_file""#.to_owned(),
            action: CelRuleAction::Deny,
            ..Default::default()
        }];
        let policy = McpPolicy::from_config_rules(&[], &cel_rules);

        // "read_file" doesn't match the CEL rule -> should fall through to default
        let decision = policy.evaluate(
            "read_file",
            &json!({"path": "/tmp/safe.txt"}),
            McpDefaultPolicy::Deny,
        );
        assert_eq!(decision, HookDecision::Block); // Default deny should apply
    }

    // ---- Cross-harness tool-name aliasing ----

    #[test]
    fn aliases_cover_both_mcp_spellings() {
        let names = tool_name_aliases("mcp__narsil__find_symbols");
        assert_eq!(names[0], "mcp__narsil__find_symbols");
        assert!(names.iter().any(|n| n == "narsil__find_symbols"));

        let names = tool_name_aliases("narsil__find_symbols");
        assert!(names.iter().any(|n| n == "mcp__narsil__find_symbols"));
    }

    #[test]
    fn aliases_normalise_dotted_cursor_names() {
        let names = tool_name_aliases("narsil.find_symbols");
        assert!(names.iter().any(|n| n == "narsil__find_symbols"));
        assert!(names.iter().any(|n| n == "mcp__narsil__find_symbols"));
    }

    #[test]
    fn glob_rule_written_for_claude_matches_grok_tool_name() {
        // The user allowlists `mcp__forge__search` after seeing it in Claude
        // Code; Grok invokes the same tool as `forge__search`.
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "mcp__forge__search".to_owned(),
            restricted_paths: vec![],
        }]);
        let decision = policy.evaluate(
            "forge__search",
            &json!({"query": "x"}),
            McpDefaultPolicy::Deny,
        );
        assert_eq!(
            decision,
            HookDecision::Allow,
            "an allowlisted tool must stay allowed under Grok's naming"
        );
    }

    #[test]
    fn glob_rule_restriction_still_applies_across_spellings() {
        let policy = McpPolicy::from_config(vec![PolicyRule {
            tool: "mcp__fs__write".to_owned(),
            restricted_paths: vec!["/etc/**".to_owned()],
        }]);
        let decision = policy.evaluate(
            "fs__write",
            &json!({"path": "/etc/passwd"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            "a restriction must not be dodged by using another spelling"
        );
    }

    #[test]
    fn cel_allow_rule_matches_grok_tool_name() {
        use sanctum_types::config::{CelRuleAction, McpCelRule};

        let cel_rules = vec![McpCelRule {
            expression: r#"tool_name.startsWith("mcp__narsil__")"#.to_owned(),
            action: CelRuleAction::Allow,
            ..Default::default()
        }];
        let policy = McpPolicy::from_config_rules(&[], &cel_rules);
        let decision = policy.evaluate(
            "narsil__find_symbols",
            &json!({"pattern": "foo"}),
            McpDefaultPolicy::Deny,
        );
        assert_eq!(decision, HookDecision::Allow);
    }

    #[test]
    fn cel_deny_rule_wins_over_an_allow_on_another_alias() {
        use sanctum_types::config::{CelRuleAction, McpCelRule};

        let cel_rules = vec![
            McpCelRule {
                expression: r#"tool_name.startsWith("mcp__")"#.to_owned(),
                action: CelRuleAction::Allow,
                ..Default::default()
            },
            McpCelRule {
                expression: r#"tool_name == "danger__exec""#.to_owned(),
                action: CelRuleAction::Deny,
                ..Default::default()
            },
        ];
        let policy = McpPolicy::from_config_rules(&[], &cel_rules);
        let decision = policy.evaluate(
            "mcp__danger__exec",
            &json!({"cmd": "rm"}),
            McpDefaultPolicy::Allow,
        );
        assert_eq!(
            decision,
            HookDecision::Block,
            "the strictest verdict across aliases must win"
        );
    }
}
