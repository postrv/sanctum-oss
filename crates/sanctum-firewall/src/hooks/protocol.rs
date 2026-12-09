//! Hook protocol types.
//!
//! Defines the input/output data structures for Claude Code tool-call hooks.
//! These types are serialisation-friendly and used across all hook handlers.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::dummy_registry::DummyRegistry;
use crate::known_secrets::KnownSecretsDenylist;

/// Runtime-only secret policy context loaded by the hook process.
///
/// This is skipped during hook JSON deserialisation so a repository or tool
/// invocation cannot inject its own registry/denylist.
#[derive(Debug, Clone, Default)]
pub struct SecretPolicyContext {
    /// Registered shape-valid dummy secrets.
    pub dummy_registry: DummyRegistry,
    /// Known-real local secret HMAC denylist.
    pub known_secrets: KnownSecretsDenylist,
    /// Local HMAC key for known-secret checks.
    pub hmac_key: Option<Zeroizing<Vec<u8>>>,
}

/// Input to a hook handler, describing the tool invocation being evaluated.
///
/// Claude Code sends `snake_case` (`tool_name`, `tool_input`, `tool_response`);
/// Grok CLI sends the same event in camelCase (`toolName`, `toolInput`,
/// `toolResult`); Cursor spreads it across per-event fields and is rewritten
/// into this shape by [`crate::hooks::harness::normalise_payload`] before it
/// gets here. All three are accepted — a harness whose payload fails to
/// deserialise is blocked fail-closed, so a missing alias silently denies every
/// tool call in that harness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookInput {
    /// The name of the tool being invoked (e.g., "bash", "write", "read").
    #[serde(alias = "toolName")]
    pub tool_name: String,
    /// The JSON arguments passed to the tool.
    #[serde(alias = "toolInput")]
    pub tool_input: serde_json::Value,
    /// The tool's result, present on post-tool events.
    ///
    /// Claude Code calls this `tool_response`, Grok calls it `toolResult`, and
    /// Cursor's `output`/`tool_output` is folded into the same shape upstream.
    /// Post-hooks scan it for leaked credentials and API spend, so a payload
    /// whose output lands nowhere leaves those checks reading an empty string.
    #[serde(
        default,
        alias = "toolResult",
        alias = "toolResponse",
        alias = "tool_result"
    )]
    pub tool_response: serde_json::Value,
    /// Optional AI firewall configuration. When `None`, all checks are active.
    /// Injected by the CLI before calling hook functions — not deserialized from JSON.
    #[serde(skip)]
    pub config: Option<sanctum_types::config::AiFirewallConfig>,
    /// Optional full Sanctum configuration (Policy Engine v2: unified rules, exceptions,
    /// fail modes, custom secret patterns, custom paths, MCP server policies, packages).
    #[serde(skip)]
    pub full_config: Option<sanctum_types::config::SanctumConfig>,
    /// SHA-256 hashes of known-safe high-entropy strings that should be
    /// excluded from entropy-based credential detection.
    /// Loaded from `$DATA_DIR/entropy_allowlist.txt` at runtime.
    #[serde(skip)]
    pub entropy_allowlist: Vec<String>,
    /// Runtime-only policy for distinguishing known-real and dummy secrets.
    #[serde(skip, default)]
    pub secret_policy: SecretPolicyContext,
    /// Agent harness name (e.g. `"claude"`, `"cursor"`, `"grok"`, `"codex"`, `"gemini"`).
    #[serde(skip, default)]
    pub harness: Option<String>,
}

/// Output from a hook handler, containing the policy decision and optional message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookOutput {
    /// The policy decision for this tool invocation.
    pub decision: HookDecision,
    /// Optional human-readable message explaining the decision.
    pub message: Option<String>,
}

/// A hook policy decision, ordered from least strict to most strict (`Allow < Warn < Ask < Block`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookDecision {
    /// Allow the tool invocation to proceed.
    Allow,
    /// Allow but warn the user about potential risks.
    Warn,
    /// Pause and ask the developer for explicit interactive confirmation.
    Ask,
    /// Block the tool invocation entirely.
    Block,
}

impl HookOutput {
    /// Create an Allow decision with no message.
    #[must_use]
    pub const fn allow() -> Self {
        Self {
            decision: HookDecision::Allow,
            message: None,
        }
    }

    /// Create a Warn decision with an explanatory message.
    #[must_use]
    pub fn warn(message: impl Into<String>) -> Self {
        Self {
            decision: HookDecision::Warn,
            message: Some(message.into()),
        }
    }

    /// Create an Ask decision prompting the developer interactively.
    #[must_use]
    pub fn ask(message: impl Into<String>) -> Self {
        Self {
            decision: HookDecision::Ask,
            message: Some(message.into()),
        }
    }

    /// Create a Block decision with an explanatory message.
    #[must_use]
    pub fn block(message: impl Into<String>) -> Self {
        Self {
            decision: HookDecision::Block,
            message: Some(message.into()),
        }
    }

    /// Convert a [`sanctum_types::config::PolicyAction`] into a [`HookOutput`].
    #[must_use]
    pub fn from_policy_action(
        action: sanctum_types::config::PolicyAction,
        message: impl Into<String>,
    ) -> Self {
        use sanctum_types::config::PolicyAction;
        match action {
            PolicyAction::Allow | PolicyAction::Log => Self::allow(),
            PolicyAction::Warn => Self::warn(message),
            PolicyAction::Ask => Self::ask(message),
            PolicyAction::Redact | PolicyAction::Block | PolicyAction::Quarantine => {
                Self::block(message)
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::HookInput;

    #[test]
    fn deserialises_claude_code_snake_case_payload() {
        let input: HookInput = serde_json::from_str(
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        )
        .expect("Claude Code payload should deserialise");
        assert_eq!(input.tool_name, "Bash");
        assert_eq!(input.tool_input["command"], "ls");
    }

    #[test]
    fn deserialises_grok_camel_case_payload() {
        // Grok CLI loads hooks from ~/.claude/settings.json but sends camelCase
        // keys. Without the aliases this fails to parse and the hook fails
        // closed, denying every Grok tool call.
        let input: HookInput = serde_json::from_str(
            r#"{"hookEventName":"pre_tool_use","sessionId":"s1","cwd":"/tmp","workspaceRoot":"/tmp","toolName":"run_terminal_command","toolInput":{"command":"ls"},"toolUseId":"t1","toolInputTruncated":false}"#,
        )
        .expect("Grok payload should deserialise");
        assert_eq!(input.tool_name, "run_terminal_command");
        assert_eq!(input.tool_input["command"], "ls");
    }

    #[test]
    fn deserialises_claude_code_tool_response() {
        let input: HookInput = serde_json::from_str(
            r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"env"},
                "tool_response":{"stdout":"AWS_SECRET_ACCESS_KEY=x","stderr":""}}"#,
        )
        .expect("Claude Code post-tool payload should deserialise");
        assert_eq!(input.tool_response["stdout"], "AWS_SECRET_ACCESS_KEY=x");
    }

    #[test]
    fn deserialises_grok_tool_result_alias() {
        // Grok names the post-tool output `toolResult`; without the alias the
        // output-scanning checks read an empty string and never fire.
        let input: HookInput = serde_json::from_str(
            r#"{"hookEventName":"post_tool_use","toolName":"run_terminal_command",
                "toolInput":{"command":"env"},"toolResult":{"stdout":"secret","stderr":""}}"#,
        )
        .expect("Grok post-tool payload should deserialise");
        assert_eq!(input.tool_response["stdout"], "secret");
    }

    #[test]
    fn tool_response_defaults_to_null_when_absent() {
        let input: HookInput =
            serde_json::from_str(r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#)
                .expect("pre-tool payload should deserialise without a response");
        assert!(input.tool_response.is_null());
    }

    #[test]
    fn rejects_payload_without_a_tool_name() {
        let err = serde_json::from_str::<HookInput>(r#"{"tool_input":{"command":"ls"}}"#);
        assert!(err.is_err(), "missing tool name must not parse");
    }
}
