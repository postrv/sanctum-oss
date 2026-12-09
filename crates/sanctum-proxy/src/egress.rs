//! Outbound policy shared by gateway and intercepted HTTP requests.

use std::borrow::Cow;
use std::collections::HashSet;

use regex::Regex;
use sanctum_firewall::policy_engine::{evaluate_universal_rules, UniversalCelContext};
use sanctum_firewall::redaction::redact_credentials_with_config;
use sanctum_types::config::{PolicyAction, RuleScope, SanctumConfig};

use crate::error::ProxyError;
use crate::handler::{is_binary_payload, ProxyRequest};

#[derive(Debug, Default)]
pub struct EgressPolicy {
    config: SanctumConfig,
    patterns: Vec<(Regex, PolicyAction)>,
}

fn denied(reason: impl Into<String>) -> ProxyError {
    ProxyError::PolicyBlocked {
        reason: reason.into(),
    }
}

fn apply_action(action: PolicyAction, reason: &str) -> Result<(), ProxyError> {
    match action {
        PolicyAction::Ask | PolicyAction::Block | PolicyAction::Quarantine => Err(denied(reason)),
        PolicyAction::Warn => {
            tracing::warn!(%reason, "outbound proxy policy warning");
            Ok(())
        }
        PolicyAction::Log => {
            tracing::info!(%reason, "outbound proxy policy matched");
            Ok(())
        }
        PolicyAction::Redact | PolicyAction::Allow => Ok(()),
    }
}

/// Normalize JSON string escapes for inspection while preserving duplicate fields,
/// numbers, order and whitespace. Unchanged bodies can be forwarded byte-for-byte.
fn inspection_text(body: &[u8]) -> Result<Cow<'_, str>, ProxyError> {
    let text = String::from_utf8_lossy(body);
    if !text.trim_start().starts_with(['{', '[']) || !(text.contains(r"\u") || text.contains(r"\/"))
    {
        return Ok(text);
    }
    let mut normalized = String::with_capacity(text.len());
    let mut rest = text.as_ref();
    while let Some(start) = rest.find('"') {
        normalized.push_str(&rest[..start]);
        let mut strings = serde_json::Deserializer::from_str(&rest[start..]).into_iter::<String>();
        let value = strings
            .next()
            .transpose()
            .map_err(|_| denied("invalid JSON string in request body"))?
            .ok_or_else(|| denied("missing JSON string in request body"))?;
        let serialized =
            serde_json::to_string(&value).map_err(|_| denied("cannot inspect JSON string"))?;
        normalized.push_str(&serialized);
        rest = &rest[start + strings.byte_offset()..];
    }
    normalized.push_str(rest);
    Ok(Cow::Owned(normalized))
}

impl EgressPolicy {
    pub(crate) fn compile(config: &SanctumConfig) -> Result<Self, ProxyError> {
        let patterns = config
            .secrets
            .custom_patterns
            .iter()
            .map(|pattern| {
                let regex = Regex::new(&pattern.regex).map_err(|_| {
                    denied(format!("invalid custom secret pattern '{}'", pattern.id))
                })?;
                Ok((regex, pattern.action))
            })
            .collect::<Result<Vec<_>, ProxyError>>()?;
        Ok(Self {
            config: config.clone(),
            patterns,
        })
    }

    pub(crate) const fn config(&self) -> &SanctumConfig {
        &self.config
    }

    pub(crate) const fn require_daemon(&self) -> bool {
        matches!(
            self.config.fail_mode.on_daemon_unavailable,
            PolicyAction::Ask | PolicyAction::Block | PolicyAction::Quarantine
        )
    }

    fn evaluate(&self, ctx: &UniversalCelContext) -> Result<bool, ProxyError> {
        if self.config.rules.is_empty() {
            return Ok(false);
        }
        let result = evaluate_universal_rules(&self.config, ctx);
        // Ask requires an interactive approval surface. A proxy cannot obtain one.
        for entry in result.trace.iter().filter(|entry| entry.matched) {
            apply_action(entry.action, &format!("policy rule '{}'", entry.rule_id))?;
        }
        Ok(result.action == Some(PolicyAction::Redact))
    }

    pub(crate) fn check_connect(&self, host: &str, port: u16) -> Result<(), ProxyError> {
        let host = crate::provider::normalize_hostname(host);
        let ctx = UniversalCelContext {
            scope: RuleScope::Network,
            server_name: host.clone(),
            path: format!("{host}:{port}"),
            tool_name: "CONNECT".to_owned(),
            harness: "proxy".to_owned(),
            ..Default::default()
        };
        if self.evaluate(&ctx)? {
            return Err(denied(
                "network redaction requires an inspected HTTP request",
            ));
        }
        Ok(())
    }

    pub(crate) fn prepare_request(&self, request: &ProxyRequest) -> Result<Vec<u8>, ProxyError> {
        let host = request
            .upstream_host
            .as_deref()
            .unwrap_or_else(|| request.provider.hostname());
        let has_encoding = request.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-encoding") && !v.trim().eq_ignore_ascii_case("identity")
        });
        let content_type = request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str());
        let binary = is_binary_payload(content_type, None);
        let opaque = !request.body.is_empty()
            && (has_encoding || binary || std::str::from_utf8(&request.body).is_err());
        let action = self.config.secrets.action_on_proxy_egress;
        let must_inspect = action.is_blocking()
            || action == PolicyAction::Ask
            || self
                .patterns
                .iter()
                .any(|(_, a)| a.is_blocking() || *a == PolicyAction::Ask);
        if opaque && (must_inspect || has_encoding && action == PolicyAction::Redact) {
            return Err(denied(
                "outbound policy requires an inspectable request body",
            ));
        }

        let text = if opaque {
            String::from_utf8_lossy(&request.body)
        } else {
            inspection_text(&request.body)?
        };
        let (builtin_redacted, events) = redact_credentials_with_config(
            &text,
            self.config.ai_firewall.entropy_threshold,
            self.config.ai_firewall.entropy_min_length,
            &HashSet::new(),
        );
        let builtin_secret = events.iter().any(|event| !event.hash_prefix.is_empty());
        let mut has_secret = builtin_secret;
        if builtin_secret {
            apply_action(action, "request body contains a credential")?;
        }

        // Match each policy against the original text before any redaction.
        for (pattern, custom_action) in &self.patterns {
            if pattern.is_match(&text) {
                has_secret = true;
                apply_action(
                    *custom_action,
                    "request body matches a custom secret pattern",
                )?;
            }
        }

        let mut ctx = UniversalCelContext {
            scope: RuleScope::Network,
            path: request.path.clone(),
            tool_name: request.method.clone(),
            server_name: host.to_owned(),
            harness: "proxy".to_owned(),
            payload_size: i64::try_from(request.body.len()).unwrap_or(i64::MAX),
            has_secret,
            ..Default::default()
        };
        let network_redact = self.evaluate(&ctx)?;
        ctx.scope = RuleScope::Proxy;
        let rule_redact = self.evaluate(&ctx)? || network_redact;
        if opaque && rule_redact {
            return Err(denied("policy rule requires an inspectable request body"));
        }
        if !has_secret {
            return Ok(request.body.clone());
        }
        let mut redacted = if action == PolicyAction::Redact || rule_redact {
            builtin_redacted
        } else {
            text.to_string()
        };
        for (pattern, custom_action) in &self.patterns {
            if *custom_action == PolicyAction::Redact || rule_redact {
                redacted = pattern.replace_all(&redacted, "[REDACTED]").into_owned();
            }
        }
        if redacted == text {
            Ok(request.body.clone())
        } else if opaque {
            Err(denied(
                "cannot redact credentials in an opaque request body",
            ))
        } else {
            Ok(redacted.into_bytes())
        }
    }
}
