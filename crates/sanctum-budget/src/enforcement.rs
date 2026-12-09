//! Budget enforcement decisions and response generation.
//!
//! Determines whether an API request should be allowed, warned about,
//! or blocked based on current budget status (per-provider session/daily
//! limits and aggregate `total_daily` cap) and model allowlists.

use crate::provider::Provider;
use crate::tracker::{BudgetStatus, BudgetTracker};
use sanctum_types::config::BudgetConfig;

/// Result of a budget enforcement check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnforcementResult {
    /// The request is within budget and can proceed.
    Allowed,
    /// The request is approaching the budget limit.
    Warning {
        /// Human-readable warning message.
        message: String,
        /// Current spend as a percentage of the limit.
        percent: u8,
    },
    /// The request has been blocked because the budget is exceeded.
    Blocked {
        /// Human-readable message explaining why the request was blocked.
        message: String,
    },
}

/// Check whether a request to the given provider should be allowed.
///
/// The `pending_cents` parameter accounts for in-flight requests whose cost
/// has not yet been recorded. This prevents TOCTOU double-spend where
/// multiple concurrent requests each pass the budget check before any of
/// their costs are committed to the tracker.
///
/// Checks:
/// 1. Per-provider session limit (including `pending_cents`)
/// 2. Per-provider daily limit (including `pending_cents`)
/// 3. Aggregate `total_daily` limit across all providers (including `pending_cents`)
/// 4. Alert threshold warning
#[must_use]
pub fn check_budget(
    tracker: &BudgetTracker,
    provider: Provider,
    pending_cents: u64,
) -> EnforcementResult {
    check_budget_with_pending(tracker, provider, pending_cents, pending_cents)
}

/// Check provider limits against provider reservations and the aggregate cap against all reservations.
#[must_use]
pub fn check_budget_with_pending(
    tracker: &BudgetTracker,
    provider: Provider,
    pending_cents: u64,
    total_pending_cents: u64,
) -> EnforcementResult {
    let status = tracker.status(provider);

    // Include pending cost in the effective spend for limit comparisons.
    let effective_session = status.session_spent_cents.saturating_add(pending_cents);
    let effective_daily = status.daily_spent_cents.saturating_add(pending_cents);

    let session_exceeded_with_pending = status.session_exceeded
        || status
            .session_limit_cents
            .is_some_and(|limit| effective_session >= limit);

    let daily_exceeded_with_pending = status.daily_exceeded
        || status
            .daily_limit_cents
            .is_some_and(|limit| effective_daily >= limit);

    if session_exceeded_with_pending {
        let limit = status.session_limit_cents.unwrap_or(0);
        return EnforcementResult::Blocked {
            message: format!(
                "Session budget exceeded for {provider}: spent {spent} cents \
                 (pending {pending_cents}) of {limit} cent limit",
                spent = status.session_spent_cents,
            ),
        };
    }

    if daily_exceeded_with_pending {
        let limit = status.daily_limit_cents.unwrap_or(0);
        return EnforcementResult::Blocked {
            message: format!(
                "Daily budget exceeded for {provider}: spent {spent} cents \
                 (pending {pending_cents}) of {limit} cent limit",
                spent = status.daily_spent_cents,
            ),
        };
    }

    if let Some(total_daily_limit) = tracker.total_daily_limit_cents() {
        let total_daily_spent = tracker.total_daily_spent_cents();
        let effective_total = total_daily_spent.saturating_add(total_pending_cents);
        if effective_total >= total_daily_limit {
            return EnforcementResult::Blocked {
                message: format!(
                    "Total daily budget exceeded across all providers: spent {total_daily_spent} cents \
                     (pending {total_pending_cents}) of {total_daily_limit} cent limit"
                ),
            };
        }
    }

    if let Some(total_monthly_limit) = tracker.total_monthly_limit_cents() {
        let total_monthly_spent = tracker.total_monthly_spent_cents();
        let effective_monthly = total_monthly_spent.saturating_add(total_pending_cents);
        if effective_monthly >= total_monthly_limit {
            return EnforcementResult::Blocked {
                message: format!(
                    "Total monthly budget exceeded across all providers: spent {total_monthly_spent} cents \
                     (pending {total_pending_cents}) of {total_monthly_limit} cent limit"
                ),
            };
        }
    }

    if status.alert_triggered
        || tracker.is_total_daily_alert_triggered()
        || tracker.is_total_monthly_alert_triggered()
    {
        let percent = compute_max_percent(&status, tracker);
        return EnforcementResult::Warning {
            message: format!("Budget alert for {provider}: approaching limit ({percent}% used)"),
            percent,
        };
    }

    EnforcementResult::Allowed
}

/// Generate a JSON response body for a budget-exceeded (429) response.
///
/// Returns a JSON string suitable for returning as an HTTP 429 response body.
#[must_use]
pub fn budget_exceeded_response(status: &BudgetStatus) -> String {
    let session_limit = status.session_limit_cents.unwrap_or(0);
    let daily_limit = status.daily_limit_cents.unwrap_or(0);

    let error_obj = serde_json::json!({
        "error": {
            "type": "budget_exceeded",
            "message": format!(
                "Budget limit exceeded for {}. Session: {} / {} cents. Daily: {} / {} cents.",
                status.provider,
                status.session_spent_cents,
                session_limit,
                status.daily_spent_cents,
                daily_limit,
            ),
            "provider": status.provider.to_string(),
            "session_spent_cents": status.session_spent_cents,
            "session_limit_cents": session_limit,
            "daily_spent_cents": status.daily_spent_cents,
            "daily_limit_cents": daily_limit,
        }
    });

    serde_json::to_string(&error_obj).unwrap_or_else(|_| {
        r#"{"error":{"type":"budget_exceeded","message":"Budget limit exceeded"}}"#.to_string()
    })
}

/// Check whether a model is allowed for the given provider.
///
/// Looks up the provider's `allowed_models` list in the budget config.
/// If no `allowed_models` list is configured (i.e. `None`), all models
/// are allowed. If the list is `Some` but empty, all models are blocked.
///
/// Supports case-insensitive exact matching and wildcard globs (`*` matches
/// zero or more characters, `?` matches any single character), e.g.:
/// - `"claude-sonnet-4*"` matches `"claude-sonnet-4-6-20260320"`
/// - `"gpt-5*"` matches `"gpt-5.4-mini"`
#[must_use]
pub fn is_model_allowed(provider: &Provider, model: &str, config: &BudgetConfig) -> bool {
    let provider_config = config.providers.get(provider.config_key()).or_else(|| {
        config
            .providers
            .get(&provider.to_string().to_ascii_lowercase())
    });

    let Some(provider_config) = provider_config else {
        return true;
    };
    let Some(allowed) = &provider_config.allowed_models else {
        return true;
    };

    let model_lower = model.to_ascii_lowercase();
    allowed
        .iter()
        .any(|pattern| glob_match(&pattern.to_ascii_lowercase(), &model_lower))
}

/// Check whether a model is allowed for an arbitrary provider name (e.g. custom host).
#[must_use]
pub fn is_model_allowed_for_name(provider_name: &str, model: &str, config: &BudgetConfig) -> bool {
    let key = provider_name.to_ascii_lowercase();
    let Some(provider_config) = config.providers.get(&key) else {
        return true;
    };
    let Some(allowed) = &provider_config.allowed_models else {
        return true;
    };

    let model_lower = model.to_ascii_lowercase();
    allowed
        .iter()
        .any(|pattern| glob_match(&pattern.to_ascii_lowercase(), &model_lower))
}

/// Iterative linear-time glob matcher supporting `*` (0+ chars) and `?` (1 char).
///
/// Avoids exponential backtracking on pathological patterns like `*a*a*a*b`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();

    let mut pat_idx = 0usize;
    let mut txt_idx = 0usize;
    let mut star_pat: Option<usize> = None;
    let mut star_txt = 0usize;

    while txt_idx < t.len() {
        if pat_idx < p.len() && (p[pat_idx] == '?' || p[pat_idx] == t[txt_idx]) {
            pat_idx += 1;
            txt_idx += 1;
        } else if pat_idx < p.len() && p[pat_idx] == '*' {
            star_pat = Some(pat_idx);
            pat_idx += 1;
            star_txt = txt_idx;
        } else if let Some(sp) = star_pat {
            pat_idx = sp + 1;
            star_txt += 1;
            txt_idx = star_txt;
        } else {
            return false;
        }
    }

    while pat_idx < p.len() && p[pat_idx] == '*' {
        pat_idx += 1;
    }

    pat_idx == p.len()
}

/// Compute the maximum usage percentage across session, daily, and total-daily limits.
fn compute_max_percent(status: &BudgetStatus, tracker: &BudgetTracker) -> u8 {
    let session_pct = status
        .session_limit_cents
        .filter(|&l| l > 0)
        .map_or(0, |limit| {
            status.session_spent_cents.saturating_mul(100) / limit
        });

    let daily_pct = status
        .daily_limit_cents
        .filter(|&l| l > 0)
        .map_or(0, |limit| {
            status.daily_spent_cents.saturating_mul(100) / limit
        });

    let total_daily_pct = tracker
        .total_daily_limit_cents()
        .filter(|&l| l > 0)
        .map_or(0, |limit| {
            tracker.total_daily_spent_cents().saturating_mul(100) / limit
        });

    let total_monthly_pct = tracker
        .total_monthly_limit_cents()
        .filter(|&l| l > 0)
        .map_or(0, |limit| {
            tracker.total_monthly_spent_cents().saturating_mul(100) / limit
        });

    let max_pct = session_pct
        .max(daily_pct)
        .max(total_daily_pct)
        .max(total_monthly_pct);

    #[allow(clippy::cast_possible_truncation)]
    if max_pct > 255 {
        255
    } else {
        max_pct as u8
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::parser::UsageData;
    use sanctum_types::config::{BudgetAmount, BudgetConfig, ProviderBudgetConfig};

    fn make_tracker_with_session_limit(limit_cents: u64) -> BudgetTracker {
        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: limit_cents }),
            default_daily: None,
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        BudgetTracker::new(&config)
    }

    #[test]
    fn allowed_under_limit() {
        let tracker = make_tracker_with_session_limit(10000);
        let result = check_budget(&tracker, Provider::OpenAI, 0);
        assert_eq!(result, EnforcementResult::Allowed);
    }

    #[test]
    fn warning_at_threshold() {
        let mut tracker = make_tracker_with_session_limit(1000);

        let usage = UsageData {
            provider: Provider::OpenAI,
            model: "gpt-4o".to_string(),
            input_tokens: 1_000_000,
            output_tokens: 500_000,
        };
        tracker.record_usage(&usage);

        let result = check_budget(&tracker, Provider::OpenAI, 0);
        match result {
            EnforcementResult::Warning { percent, .. } => {
                assert!(percent >= 75);
            }
            other => panic!("expected Warning, got {other:?}"),
        }
    }

    #[test]
    fn blocked_when_exceeded() {
        let mut tracker = make_tracker_with_session_limit(100);

        let usage = UsageData {
            provider: Provider::OpenAI,
            model: "gpt-4o".to_string(),
            input_tokens: 1_000_000,
            output_tokens: 0,
        };
        tracker.record_usage(&usage);

        let result = check_budget(&tracker, Provider::OpenAI, 0);
        match result {
            EnforcementResult::Blocked { message } => {
                assert!(message.contains("exceeded"));
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[test]
    fn daily_blocked_when_exceeded() {
        let config = BudgetConfig {
            default_session: None,
            default_daily: Some(BudgetAmount { cents: 100 }),
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        let usage = UsageData {
            provider: Provider::Anthropic,
            model: "claude-sonnet-4-6".to_string(),
            input_tokens: 1_000_000,
            output_tokens: 0,
        };
        tracker.record_usage(&usage);

        let result = check_budget(&tracker, Provider::Anthropic, 0);
        match result {
            EnforcementResult::Blocked { message } => {
                assert!(message.contains("Daily"));
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[test]
    fn total_daily_blocked_across_providers() {
        let config = BudgetConfig {
            default_session: None,
            default_daily: Some(BudgetAmount { cents: 1000 }),
            total_daily: Some(BudgetAmount { cents: 500 }),
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        // Spend 250c on OpenAI and 300c on Anthropic -> 550c total >= 500c total_daily
        tracker.record_usage(&UsageData {
            provider: Provider::OpenAI,
            model: "gpt-4o".to_string(),
            input_tokens: 1_000_000,
            output_tokens: 0,
        });
        tracker.record_usage(&UsageData {
            provider: Provider::Anthropic,
            model: "claude-sonnet-4-6".to_string(),
            input_tokens: 1_000_000,
            output_tokens: 0,
        });

        // Even Google with 0 spend is blocked because aggregate total_daily is exceeded.
        let result = check_budget(&tracker, Provider::Google, 0);
        match result {
            EnforcementResult::Blocked { message } => {
                assert!(message.contains("Total daily"), "got: {message}");
            }
            other => panic!("expected Blocked for total_daily, got {other:?}"),
        }
    }

    #[test]
    fn valid_json_response() {
        let status = BudgetStatus {
            provider: Provider::OpenAI,
            session_spent_cents: 500,
            session_limit_cents: Some(100),
            daily_spent_cents: 500,
            daily_limit_cents: Some(1000),
            alert_triggered: true,
            session_exceeded: true,
            daily_exceeded: false,
        };

        let json_str = budget_exceeded_response(&status);
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&json_str);
        assert!(parsed.is_ok());

        let Ok(value) = parsed else { return };
        let Some(error) = value.get("error") else {
            return;
        };

        assert_eq!(
            error.get("type").and_then(|v| v.as_str()),
            Some("budget_exceeded")
        );
        assert_eq!(
            error.get("provider").and_then(|v| v.as_str()),
            Some("OpenAI")
        );
        assert_eq!(
            error
                .get("session_spent_cents")
                .and_then(serde_json::Value::as_u64),
            Some(500)
        );
        assert_eq!(
            error
                .get("session_limit_cents")
                .and_then(serde_json::Value::as_u64),
            Some(100)
        );
    }

    #[test]
    fn no_limits_always_allowed() {
        let config = BudgetConfig::default();
        let mut tracker = BudgetTracker::new(&config);

        let usage = UsageData {
            provider: Provider::OpenAI,
            model: "gpt-4o".to_string(),
            input_tokens: 100_000_000,
            output_tokens: 100_000_000,
        };
        tracker.record_usage(&usage);

        let result = check_budget(&tracker, Provider::OpenAI, 0);
        assert_eq!(result, EnforcementResult::Allowed);
    }

    #[test]
    fn model_allowed_when_list_is_none() {
        let config = BudgetConfig::default();
        assert!(is_model_allowed(&Provider::OpenAI, "gpt-4o", &config));
        assert!(is_model_allowed(
            &Provider::Anthropic,
            "claude-sonnet-4-6",
            &config
        ));
    }

    #[test]
    fn model_allowed_when_in_list() {
        let mut providers = std::collections::HashMap::new();
        providers.insert(
            "openai".to_string(),
            ProviderBudgetConfig {
                allowed_models: Some(vec!["gpt-4o".to_string(), "gpt-4o-mini".to_string()]),
                ..ProviderBudgetConfig::default()
            },
        );
        let config = BudgetConfig {
            providers,
            ..BudgetConfig::default()
        };
        assert!(is_model_allowed(&Provider::OpenAI, "gpt-4o", &config));
        assert!(is_model_allowed(&Provider::OpenAI, "gpt-4o-mini", &config));
    }

    #[test]
    fn model_glob_wildcards_supported() {
        let mut providers = std::collections::HashMap::new();
        providers.insert(
            "anthropic".to_string(),
            ProviderBudgetConfig {
                allowed_models: Some(vec![
                    "claude-sonnet-4*".to_string(),
                    "claude-haiku-4-?".to_string(),
                ]),
                ..ProviderBudgetConfig::default()
            },
        );
        providers.insert(
            "openai".to_string(),
            ProviderBudgetConfig {
                allowed_models: Some(vec!["gpt-5*".to_string()]),
                ..ProviderBudgetConfig::default()
            },
        );
        let config = BudgetConfig {
            providers,
            ..BudgetConfig::default()
        };

        assert!(is_model_allowed(
            &Provider::Anthropic,
            "claude-sonnet-4-6-20260320",
            &config
        ));
        assert!(is_model_allowed(
            &Provider::Anthropic,
            "CLAUDE-SONNET-4-5",
            &config
        ));
        assert!(is_model_allowed(
            &Provider::Anthropic,
            "claude-haiku-4-5",
            &config
        ));
        assert!(!is_model_allowed(
            &Provider::Anthropic,
            "claude-opus-4-6",
            &config
        ));
        assert!(is_model_allowed(&Provider::OpenAI, "gpt-5.4-mini", &config));
        assert!(!is_model_allowed(&Provider::OpenAI, "gpt-4o", &config));
    }

    #[test]
    fn model_blocked_when_not_in_list() {
        let mut providers = std::collections::HashMap::new();
        providers.insert(
            "openai".to_string(),
            ProviderBudgetConfig {
                allowed_models: Some(vec!["gpt-4o-mini".to_string()]),
                ..ProviderBudgetConfig::default()
            },
        );
        let config = BudgetConfig {
            providers,
            ..BudgetConfig::default()
        };
        assert!(!is_model_allowed(&Provider::OpenAI, "gpt-4o", &config));
    }

    #[test]
    fn empty_allowed_list_blocks_all() {
        let mut providers = std::collections::HashMap::new();
        providers.insert(
            "anthropic".to_string(),
            ProviderBudgetConfig {
                allowed_models: Some(Vec::new()),
                ..ProviderBudgetConfig::default()
            },
        );
        let config = BudgetConfig {
            providers,
            ..BudgetConfig::default()
        };
        assert!(!is_model_allowed(
            &Provider::Anthropic,
            "claude-sonnet-4-6",
            &config
        ));
        assert!(!is_model_allowed(
            &Provider::Anthropic,
            "claude-opus-4-6",
            &config
        ));
    }

    #[test]
    fn model_matching_is_case_insensitive() {
        let mut providers = std::collections::HashMap::new();
        providers.insert(
            "openai".to_string(),
            ProviderBudgetConfig {
                allowed_models: Some(vec!["GPT-4o".to_string()]),
                ..ProviderBudgetConfig::default()
            },
        );
        let config = BudgetConfig {
            providers,
            ..BudgetConfig::default()
        };
        assert!(is_model_allowed(&Provider::OpenAI, "gpt-4o", &config));
        assert!(is_model_allowed(&Provider::OpenAI, "GPT-4O", &config));
        assert!(is_model_allowed(&Provider::OpenAI, "Gpt-4o", &config));
    }

    #[test]
    fn total_monthly_blocked_across_providers() {
        let config = BudgetConfig {
            total_monthly: Some(BudgetAmount { cents: 500 }),
            alert_at_percent: 80,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);
        tracker.record_usage(&UsageData {
            provider: Provider::OpenAI,
            model: "gpt-4o".to_string(),
            input_tokens: 1_000_000, // 250c
            output_tokens: 0,
        });
        tracker.record_usage(&UsageData {
            provider: Provider::Anthropic,
            model: "claude-sonnet-4-6".to_string(),
            input_tokens: 600_000, // 180c -> total 430c (86% -> warning!)
            output_tokens: 0,
        });
        assert!(matches!(
            check_budget(&tracker, Provider::Google, 0),
            EnforcementResult::Warning { .. }
        ));
        // With 70c pending -> 430 + 70 == 500c -> Blocked!
        assert!(matches!(
            check_budget(&tracker, Provider::Google, 70),
            EnforcementResult::Blocked { .. }
        ));
    }

    #[test]
    fn blocked_when_pending_cost_exceeds_limit() {
        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 1000 }),
            default_daily: None,
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        let usage = UsageData {
            provider: Provider::OpenAI,
            model: "gpt-4o".to_string(),
            input_tokens: 0,
            output_tokens: 800_000,
        };
        tracker.record_usage(&usage);

        let result = check_budget(&tracker, Provider::OpenAI, 0);
        assert!(
            !matches!(result, EnforcementResult::Blocked { .. }),
            "should not be blocked without pending cost"
        );

        let result = check_budget(&tracker, Provider::OpenAI, 300);
        match result {
            EnforcementResult::Blocked { message } => {
                assert!(message.contains("exceeded"), "message: {message}");
                assert!(
                    message.contains("pending"),
                    "message should mention pending: {message}"
                );
            }
            other => panic!("expected Blocked with pending cost, got {other:?}"),
        }
    }
}
