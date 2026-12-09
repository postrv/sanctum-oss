//! LLM API provider identification from request hostnames.
//!
//! Maps upstream hostnames to known LLM API providers. Only connections
//! to identified providers (or user-configured `ProxyConfig.custom_hosts`)
//! are subject to MITM interception and budget enforcement. All other
//! traffic is forwarded blindly.

use sanctum_types::config::ProxyConfig;

/// Known LLM API providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provider {
    /// `OpenAI` API (`api.openai.com`)
    OpenAi,
    /// Anthropic API (`api.anthropic.com`)
    Anthropic,
    /// Google Generative AI (`generativelanguage.googleapis.com`)
    Google,
    /// Mistral AI API (`api.mistral.ai`)
    Mistral,
    /// Groq API (`api.groq.com`)
    Groq,
    /// Cohere API (`api.cohere.com`)
    Cohere,
    /// `DeepSeek` API (`api.deepseek.com`)
    DeepSeek,
    /// xAI / Grok API (`api.x.ai`)
    XAi,
    /// Google Vertex AI (`aiplatform.googleapis.com` and `*-aiplatform.googleapis.com`)
    GoogleVertex,
    /// `OpenRouter` multi-model gateway (`openrouter.ai`)
    OpenRouter,
    /// Azure `OpenAI` Service (`*.openai.azure.com`)
    AzureOpenAi,
    /// AWS Bedrock (`bedrock-runtime.*.amazonaws.com`)
    Bedrock,
    /// User-configured custom LLM host (`ProxyConfig.custom_hosts`)
    Custom,
}

impl Provider {
    /// The canonical hostname for this provider's API.
    #[must_use]
    pub const fn hostname(&self) -> &'static str {
        match self {
            Self::OpenAi => "api.openai.com",
            Self::Anthropic => "api.anthropic.com",
            Self::Google => "generativelanguage.googleapis.com",
            Self::Mistral => "api.mistral.ai",
            Self::Groq => "api.groq.com",
            Self::Cohere => "api.cohere.com",
            Self::DeepSeek => "api.deepseek.com",
            Self::XAi => "api.x.ai",
            Self::GoogleVertex => "aiplatform.googleapis.com",
            Self::OpenRouter => "openrouter.ai",
            Self::AzureOpenAi => "openai.azure.com",
            Self::Bedrock => "bedrock-runtime.us-east-1.amazonaws.com",
            Self::Custom => "localhost",
        }
    }

    /// The display name for this provider.
    #[must_use]
    pub const fn display_name(&self) -> &'static str {
        match self {
            Self::OpenAi => "OpenAI",
            Self::Anthropic => "Anthropic",
            Self::Google => "Google",
            Self::Mistral => "Mistral",
            Self::Groq => "Groq",
            Self::Cohere => "Cohere",
            Self::DeepSeek => "DeepSeek",
            Self::XAi => "xAI",
            Self::GoogleVertex => "Google Vertex AI",
            Self::OpenRouter => "OpenRouter",
            Self::AzureOpenAi => "AzureOpenAI",
            Self::Bedrock => "Bedrock",
            Self::Custom => "Custom",
        }
    }

    /// Convert to the budget system's provider type.
    #[must_use]
    pub const fn to_budget_provider(&self) -> sanctum_budget::Provider {
        match self {
            Self::OpenAi => sanctum_budget::Provider::OpenAI,
            Self::Anthropic => sanctum_budget::Provider::Anthropic,
            Self::Google | Self::GoogleVertex => sanctum_budget::Provider::Google,
            Self::Mistral => sanctum_budget::Provider::Mistral,
            Self::Groq => sanctum_budget::Provider::Groq,
            Self::Cohere => sanctum_budget::Provider::Cohere,
            Self::DeepSeek => sanctum_budget::Provider::DeepSeek,
            Self::XAi => sanctum_budget::Provider::XAi,
            Self::OpenRouter => sanctum_budget::Provider::OpenRouter,
            Self::AzureOpenAi => sanctum_budget::Provider::AzureOpenAI,
            Self::Bedrock => sanctum_budget::Provider::Bedrock,
            Self::Custom => sanctum_budget::Provider::Custom,
        }
    }

    /// Default API dialect name for this provider.
    #[must_use]
    pub const fn default_dialect(&self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Google | Self::GoogleVertex => "google",
            _ => "openai",
        }
    }
}

/// Resolved target metadata for an intercepted host (built-in or `custom_hosts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHost {
    /// Proxy provider variant.
    pub provider: Provider,
    /// Budget provider variant for tracking and enforcement.
    pub budget_provider: sanctum_budget::Provider,
    /// Logical provider name (used for config lookups and logs).
    pub provider_name: String,
    /// API dialect (`"openai"`, `"openai_responses"`, `"anthropic"`, `"google"`).
    pub dialect: String,
    /// Whether private/loopback IPs are permitted for this host (e.g. local Ollama).
    pub allow_private_ip: bool,
    /// Normalized lowercase hostname without trailing FQDN dot.
    pub normalized_host: String,
}

/// All built-in exact LLM API hostnames that should be intercepted.
pub const INTERCEPT_HOSTS: &[&str] = &[
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.groq.com",
    "api.cohere.com",
    "api.deepseek.com",
    "api.x.ai",
    "aiplatform.googleapis.com",
    "openrouter.ai",
];

/// Normalize a hostname by trimming whitespace, stripping trailing DNS root dots
/// (e.g., `api.openai.com.`), and lowercasing ASCII characters.
///
/// Prevents bypasses where `API.OPENAI.COM` or `api.openai.com.` would otherwise
/// fail exact host matching and fall through to `BlindTunnel`.
#[must_use]
pub fn normalize_hostname(hostname: &str) -> String {
    hostname.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Validate that a single DNS label contains only ASCII alphanumeric characters and hyphens,
/// with no leading or trailing hyphen.
fn is_valid_single_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Identify an LLM API provider from a hostname.
///
/// Normalizes the hostname (lowercases and strips trailing `.`) before matching.
/// Recognizes built-in exact hosts as well as regional Vertex AI
/// (`*-aiplatform.googleapis.com`), Azure `OpenAI` (`*.openai.azure.com`), and
/// AWS Bedrock (`bedrock-runtime.*.amazonaws.com`).
///
/// Returns `None` for hostnames that are not known LLM API providers.
#[must_use]
pub fn identify_provider(hostname: &str) -> Option<Provider> {
    let normalized = normalize_hostname(hostname);
    identify_provider_normalized(&normalized)
}

fn identify_provider_normalized(normalized: &str) -> Option<Provider> {
    match normalized {
        "api.openai.com" => Some(Provider::OpenAi),
        "api.anthropic.com" => Some(Provider::Anthropic),
        "generativelanguage.googleapis.com" => Some(Provider::Google),
        "api.mistral.ai" => Some(Provider::Mistral),
        "api.groq.com" => Some(Provider::Groq),
        "api.cohere.com" => Some(Provider::Cohere),
        "api.deepseek.com" => Some(Provider::DeepSeek),
        "api.x.ai" => Some(Provider::XAi),
        "aiplatform.googleapis.com" => Some(Provider::GoogleVertex),
        "openrouter.ai" => Some(Provider::OpenRouter),
        other => {
            // Regional Google Vertex AI: `<region>-aiplatform.googleapis.com`
            if let Some(region) = other.strip_suffix("-aiplatform.googleapis.com") {
                if is_valid_single_label(region) {
                    return Some(Provider::GoogleVertex);
                }
            }

            // Azure OpenAI: `<resource>.openai.azure.com`
            if let Some(resource) = other.strip_suffix(".openai.azure.com") {
                if is_valid_single_label(resource) {
                    return Some(Provider::AzureOpenAi);
                }
            }

            // AWS Bedrock Runtime: `bedrock-runtime.<region>.amazonaws.com`
            if let Some(rest) = other.strip_prefix("bedrock-runtime.") {
                if let Some(region) = rest.strip_suffix(".amazonaws.com") {
                    if is_valid_single_label(region) {
                        return Some(Provider::Bedrock);
                    }
                }
            }

            None
        }
    }
}

/// Identify an LLM API host considering both `ProxyConfig.custom_hosts` and built-in hosts.
#[must_use]
pub fn identify_host_with_config(hostname: &str, config: &ProxyConfig) -> Option<ResolvedHost> {
    let normalized = normalize_hostname(hostname);

    // Check user-configured custom hosts first (exact or `*.suffix` match).
    for (pattern, custom) in &config.custom_hosts {
        let pat_norm = normalize_hostname(pattern);
        let matched = pat_norm.strip_prefix("*.").map_or_else(
            || pat_norm == normalized,
            |suffix| {
                normalized
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
            },
        );

        if matched {
            let budget_provider = sanctum_budget::Provider::parse_name(&custom.provider)
                .unwrap_or(sanctum_budget::Provider::Custom);
            let provider = match budget_provider {
                sanctum_budget::Provider::OpenAI => Provider::OpenAi,
                sanctum_budget::Provider::Anthropic => Provider::Anthropic,
                sanctum_budget::Provider::Google => Provider::Google,
                sanctum_budget::Provider::Mistral => Provider::Mistral,
                sanctum_budget::Provider::Groq => Provider::Groq,
                sanctum_budget::Provider::Cohere => Provider::Cohere,
                sanctum_budget::Provider::DeepSeek => Provider::DeepSeek,
                sanctum_budget::Provider::XAi => Provider::XAi,
                sanctum_budget::Provider::OpenRouter => Provider::OpenRouter,
                sanctum_budget::Provider::AzureOpenAI => Provider::AzureOpenAi,
                sanctum_budget::Provider::Bedrock => Provider::Bedrock,
                sanctum_budget::Provider::Custom => Provider::Custom,
            };
            return Some(ResolvedHost {
                provider,
                budget_provider,
                provider_name: custom.provider.clone(),
                dialect: custom.dialect.clone(),
                allow_private_ip: custom.allow_private_ip,
                normalized_host: normalized,
            });
        }
    }

    let provider = identify_provider_normalized(&normalized)?;
    Some(ResolvedHost {
        provider,
        budget_provider: provider.to_budget_provider(),
        provider_name: provider.display_name().to_owned(),
        dialect: provider.default_dialect().to_owned(),
        allow_private_ip: false,
        normalized_host: normalized,
    })
}

/// Check if a hostname should be intercepted for budget enforcement (built-in hosts).
#[must_use]
pub fn should_intercept(hostname: &str) -> bool {
    identify_provider(hostname).is_some()
}

/// Check if a hostname should be intercepted considering `ProxyConfig.custom_hosts`.
#[must_use]
pub fn should_intercept_with_config(hostname: &str, config: &ProxyConfig) -> bool {
    identify_host_with_config(hostname, config).is_some()
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use sanctum_types::config::CustomProxyHost;

    #[test]
    fn identify_known_providers() {
        assert_eq!(identify_provider("api.openai.com"), Some(Provider::OpenAi));
        assert_eq!(
            identify_provider("api.anthropic.com"),
            Some(Provider::Anthropic)
        );
        assert_eq!(
            identify_provider("generativelanguage.googleapis.com"),
            Some(Provider::Google)
        );
        assert_eq!(identify_provider("api.mistral.ai"), Some(Provider::Mistral));
        assert_eq!(identify_provider("api.groq.com"), Some(Provider::Groq));
        assert_eq!(identify_provider("api.cohere.com"), Some(Provider::Cohere));
        assert_eq!(
            identify_provider("api.deepseek.com"),
            Some(Provider::DeepSeek)
        );
        assert_eq!(identify_provider("api.x.ai"), Some(Provider::XAi));
        assert_eq!(
            identify_provider("aiplatform.googleapis.com"),
            Some(Provider::GoogleVertex)
        );
        assert_eq!(
            identify_provider("openrouter.ai"),
            Some(Provider::OpenRouter)
        );
    }

    #[test]
    fn hostname_normalization_prevents_mitm_bypass() {
        assert_eq!(identify_provider("API.OPENAI.COM"), Some(Provider::OpenAi));
        assert_eq!(identify_provider("api.openai.com."), Some(Provider::OpenAi));
        assert_eq!(
            identify_provider("API.ANTHROPIC.COM."),
            Some(Provider::Anthropic)
        );
        assert_eq!(
            identify_provider("  GenerativeLanguage.GoogleAPIs.com.  "),
            Some(Provider::Google)
        );
        assert!(should_intercept("API.OPENAI.COM"));
        assert!(should_intercept("api.openai.com."));
    }

    #[test]
    fn expanded_cloud_endpoints_detected() {
        assert_eq!(
            identify_provider("us-central1-aiplatform.googleapis.com"),
            Some(Provider::GoogleVertex)
        );
        assert_eq!(
            identify_provider("EUROPE-WEST4-aiplatform.googleapis.com."),
            Some(Provider::GoogleVertex)
        );
        assert_eq!(
            identify_provider("my-org.openai.azure.com"),
            Some(Provider::AzureOpenAi)
        );
        assert_eq!(
            identify_provider("bedrock-runtime.us-east-1.amazonaws.com"),
            Some(Provider::Bedrock)
        );
        // Invalid multi-label or empty prefixes must not match
        assert_eq!(identify_provider("-aiplatform.googleapis.com"), None);
        assert_eq!(identify_provider("a.b.openai.azure.com"), None);
        assert_eq!(identify_provider("bedrock-runtime..amazonaws.com"), None);
    }

    #[test]
    fn custom_hosts_from_proxy_config_intercepted() {
        let mut config = ProxyConfig::default();
        config.custom_hosts.insert(
            "llm.internal.example".to_owned(),
            CustomProxyHost {
                provider: "litellm".to_owned(),
                dialect: "openai".to_owned(),
                allow_private_ip: true,
            },
        );
        config.custom_hosts.insert(
            "*.corp-ai.example".to_owned(),
            CustomProxyHost {
                provider: "anthropic".to_owned(),
                dialect: "anthropic".to_owned(),
                allow_private_ip: false,
            },
        );

        let resolved = identify_host_with_config("LLM.INTERNAL.EXAMPLE.", &config).unwrap();
        assert_eq!(resolved.provider, Provider::Custom);
        assert_eq!(resolved.provider_name, "litellm");
        assert!(resolved.allow_private_ip);

        let sub = identify_host_with_config("prod.corp-ai.example", &config).unwrap();
        assert_eq!(sub.provider, Provider::Anthropic);
        assert_eq!(sub.budget_provider, sanctum_budget::Provider::Anthropic);
        assert!(!sub.allow_private_ip);

        assert!(!should_intercept_with_config("example.com", &config));
    }

    #[test]
    fn identify_unknown_host_returns_none() {
        assert_eq!(identify_provider("example.com"), None);
    }

    #[test]
    fn should_intercept_known_hosts() {
        for host in INTERCEPT_HOSTS {
            assert!(should_intercept(host), "{host} should be intercepted");
        }
    }

    #[test]
    fn should_intercept_unknown_hosts() {
        assert!(!should_intercept("example.com"));
        assert!(!should_intercept("google.com"));
        assert!(!should_intercept("github.com"));
    }

    #[test]
    fn provider_hostname_roundtrip() {
        let providers = [
            Provider::OpenAi,
            Provider::Anthropic,
            Provider::Google,
            Provider::Mistral,
            Provider::Groq,
            Provider::Cohere,
            Provider::DeepSeek,
            Provider::XAi,
            Provider::GoogleVertex,
            Provider::OpenRouter,
            Provider::Bedrock,
        ];
        for p in providers {
            assert_eq!(
                identify_provider(p.hostname()),
                Some(p),
                "roundtrip failed for {p:?}"
            );
        }
    }

    #[test]
    fn provider_display_names() {
        let providers = [
            Provider::OpenAi,
            Provider::Anthropic,
            Provider::Google,
            Provider::Mistral,
            Provider::Groq,
            Provider::Cohere,
            Provider::DeepSeek,
            Provider::XAi,
            Provider::GoogleVertex,
            Provider::OpenRouter,
            Provider::AzureOpenAi,
            Provider::Bedrock,
            Provider::Custom,
        ];
        for p in providers {
            assert!(!p.display_name().is_empty(), "empty display name for {p:?}");
        }
    }

    #[test]
    fn provider_to_budget_provider() {
        assert_eq!(
            Provider::OpenAi.to_budget_provider(),
            sanctum_budget::Provider::OpenAI
        );
        assert_eq!(
            Provider::Anthropic.to_budget_provider(),
            sanctum_budget::Provider::Anthropic
        );
        assert_eq!(
            Provider::Google.to_budget_provider(),
            sanctum_budget::Provider::Google
        );
        assert_eq!(
            Provider::GoogleVertex.to_budget_provider(),
            sanctum_budget::Provider::Google
        );
        assert_eq!(
            Provider::XAi.to_budget_provider(),
            sanctum_budget::Provider::XAi
        );
        assert_eq!(
            Provider::DeepSeek.to_budget_provider(),
            sanctum_budget::Provider::DeepSeek
        );
        assert_eq!(
            Provider::OpenRouter.to_budget_provider(),
            sanctum_budget::Provider::OpenRouter
        );
    }

    #[test]
    fn all_intercept_hosts_have_providers() {
        for host in INTERCEPT_HOSTS {
            assert!(
                identify_provider(host).is_some(),
                "INTERCEPT_HOSTS entry '{host}' has no matching provider"
            );
        }
    }
}
