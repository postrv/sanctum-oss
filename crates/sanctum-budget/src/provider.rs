//! LLM provider identification.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Supported LLM API providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Provider {
    /// `OpenAI` (GPT-5, GPT-4.1, GPT-4o, o1, o3, o4-mini, etc.)
    OpenAI,
    /// Anthropic (Claude Opus, Sonnet, Haiku, etc.)
    Anthropic,
    /// Google (Gemini 2.5 Pro, Flash, Gemini 3, Vertex AI, etc.)
    Google,
    /// xAI (Grok models)
    XAi,
    /// `DeepSeek` (`deepseek-chat`, `deepseek-reasoner`, etc.)
    DeepSeek,
    /// Groq (Llama, Mixtral, Qwen, etc.)
    Groq,
    /// Mistral AI (`mistral-large`, `codestral`, etc.)
    Mistral,
    /// Cohere (`command-a`, `command-r-plus`, etc.)
    Cohere,
    /// `OpenRouter` multi-model gateway
    OpenRouter,
    /// Azure `OpenAI` Service
    AzureOpenAI,
    /// AWS Bedrock
    Bedrock,
    /// Custom or self-hosted provider (e.g., Ollama, vLLM, `LiteLLM`)
    Custom,
}

impl Provider {
    pub(crate) fn input_excludes_cache_reads(self, model: &str) -> bool {
        self == Self::Anthropic
            || (self == Self::Bedrock && model.to_ascii_lowercase().contains("claude"))
    }

    /// Canonical lowercase configuration key matching `[budgets.providers.<key>]`.
    #[must_use]
    pub const fn config_key(&self) -> &'static str {
        match self {
            Self::OpenAI => "openai",
            Self::Anthropic => "anthropic",
            Self::Google => "google",
            Self::XAi => "xai",
            Self::DeepSeek => "deepseek",
            Self::Groq => "groq",
            Self::Mistral => "mistral",
            Self::Cohere => "cohere",
            Self::OpenRouter => "openrouter",
            Self::AzureOpenAI => "azure",
            Self::Bedrock => "bedrock",
            Self::Custom => "custom",
        }
    }

    /// Parse a provider name (case-insensitive) into a [`Provider`].
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "openai" => Some(Self::OpenAI),
            "anthropic" | "claude" => Some(Self::Anthropic),
            "google" | "gemini" | "google vertex ai" | "google-vertex" | "vertex" => {
                Some(Self::Google)
            }
            "xai" | "x.ai" | "grok" => Some(Self::XAi),
            "deepseek" => Some(Self::DeepSeek),
            "groq" => Some(Self::Groq),
            "mistral" => Some(Self::Mistral),
            "cohere" => Some(Self::Cohere),
            "openrouter" => Some(Self::OpenRouter),
            "azure" | "azureopenai" | "azure-openai" | "azure_openai" => Some(Self::AzureOpenAI),
            "bedrock" | "aws-bedrock" | "aws_bedrock" => Some(Self::Bedrock),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

impl FromStr for Provider {
    type Err = crate::error::BudgetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_name(s).ok_or_else(|| crate::error::BudgetError::UnknownProvider(s.to_owned()))
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenAI => write!(f, "OpenAI"),
            Self::Anthropic => write!(f, "Anthropic"),
            Self::Google => write!(f, "Google"),
            Self::XAi => write!(f, "xAI"),
            Self::DeepSeek => write!(f, "DeepSeek"),
            Self::Groq => write!(f, "Groq"),
            Self::Mistral => write!(f, "Mistral"),
            Self::Cohere => write!(f, "Cohere"),
            Self::OpenRouter => write!(f, "OpenRouter"),
            Self::AzureOpenAI => write!(f, "AzureOpenAI"),
            Self::Bedrock => write!(f, "Bedrock"),
            Self::Custom => write!(f, "Custom"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_providers() {
        assert_eq!(Provider::OpenAI.to_string(), "OpenAI");
        assert_eq!(Provider::Anthropic.to_string(), "Anthropic");
        assert_eq!(Provider::Google.to_string(), "Google");
        assert_eq!(Provider::XAi.to_string(), "xAI");
        assert_eq!(Provider::DeepSeek.to_string(), "DeepSeek");
        assert_eq!(Provider::Groq.to_string(), "Groq");
        assert_eq!(Provider::Mistral.to_string(), "Mistral");
        assert_eq!(Provider::Cohere.to_string(), "Cohere");
        assert_eq!(Provider::OpenRouter.to_string(), "OpenRouter");
        assert_eq!(Provider::AzureOpenAI.to_string(), "AzureOpenAI");
        assert_eq!(Provider::Bedrock.to_string(), "Bedrock");
        assert_eq!(Provider::Custom.to_string(), "Custom");
    }

    #[test]
    fn provider_equality() {
        assert_eq!(Provider::OpenAI, Provider::OpenAI);
        assert_ne!(Provider::OpenAI, Provider::Anthropic);
    }

    #[test]
    fn parse_provider_names_case_insensitive() {
        assert_eq!(Provider::parse_name("OpenAI"), Some(Provider::OpenAI));
        assert_eq!(Provider::parse_name("xai"), Some(Provider::XAi));
        assert_eq!(Provider::parse_name("DeepSeek"), Some(Provider::DeepSeek));
        assert_eq!(
            Provider::parse_name("openrouter"),
            Some(Provider::OpenRouter)
        );
        assert_eq!(
            Provider::parse_name("azure-openai"),
            Some(Provider::AzureOpenAI)
        );
        assert_eq!(Provider::parse_name("bedrock"), Some(Provider::Bedrock));
        assert_eq!(Provider::parse_name("unknown-vendor"), None);
    }
}
