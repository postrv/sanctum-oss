//! Model pricing tables and cost calculation.
//!
//! All built-in prices are stored in integer microdollars per million tokens
//! (`$1.00 / 1M tokens = 1_000_000` microdollars / 1M tokens).
//! Multiplying `tokens * rate_microdollars_per_million` yields exact
//! **picodollars** (`1 USD = 10^12` picodollars, `1 cent = 10^10` picodollars)
//! with zero floating-point rounding drift.
//!
//! Single-ceiling conversion sums all token components (input, output,
//! prompt-cache creation, prompt-cache read, and thinking tokens) before
//! converting to cents, eliminating the double-ceiling overcharge bug.

use std::collections::HashMap;

use sanctum_types::config::CustomModelPricing;

use crate::parser::TokenUsage;
use crate::provider::Provider;

/// Number of picodollars in one US cent (`$0.01 = 10^10` picodollars).
pub const PICODOLLARS_PER_CENT: u128 = 10_000_000_000;

/// Number of picodollars in one microdollar (`$0.000001 = 10^6` picodollars).
pub const PICODOLLARS_PER_MICRODOLLAR: u128 = 1_000_000;

/// Resolved token pricing rates in microdollars per 1 million tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PricingRates {
    /// Uncached input token rate (microdollars per 1M tokens).
    pub input_per_million_microdollars: u64,
    /// Output token rate (microdollars per 1M tokens).
    pub output_per_million_microdollars: u64,
    /// Prompt-cache creation input token rate (5-minute TTL, microdollars per 1M tokens).
    pub cache_creation_per_million_microdollars: u64,
    /// Prompt-cache creation input token rate (1-hour TTL, microdollars per 1M tokens).
    pub cache_creation_1h_per_million_microdollars: u64,
    /// Prompt-cache read input token rate (microdollars per 1M tokens).
    pub cache_read_per_million_microdollars: u64,
}

impl PricingRates {
    /// Construct rates with default cache multipliers (cache create = input, cache read = 50% input).
    const fn simple(input_microdollars: u64, output_microdollars: u64) -> Self {
        Self {
            input_per_million_microdollars: input_microdollars,
            output_per_million_microdollars: output_microdollars,
            cache_creation_per_million_microdollars: input_microdollars,
            cache_creation_1h_per_million_microdollars: input_microdollars,
            cache_read_per_million_microdollars: input_microdollars / 2,
        }
    }

    /// Construct rates with explicit cache read rate.
    const fn with_cache_read(
        input_microdollars: u64,
        output_microdollars: u64,
        cache_read_microdollars: u64,
    ) -> Self {
        Self {
            input_per_million_microdollars: input_microdollars,
            output_per_million_microdollars: output_microdollars,
            cache_creation_per_million_microdollars: input_microdollars,
            cache_creation_1h_per_million_microdollars: input_microdollars,
            cache_read_per_million_microdollars: cache_read_microdollars,
        }
    }

    /// Construct rates with explicit 5-minute cache creation and cache read rates.
    /// Sets the 1-hour cache creation rate to Anthropic's 2x input multiplier.
    const fn full(
        input_microdollars: u64,
        output_microdollars: u64,
        cache_creation_microdollars: u64,
        cache_read_microdollars: u64,
    ) -> Self {
        Self {
            input_per_million_microdollars: input_microdollars,
            output_per_million_microdollars: output_microdollars,
            cache_creation_per_million_microdollars: cache_creation_microdollars,
            cache_creation_1h_per_million_microdollars: input_microdollars.saturating_mul(2),
            cache_read_per_million_microdollars: cache_read_microdollars,
        }
    }

    /// Construct rates with all cache tiers explicit (5m creation, 1h creation, read).
    const fn full_with_1h(
        input_microdollars: u64,
        output_microdollars: u64,
        cache_creation_microdollars: u64,
        cache_creation_1h_microdollars: u64,
        cache_read_microdollars: u64,
    ) -> Self {
        Self {
            input_per_million_microdollars: input_microdollars,
            output_per_million_microdollars: output_microdollars,
            cache_creation_per_million_microdollars: cache_creation_microdollars,
            cache_creation_1h_per_million_microdollars: cache_creation_1h_microdollars,
            cache_read_per_million_microdollars: cache_read_microdollars,
        }
    }
}

/// Price entry for a model prefix.
struct ModelPrice {
    model_prefix: &'static str,
    rates: PricingRates,
}

/// `OpenAI` model pricing (2025/2026 rates, microdollars per 1M tokens).
/// NOTE: More-specific prefixes MUST appear before less-specific ones.
const OPENAI_PRICING: &[ModelPrice] = &[
    ModelPrice {
        model_prefix: "gpt-5.4-pro",
        rates: PricingRates::with_cache_read(30_000_000, 180_000_000, 30_000_000),
    },
    ModelPrice {
        model_prefix: "gpt-5.4-nano",
        rates: PricingRates::with_cache_read(200_000, 1_250_000, 20_000),
    },
    ModelPrice {
        model_prefix: "gpt-5.4-mini",
        rates: PricingRates::with_cache_read(750_000, 4_500_000, 75_000),
    },
    ModelPrice {
        model_prefix: "gpt-5.4",
        rates: PricingRates::with_cache_read(2_500_000, 15_000_000, 250_000),
    },
    ModelPrice {
        model_prefix: "gpt-5-pro",
        rates: PricingRates::with_cache_read(15_000_000, 120_000_000, 1_500_000),
    },
    ModelPrice {
        model_prefix: "gpt-5-nano",
        rates: PricingRates::with_cache_read(50_000, 400_000, 5_000),
    },
    ModelPrice {
        model_prefix: "gpt-5-mini",
        rates: PricingRates::with_cache_read(250_000, 2_000_000, 25_000),
    },
    ModelPrice {
        model_prefix: "gpt-5",
        rates: PricingRates::with_cache_read(1_250_000, 10_000_000, 125_000),
    },
    ModelPrice {
        model_prefix: "gpt-4.5",
        rates: PricingRates::with_cache_read(75_000_000, 150_000_000, 37_500_000),
    },
    ModelPrice {
        model_prefix: "gpt-4.1-nano",
        rates: PricingRates::with_cache_read(100_000, 400_000, 25_000),
    },
    ModelPrice {
        model_prefix: "gpt-4.1-mini",
        rates: PricingRates::with_cache_read(400_000, 1_600_000, 100_000),
    },
    ModelPrice {
        model_prefix: "gpt-4.1",
        rates: PricingRates::with_cache_read(2_000_000, 8_000_000, 500_000),
    },
    ModelPrice {
        model_prefix: "gpt-4o-mini",
        rates: PricingRates::with_cache_read(150_000, 600_000, 75_000),
    },
    ModelPrice {
        model_prefix: "gpt-4o",
        rates: PricingRates::with_cache_read(2_500_000, 10_000_000, 1_250_000),
    },
    ModelPrice {
        model_prefix: "gpt-4-turbo",
        rates: PricingRates::simple(10_000_000, 30_000_000),
    },
    ModelPrice {
        model_prefix: "gpt-4",
        rates: PricingRates::simple(30_000_000, 60_000_000),
    },
    ModelPrice {
        model_prefix: "o4-mini",
        rates: PricingRates::with_cache_read(1_100_000, 4_400_000, 275_000),
    },
    ModelPrice {
        model_prefix: "o3-pro",
        rates: PricingRates::simple(20_000_000, 80_000_000),
    },
    ModelPrice {
        model_prefix: "o3-mini",
        rates: PricingRates::with_cache_read(1_100_000, 4_400_000, 550_000),
    },
    ModelPrice {
        model_prefix: "o3",
        rates: PricingRates::with_cache_read(2_000_000, 8_000_000, 500_000),
    },
    ModelPrice {
        model_prefix: "o1-pro",
        rates: PricingRates::simple(150_000_000, 600_000_000),
    },
    ModelPrice {
        model_prefix: "o1-mini",
        rates: PricingRates::with_cache_read(1_100_000, 4_400_000, 550_000),
    },
    ModelPrice {
        model_prefix: "o1-preview",
        rates: PricingRates::simple(15_000_000, 60_000_000),
    },
    ModelPrice {
        model_prefix: "o1",
        rates: PricingRates::with_cache_read(15_000_000, 60_000_000, 7_500_000),
    },
    ModelPrice {
        model_prefix: "text-embedding-3-large",
        rates: PricingRates::simple(130_000, 0),
    },
    ModelPrice {
        model_prefix: "text-embedding-3-small",
        rates: PricingRates::simple(20_000, 0),
    },
    ModelPrice {
        model_prefix: "text-embedding-ada",
        rates: PricingRates::simple(100_000, 0),
    },
];

/// Anthropic model pricing (2025/2026 rates, microdollars per 1M tokens).
/// Prompt caching: cache creation = 1.25x input, cache read = 0.10x input.
const ANTHROPIC_PRICING: &[ModelPrice] = &[
    ModelPrice {
        model_prefix: "claude-opus-4-6",
        rates: PricingRates::full(5_000_000, 25_000_000, 6_250_000, 500_000),
    },
    ModelPrice {
        model_prefix: "claude-opus-4-5",
        rates: PricingRates::full(5_000_000, 25_000_000, 6_250_000, 500_000),
    },
    ModelPrice {
        model_prefix: "claude-opus-4-1",
        rates: PricingRates::full(15_000_000, 75_000_000, 18_750_000, 1_500_000),
    },
    ModelPrice {
        model_prefix: "claude-opus-4-0",
        rates: PricingRates::full(15_000_000, 75_000_000, 18_750_000, 1_500_000),
    },
    ModelPrice {
        model_prefix: "claude-opus-4",
        rates: PricingRates::full(15_000_000, 75_000_000, 18_750_000, 1_500_000),
    },
    ModelPrice {
        model_prefix: "claude-sonnet-4-6",
        rates: PricingRates::full(3_000_000, 15_000_000, 3_750_000, 300_000),
    },
    ModelPrice {
        model_prefix: "claude-sonnet-4-5",
        rates: PricingRates::full(3_000_000, 15_000_000, 3_750_000, 300_000),
    },
    ModelPrice {
        model_prefix: "claude-sonnet-4",
        rates: PricingRates::full(3_000_000, 15_000_000, 3_750_000, 300_000),
    },
    ModelPrice {
        model_prefix: "claude-haiku-4-5",
        rates: PricingRates::full(1_000_000, 5_000_000, 1_250_000, 100_000),
    },
    ModelPrice {
        model_prefix: "claude-3-7-sonnet",
        rates: PricingRates::full(3_000_000, 15_000_000, 3_750_000, 300_000),
    },
    ModelPrice {
        model_prefix: "claude-3-5-sonnet",
        rates: PricingRates::full(3_000_000, 15_000_000, 3_750_000, 300_000),
    },
    ModelPrice {
        model_prefix: "claude-3-5-haiku",
        rates: PricingRates::full(800_000, 4_000_000, 1_000_000, 80_000),
    },
    ModelPrice {
        model_prefix: "claude-3-opus",
        rates: PricingRates::full(15_000_000, 75_000_000, 18_750_000, 1_500_000),
    },
    ModelPrice {
        model_prefix: "claude-3-sonnet",
        rates: PricingRates::full(3_000_000, 15_000_000, 3_750_000, 300_000),
    },
    ModelPrice {
        model_prefix: "claude-3-haiku",
        rates: PricingRates::full(250_000, 1_250_000, 300_000, 30_000),
    },
];

/// Standard text-token rates for the reported Gemini model version. Model aliases
/// can route to newer versions. The 2.5 Pro/Flash rows describe usage billed to
/// those original versions. Cache storage, audio and batch fees are separate.
/// Source: <https://cloud.google.com/model-garden/pricing>.
const GOOGLE_PRICING: &[ModelPrice] = &[
    ModelPrice {
        model_prefix: "gemini-3.1-pro",
        rates: PricingRates::with_cache_read(2_000_000, 12_000_000, 200_000),
    },
    ModelPrice {
        model_prefix: "gemini-3-pro",
        rates: PricingRates::with_cache_read(2_000_000, 12_000_000, 200_000),
    },
    ModelPrice {
        model_prefix: "gemini-3-flash",
        rates: PricingRates::with_cache_read(500_000, 3_000_000, 50_000),
    },
    ModelPrice {
        model_prefix: "gemini-3.0-flash",
        rates: PricingRates::with_cache_read(500_000, 3_000_000, 50_000),
    },
    ModelPrice {
        model_prefix: "gemini-3",
        rates: PricingRates::with_cache_read(2_000_000, 12_000_000, 200_000),
    },
    ModelPrice {
        model_prefix: "gemini-2.5-pro",
        rates: PricingRates::with_cache_read(1_250_000, 10_000_000, 125_000),
    },
    ModelPrice {
        model_prefix: "gemini-2.5-flash-lite",
        rates: PricingRates::with_cache_read(100_000, 400_000, 10_000),
    },
    ModelPrice {
        model_prefix: "gemini-2.5-flash",
        rates: PricingRates::with_cache_read(300_000, 2_500_000, 30_000),
    },
    ModelPrice {
        model_prefix: "gemini-2.0-flash-lite",
        rates: PricingRates::with_cache_read(75_000, 300_000, 18_750),
    },
    ModelPrice {
        model_prefix: "gemini-2.0-flash",
        rates: PricingRates::with_cache_read(100_000, 400_000, 25_000),
    },
    ModelPrice {
        model_prefix: "gemini-1.5-pro",
        rates: PricingRates::with_cache_read(1_250_000, 5_000_000, 312_500),
    },
    ModelPrice {
        model_prefix: "gemini-1.5-flash",
        rates: PricingRates::with_cache_read(75_000, 300_000, 18_750),
    },
];

/// xAI Grok model pricing (microdollars per 1M tokens).
const XAI_PRICING: &[ModelPrice] = &[
    ModelPrice {
        model_prefix: "grok-4-fast",
        rates: PricingRates::with_cache_read(200_000, 500_000, 50_000),
    },
    ModelPrice {
        model_prefix: "grok-4",
        rates: PricingRates::with_cache_read(3_000_000, 15_000_000, 750_000),
    },
    ModelPrice {
        model_prefix: "grok-3-mini",
        rates: PricingRates::with_cache_read(300_000, 500_000, 75_000),
    },
    ModelPrice {
        model_prefix: "grok-3",
        rates: PricingRates::with_cache_read(3_000_000, 15_000_000, 750_000),
    },
    ModelPrice {
        model_prefix: "grok-code-fast",
        rates: PricingRates::with_cache_read(200_000, 1_500_000, 20_000),
    },
    ModelPrice {
        model_prefix: "grok-2",
        rates: PricingRates::simple(2_000_000, 10_000_000),
    },
];

/// `DeepSeek` model pricing (microdollars per 1M tokens).
const DEEPSEEK_PRICING: &[ModelPrice] = &[
    ModelPrice {
        model_prefix: "deepseek-reasoner",
        rates: PricingRates::with_cache_read(550_000, 2_190_000, 140_000),
    },
    ModelPrice {
        model_prefix: "deepseek-r1",
        rates: PricingRates::with_cache_read(550_000, 2_190_000, 140_000),
    },
    ModelPrice {
        model_prefix: "deepseek-chat",
        rates: PricingRates::with_cache_read(270_000, 1_100_000, 70_000),
    },
    ModelPrice {
        model_prefix: "deepseek-v3",
        rates: PricingRates::with_cache_read(270_000, 1_100_000, 70_000),
    },
];

/// Groq model pricing (microdollars per 1M tokens).
const GROQ_PRICING: &[ModelPrice] = &[
    ModelPrice {
        model_prefix: "llama-3.3-70b",
        rates: PricingRates::simple(590_000, 790_000),
    },
    ModelPrice {
        model_prefix: "llama-3.1-8b",
        rates: PricingRates::simple(50_000, 80_000),
    },
    ModelPrice {
        model_prefix: "deepseek-r1-distill",
        rates: PricingRates::simple(750_000, 990_000),
    },
    ModelPrice {
        model_prefix: "qwen",
        rates: PricingRates::simple(290_000, 390_000),
    },
    ModelPrice {
        model_prefix: "mixtral",
        rates: PricingRates::simple(240_000, 240_000),
    },
];

/// Mistral AI model pricing (microdollars per 1M tokens).
const MISTRAL_PRICING: &[ModelPrice] = &[
    ModelPrice {
        model_prefix: "mistral-large",
        rates: PricingRates::simple(2_000_000, 6_000_000),
    },
    ModelPrice {
        model_prefix: "mistral-medium",
        rates: PricingRates::simple(400_000, 2_000_000),
    },
    ModelPrice {
        model_prefix: "mistral-small",
        rates: PricingRates::simple(100_000, 300_000),
    },
    ModelPrice {
        model_prefix: "codestral",
        rates: PricingRates::simple(300_000, 900_000),
    },
    ModelPrice {
        model_prefix: "ministral-8b",
        rates: PricingRates::simple(100_000, 100_000),
    },
    ModelPrice {
        model_prefix: "ministral-3b",
        rates: PricingRates::simple(40_000, 40_000),
    },
];

/// Cohere model pricing (microdollars per 1M tokens).
const COHERE_PRICING: &[ModelPrice] = &[
    ModelPrice {
        model_prefix: "command-a",
        rates: PricingRates::simple(2_500_000, 10_000_000),
    },
    ModelPrice {
        model_prefix: "command-r-plus",
        rates: PricingRates::simple(2_500_000, 10_000_000),
    },
    ModelPrice {
        model_prefix: "command-r",
        rates: PricingRates::simple(150_000, 600_000),
    },
];

/// Default fallback rates per provider (microdollars per 1M tokens).
const DEFAULT_OPENAI: PricingRates =
    PricingRates::with_cache_read(2_500_000, 10_000_000, 1_250_000);
const DEFAULT_ANTHROPIC: PricingRates =
    PricingRates::full(3_000_000, 15_000_000, 3_750_000, 300_000);
const DEFAULT_GOOGLE: PricingRates = PricingRates::with_cache_read(1_250_000, 10_000_000, 312_500);
const DEFAULT_XAI: PricingRates = PricingRates::with_cache_read(3_000_000, 15_000_000, 750_000);
const DEFAULT_DEEPSEEK: PricingRates = PricingRates::with_cache_read(270_000, 1_100_000, 70_000);
const DEFAULT_GROQ: PricingRates = PricingRates::simple(590_000, 790_000);
const DEFAULT_MISTRAL: PricingRates = PricingRates::simple(2_000_000, 6_000_000);
const DEFAULT_COHERE: PricingRates = PricingRates::simple(2_500_000, 10_000_000);

/// Convert USD per 1M tokens (`f64`) to microdollars per 1M tokens (`u64`), clamped safely.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn usd_per_million_to_microdollars(usd: f64) -> u64 {
    if !usd.is_finite() || usd <= 0.0 {
        return 0;
    }
    let scaled = (usd * 1_000_000.0).round();
    if scaled >= u64::MAX as f64 {
        u64::MAX
    } else {
        scaled as u64
    }
}

/// Look up custom model pricing from `BudgetConfig.custom_pricing`.
///
/// Prefers exact (case-insensitive) match, then longest prefix match.
fn lookup_custom_price(
    custom_pricing: &HashMap<String, CustomModelPricing>,
    model_lower: &str,
) -> Option<PricingRates> {
    let mut best_match: Option<(usize, &CustomModelPricing)> = None;

    for (key, price) in custom_pricing {
        let key_lower = key.to_ascii_lowercase();
        let key_trimmed = key_lower.trim_end_matches('*');
        if key_lower == model_lower {
            best_match = Some((usize::MAX, price));
            break;
        }
        if !key_trimmed.is_empty() && model_lower.starts_with(key_trimmed) {
            let len = key_trimmed.len();
            if best_match.is_none_or(|(best_len, _)| len > best_len) {
                best_match = Some((len, price));
            }
        }
    }

    best_match.map(|(_, custom)| custom_rates(custom))
}

fn custom_rates(custom: &CustomModelPricing) -> PricingRates {
    let input = usd_per_million_to_microdollars(custom.input_per_million_usd);
    let output = usd_per_million_to_microdollars(custom.output_per_million_usd);
    let cache_creation = custom
        .cache_creation_per_million_usd
        .map_or(input, usd_per_million_to_microdollars);
    let cache_creation_1h = custom
        .cache_creation_1h_per_million_usd
        .map_or_else(|| input.saturating_mul(2), usd_per_million_to_microdollars);
    let cache_read = custom
        .cache_read_per_million_usd
        .map_or(input / 2, usd_per_million_to_microdollars);

    PricingRates::full_with_1h(input, output, cache_creation, cache_creation_1h, cache_read)
}

/// Look up pricing for a model within a single provider's pricing table.
fn lookup_price(table: &[ModelPrice], model_lower: &str) -> Option<PricingRates> {
    for entry in table {
        if model_lower.starts_with(entry.model_prefix) {
            return Some(entry.rates);
        }
    }
    None
}

/// Normalize gateway/cloud-prefixed model names (e.g. `anthropic/claude-sonnet-4-6`,
/// `us.anthropic.claude-opus-4-6-v1:0`, `models/gemini-2.5-pro`).
fn strip_model_namespace(model_lower: &str) -> &str {
    // Strip `provider/` (OpenRouter) or `models/` (Google).
    let after_slash = model_lower
        .rsplit_once('/')
        .map_or(model_lower, |(_, tail)| tail);
    // Strip Bedrock region/vendor prefixes like `us.anthropic.` or `anthropic.`.
    for marker in [
        "anthropic.",
        "openai.",
        "google.",
        "mistral.",
        "cohere.",
        "deepseek.",
        "meta.",
    ] {
        if let Some((_, rest)) = after_slash.split_once(marker) {
            return rest;
        }
    }
    after_slash
}

const ALL_TABLES: &[&[ModelPrice]] = &[
    OPENAI_PRICING,
    ANTHROPIC_PRICING,
    GOOGLE_PRICING,
    XAI_PRICING,
    DEEPSEEK_PRICING,
    GROQ_PRICING,
    MISTRAL_PRICING,
    COHERE_PRICING,
];

const fn provider_table(provider: Provider) -> (&'static [ModelPrice], PricingRates) {
    match provider {
        Provider::OpenAI | Provider::AzureOpenAI => (OPENAI_PRICING, DEFAULT_OPENAI),
        Provider::Anthropic => (ANTHROPIC_PRICING, DEFAULT_ANTHROPIC),
        Provider::Google => (GOOGLE_PRICING, DEFAULT_GOOGLE),
        Provider::XAi => (XAI_PRICING, DEFAULT_XAI),
        Provider::DeepSeek => (DEEPSEEK_PRICING, DEFAULT_DEEPSEEK),
        Provider::Groq => (GROQ_PRICING, DEFAULT_GROQ),
        Provider::Mistral => (MISTRAL_PRICING, DEFAULT_MISTRAL),
        Provider::Cohere => (COHERE_PRICING, DEFAULT_COHERE),
        Provider::OpenRouter | Provider::Bedrock | Provider::Custom => (&[], DEFAULT_OPENAI),
    }
}

/// Search across all built-in pricing tables (for multi-model gateways like `OpenRouter`/Bedrock).
fn lookup_any_table(model_lower: &str) -> Option<PricingRates> {
    let stripped = strip_model_namespace(model_lower);
    for table in ALL_TABLES {
        if let Some(rates) = lookup_price(table, stripped) {
            return Some(rates);
        }
    }
    None
}

/// Resolve the base-context [`PricingRates`] for a provider and model, consulting `custom_pricing` first.
#[must_use]
#[allow(clippy::implicit_hasher)]
pub fn resolve_rates(
    provider: Provider,
    model: &str,
    custom_pricing: Option<&HashMap<String, CustomModelPricing>>,
) -> PricingRates {
    resolve_rates_for_prompt(provider, model, custom_pricing, 0)
}

fn resolve_rates_for_prompt(
    provider: Provider,
    model: &str,
    custom_pricing: Option<&HashMap<String, CustomModelPricing>>,
    prompt_tokens: u64,
) -> PricingRates {
    known_rates(provider, model, custom_pricing, prompt_tokens)
        .unwrap_or_else(|| provider_table(provider).1)
}

fn known_rates(
    provider: Provider,
    model: &str,
    custom_pricing: Option<&HashMap<String, CustomModelPricing>>,
    prompt_tokens: u64,
) -> Option<PricingRates> {
    let model_lower = model.to_ascii_lowercase();

    if let Some(custom) = custom_pricing {
        if let Some(rates) = lookup_custom_price(custom, &model_lower) {
            return Some(rates);
        }
        let stripped = strip_model_namespace(&model_lower);
        if stripped != model_lower {
            if let Some(rates) = lookup_custom_price(custom, stripped) {
                return Some(rates);
            }
        }
    }

    let model = strip_model_namespace(&model_lower);
    let table = provider_table(provider).0;
    // Standard long-context tariffs for GPT-5.4 and Pro (including dated snapshots).
    // <https://developers.openai.com/api/docs/models/gpt-5.4-pro>
    if prompt_tokens > 272_000 && (provider == Provider::OpenAI || table.is_empty()) {
        if model == "gpt-5.4-pro" || model.starts_with("gpt-5.4-pro-20") {
            return Some(PricingRates::with_cache_read(
                60_000_000,
                270_000_000,
                60_000_000,
            ));
        }
        if model == "gpt-5.4" || model.starts_with("gpt-5.4-20") {
            return Some(PricingRates::with_cache_read(
                5_000_000, 22_500_000, 500_000,
            ));
        }
    }
    if prompt_tokens > 200_000 && (provider == Provider::Google || table.is_empty()) {
        if model.starts_with("gemini-2.5-pro") {
            return Some(PricingRates::with_cache_read(
                2_500_000, 15_000_000, 250_000,
            ));
        }
        if model.starts_with("gemini-3.1-pro") || model.starts_with("gemini-3-pro") {
            return Some(PricingRates::with_cache_read(
                4_000_000, 18_000_000, 400_000,
            ));
        }
    }
    if table.is_empty() {
        lookup_any_table(model)
    } else {
        lookup_price(table, model)
    }
}

/// Calculate exact cost in picodollars (`1 cent = 10^10` picodollars) for a [`TokenUsage`].
///
/// Accounts for provider-specific billing semantics:
/// - **Anthropic**: `input_tokens` is uncached input; `cache_creation_tokens` and
///   `cache_read_tokens` are additive.
/// - **`OpenAI` / Google / xAI / `DeepSeek` / others**: `input_tokens` includes
///   `cache_read_tokens`, so uncached input is `input_tokens.saturating_sub(cache_read_tokens)`.
/// - **Google**: `thinking_tokens` (`thoughtsTokenCount`) is additive to
///   `output_tokens` (`candidatesTokenCount`) and billed at the output rate.
/// - **`OpenAI` / others**: `output_tokens` already includes reasoning tokens, so
///   we bill `output_tokens.max(thinking_tokens)`.
#[must_use]
#[allow(clippy::implicit_hasher)]
pub fn calculate_cost_picodollars(
    usage: &TokenUsage,
    custom_pricing: Option<&HashMap<String, CustomModelPricing>>,
) -> u128 {
    let rates = resolve_rates_for_prompt(
        usage.provider,
        &usage.model,
        custom_pricing,
        usage.input_tokens,
    );

    let uncached_input = if usage.provider.input_excludes_cache_reads(&usage.model) {
        usage.input_tokens
    } else {
        usage.input_tokens.saturating_sub(usage.cache_read_tokens)
    };

    let billable_output = match usage.provider {
        Provider::Google => usage.output_tokens.saturating_add(usage.thinking_tokens),
        _ => usage.output_tokens.max(usage.thinking_tokens),
    };

    let input_pico =
        u128::from(uncached_input).saturating_mul(u128::from(rates.input_per_million_microdollars));
    let output_pico = u128::from(billable_output)
        .saturating_mul(u128::from(rates.output_per_million_microdollars));
    let cache_create_pico = u128::from(usage.cache_creation_tokens)
        .saturating_mul(u128::from(rates.cache_creation_per_million_microdollars));
    let cache_create_1h_pico = u128::from(usage.cache_creation_1h_tokens)
        .saturating_mul(u128::from(rates.cache_creation_1h_per_million_microdollars));
    let cache_read_pico = u128::from(usage.cache_read_tokens)
        .saturating_mul(u128::from(rates.cache_read_per_million_microdollars));

    input_pico
        .saturating_add(output_pico)
        .saturating_add(cache_create_pico)
        .saturating_add(cache_create_1h_pico)
        .saturating_add(cache_read_pico)
}

/// Convert picodollars to integer cents using a single ceiling division.
#[must_use]
pub fn picodollars_to_cents_ceil(picodollars: u128) -> u64 {
    if picodollars == 0 {
        return 0;
    }
    let cents = picodollars.saturating_add(PICODOLLARS_PER_CENT - 1) / PICODOLLARS_PER_CENT;
    u64::try_from(cents).unwrap_or(u64::MAX)
}

/// Convert picodollars to integer microdollars using a single ceiling division.
#[must_use]
pub fn picodollars_to_microdollars_ceil(picodollars: u128) -> u64 {
    if picodollars == 0 {
        return 0;
    }
    let microdollars =
        picodollars.saturating_add(PICODOLLARS_PER_MICRODOLLAR - 1) / PICODOLLARS_PER_MICRODOLLAR;
    u64::try_from(microdollars).unwrap_or(u64::MAX)
}

/// Calculate the total cost in integer cents for detailed [`TokenUsage`],
/// supporting prompt caching, thinking tokens, and custom pricing overrides.
///
/// Sums all components in exact picodollars before performing a single ceiling
/// division to cents.
#[must_use]
#[allow(clippy::implicit_hasher)]
pub fn calculate_cost_detailed(
    usage: &TokenUsage,
    custom_pricing: Option<&HashMap<String, CustomModelPricing>>,
) -> u64 {
    let pico = calculate_cost_picodollars(usage, custom_pricing);
    picodollars_to_cents_ceil(pico)
}

/// Calculate the total cost in integer microdollars (`$0.000001`) for detailed [`TokenUsage`].
#[must_use]
#[allow(clippy::implicit_hasher)]
pub fn calculate_cost_microdollars(
    usage: &TokenUsage,
    custom_pricing: Option<&HashMap<String, CustomModelPricing>>,
) -> u64 {
    let pico = calculate_cost_picodollars(usage, custom_pricing);
    picodollars_to_microdollars_ceil(pico)
}

fn highest_input_rate(rates: PricingRates) -> u64 {
    rates
        .input_per_million_microdollars
        .max(rates.cache_creation_per_million_microdollars)
        .max(rates.cache_creation_1h_per_million_microdollars)
        .max(rates.cache_read_per_million_microdollars)
}

fn highest_reservation_rates(
    provider: Provider,
    custom: Option<&HashMap<String, CustomModelPricing>>,
) -> PricingRates {
    let (table, fallback) = provider_table(provider);
    let mut highest = fallback;
    let mut include = |rates: PricingRates| {
        highest.input_per_million_microdollars = highest
            .input_per_million_microdollars
            .max(highest_input_rate(rates));
        highest.output_per_million_microdollars = highest
            .output_per_million_microdollars
            .max(rates.output_per_million_microdollars);
    };
    if table.is_empty() || provider == Provider::Google {
        // Google long-context tiers exceed the standard rows.
        include(PricingRates::simple(4_000_000, 18_000_000));
    }
    if table.is_empty() {
        for entry in ALL_TABLES.iter().flat_map(|t| t.iter()) {
            include(entry.rates);
        }
    } else {
        for entry in table {
            include(entry.rates);
        }
    }
    if let Some(custom) = custom {
        for rate in custom.values() {
            include(custom_rates(rate));
        }
    }
    highest
}

/// Conservative upper-bound cost estimate in cents for an in-flight request before
/// the upstream response arrives.
///
/// Uses the model's exact pricing table (including >200k prompt-token tiers and
/// custom pricing overrides) when `model` is known, or the provider's highest
/// standard tier when `model` is omitted.
#[must_use]
#[allow(clippy::implicit_hasher)]
pub fn estimate_max_cost_cents(
    provider: Provider,
    model: Option<&str>,
    estimated_input_tokens: u64,
    max_output_tokens: u64,
    custom_pricing: Option<&HashMap<String, CustomModelPricing>>,
) -> u64 {
    let rates = model
        .and_then(|m| known_rates(provider, m, custom_pricing, estimated_input_tokens))
        .unwrap_or_else(|| highest_reservation_rates(provider, custom_pricing));
    let input_pico =
        u128::from(estimated_input_tokens).saturating_mul(u128::from(highest_input_rate(rates)));
    let output_pico = u128::from(max_output_tokens)
        .saturating_mul(u128::from(rates.output_per_million_microdollars));
    picodollars_to_cents_ceil(input_pico.saturating_add(output_pico))
}

/// Calculate the total cost in cents for the given token usage.
///
/// Returns the cost as integer cents. Sums exact input and output costs before
/// applying a single ceiling division so tiny calls are not double-rounded.
///
/// Unknown models fall back to a conservative default price for the provider.
#[must_use]
pub fn calculate_cost(
    provider: Provider,
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
) -> u64 {
    let usage = TokenUsage {
        provider,
        model: model.to_owned(),
        input_tokens,
        output_tokens,
        cache_creation_tokens: 0,
        cache_creation_1h_tokens: 0,
        cache_read_tokens: 0,
        thinking_tokens: 0,
    };
    calculate_cost_detailed(&usage, None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn known_model_gpt4o() {
        let cost = calculate_cost(Provider::OpenAI, "gpt-4o", 1_000_000, 1_000_000);
        assert_eq!(cost, 1250);
    }

    #[test]
    fn known_model_gpt4o_mini() {
        let cost = calculate_cost(Provider::OpenAI, "gpt-4o-mini", 1_000_000, 1_000_000);
        assert_eq!(cost, 75); // 15 + 60
    }

    #[test]
    fn known_model_gpt5_4_and_mini() {
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-5.4", 1_000_000, 1_000_000),
            2750 // Long-context input ($5) and output ($22.50)
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-5.4-mini", 1_000_000, 1_000_000),
            525 // $0.75 + $4.50
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-5", 1_000_000, 1_000_000),
            1125 // $1.25 + $10.00
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-4.5-preview", 1_000_000, 1_000_000),
            22_500 // $75 + $150
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "o1-pro", 1_000_000, 1_000_000),
            75_000 // $150 + $600
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "o3-pro", 1_000_000, 1_000_000),
            10_000 // $20 + $80
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "o3", 1_000_000, 1_000_000),
            1000 // $2 + $8
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-4", 1_000_000, 1_000_000),
            9000 // $30 + $60
        );
    }

    #[test]
    fn known_model_claude_sonnet() {
        let cost = calculate_cost(
            Provider::Anthropic,
            "claude-sonnet-4-6-20260320",
            1_000_000,
            1_000_000,
        );
        assert_eq!(cost, 1800); // $3 + $15
    }

    #[test]
    fn known_model_claude_opus_generations() {
        // Opus 4.6 / 4.5: $5/$25
        assert_eq!(
            calculate_cost(
                Provider::Anthropic,
                "claude-opus-4-6-20260320",
                1_000_000,
                1_000_000,
            ),
            3000
        );
        assert_eq!(
            calculate_cost(Provider::Anthropic, "claude-opus-4-5", 1_000_000, 1_000_000),
            3000
        );
        // Opus 4.1 / 4.0 / 3-opus: $15/$75
        assert_eq!(
            calculate_cost(Provider::Anthropic, "claude-opus-4-1", 1_000_000, 1_000_000),
            9000
        );
        assert_eq!(
            calculate_cost(Provider::Anthropic, "claude-opus-4-0", 1_000_000, 1_000_000),
            9000
        );
        assert_eq!(
            calculate_cost(Provider::Anthropic, "claude-3-opus", 1_000_000, 1_000_000),
            9000
        );
    }

    #[test]
    fn known_model_claude_haiku() {
        // Haiku 4.5: $1/$5 = 600 cents
        let cost = calculate_cost(
            Provider::Anthropic,
            "claude-haiku-4-5-20260320",
            1_000_000,
            1_000_000,
        );
        assert_eq!(cost, 600);
    }

    #[test]
    fn known_model_gemini_pro_and_flash() {
        // <= 200k prompt tokens: $1.25/M input + $10.00/M output = $0.25 + $10.00 = 1025c
        assert_eq!(
            calculate_cost(
                Provider::Google,
                "gemini-2.5-pro-preview",
                200_000,
                1_000_000,
            ),
            1025
        );
        // > 200k prompt tokens: $2.50/M input + $15.00/M output = $2.50 + $15.00 = 1750c
        assert_eq!(
            calculate_cost(
                Provider::Google,
                "gemini-2.5-pro-preview",
                1_000_000,
                1_000_000,
            ),
            1750
        );
        assert_eq!(
            calculate_cost(Provider::Google, "gemini-2.5-flash", 1_000_000, 1_000_000),
            280 // $0.30 + $2.50
        );
        assert_eq!(
            calculate_cost(Provider::Google, "gemini-2.0-flash", 1_000_000, 1_000_000),
            50 // $0.10 + $0.40
        );
        assert_eq!(
            calculate_cost(Provider::Google, "gemini-3-pro", 200_000, 1_000_000),
            1240 // $0.40 (<=200k @ $2/M) + $12.00
        );
        assert_eq!(
            calculate_cost(Provider::Google, "gemini-3-pro", 1_000_000, 1_000_000),
            2200 // $4.00 (>200k) + $18.00
        );
    }

    #[test]
    fn known_models_xai_deepseek_groq_mistral() {
        assert_eq!(
            calculate_cost(Provider::XAi, "grok-4", 1_000_000, 1_000_000),
            1800
        );
        assert_eq!(
            calculate_cost(Provider::DeepSeek, "deepseek-chat", 1_000_000, 1_000_000),
            137
        );
        assert_eq!(
            calculate_cost(
                Provider::Groq,
                "llama-3.3-70b-versatile",
                1_000_000,
                1_000_000
            ),
            138
        );
        assert_eq!(
            calculate_cost(
                Provider::Mistral,
                "mistral-large-latest",
                1_000_000,
                1_000_000
            ),
            800
        );
    }

    #[test]
    fn known_model_o1_o3_o4_gpt41() {
        assert_eq!(
            calculate_cost(Provider::OpenAI, "o1", 1_000_000, 1_000_000),
            7500
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "o3-mini", 1_000_000, 1_000_000),
            550
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "o4-mini", 1_000_000, 1_000_000),
            550
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "o1-mini", 1_000_000, 1_000_000),
            550
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "o1-preview", 1_000_000, 1_000_000),
            7500
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-4-turbo", 1_000_000, 1_000_000),
            4000
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-4.1", 1_000_000, 1_000_000),
            1000
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-4.1-mini", 1_000_000, 1_000_000),
            200
        );
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-4.1-nano", 1_000_000, 1_000_000),
            50
        );
    }

    #[test]
    fn unknown_models_use_provider_defaults() {
        assert_eq!(
            calculate_cost(Provider::OpenAI, "gpt-99-unknown", 1_000_000, 1_000_000),
            1250
        );
        assert_eq!(
            calculate_cost(
                Provider::Anthropic,
                "claude-unknown-9000",
                1_000_000,
                1_000_000,
            ),
            1800
        );
        assert_eq!(
            calculate_cost(Provider::Google, "gemini-99-ultra", 1_000_000, 1_000_000),
            1125
        );
    }

    #[test]
    fn custom_pricing_override_wins() {
        let mut custom = HashMap::new();
        custom.insert(
            "my-local-model".to_owned(),
            CustomModelPricing {
                input_per_million_usd: 0.50,
                output_per_million_usd: 1.50,
                cache_creation_per_million_usd: Some(0.60),
                cache_creation_1h_per_million_usd: Some(1.00),
                cache_read_per_million_usd: Some(0.10),
            },
        );

        let usage = TokenUsage {
            provider: Provider::Anthropic,
            model: "my-local-model-v2".to_owned(),
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            cache_creation_tokens: 1_000_000,
            cache_creation_1h_tokens: 0,
            cache_read_tokens: 1_000_000,
            thinking_tokens: 0,
        };

        // 50 + 150 + 60 + 10 = 270 cents
        assert_eq!(calculate_cost_detailed(&usage, Some(&custom)), 270);
    }

    #[test]
    fn detailed_prompt_caching_and_thinking_tokens() {
        // Anthropic: input=1M ($3), cache_create_5m=1M ($3.75), cache_create_1h=1M ($6.00), cache_read=1M ($0.30), output=1M ($15)
        let anthropic_usage = TokenUsage {
            provider: Provider::Anthropic,
            model: "claude-sonnet-4-6".to_owned(),
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            cache_creation_tokens: 1_000_000,
            cache_creation_1h_tokens: 1_000_000,
            cache_read_tokens: 1_000_000,
            thinking_tokens: 0,
        };
        assert_eq!(calculate_cost_detailed(&anthropic_usage, None), 2805);

        // OpenAI: prompt_tokens=1M includes 800k cached -> 200k uncached ($0.50) + 800k cached ($1.00) + 0 output = $1.50 (150c)
        let openai_usage = TokenUsage {
            provider: Provider::OpenAI,
            model: "gpt-4o".to_owned(),
            input_tokens: 1_000_000,
            output_tokens: 0,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens: 800_000,
            thinking_tokens: 0,
        };
        assert_eq!(calculate_cost_detailed(&openai_usage, None), 150);

        // Google: prompt=0, output=500k, thinking=500k -> 1M total output billed at $10/M = 1000c
        let google_usage = TokenUsage {
            provider: Provider::Google,
            model: "gemini-2.5-pro".to_owned(),
            input_tokens: 0,
            output_tokens: 500_000,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens: 0,
            thinking_tokens: 500_000,
        };
        assert_eq!(calculate_cost_detailed(&google_usage, None), 1000);
    }

    #[test]
    fn original_gemini_pro_bills_the_full_prompt_tier_including_cached_input() {
        let mut usage = TokenUsage {
            provider: Provider::Google,
            model: "models/gemini-2.5-pro".to_owned(),
            input_tokens: 200_000,
            output_tokens: 1000,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            cache_read_tokens: 100_000,
            thinking_tokens: 0,
        };
        let low = 100_000u128 * 1_250_000 + 100_000u128 * 125_000 + 1000u128 * 10_000_000;
        assert_eq!(calculate_cost_picodollars(&usage, None), low);
        usage.input_tokens += 1;
        let high = 100_001u128 * 2_500_000 + 100_000u128 * 250_000 + 1000u128 * 15_000_000;
        assert_eq!(calculate_cost_picodollars(&usage, None), high);
    }

    #[test]
    fn single_ceiling_fixes_double_ceiling_bug() {
        // 1 input token + 1 output token of gpt-4o costs 0.00125 cents total -> 1 cent (NOT 2 cents!)
        let cost = calculate_cost(Provider::OpenAI, "gpt-4o", 1, 1);
        assert_eq!(cost, 1);
    }

    #[test]
    fn zero_tokens_zero_cost() {
        assert_eq!(calculate_cost(Provider::OpenAI, "gpt-4o", 0, 0), 0);
        assert_eq!(
            calculate_cost(Provider::Anthropic, "claude-sonnet-4-6", 0, 0),
            0
        );
        assert_eq!(calculate_cost(Provider::Google, "gemini-2.5-pro", 0, 0), 0);
    }

    #[test]
    fn ceiling_division_boundaries() {
        assert_eq!(calculate_cost(Provider::OpenAI, "gpt-4o", 1, 0), 1);
        assert_eq!(calculate_cost(Provider::OpenAI, "gpt-4o", 500_000, 0), 125);
        assert_eq!(calculate_cost(Provider::OpenAI, "gpt-4o", 500_001, 0), 126);
        assert_eq!(
            calculate_cost(Provider::OpenAI, "GPT-4o", 1_000_000, 1_000_000),
            1250
        );
    }

    #[test]
    fn estimate_max_cost_bounds_expensive_models_and_omitted_models() {
        // gpt-5.4-pro ($30/M in, $180/M out) with 100k in + 64k max_tokens -> $3.00 + $11.52 = 1452c
        let est =
            estimate_max_cost_cents(Provider::OpenAI, Some("gpt-5.4-pro"), 100_000, 64_000, None);
        assert_eq!(est, 1452);

        assert_eq!(
            estimate_max_cost_cents(
                Provider::OpenAI,
                Some("gpt-5.4-pro-2026-03-05"),
                300_000,
                10_000,
                None
            ),
            2070,
        );

        // Omitted model uses provider's highest tier (e.g. o1-pro $150/M in, $600/M out)
        let omitted = estimate_max_cost_cents(Provider::OpenAI, None, 10_000, 10_000, None);
        assert!(
            omitted >= 750,
            "expected >= 750c conservative bound, got {omitted}c"
        );
    }

    #[test]
    fn u64_max_tokens_does_not_panic() {
        let cost = calculate_cost(Provider::OpenAI, "gpt-4o", u64::MAX, u64::MAX);
        assert!(cost > 0);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn picodollar_zero_cost_is_zero() {
        assert_eq!(picodollars_to_cents_ceil(0), 0);
        assert_eq!(picodollars_to_microdollars_ceil(0), 0);
    }

    #[kani::proof]
    fn picodollar_whole_units_are_exact() {
        let units = u64::from(kani::any::<u8>());
        assert_eq!(
            picodollars_to_cents_ceil(u128::from(units) * PICODOLLARS_PER_CENT),
            units
        );
        assert_eq!(
            picodollars_to_microdollars_ceil(u128::from(units) * PICODOLLARS_PER_MICRODOLLAR),
            units
        );
    }

    #[kani::proof]
    fn picodollar_fractional_cents_round_up() {
        let cents = u64::from(kani::any::<u8>());
        let remainder = u128::from(kani::any::<u8>()) + 1;
        let pico = u128::from(cents) * PICODOLLARS_PER_CENT + remainder;
        assert_eq!(picodollars_to_cents_ceil(pico), cents + 1);
    }

    #[kani::proof]
    fn picodollar_fractional_microdollars_round_up() {
        let microdollars = u64::from(kani::any::<u8>());
        let remainder = u128::from(kani::any::<u8>()) + 1;
        let pico = u128::from(microdollars) * PICODOLLARS_PER_MICRODOLLAR + remainder;
        assert_eq!(picodollars_to_microdollars_ceil(pico), microdollars + 1);
    }

    #[kani::proof]
    fn picodollar_saturation_boundaries() {
        let max = u128::from(u64::MAX);
        assert_eq!(
            picodollars_to_cents_ceil(max * PICODOLLARS_PER_CENT + 1),
            u64::MAX
        );
        assert_eq!(
            picodollars_to_microdollars_ceil(max * PICODOLLARS_PER_MICRODOLLAR + 1),
            u64::MAX
        );
        assert_eq!(picodollars_to_cents_ceil(u128::MAX), u64::MAX);
        assert_eq!(picodollars_to_microdollars_ceil(u128::MAX), u64::MAX);
    }
}
