//! Sanctum Budget -- LLM spend tracking, budget enforcement, and API response parsing.
//!
//! This crate provides the budget controller for the Sanctum security daemon:
//!
//! - **Provider identification**: Distinguishes between `OpenAI`, Anthropic, Google, xAI,
//!   `DeepSeek`, Groq, Mistral, Cohere, `OpenRouter`, Azure `OpenAI`, Bedrock, and custom providers.
//! - **Pricing calculation**: Computes exact costs in integer picodollars / microdollars / cents
//!   with 2025/2026 pricing tables, prompt caching, thinking tokens, and custom overrides.
//! - **Response parsing**: Extracts token usage from LLM API responses with auto-detection.
//! - **Budget tracking**: Monitors per-provider session, daily, and aggregate `total_daily` spend
//!   with sub-cent accumulation and locked atomic persistence.
//! - **Enforcement**: Decides whether requests should be allowed, warned, or blocked, and
//!   enforces wildcard/glob model allowlists.

pub mod enforcement;
pub mod error;
pub mod parser;
pub mod pricing;
pub mod provider;
pub mod tracker;

pub use enforcement::{
    budget_exceeded_response, check_budget, check_budget_with_pending, is_model_allowed,
    is_model_allowed_for_name, EnforcementResult,
};
pub use error::BudgetError;
pub use parser::{
    parse_token_usage, parse_token_usage_with_format, parse_usage, TokenUsage, UsageData,
};
pub use pricing::{
    calculate_cost, calculate_cost_detailed, calculate_cost_microdollars,
    calculate_cost_picodollars, estimate_max_cost_cents, PricingRates,
};
pub use provider::Provider;
pub use tracker::{BudgetStatus, BudgetTracker};

#[cfg(test)]
mod property_tests;
