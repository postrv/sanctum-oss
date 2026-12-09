//! Budget tracker for monitoring LLM spend across sessions and days.
//!
//! Tracks per-provider spending with sub-cent picodollar precision (so tiny
//! API calls do not suffer per-request ceiling amplification), supports
//! persistence to disk with advisory file locking and unique temp files,
//! enforces aggregate `total_daily` caps, and handles day-boundary resets.

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use sanctum_types::config::{BudgetConfig, CustomModelPricing};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::BudgetError;
use crate::parser::{TokenUsage, UsageData};
use crate::pricing::{self, PICODOLLARS_PER_CENT};
use crate::provider::Provider;

/// Monotonic nonce for unique atomic temporary filenames.
static TMP_NONCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum LimitOverride {
    #[default]
    Configured,
    Set(Option<u64>),
}

impl LimitOverride {
    const fn effective(self, configured: Option<u64>) -> Option<u64> {
        match self {
            Self::Configured => configured,
            Self::Set(value) => value,
        }
    }
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
struct RuntimeLimits {
    default_session: LimitOverride,
    default_daily: LimitOverride,
    total_daily: LimitOverride,
    #[serde(default)]
    total_monthly: LimitOverride,
    session: HashMap<Provider, u64>,
    daily: HashMap<Provider, u64>,
}

/// Tracks LLM API spending against configured budgets.
#[derive(Debug, Clone)]
pub struct BudgetTracker {
    runtime_limits: RuntimeLimits,
    recent_usage_ids: VecDeque<String>,
    /// When the current session started.
    session_start: OffsetDateTime,
    /// When the current daily period started.
    daily_start: OffsetDateTime,
    /// When the current monthly period started.
    monthly_start: OffsetDateTime,
    /// Accumulated whole-cent session spend per provider.
    session_spend: HashMap<Provider, u64>,
    /// Sub-cent picodollar remainder (`0..PICODOLLARS_PER_CENT`) per provider for session.
    session_subcent: HashMap<Provider, u64>,
    /// Accumulated whole-cent daily spend per provider.
    daily_spend: HashMap<Provider, u64>,
    /// Sub-cent picodollar remainder (`0..PICODOLLARS_PER_CENT`) per provider for daily.
    daily_subcent: HashMap<Provider, u64>,
    /// Accumulated whole-cent monthly spend per provider.
    monthly_spend: HashMap<Provider, u64>,
    /// Sub-cent picodollar remainder (`0..PICODOLLARS_PER_CENT`) per provider for monthly.
    monthly_subcent: HashMap<Provider, u64>,
    /// Per-provider session limits (in cents). `None` means no limit.
    session_limits: HashMap<Provider, Option<u64>>,
    /// Per-provider daily limits (in cents). `None` means no limit.
    daily_limits: HashMap<Provider, Option<u64>>,
    /// Default session limit when no per-provider override exists.
    default_session_limit: Option<u64>,
    /// Default daily limit when no per-provider override exists.
    default_daily_limit: Option<u64>,
    /// Optional aggregate daily cap across all providers.
    total_daily_limit: Option<u64>,
    /// Optional aggregate monthly cap across all providers.
    total_monthly_limit: Option<u64>,
    /// Alert notification threshold as a percentage (0-100).
    alert_at_percent: u8,
    /// Custom per-model pricing overrides from configuration.
    custom_pricing: HashMap<String, CustomModelPricing>,
}

/// Snapshot of budget status for a single provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetStatus {
    /// The provider this status is for.
    pub provider: Provider,
    /// Cents spent in the current session (ceiling of accumulated spend).
    pub session_spent_cents: u64,
    /// Session limit in cents, if configured.
    pub session_limit_cents: Option<u64>,
    /// Cents spent today (ceiling of accumulated spend).
    pub daily_spent_cents: u64,
    /// Daily limit in cents, if configured.
    pub daily_limit_cents: Option<u64>,
    /// Whether the alert threshold has been crossed.
    pub alert_triggered: bool,
    /// Whether the session limit has been exceeded.
    pub session_exceeded: bool,
    /// Whether the daily limit has been exceeded.
    pub daily_exceeded: bool,
}

/// Serializable state for persistence.
#[derive(Debug, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default)]
    runtime_limits: Option<RuntimeLimits>,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    recent_usage_ids: VecDeque<String>,
    #[serde(with = "time::serde::rfc3339")]
    session_start: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    daily_start: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    monthly_start: Option<OffsetDateTime>,
    session_spend: HashMap<Provider, u64>,
    daily_spend: HashMap<Provider, u64>,
    #[serde(default)]
    monthly_spend: HashMap<Provider, u64>,
    #[serde(default)]
    session_subcent: HashMap<Provider, u64>,
    #[serde(default)]
    daily_subcent: HashMap<Provider, u64>,
    #[serde(default)]
    monthly_subcent: HashMap<Provider, u64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    session_limits: HashMap<Provider, Option<u64>>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    daily_limits: HashMap<Provider, Option<u64>>,
}

impl BudgetTracker {
    /// Create a new budget tracker from configuration.
    ///
    /// Loads the default session/daily limits, aggregate `total_daily` limit,
    /// custom pricing overrides, and any per-provider overrides from `config.providers`.
    #[must_use]
    pub fn new(config: &BudgetConfig) -> Self {
        let now = OffsetDateTime::now_utc();
        let (session_limits, daily_limits) = extract_provider_limits(config);

        Self {
            runtime_limits: RuntimeLimits::default(),
            recent_usage_ids: VecDeque::new(),
            session_start: now,
            daily_start: now,
            monthly_start: now,
            session_spend: HashMap::new(),
            session_subcent: HashMap::new(),
            daily_spend: HashMap::new(),
            daily_subcent: HashMap::new(),
            monthly_spend: HashMap::new(),
            monthly_subcent: HashMap::new(),
            session_limits,
            daily_limits,
            default_session_limit: config.default_session.as_ref().map(|b| b.cents),
            default_daily_limit: config.default_daily.as_ref().map(|b| b.cents),
            total_daily_limit: config.total_daily.as_ref().map(|b| b.cents),
            total_monthly_limit: config.total_monthly.as_ref().map(|b| b.cents),
            alert_at_percent: config.alert_at_percent,
            custom_pricing: config.custom_pricing.clone(),
        }
    }

    /// Whether a monetary cap applies to this provider, including shared caps.
    #[must_use]
    pub fn has_limit(&self, provider: Provider) -> bool {
        let status = self.status(provider);
        status.session_limit_cents.is_some()
            || status.daily_limit_cents.is_some()
            || self.total_daily_limit.is_some()
            || self.total_monthly_limit.is_some()
    }

    /// Refresh limits, alert threshold, and custom pricing from a reloaded [`BudgetConfig`]
    /// (e.g., on `SIGHUP`), preserving accumulated session and daily spend.
    pub fn update_limits_from_config(&mut self, config: &BudgetConfig) {
        self.runtime_limits = RuntimeLimits::default();
        let (session_limits, daily_limits) = extract_provider_limits(config);
        self.session_limits = session_limits;
        self.daily_limits = daily_limits;
        self.default_session_limit = config.default_session.as_ref().map(|b| b.cents);
        self.default_daily_limit = config.default_daily.as_ref().map(|b| b.cents);
        self.total_daily_limit = config.total_daily.as_ref().map(|b| b.cents);
        self.total_monthly_limit = config.total_monthly.as_ref().map(|b| b.cents);
        self.alert_at_percent = config.alert_at_percent;
        self.custom_pricing.clone_from(&config.custom_pricing);
    }

    /// Record a detailed [`TokenUsage`] event (including cache and thinking tokens)
    /// using exact sub-cent picodollar accumulation and return the updated status.
    pub fn record_token_usage(&mut self, usage: &TokenUsage) -> BudgetStatus {
        let cost_pico = pricing::calculate_cost_picodollars(usage, Some(&self.custom_pricing));
        self.add_picodollars(usage.provider, cost_pico);
        self.status(usage.provider)
    }

    /// Record a proxy charge once across an immediate retry or lost acknowledgement.
    pub fn record_token_usage_once(
        &mut self,
        usage: &TokenUsage,
        id: Option<&str>,
    ) -> BudgetStatus {
        if let Some(id) = id {
            if self.recent_usage_ids.iter().any(|seen| seen == id) {
                return self.status(usage.provider);
            }
            // Keep more receipts than the proxy's maximum concurrent requests.
            if self.recent_usage_ids.len() >= 4096 {
                self.recent_usage_ids.pop_front();
            }
            self.recent_usage_ids.push_back(id.to_owned());
        }
        self.record_token_usage(usage)
    }

    /// Open the ownership lock shared by the daemon and offline proxies.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the private lock file cannot be opened.
    pub fn open_owner_lock(path: &Path) -> std::io::Result<std::fs::File> {
        sanctum_types::fs_safety::safe_append_open(&make_sibling_path(path, "owner"))
    }

    /// Claim the live reservation book for this ledger across proxy processes.
    /// Concurrent connections in the owning proxy share its in-memory reservations.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when a different proxy owns the ledger or it cannot be locked.
    pub fn claim_proxy_ledger(path: &Path) -> std::io::Result<std::fs::File> {
        let lock = sanctum_types::fs_safety::safe_append_open(&make_sibling_path(path, "proxy"))?;
        lock.try_lock().map_err(|e| {
            std::io::Error::other(format!("cannot claim budget reservation ledger: {e}"))
        })?;
        Ok(lock)
    }

    /// Load the authoritative ledger, or initialize the first ledger on this machine.
    ///
    /// # Errors
    ///
    /// Returns any read or decoding error other than a missing state file.
    pub fn load_or_new(path: &Path, config: &BudgetConfig) -> Result<Self, BudgetError> {
        match Self::load_from_file(path, config) {
            Err(BudgetError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(Self::new(config))
            }
            other => other,
        }
    }

    /// Merge a charge into the latest offline ledger under the same lock as atomic writes.
    /// The caller holds a shared ownership lock to exclude the active daemon.
    ///
    /// # Errors
    ///
    /// Returns an error if the ledger cannot be read or the update cannot be committed.
    pub fn record_to_file(
        path: &Path,
        config: &BudgetConfig,
        usage: &TokenUsage,
        id: &str,
    ) -> Result<Self, BudgetError> {
        let lock_file =
            sanctum_types::fs_safety::safe_append_open(&make_sibling_path(path, "lock"))?;
        lock_file.lock()?;
        let mut tracker = Self::load_or_new(path, config)?;
        tracker.record_token_usage_once(usage, Some(id));
        tracker.write_snapshot(path)?;
        Ok(tracker)
    }

    /// Record a legacy [`UsageData`] event and return the updated budget status.
    pub fn record_usage(&mut self, usage: &UsageData) -> BudgetStatus {
        let detailed = TokenUsage::from(usage);
        self.record_token_usage(&detailed)
    }

    /// Accumulate exact picodollars into whole cents + sub-cent remainder without overflow.
    fn add_picodollars(&mut self, provider: Provider, cost_pico: u128) {
        if cost_pico == 0 {
            return;
        }

        // Session accumulator
        add_to_bucket(
            &mut self.session_spend,
            &mut self.session_subcent,
            provider,
            cost_pico,
        );

        // Daily accumulator
        add_to_bucket(
            &mut self.daily_spend,
            &mut self.daily_subcent,
            provider,
            cost_pico,
        );

        // Monthly accumulator
        add_to_bucket(
            &mut self.monthly_spend,
            &mut self.monthly_subcent,
            provider,
            cost_pico,
        );
    }

    /// Get the current budget status for a provider.
    #[must_use]
    pub fn status(&self, provider: Provider) -> BudgetStatus {
        let session_spent = effective_cents(&self.session_spend, &self.session_subcent, provider);
        let daily_spent = effective_cents(&self.daily_spend, &self.daily_subcent, provider);

        let session_limit = self
            .session_limits
            .get(&provider)
            .copied()
            .flatten()
            .or(self.default_session_limit);

        let daily_limit = self
            .daily_limits
            .get(&provider)
            .copied()
            .flatten()
            .or(self.default_daily_limit);

        let session_exceeded = session_limit.is_some_and(|limit| session_spent >= limit);
        let daily_exceeded = daily_limit.is_some_and(|limit| daily_spent >= limit);

        let alert_triggered = self.is_alert_triggered(session_spent, session_limit)
            || self.is_alert_triggered(daily_spent, daily_limit);

        BudgetStatus {
            provider,
            session_spent_cents: session_spent,
            session_limit_cents: session_limit,
            daily_spent_cents: daily_spent,
            daily_limit_cents: daily_limit,
            alert_triggered,
            session_exceeded,
            daily_exceeded,
        }
    }

    /// Get budget status for the three core providers (`OpenAI`, Anthropic, Google)
    /// plus any additional providers that have recorded spend or configured limits.
    #[must_use]
    pub fn all_statuses(&self) -> Vec<BudgetStatus> {
        let mut providers = vec![Provider::OpenAI, Provider::Anthropic, Provider::Google];

        let extras = [
            Provider::XAi,
            Provider::DeepSeek,
            Provider::Groq,
            Provider::Mistral,
            Provider::Cohere,
            Provider::OpenRouter,
            Provider::AzureOpenAI,
            Provider::Bedrock,
            Provider::Custom,
        ];
        for p in extras {
            if self.session_spend.contains_key(&p)
                || self.session_subcent.contains_key(&p)
                || self.daily_spend.contains_key(&p)
                || self.daily_subcent.contains_key(&p)
                || self.session_limits.contains_key(&p)
                || self.daily_limits.contains_key(&p)
            {
                providers.push(p);
            }
        }

        providers.into_iter().map(|p| self.status(p)).collect()
    }

    /// Return aggregate daily spend across all tracked providers (in cents).
    #[must_use]
    pub fn total_daily_spent_cents(&self) -> u64 {
        let whole = self
            .daily_spend
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);
        let remainder: u128 = self.daily_subcent.values().copied().map(u128::from).sum();
        whole.saturating_add(
            u64::try_from(remainder.div_ceil(PICODOLLARS_PER_CENT)).unwrap_or(u64::MAX),
        )
    }

    /// Return the configured aggregate `total_daily` limit across all providers, if any.
    #[must_use]
    pub const fn total_daily_limit_cents(&self) -> Option<u64> {
        self.total_daily_limit
    }

    /// Return `true` if aggregate `total_daily` spend (plus `pending_cents`) meets or exceeds `total_daily`.
    #[must_use]
    pub fn is_total_daily_exceeded(&self, pending_cents: u64) -> bool {
        self.total_daily_limit.is_some_and(|limit| {
            self.total_daily_spent_cents().saturating_add(pending_cents) >= limit
        })
    }

    /// Return `true` if aggregate `total_daily` alert threshold has been reached.
    #[must_use]
    pub fn is_total_daily_alert_triggered(&self) -> bool {
        self.is_alert_triggered(self.total_daily_spent_cents(), self.total_daily_limit)
    }

    /// Return aggregate monthly spend across all tracked providers (in cents).
    #[must_use]
    pub fn total_monthly_spent_cents(&self) -> u64 {
        let whole = self
            .monthly_spend
            .values()
            .copied()
            .fold(0u64, u64::saturating_add);
        let remainder: u128 = self.monthly_subcent.values().copied().map(u128::from).sum();
        whole.saturating_add(
            u64::try_from(remainder.div_ceil(PICODOLLARS_PER_CENT)).unwrap_or(u64::MAX),
        )
    }

    /// Return the configured aggregate `total_monthly` limit across all providers, if any.
    #[must_use]
    pub const fn total_monthly_limit_cents(&self) -> Option<u64> {
        self.total_monthly_limit
    }

    /// Return `true` if aggregate `total_monthly` spend (plus `pending_cents`) meets or exceeds `total_monthly`.
    #[must_use]
    pub fn is_total_monthly_exceeded(&self, pending_cents: u64) -> bool {
        self.total_monthly_limit.is_some_and(|limit| {
            self.total_monthly_spent_cents()
                .saturating_add(pending_cents)
                >= limit
        })
    }

    /// Return `true` if aggregate `total_monthly` alert threshold has been reached.
    #[must_use]
    pub fn is_total_monthly_alert_triggered(&self) -> bool {
        self.is_alert_triggered(self.total_monthly_spent_cents(), self.total_monthly_limit)
    }

    /// Set the aggregate `total_monthly` limit in cents.
    pub const fn set_total_monthly_limit(&mut self, limit: Option<u64>) {
        self.runtime_limits.total_monthly = LimitOverride::Set(limit);
        self.total_monthly_limit = limit;
    }

    /// Set the default session limit in cents.
    pub const fn set_default_session_limit(&mut self, limit: Option<u64>) {
        self.runtime_limits.default_session = LimitOverride::Set(limit);
        self.default_session_limit = limit;
    }

    /// Set the default daily limit in cents.
    pub const fn set_default_daily_limit(&mut self, limit: Option<u64>) {
        self.runtime_limits.default_daily = LimitOverride::Set(limit);
        self.default_daily_limit = limit;
    }

    /// Set the aggregate `total_daily` limit in cents.
    pub const fn set_total_daily_limit(&mut self, limit: Option<u64>) {
        self.runtime_limits.total_daily = LimitOverride::Set(limit);
        self.total_daily_limit = limit;
    }

    /// Set per-provider session and/or daily limits.
    ///
    /// Passing `Some(limit)` sets that limit; passing `None` leaves it unchanged.
    pub fn set_provider_limits(
        &mut self,
        provider: Provider,
        session_cents: Option<u64>,
        daily_cents: Option<u64>,
    ) {
        if let Some(session) = session_cents {
            self.runtime_limits.session.insert(provider, session);
            self.session_limits.insert(provider, Some(session));
        }
        if let Some(daily) = daily_cents {
            self.runtime_limits.daily.insert(provider, daily);
            self.daily_limits.insert(provider, Some(daily));
        }
    }

    /// Extend the session limit for a provider by `additional_cents`.
    ///
    /// If the provider currently has no effective session limit (`None` = unlimited),
    /// it remains unlimited (`None`) rather than being clamped to `0 + additional_cents`.
    pub fn extend_session(&mut self, provider: Provider, additional_cents: u64) {
        self.extend_provider_session(provider, additional_cents);
    }

    /// Extend the session limit for a single provider by `additional_cents`.
    ///
    /// Preserves unlimited (`None`) budgets instead of converting them into `0 + additional_cents`.
    pub fn extend_provider_session(&mut self, provider: Provider, additional_cents: u64) {
        let Some(current) = self
            .session_limits
            .get(&provider)
            .copied()
            .flatten()
            .or(self.default_session_limit)
        else {
            // Provider is unlimited — do NOT convert unlimited into `0 + additional_cents`.
            return;
        };

        self.set_provider_limits(
            provider,
            Some(current.saturating_add(additional_cents)),
            None,
        );
    }

    /// Reset all session spending and start a new session.
    pub fn reset_session(&mut self) {
        self.session_spend.clear();
        self.session_subcent.clear();
        self.session_start = OffsetDateTime::now_utc();
    }

    /// Reset session spending for a single provider only.
    pub fn reset_provider_session(&mut self, provider: Provider) {
        self.session_spend.remove(&provider);
        self.session_subcent.remove(&provider);
    }

    /// Reset all daily spending and start a new daily period.
    pub fn reset_daily(&mut self) {
        self.daily_spend.clear();
        self.daily_subcent.clear();
        self.daily_start = OffsetDateTime::now_utc();
    }

    /// Reset daily spending for a single provider only.
    pub fn reset_provider_daily(&mut self, provider: Provider) {
        self.daily_spend.remove(&provider);
        self.daily_subcent.remove(&provider);
    }

    /// Reset all monthly spending and start a new monthly period.
    pub fn reset_monthly(&mut self) {
        self.monthly_spend.clear();
        self.monthly_subcent.clear();
        self.monthly_start = OffsetDateTime::now_utc();
    }

    /// Reset daily (and monthly) spending if we've crossed into a new UTC calendar day or month.
    pub fn maybe_reset_daily(&mut self) {
        let now = OffsetDateTime::now_utc();
        if now.date() != self.daily_start.to_offset(time::UtcOffset::UTC).date() {
            self.reset_daily();
        }
        let monthly_utc = self.monthly_start.to_offset(time::UtcOffset::UTC);
        if (now.year(), now.month()) != (monthly_utc.year(), monthly_utc.month()) {
            self.reset_monthly();
        }
    }

    /// Save the current tracker state atomically to a file with advisory file locking.
    ///
    /// Uses an exclusive lock on a sibling `.lock` file and a unique temporary filename
    /// (`budget_state.tmp.<pid>.<nonce>`) before renaming into place, eliminating
    /// concurrent read-modify-write races.
    ///
    /// # Errors
    ///
    /// Returns `BudgetError::Io` or `BudgetError::Serde` on failure.
    pub fn save_to_file(&self, path: &Path) -> Result<(), BudgetError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        // Acquire an exclusive advisory lock on a sibling lockfile to serialize concurrent saves.
        let lock_path = make_sibling_path(path, "lock");
        let lock_file = sanctum_types::fs_safety::safe_append_open(&lock_path)?;
        lock_file.lock()?;

        self.write_snapshot(path)
    }

    fn write_snapshot(&self, path: &Path) -> Result<(), BudgetError> {
        use std::io::Write;

        let state = PersistedState {
            runtime_limits: Some(self.runtime_limits.clone()),
            recent_usage_ids: self.recent_usage_ids.clone(),
            session_start: self.session_start,
            daily_start: self.daily_start,
            monthly_start: Some(self.monthly_start),
            session_spend: self.session_spend.clone(),
            daily_spend: self.daily_spend.clone(),
            monthly_spend: self.monthly_spend.clone(),
            session_subcent: self.session_subcent.clone(),
            daily_subcent: self.daily_subcent.clone(),
            monthly_subcent: self.monthly_subcent.clone(),
            session_limits: HashMap::new(),
            daily_limits: HashMap::new(),
        };
        let json = serde_json::to_string_pretty(&state)?;

        // Use a unique temp filename per PID + atomic nonce so concurrent callers never collide.
        let pid = std::process::id();
        let nonce = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("budget_state");
        let tmp_name = format!("{stem}.tmp.{pid}.{nonce}");
        let tmp_path = path.with_file_name(tmp_name);

        let mut file = sanctum_types::fs_safety::safe_create_exclusive(&tmp_path)?;
        let write_result = (|| -> Result<(), BudgetError> {
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, path)?;
            #[cfg(unix)]
            if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
                std::fs::File::open(parent)?.sync_all()?;
            }
            Ok(())
        })();

        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }

        write_result
    }

    /// Load tracker state from a file, merging with the given configuration
    /// and running [`Self::maybe_reset_daily`] immediately so stale daily spend
    /// from a previous UTC day is cleared on startup.
    ///
    /// # Errors
    ///
    /// Returns `BudgetError::Io` or `BudgetError::Serde` on failure.
    pub fn load_from_file(path: &Path, config: &BudgetConfig) -> Result<Self, BudgetError> {
        use std::io::Read;
        const MAX_LEDGER_BYTES: u64 = 2 * 1024 * 1024;
        let file = sanctum_types::fs_safety::open_regular_file(path)?;
        let mut data = Vec::new();
        file.take(MAX_LEDGER_BYTES + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX_LEDGER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "oversized budget state file",
            )
            .into());
        }
        let state: PersistedState = serde_json::from_slice(&data)?;

        let mut tracker = Self::new(config);
        tracker.recent_usage_ids = state.recent_usage_ids;
        tracker.session_start = state.session_start;
        tracker.daily_start = state.daily_start;
        tracker.monthly_start = state.monthly_start.unwrap_or(state.daily_start);
        tracker.session_spend = state.session_spend;
        tracker.session_subcent = state.session_subcent;
        tracker.daily_spend = state.daily_spend;
        tracker.daily_subcent = state.daily_subcent;
        tracker.monthly_spend = if state.monthly_start.is_some() {
            state.monthly_spend
        } else {
            tracker.daily_spend.clone()
        };
        tracker.monthly_subcent = if state.monthly_start.is_some() {
            state.monthly_subcent
        } else {
            tracker.daily_subcent.clone()
        };
        if let Some(limits) = state.runtime_limits {
            tracker.default_session_limit = limits
                .default_session
                .effective(tracker.default_session_limit);
            tracker.default_daily_limit =
                limits.default_daily.effective(tracker.default_daily_limit);
            tracker.total_daily_limit = limits.total_daily.effective(tracker.total_daily_limit);
            tracker.total_monthly_limit =
                limits.total_monthly.effective(tracker.total_monthly_limit);
            tracker
                .session_limits
                .extend(limits.session.iter().map(|(p, v)| (*p, Some(*v))));
            tracker
                .daily_limits
                .extend(limits.daily.iter().map(|(p, v)| (*p, Some(*v))));
            tracker.runtime_limits = limits;
        } else {
            // Older snapshots mixed policy defaults and runtime extensions. Retain stricter
            // historical limits without overriding a lower cap in the current policy.
            for (provider, limit) in state.session_limits {
                if let Some(old) = limit {
                    let cap = tracker.status(provider).session_limit_cents;
                    if cap.is_none_or(|current| old < current) {
                        tracker.set_provider_limits(provider, Some(old), None);
                    }
                }
            }
            for (provider, limit) in state.daily_limits {
                if let Some(old) = limit {
                    let cap = tracker.status(provider).daily_limit_cents;
                    if cap.is_none_or(|current| old < current) {
                        tracker.set_provider_limits(provider, None, Some(old));
                    }
                }
            }
        }

        tracker.maybe_reset_daily();
        Ok(tracker)
    }

    /// Check if the alert threshold has been crossed.
    fn is_alert_triggered(&self, spent: u64, limit: Option<u64>) -> bool {
        if let Some(limit) = limit {
            if limit == 0 {
                return spent > 0;
            }
            let percent = spent.saturating_mul(100) / limit;
            percent >= u64::from(self.alert_at_percent)
        } else {
            false
        }
    }
}

/// Add exact picodollars into a `(whole_cents, subcent_picodollars)` pair.
fn add_to_bucket(
    whole_map: &mut HashMap<Provider, u64>,
    subcent_map: &mut HashMap<Provider, u64>,
    provider: Provider,
    cost_pico: u128,
) {
    let cur_sub = u128::from(subcent_map.get(&provider).copied().unwrap_or(0));
    let total_pico = cur_sub.saturating_add(cost_pico);

    let carry_cents_u128 = total_pico / PICODOLLARS_PER_CENT;
    let new_sub_u128 = total_pico % PICODOLLARS_PER_CENT;

    let carry_cents = u64::try_from(carry_cents_u128).unwrap_or(u64::MAX);
    // PICODOLLARS_PER_CENT = 10^10 < u64::MAX, so remainder always fits in u64.
    let new_sub = u64::try_from(new_sub_u128).unwrap_or(0);

    let entry = whole_map.entry(provider).or_insert(0);
    *entry = entry.saturating_add(carry_cents);

    if new_sub == 0 {
        subcent_map.remove(&provider);
    } else {
        subcent_map.insert(provider, new_sub);
    }
}

/// Compute reported cents for a provider (ceiling of accumulated whole cents + sub-cent remainder).
fn effective_cents(
    whole_map: &HashMap<Provider, u64>,
    subcent_map: &HashMap<Provider, u64>,
    provider: Provider,
) -> u64 {
    let whole = whole_map.get(&provider).copied().unwrap_or(0);
    let has_rem = subcent_map.get(&provider).copied().unwrap_or(0) > 0;
    whole.saturating_add(u64::from(has_rem))
}

/// Extract per-provider session and daily limits from a [`BudgetConfig`].
fn extract_provider_limits(
    config: &BudgetConfig,
) -> (
    HashMap<Provider, Option<u64>>,
    HashMap<Provider, Option<u64>>,
) {
    let mut session_limits: HashMap<_, Option<u64>> = HashMap::new();
    let mut daily_limits: HashMap<_, Option<u64>> = HashMap::new();

    for (key, prov_cfg) in &config.providers {
        // Names outside the built-in table are charged to the shared custom bucket.
        // Multiple names and aliases for a bucket must produce a deterministic cap.
        let provider = Provider::parse_name(key).unwrap_or(Provider::Custom);
        for (limits, amount) in [
            (&mut session_limits, &prov_cfg.session),
            (&mut daily_limits, &prov_cfg.daily),
        ] {
            if let Some(amount) = amount {
                let entry = limits.entry(provider).or_default();
                *entry = Some(entry.map_or(amount.cents, |existing| existing.min(amount.cents)));
            }
        }
    }

    (session_limits, daily_limits)
}

/// Construct a sibling file path (e.g. `budget.json` -> `budget.json.lock`).
fn make_sibling_path(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".");
    name.push(suffix);
    std::path::PathBuf::from(name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use sanctum_types::config::{BudgetAmount, ProviderBudgetConfig};

    fn test_config() -> BudgetConfig {
        BudgetConfig {
            default_session: Some(BudgetAmount { cents: 5000 }),
            default_daily: Some(BudgetAmount { cents: 20000 }),
            alert_at_percent: 75,
            ..BudgetConfig::default()
        }
    }

    fn make_usage(provider: Provider, model: &str, input: u64, output: u64) -> UsageData {
        UsageData {
            provider,
            model: model.to_string(),
            input_tokens: input,
            output_tokens: output,
        }
    }

    #[test]
    fn zero_initial_spend() {
        let tracker = BudgetTracker::new(&test_config());
        let status = tracker.status(Provider::OpenAI);
        assert_eq!(status.session_spent_cents, 0);
        assert_eq!(status.daily_spent_cents, 0);
        assert!(!status.session_exceeded);
        assert!(!status.daily_exceeded);
        assert!(!status.alert_triggered);
    }

    #[test]
    fn accumulation() {
        let mut tracker = BudgetTracker::new(&test_config());

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 500_000);
        tracker.record_usage(&usage);

        let status = tracker.status(Provider::OpenAI);
        assert_eq!(status.session_spent_cents, 750);
        assert_eq!(status.daily_spent_cents, 750);

        tracker.record_usage(&usage);
        let status = tracker.status(Provider::OpenAI);
        assert_eq!(status.session_spent_cents, 1500);
        assert_eq!(status.daily_spent_cents, 1500);
    }

    #[test]
    fn subcent_accumulator_prevents_tiny_call_overcharge() {
        let mut tracker = BudgetTracker::new(&test_config());

        // 1,000 tiny calls of 100 input + 50 output on gpt-4o-mini ($0.15/M in, $0.60/M out).
        // Exact cost per call = 0.0045 cents -> 1,000 calls = 4.5 cents -> ceil = 5 cents.
        // Old bug charged 2 cents per call = 2,000 cents ($20)!
        let usage = make_usage(Provider::OpenAI, "gpt-4o-mini", 100, 50);
        for _ in 0..1000 {
            tracker.record_usage(&usage);
        }

        let status = tracker.status(Provider::OpenAI);
        assert_eq!(status.session_spent_cents, 5);
        assert_eq!(status.daily_spent_cents, 5);
    }

    #[test]
    fn aggregate_daily_rounds_after_summing_provider_remainders() {
        let mut tracker = BudgetTracker::new(&test_config());
        tracker.add_picodollars(Provider::OpenAI, PICODOLLARS_PER_CENT / 4);
        tracker.add_picodollars(Provider::Google, PICODOLLARS_PER_CENT / 4);
        assert_eq!(tracker.total_daily_spent_cents(), 1);
    }

    #[test]
    fn concurrent_offline_charges_merge_and_acknowledgement_retry_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("budget.json");
        let config = test_config();
        let usage = TokenUsage::from(&make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0));
        std::thread::scope(|scope| {
            for _ in 0..2 {
                for id in ["receipt-1", "receipt-2"] {
                    let (path, config, usage) = (&path, &config, &usage);
                    scope.spawn(move || {
                        BudgetTracker::record_to_file(path, config, usage, id).unwrap()
                    });
                }
            }
        });
        let loaded = BudgetTracker::load_from_file(&path, &config).unwrap();
        assert_eq!(loaded.status(Provider::OpenAI).daily_spent_cents, 500);
    }

    #[test]
    fn session_limit_detection() {
        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 100 }),
            default_daily: None,
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        let status = tracker.record_usage(&usage);

        assert!(status.session_exceeded);
        assert_eq!(status.session_spent_cents, 250);
        assert_eq!(status.session_limit_cents, Some(100));
    }

    #[test]
    fn daily_limit_detection() {
        let config = BudgetConfig {
            default_session: None,
            default_daily: Some(BudgetAmount { cents: 100 }),
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        let status = tracker.record_usage(&usage);

        assert!(status.daily_exceeded);
        assert_eq!(status.daily_spent_cents, 250);
        assert_eq!(status.daily_limit_cents, Some(100));
    }

    #[test]
    fn alert_at_threshold() {
        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 1000 }),
            default_daily: None,
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 500_000);
        let status = tracker.record_usage(&usage);

        assert_eq!(status.session_spent_cents, 750);
        assert!(status.alert_triggered);
        assert!(!status.session_exceeded);
    }

    #[test]
    fn no_alert_below_threshold() {
        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 10000 }),
            default_daily: None,
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        let status = tracker.record_usage(&usage);

        assert!(!status.alert_triggered);
    }

    #[test]
    fn extend_session() {
        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 100 }),
            default_daily: None,
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        let status = tracker.record_usage(&usage);
        assert!(status.session_exceeded);

        tracker.extend_session(Provider::OpenAI, 500);
        let status = tracker.status(Provider::OpenAI);
        assert!(!status.session_exceeded);
        assert_eq!(status.session_limit_cents, Some(600));
    }

    #[test]
    fn extend_unlimited_session_stays_unlimited() {
        let config = BudgetConfig {
            default_session: None,
            default_daily: None,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        tracker.extend_provider_session(Provider::OpenAI, 500);
        assert_eq!(tracker.status(Provider::OpenAI).session_limit_cents, None);
    }

    #[test]
    fn set_and_reset_provider_specific_limits_and_spend() {
        let mut tracker = BudgetTracker::new(&test_config());
        tracker.set_provider_limits(Provider::XAi, Some(1234), Some(5678));
        tracker.record_usage(&make_usage(Provider::XAi, "grok-4", 1_000_000, 0));
        tracker.record_usage(&make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0));

        assert_eq!(
            tracker.status(Provider::XAi).session_limit_cents,
            Some(1234)
        );
        assert_eq!(tracker.status(Provider::XAi).daily_limit_cents, Some(5678));
        assert_eq!(tracker.status(Provider::XAi).session_spent_cents, 300);

        tracker.reset_provider_session(Provider::XAi);
        assert_eq!(tracker.status(Provider::XAi).session_spent_cents, 0);
        assert_eq!(tracker.status(Provider::XAi).daily_spent_cents, 300);
        assert_eq!(tracker.status(Provider::OpenAI).session_spent_cents, 250);
    }

    #[test]
    fn update_limits_from_config_preserves_spend() {
        let mut tracker = BudgetTracker::new(&test_config());
        tracker.record_usage(&make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0));

        let mut new_cfg = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 9999 }),
            default_daily: Some(BudgetAmount { cents: 44444 }),
            total_daily: Some(BudgetAmount { cents: 88888 }),
            alert_at_percent: 90,
            ..BudgetConfig::default()
        };
        new_cfg.providers.insert(
            "anthropic".to_owned(),
            ProviderBudgetConfig {
                session: Some(BudgetAmount { cents: 777 }),
                ..ProviderBudgetConfig::default()
            },
        );

        tracker.update_limits_from_config(&new_cfg);
        assert_eq!(tracker.status(Provider::OpenAI).session_spent_cents, 250);
        assert_eq!(
            tracker.status(Provider::OpenAI).session_limit_cents,
            Some(9999)
        );
        assert_eq!(
            tracker.status(Provider::Anthropic).session_limit_cents,
            Some(777)
        );
        assert_eq!(tracker.total_daily_limit_cents(), Some(88888));
    }

    #[test]
    fn reset_session_clears_session_only() {
        let mut tracker = BudgetTracker::new(&test_config());
        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 1_000_000);
        tracker.record_usage(&usage);

        let before_daily = tracker.status(Provider::OpenAI).daily_spent_cents;
        assert!(tracker.status(Provider::OpenAI).session_spent_cents > 0);

        tracker.reset_session();

        assert_eq!(tracker.status(Provider::OpenAI).session_spent_cents, 0);
        assert_eq!(
            tracker.status(Provider::OpenAI).daily_spent_cents,
            before_daily
        );
    }

    #[test]
    fn reset_daily() {
        let mut tracker = BudgetTracker::new(&test_config());
        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 1_000_000);
        tracker.record_usage(&usage);

        assert!(tracker.status(Provider::OpenAI).daily_spent_cents > 0);

        tracker.reset_daily();

        assert_eq!(tracker.status(Provider::OpenAI).daily_spent_cents, 0);
    }

    #[test]
    fn named_custom_caps_follow_the_shared_custom_bucket() {
        let mut config = BudgetConfig::default();
        for (key, cents) in [
            ("local-engine", 400),
            ("custom", 600),
            ("other-engine", 300),
        ] {
            config.providers.insert(
                key.to_owned(),
                ProviderBudgetConfig {
                    session: Some(BudgetAmount { cents }),
                    ..ProviderBudgetConfig::default()
                },
            );
        }
        let tracker = BudgetTracker::new(&config);
        assert_eq!(
            tracker.status(Provider::Custom).session_limit_cents,
            Some(300)
        );
        assert_eq!(tracker.status(Provider::OpenAI).session_limit_cents, None);
    }

    #[test]
    fn proxy_reservations_have_one_owner_until_release() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("budget.json");
        let owner = BudgetTracker::claim_proxy_ledger(&path).unwrap();
        assert!(BudgetTracker::claim_proxy_ledger(&path).is_err());
        drop(owner);
        assert!(BudgetTracker::claim_proxy_ledger(&path).is_ok());
    }

    #[test]
    fn monthly_rollover_clears_fractional_carry_and_preserves_session() {
        let mut tracker = BudgetTracker::new(&test_config());
        tracker.record_usage(&make_usage(Provider::OpenAI, "gpt-4o", 1, 0));
        assert_eq!(tracker.total_monthly_spent_cents(), 1);
        tracker.monthly_start -= time::Duration::days(40);
        tracker.maybe_reset_daily();
        assert_eq!(tracker.total_monthly_spent_cents(), 0);
        assert_eq!(tracker.status(Provider::OpenAI).session_spent_cents, 1);
    }

    #[test]
    fn day_boundary_reset() {
        let config = test_config();
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        tracker.record_usage(&usage);

        if let Some(yesterday) = tracker.daily_start.checked_sub(time::Duration::days(1)) {
            tracker.daily_start = yesterday;
        }

        tracker.maybe_reset_daily();
        assert_eq!(tracker.status(Provider::OpenAI).daily_spent_cents, 0);
    }

    #[test]
    fn load_from_file_runs_maybe_reset_daily() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("budget.json");

        let mut tracker = BudgetTracker::new(&test_config());
        tracker.record_usage(&make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0));
        // Simulate saved state from yesterday
        if let Some(yesterday) = tracker.daily_start.checked_sub(time::Duration::days(1)) {
            tracker.daily_start = yesterday;
        }
        tracker.save_to_file(&path).expect("save");

        let loaded = BudgetTracker::load_from_file(&path, &test_config()).expect("load");
        assert_eq!(
            loaded.status(Provider::OpenAI).daily_spent_cents,
            0,
            "stale daily spend from previous UTC day must reset on load"
        );
        assert_eq!(
            loaded.status(Provider::OpenAI).session_spent_cents,
            250,
            "session spend should still be preserved"
        );
    }

    #[test]
    fn persisted_extended_limits_survive_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("budget.json");

        let mut tracker = BudgetTracker::new(&test_config());
        tracker.extend_provider_session(Provider::OpenAI, 2500);
        assert_eq!(
            tracker.status(Provider::OpenAI).session_limit_cents,
            Some(7500)
        );
        tracker.save_to_file(&path).expect("save");

        let loaded = BudgetTracker::load_from_file(&path, &test_config()).expect("load");
        assert_eq!(
            loaded.status(Provider::OpenAI).session_limit_cents,
            Some(7500)
        );
    }

    #[test]
    fn persisted_policy_defaults_follow_updated_config_and_keep_runtime_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("budget.json");
        let mut config = test_config();
        let provider = ProviderBudgetConfig {
            session: Some(BudgetAmount { cents: 900 }),
            ..Default::default()
        };
        config.providers.insert("openai".to_owned(), provider);
        let mut tracker = BudgetTracker::new(&config);
        tracker.set_default_daily_limit(Some(300));
        tracker.save_to_file(&path).unwrap();

        config.providers.get_mut("openai").unwrap().session = Some(BudgetAmount { cents: 200 });
        let restored = BudgetTracker::load_from_file(&path, &config).unwrap();
        assert_eq!(
            restored.status(Provider::OpenAI).session_limit_cents,
            Some(200)
        );
        assert_eq!(
            restored.status(Provider::Google).daily_limit_cents,
            Some(300)
        );
    }

    #[test]
    fn no_reset_same_day() {
        let mut tracker = BudgetTracker::new(&test_config());
        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        tracker.record_usage(&usage);

        let before = tracker.status(Provider::OpenAI).daily_spent_cents;
        tracker.maybe_reset_daily();
        let after = tracker.status(Provider::OpenAI).daily_spent_cents;

        assert_eq!(before, after);
    }

    #[test]
    fn multiple_providers_independent() {
        let mut tracker = BudgetTracker::new(&test_config());

        let openai_usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        let anthropic_usage = make_usage(Provider::Anthropic, "claude-sonnet-4-6", 1_000_000, 0);

        tracker.record_usage(&openai_usage);
        tracker.record_usage(&anthropic_usage);

        assert_eq!(tracker.status(Provider::OpenAI).session_spent_cents, 250);
        assert_eq!(tracker.status(Provider::Anthropic).session_spent_cents, 300);
        assert_eq!(tracker.total_daily_spent_cents(), 550);
    }

    #[test]
    fn all_statuses_returns_all_providers() {
        let tracker = BudgetTracker::new(&test_config());
        let statuses = tracker.all_statuses();
        assert_eq!(statuses.len(), 3);

        let providers: Vec<Provider> = statuses.iter().map(|s| s.provider).collect();
        assert!(providers.contains(&Provider::OpenAI));
        assert!(providers.contains(&Provider::Anthropic));
        assert!(providers.contains(&Provider::Google));
    }

    #[test]
    fn save_load_roundtrip() {
        let Ok(dir) = tempfile::tempdir() else { return };
        let path = dir.path().join("budget.json");

        let mut tracker = BudgetTracker::new(&test_config());
        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 500_000);
        tracker.record_usage(&usage);

        let anthropic_usage =
            make_usage(Provider::Anthropic, "claude-sonnet-4-6", 500_000, 200_000);
        tracker.record_usage(&anthropic_usage);

        assert!(tracker.save_to_file(&path).is_ok());

        let loaded = BudgetTracker::load_from_file(&path, &test_config());
        assert!(loaded.is_ok());
        let Ok(loaded) = loaded else { return };

        assert_eq!(
            loaded.status(Provider::OpenAI).session_spent_cents,
            tracker.status(Provider::OpenAI).session_spent_cents
        );
        assert_eq!(
            loaded.status(Provider::Anthropic).session_spent_cents,
            tracker.status(Provider::Anthropic).session_spent_cents
        );
    }

    #[test]
    fn load_nonexistent_file_returns_error() {
        let result = BudgetTracker::load_from_file(
            Path::new("/tmp/sanctum_nonexistent_budget_file_12345.json"),
            &test_config(),
        );
        assert!(result.is_err());
    }

    #[test]
    #[cfg(unix)]
    fn save_file_has_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let Ok(dir) = tempfile::tempdir() else { return };
        let path = dir.path().join("budget.json");

        let mut tracker = BudgetTracker::new(&test_config());
        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        tracker.record_usage(&usage);

        assert!(tracker.save_to_file(&path).is_ok());

        let metadata = std::fs::metadata(&path);
        assert!(metadata.is_ok());
        let mode = metadata
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o600, "budget file should have 0o600 permissions");
    }

    #[test]
    fn no_limits_configured() {
        let config = BudgetConfig::default();
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 10_000_000, 10_000_000);
        let status = tracker.record_usage(&usage);

        assert!(!status.session_exceeded);
        assert!(!status.daily_exceeded);
        assert!(!status.alert_triggered);
        assert!(status.session_limit_cents.is_none());
        assert!(status.daily_limit_cents.is_none());
    }

    #[test]
    fn u64_max_overflow_saturates() {
        let config = BudgetConfig::default();
        let mut tracker = BudgetTracker::new(&config);

        tracker.session_spend.insert(Provider::OpenAI, u64::MAX - 1);
        tracker.daily_spend.insert(Provider::OpenAI, u64::MAX - 1);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        let status = tracker.record_usage(&usage);

        assert_eq!(status.session_spent_cents, u64::MAX);
        assert_eq!(status.daily_spent_cents, u64::MAX);

        let status2 = tracker.record_usage(&usage);
        assert_eq!(status2.session_spent_cents, u64::MAX);
        assert_eq!(status2.daily_spent_cents, u64::MAX);
    }

    #[test]
    fn zero_budget_limit_immediately_exceeded() {
        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 0 }),
            default_daily: None,
            alert_at_percent: 75,
            ..BudgetConfig::default()
        };
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1, 0);
        let status = tracker.record_usage(&usage);

        assert!(status.session_exceeded);
        assert_eq!(status.session_limit_cents, Some(0));
        assert!(status.session_spent_cents > 0);
    }

    #[test]
    fn year_boundary_daily_reset() {
        let config = test_config();
        let mut tracker = BudgetTracker::new(&config);

        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        tracker.record_usage(&usage);
        assert!(tracker.status(Provider::OpenAI).daily_spent_cents > 0);

        tracker.daily_start = time::macros::datetime!(2024-12-31 23:59 UTC);

        tracker.maybe_reset_daily();
        assert_eq!(tracker.status(Provider::OpenAI).daily_spent_cents, 0);
    }

    #[test]
    fn save_to_file_no_temp_residue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("budget.json");

        let mut tracker = BudgetTracker::new(&test_config());
        let usage = make_usage(Provider::OpenAI, "gpt-4o", 1_000_000, 0);
        tracker.record_usage(&usage);

        tracker.save_to_file(&path).expect("save");

        let data = std::fs::read_to_string(&path).expect("read saved file");
        let _: serde_json::Value =
            serde_json::from_str(&data).expect("saved file must be valid JSON");

        // Verify no `.tmp` files remain in the directory
        for entry in std::fs::read_dir(dir.path()).expect("read_dir") {
            let name = entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(
                !name.contains(".tmp"),
                "temp file should not remain after save: {name}"
            );
        }
    }

    #[test]
    fn concurrent_saves_do_not_corrupt_or_collide() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = std::sync::Arc::new(dir.path().join("budget.json"));

        let mut handles = Vec::new();
        for i in 0..8 {
            let p = std::sync::Arc::clone(&path);
            handles.push(std::thread::spawn(move || {
                let mut tracker = BudgetTracker::new(&test_config());
                tracker.record_usage(&make_usage(
                    Provider::OpenAI,
                    "gpt-4o",
                    1_000_000 * (i + 1),
                    0,
                ));
                tracker.save_to_file(&p).expect("concurrent save");
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }

        let loaded = BudgetTracker::load_from_file(&path, &test_config()).expect("load");
        assert!(loaded.status(Provider::OpenAI).session_spent_cents >= 250);
    }

    #[test]
    fn corrupted_state_file_returns_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("budget.json");

        std::fs::write(&path, "this is not valid json {{{{").expect("write");

        let result = BudgetTracker::load_from_file(&path, &test_config());
        assert!(result.is_err(), "corrupted JSON should produce an error");
    }

    #[test]
    fn per_provider_limits_loaded_from_config() {
        let mut providers = std::collections::HashMap::new();
        providers.insert(
            "openai".to_string(),
            ProviderBudgetConfig {
                session: Some(BudgetAmount { cents: 1000 }),
                daily: Some(BudgetAmount { cents: 5000 }),
                ..ProviderBudgetConfig::default()
            },
        );
        providers.insert(
            "anthropic".to_string(),
            ProviderBudgetConfig {
                session: Some(BudgetAmount { cents: 2000 }),
                daily: None,
                ..ProviderBudgetConfig::default()
            },
        );

        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 9999 }),
            default_daily: Some(BudgetAmount { cents: 50000 }),
            alert_at_percent: 75,
            providers,
            ..BudgetConfig::default()
        };

        let tracker = BudgetTracker::new(&config);

        let openai_status = tracker.status(Provider::OpenAI);
        assert_eq!(openai_status.session_limit_cents, Some(1000));
        assert_eq!(openai_status.daily_limit_cents, Some(5000));

        let anthropic_status = tracker.status(Provider::Anthropic);
        assert_eq!(anthropic_status.session_limit_cents, Some(2000));
        assert_eq!(anthropic_status.daily_limit_cents, Some(50000));

        let google_status = tracker.status(Provider::Google);
        assert_eq!(google_status.session_limit_cents, Some(9999));
        assert_eq!(google_status.daily_limit_cents, Some(50000));
    }

    #[test]
    fn per_provider_limits_survive_load_from_file() {
        let Ok(dir) = tempfile::tempdir() else { return };
        let path = dir.path().join("budget.json");

        let mut providers = std::collections::HashMap::new();
        providers.insert(
            "openai".to_string(),
            ProviderBudgetConfig {
                session: Some(BudgetAmount { cents: 3000 }),
                daily: Some(BudgetAmount { cents: 10000 }),
                ..ProviderBudgetConfig::default()
            },
        );

        let config = BudgetConfig {
            default_session: Some(BudgetAmount { cents: 5000 }),
            default_daily: Some(BudgetAmount { cents: 20000 }),
            alert_at_percent: 75,
            providers,
            ..BudgetConfig::default()
        };

        let tracker = BudgetTracker::new(&config);
        assert!(tracker.save_to_file(&path).is_ok());

        let loaded = BudgetTracker::load_from_file(&path, &config);
        assert!(loaded.is_ok());
        let Ok(loaded) = loaded else { return };

        let openai_status = loaded.status(Provider::OpenAI);
        assert_eq!(openai_status.session_limit_cents, Some(3000));
        assert_eq!(openai_status.daily_limit_cents, Some(10000));
    }
}
