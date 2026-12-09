# Threat Model

## What Sanctum protects against

### 1. Python startup hook injection (MITRE ATT&CK T1546.018)

**Threat**: A malicious package installs a `.pth` file in `site-packages` that executes arbitrary code on every Python interpreter startup. This was the exact vector in the LiteLLM/TeamPCP compromise (CVE-2026-33634).

**Mitigation**: Sanctum monitors discovered `site-packages` directories for `.pth` file creation/modification. Content analysis classifies lines as benign (path entries), suspicious (executable imports), or critical (obfuscated execution). The daemon records available process-lineage evidence and attempts quarantine according to policy.

**Residual risk**: Filesystem notifications arrive after the write. A process can load the file before quarantine. Watch coverage also depends on discovery, permissions and event delivery.

### 2. Credential file access by unexpected processes

**Threat**: Malicious code reads SSH keys, cloud credentials, or API tokens from well-known filesystem paths.

**Mitigation**: Sanctum monitors access to credential files (~/.ssh, ~/.aws, ~/.kube, etc.) and alerts when non-allowlisted processes access them.

**Residual risk**: On macOS, FSEvent is less granular than Linux's inotify. Process identification may be imprecise.

### 3. AI tool credential leakage

**Threat**: AI coding tools (Claude Code, Cursor) read source files containing credentials and send them to LLM providers.

**Mitigation**: The AI Firewall provides layered credential detection:

- **Pattern-based detection**: 43 compiled regex patterns covering API keys from major providers (OpenAI, Anthropic, xAI, Groq, Perplexity, Replicate, Google, AWS, GitHub, GitLab, Stripe, Slack, SendGrid, npm, PyPI, DigitalOcean, Datadog, Azure SAS, Vercel, Docker Hub, Hashicorp Vault, Hugging Face, Shopify, Linear, Supabase, PlanetScale, Fly.io, Railway, Render, Terraform Cloud, Mailgun, Grafana, Neon DB, Sentry, 1Password, and others), plus JWTs, Bearer tokens, PGP/age/PEM private keys, database connection strings (`mongodb+srv`, `rediss`, etc.), and user-defined `[[secrets.custom_patterns]]`. Patterns are ordered from most specific to least specific to avoid misclassification.
- **Shannon entropy detection**: Strings not matching known patterns (including Base64-decoded segments and SSE-stream chunks) are evaluated by an entropy calculator (`entropy.rs`) using live configured `entropy_threshold` and `entropy_min_length`.
- **Agent hooks.** Sanctum handles supported file, shell and MCP events from eight clients. Event coverage and approval support vary by client. The shell scanner recognizes quoting and selected directory changes, redirections and variable references. Per-server MCP rules operate on tool names and arguments. An explicit request for MCP schema pinning fails policy validation.

**Residual risk**: Novel credential formats not matching any of the built-in patterns and falling below the entropy threshold may not be detected. Base64-encoded or split-across-multiple-writes credentials may evade pattern matching, though the entropy fallback partially mitigates this for sufficiently long encoded strings.

### 4. Runaway LLM spend

**Threat**: AI tools consume excessive API credits through long-running sessions or loops.

**Mitigation**: The Budget Controller tracks per-provider spending with session and daily limits:

- **Tracking**: A `BudgetTracker` maintains per-provider spend accumulators with **sub-cent picodollar precision** (`u128`) across 12 providers (OpenAI, Anthropic, Google, xAI, DeepSeek, Groq, Mistral, Cohere, OpenRouter, Azure OpenAI, Bedrock, Custom) for session, daily, and aggregate `total_daily` and `total_monthly` caps, including prompt cache creation/read tokens, thinking/reasoning tokens, and user-supplied `custom_pricing`. Daily and monthly counters follow UTC boundaries.
- **Enforcement & Transparent Proxy**: `sanctum-proxy` runs a full localhost transparent TLS MITM proxy (with Name-Constrained zeroized CA) and/or HTTP gateway that enforces `CheckBudget` / `RecordUsage` via daemon IPC (with offline locked atomic fallback), glob-based `allowed_models`, sliding-window SSE secret redaction, and DNS-pinned SSRF protection.
- **Persistence**: Tracker state (including spend, sub-cent remainders, and runtime limit updates) is persisted atomically under an exclusive `File::lock()` with unique temporary filenames and `0o600` permissions.

For supported text generation, the proxy reserves an amount based on the model, request size and output allowance. It releases SSE frames as soon as pending text can be inspected safely. If a successful stream ends without final usage, the ledger uses provider-reported counts where available. Under a blocking monetary limit it charges the admitted output allowance. Otherwise it estimates missing counts from request and observed output bytes. This also applies if the client disconnects while receiving response headers.

**Residual risk.** A missing final receipt can produce a charge above actual usage. Reservations live in memory until settlement, so killing the proxy can lose an unsettled charge. Provider-managed context, tool fees, custom tariffs and traffic that bypasses the proxy can also produce a different invoice. Provider-side spending limits cover that separate boundary.

### 5. Quarantine metadata tampering

**Threat**: An attacker modifies quarantine metadata to cause a restore operation to overwrite a sensitive system file (e.g., `/etc/passwd`).

**Mitigation**: The quarantine restore path is validated via `validate_restore_path()`, which enforces three checks: the path must be absolute, must not contain `..` traversal components, and must not target sensitive system directories (`/etc`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/System`, `/Library`). Quarantine IDs are separately validated by `validate_id()`, which rejects empty IDs, IDs containing path separators (`/` or `\`), IDs containing `..`, and IDs that resolve outside the quarantine directory via canonicalization.

**Residual risk**: If the quarantine directory itself is on a compromised filesystem, canonicalization checks could be subverted.

### 6. Directory traversal via symlinks during scanning

**Threat**: Malicious symlinks in a project directory cause the `sanctum scan` command to follow symlinks into sensitive areas or loop infinitely.

**Mitigation**: The `walk_dir` function uses `symlink_metadata()` instead of `metadata()` to detect symlinks without following them. Symlinked directories are skipped entirely (only real directories are recursed into). A depth limit of 50 levels prevents stack exhaustion from deeply nested structures.

**Residual risk**: The depth limit is hardcoded; extremely deep legitimate directory trees beyond 50 levels will not be scanned.

### 7. IPC denial of service via oversized messages

**Threat**: A malicious process sends an oversized message to the daemon's Unix socket, exhausting memory.

**Mitigation**: All IPC communication uses a length-prefixed framing protocol (`[4 bytes big-endian length][JSON payload]`). Both `read_frame()` and `write_frame()` enforce a `MAX_MESSAGE_SIZE` of 64KB. Messages exceeding this limit are rejected with an error before any payload allocation occurs.

**Residual risk**: Rate limiting is enforced at the IPC layer via a per-connection token-bucket limiter (100 messages/second). A sustained flood from multiple connections could still consume CPU.

### 8. Audit log tampering

**Threat**: An attacker modifies or deletes audit log entries to hide evidence of a compromise.

**Mitigation**: The audit log is append-only NDJSON (one JSON object per line), opened with `O_APPEND` semantics. File permissions are set to 0o600 (owner read/write only) on creation. Audit logging errors are logged via tracing but never propagated, so a failure to write the audit log cannot crash the daemon.

**Residual risk**: A process running as the same user can still modify the file. For tamper-evident logging, an external log collector would be needed.

### 9. Network-based data exfiltration and C2 beaconing

**Threat**: Malicious code establishes outbound connections to exfiltrate data or communicate with command-and-control servers.

**Mitigation**: The network anomaly detection module (`sanctum-sentinel/src/network/`) monitors outbound connections via platform-specific collection (macOS: `lsof -i`, Linux: `/proc/net/tcp`). Detection is rule-based: connections to unusual ports (outside the configured `safe_ports` list), blocklisted destinations, and connections from processes not on the `process_allowlist` are flagged. The `learning_period_days` config field is reserved for future adaptive baseline learning but is not yet implemented — current detection relies on the static configuration.

**Residual risk**: The polling-based approach (default 30-second interval) cannot detect very short-lived connections. Detection is metadata-only (IP, port, process) -- packet contents are not inspected. An attacker using standard ports (80, 443) to known CDN endpoints would not be flagged.

### 10. Unresolved threats accumulating without remediation

**Threat**: Threats are detected and logged but never reviewed, leading to alert fatigue and unaddressed security events.

**Mitigation**: The `sanctum fix` command provides guided remediation with content-addressed threat IDs. Each threat in the audit log receives a deterministic ID (SHA-256 of timestamp, category, and source path). Resolutions are tracked in a separate `resolutions.log` (NDJSON, 0o600 permissions), preserving the audit log's append-only integrity. Remediation actions include restore, delete, dismiss, allowlist, and policy update.

**Residual risk**: The `--yes` flag in batch mode defaults to "dismiss", which resolves threats without addressing root causes. Critical threat restoration requires explicit confirmation.

## What Sanctum does NOT protect against

1. **Pre-existing compromise** -- If credentials were already stolen, monitoring cannot undo that.
2. **Kernel-level rootkits** -- A userspace daemon cannot detect kernel-level tampering.
3. **Network-level blocking** -- Without a kernel sandbox, Sanctum alerts on suspicious connections but cannot block them. Network anomaly detection is observe-only.
4. **Hardware-level attacks** -- Out of scope for a software daemon.
5. **Social engineering** -- Sanctum protects against automated attacks, not human deception.

## Trust boundaries

```
+----------------------------------------------------------+
| TRUSTED: Sanctum daemon process                          |
|  - Has filesystem read access                            |
|  - Runs as the developer's user (not root)               |
|  - Communicates only via local Unix socket (0o600)       |
|  - Makes NO outbound network connections                 |
|  - Audit log is append-only NDJSON with 0o600 perms      |
|  - PID file uses race-free exclusive creation (O_CREAT   |
|    | O_EXCL via create_new)                              |
+----------------------------------------------------------+

+----------------------------------------------------------+
| TRUSTED: Sanctum CLI / hook processes                    |
|  - Short-lived processes invoked per tool call            |
|  - pre-bash makes HTTPS HEAD requests to package         |
|    registries/APIs for slopsquatting detection           |
|    (fail-open)                                           |
|  - Communicate with daemon via local Unix socket          |
|  - Write audit events directly to NDJSON log             |
|  - Uses reqwest with rustls-tls (no system OpenSSL)      |
+----------------------------------------------------------+

+----------------------------------------------------------+
| UNTRUSTED: Packages installed via pip/npm/brew/etc       |
|  - May contain malicious .pth files                      |
|  - May execute install/post-install scripts              |
|  - May attempt credential exfiltration                   |
|  - May create persistent backdoors                       |
+----------------------------------------------------------+

+----------------------------------------------------------+
| SEMI-TRUSTED: AI tools (Claude Code, Cursor, etc.)       |
|  - May read source files containing credentials          |
|  - Send content to external LLM providers                |
|  - Subject to AI Firewall hook enforcement               |
|  - Budget-controlled via IPC                             |
+----------------------------------------------------------+

+----------------------------------------------------------+
| UNTRUSTED: LLM providers (OpenAI, Anthropic, Google)     |
|  - Receive tool call content from AI tools               |
|  - Credential redaction happens BEFORE content reaches   |
|    the provider                                          |
|  - Budget tracking monitors costs per provider           |
+----------------------------------------------------------+
```

### Residual risk: configurable registry failure mode

The `pre-bash` hook verifies package existence against npm, PyPI, Go, crates.io, Homebrew, NuGet, Maven, and Gradle registries (and checks for edit-distance-1 typosquatting) before installation. By default under `profile = "balanced"`, registry timeouts or unreachable registries produce a warning (`[fail_mode].on_registry_timeout = "warn"`). To block installs when a supported lookup fails, select `profile = "strict"` or `profile = "paranoid"` (or `[fail_mode].on_registry_timeout = "block"` and `on_registry_error = "block"`). A successful registry response confirms a name exists. It provides no verdict on the selected version or the dependencies the package manager subsequently resolves.

### Residual risk: Homebrew formula and cask execution

Homebrew formulae and casks are Ruby definitions that may run install and post-install logic. Sanctum's hook layer verifies official core/cask tokens through the Homebrew API, warns on untrusted taps, warns when `--no-quarantine` bypasses macOS quarantine for casks, warns on `brew bundle` because Brewfiles can add taps and packages in bulk, and blocks direct URL/path formula installs by default. This is not a Homebrew sandbox: a malicious formula from a trusted tap or a compromised upstream bottle can still execute with the user's privileges once the developer chooses to proceed.
