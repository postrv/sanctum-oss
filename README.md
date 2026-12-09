# Sanctum

**Runtime security for developers who ship with AI.**

Sanctum checks agent tool calls, monitors local Python and npm installations, and inspects supported LLM requests routed through its proxy. On macOS and Linux, `sanctum run --sandbox` can launch a process under nono's kernel-enforced restrictions.

```bash
# With cosign installed
curl -fsSL https://raw.githubusercontent.com/postrv/sanctum-oss/main/scripts/install.sh | sh
sanctum init
sanctum hooks install claude  # select the client you use
sanctum doctor
```

See the [production readiness review](docs/PRODUCTION_READINESS.md) for verified platforms, coverage limits and release evidence.

## Why this exists

In one week (March 24--31, 2026), three major supply chain attacks hit the ecosystems developers use every day:

- **LiteLLM** (March 24) -- Compromised PyPI credentials injected a malicious `.pth` file into Python's `site-packages`. Every time the interpreter started -- even `python3 --version` -- it ran attacker code that stole SSH keys, cloud tokens, and `.env` files. ([CVE-2026-33634](https://github.com/BerriAI/litellm/issues/24512), CVSS 9.4)
- **Telnyx Python SDK** (March 27) -- Malicious PyPI versions used audio steganography (payload hidden in WAV files) for credential theft. Same threat actor (TeamPCP) leveraging CI/CD secrets stolen from an earlier Trivy compromise.
- **Axios** (March 31) -- Maintainer account takeover on npm. Two malicious versions of the most popular HTTP client (~100M weekly downloads) added a phantom dependency whose `postinstall` script deployed a cross-platform RAT. Live for under 3 hours, but the blast radius was enormous. ([GHSA-fw8c-xr5c-95f9](https://github.com/advisories/GHSA-fw8c-xr5c-95f9))

These attacks worked because nothing was watching at the moment code ran.

Sanctum watches.

## What it catches

### Supply chain attacks

Watches discovered Python package directories for startup files and classifies their contents. With quarantine enabled, the daemon captures files classified as critical and replaces them with stubs. Detection follows the filesystem event. A Python process can start before quarantine completes. Process lineage provides additional context where the operating system exposes it.

```
$ sanctum review
Quarantined items (1 total):
------------------------------------------------------------------------
  ID:           a1b2c3d4
  Original:     /usr/lib/python3/site-packages/evil-package.pth
  Reason:       CRITICAL: exec(open('/tmp/.payload').read())
  Quarantined:  2026-03-28 14:23:01
------------------------------------------------------------------------

Actions:
  sanctum review --approve <ID>  — restore file to original location
  sanctum review --delete <ID>   — permanently remove quarantined file
```

### Artifact-level supply chain & registry firewall

Install hooks and `sanctum scan --deps` check supported registry package versions against OSV, including OpenSSF malicious-package advisories. Policy can set a release cooldown, require review for install scripts, and route matching private package names to a configured registry. The scanner reads npm, Cargo, uv and Poetry lockfiles and pinned entries in requirements files. A scan exits unsuccessfully when policy blocks an entry, requires approval, or the selected lockfile cannot be audited.

To use the local registry, enable `packages.registry_proxy` and `proxy.enabled`, start `sanctum proxy start` from the checkout, then launch the package manager with `sanctum run -- …`. Sanctum checks the running proxy's port and effective policy before launching. Its npm endpoint filters metadata and checks routed tarball bytes against the registry digest. Its Python endpoint filters the index and supplies SHA-256 links for pip or uv to verify when downloading from the artifact host. Alternate registries, direct URLs, and cached artifacts can follow other paths. OS egress restrictions and package-manager configuration determine which paths are reachable. The generated offline sandbox blocks the local registry. On macOS, enable the proxy and registry gateway with an empty sandbox host list to grant access to the verified loopback listener. Linux sandboxed launches refuse this direct port grant.

Beyond existence checks, Sanctum enforces install-time safety across ecosystems:

| Ecosystem | Protection |
|-----------|-----------|
| **npm** | Checks lifecycle-script flags. Strict and paranoid profiles require `--ignore-scripts` for supported install commands |
| **pip** | Warns/blocks installs without `--only-binary :all:` (prevents `setup.py` execution) |
| **Cargo** | Warns when new crates with `build.rs` are downloaded at compile time |
| **Homebrew** | Verifies official formulae/casks, warns on untrusted taps and Brewfiles, blocks direct URL/path formula installs |
| **Docker** | Warns on `:latest`/untagged images, untrusted registries, and unsafe Dockerfile patterns |

Shell-aware command splitting detects chained commands (`cd /tmp && npm install evil`) that would otherwise bypass detection.

### Credential leaks to AI tools

The hooks and proxy scan supported payloads for credential patterns. Entropy checks help detect unfamiliar secret formats. Shell inspection tokenizes command text, tracks simple directory changes and checks recognized paths and environment references. Applications can perform additional operations after the command starts.

```
$ sanctum policy test --bash "cat ~/.aws/credentials"
Decision: BLOCK (pre-bash)
Reason:   Reads sensitive credential path: ~/.aws/credentials
```

### Transparent TLS MITM proxy & runaway AI spend

Intercepts outbound HTTPS LLM API traffic via a localhost **Name-Constrained CA** (`sanctum proxy install-ca && sanctum proxy start`) or explicit HTTP Gateway mode (`ProxyMode::Mitm | Gateway | Both`) across **12 providers** (OpenAI, Anthropic, Google Gemini/Vertex AI, xAI, DeepSeek, Groq, Mistral, Cohere, OpenRouter, Azure OpenAI, AWS Bedrock, and custom hosts like Ollama/LiteLLM).

Tracks per-provider session, daily, aggregate `total_daily`, and `total_monthly` spend with **sub-cent picodollar accounting** (including Anthropic 5-minute & 1-hour cache writes, Gemini >200k prompt-token tiers, and thinking tokens), custom per-model pricing overrides, wildcard/glob `allowed_models`, **real-time incremental `Transfer-Encoding: chunked` SSE streaming** with cross-chunk secret & PEM redaction, dynamic request-aware in-flight spend reservations, configurable `action_on_limit` (`block`/`warn`/`log`), and daemon IPC budget synchronization with atomic disk fallback. Keep provider-side spend limits configured alongside Sanctum as defense-in-depth.

```
$ sanctum budget
Provider      Session Spend    Session Limit    Daily Spend    Daily Limit
OpenAI        $8.20            $30.00           $12.40         $100.00
Anthropic     $4.20            $20.00           $4.20          $100.00
```

### Credential file access

Recursively monitors `~/.ssh`, `~/.aws/credentials`, `~/.kube/config`, `~/.config/gcloud`, `~/.azure`, `~/.gnupg`, and other sensitive paths. Evaluates every accessing process so an allowlisted accessor cannot mask an unexpected one.

### Network anomalies & connection-burst alerts

Detects outbound connections on unusual ports, to blocklisted destinations (canonical IPv4/IPv6 + CIDR + IPv4-mapped IPv6), or from unexpected processes (macOS `lsof +c 0` and Linux `/proc/net/tcp{,6}` inode-to-PID attribution). Tracks outbound **connection burst estimates** per remote host (excluding loopback) within a sliding window with desktop notifications and audit logging. (Note: polling-based socket metadata cannot measure exact per-packet byte counts; thresholds represent estimated burst volume from observed new outbound sockets.)

## Agent integration

Install the adapter for the client you use. `sanctum hooks install all` attempts every adapter and reports setup failures.

```bash
sanctum hooks install claude
# claude | grok | cursor | codex | gemini | windsurf | opencode | cline
```

Claude Code, Grok CLI, Cursor and legacy Windsurf Cascade use their client-specific hook definitions. Codex loads its user hooks after trust review. Gemini CLI uses `BeforeTool` and `AfterTool` in its settings. OpenCode uses the v2 plugin interface. The Cline adapter targets the VS Code extension on Unix and requires hooks to be enabled in Cline. The events each client exposes determine which operations Sanctum sees. `sanctum doctor` checks local registration files. Confirm a policy decision in the client when rolling out or upgrading it.

The handlers check supported shell commands, file operations and MCP calls. MCP rules cover tool names, arguments, paths and CEL expressions. In live Claude Code and Grok CLI sessions, `mcp.scan_outputs_for_injection` replaced flagged MCP results before the next model request. The Cursor adapter emits a replacement on MCP `postToolUse`, verified with compiled-hook fixtures. Legacy Windsurf post hooks can report a finding after execution. All post hooks run after the tool has acted. `mcp.pin_schemas = true` fails policy validation because the hooks do not observe tool schemas.

The policy loader combines managed policy, user settings, trusted repository overrides and local restrictions. `sanctum config show --effective` lists the contributing layers.

## Usage

```bash
sanctum init                               # Set up Sanctum in your project
sanctum status                             # Daemon status (works offline too)
sanctum doctor                             # Check local configuration, CA and hook registrations
sanctum scan                               # Scan project for credential exposure (43 patterns + entropy)
sanctum scan --npm                         # Scan npm packages & binding.gyp for supply chain risks
sanctum review                             # Review quarantined threats
sanctum run -- <cmd>                       # Run a command with pre-flight policy checks & daemon monitoring
sanctum run --sandbox -- <cmd>             # Run inside a fail-closed OS sandbox (nono) compiled from Sanctum policy

sanctum config                             # View config (--edit to modify + validate + reload, --recommended for v2 template)
sanctum config validate                    # Validate TOML, unknown fields, regexes, and CEL rules
sanctum config show --effective            # Inspect merged policy across all layers and floor clamps
sanctum config schema                      # Export JSON Schema for Policy Engine v2

sanctum policy test --bash "<cmd>"         # Dry-run any bash/read/write/mcp action against effective policy
sanctum policy explain --bash "<cmd>"      # Show the policy decision and layer diagnostics
sanctum allow add --rule <id> --ttl 2h --reason "..."   # Scoped, auto-expiring policy exception
sanctum allow list|revoke                  # Manage active exceptions

sanctum audit                              # Threat event log (--last 24h, --level critical, --json)
sanctum fix list|resolve|all               # Guided threat remediation (restore|delete|dismiss|allowlist)

sanctum budget                             # View current spend across all active providers
sanctum budget set [--provider <p>]        # Set global or per-provider session/daily limits
sanctum budget extend [--provider <p>]     # Extend session budget
sanctum budget reset [--provider <p>] [--daily]

sanctum hooks install all                  # Register the available agent adapters
sanctum daemon start|stop|restart|reload

sanctum proxy install-ca                   # Generate Name-Constrained CA certificate (LLM API domains only)
sanctum proxy trust|untrust                # Add/remove CA in OS trust store
sanctum proxy start|stop|status            # Run transparent TLS MITM / HTTP gateway proxy
```

## Configuration

```toml
# .sanctum/config.toml

[sentinel]
watch_pth = true
watch_credentials = true
watch_network = false             # network anomaly detection (opt-in)
pth_response = "quarantine"       # quarantine | alert | log

# [sentinel.cargo]
# allowlist = ["my-internal-crate"]
# warn_build_scripts = true       # warn on new crate downloads (build.rs risk)

# [sentinel.pip]
# warn_source_installs = true     # warn about setup.py execution risk
# require_binary_only = false     # set true to block pip without --only-binary :all:

[sentinel.homebrew]
trusted_taps = ["homebrew/core", "homebrew/cask", "homebrew/services", "homebrew/bundle"]
warn_untrusted_taps = true        # warn on brew tap or owner/repo/formula outside trusted_taps
warn_no_quarantine = true         # warn on cask --no-quarantine
block_external_formula_installs = true
warn_brewfile = true              # warn on brew bundle/Brewfile installs

[ai_firewall]
redact_credentials = true
claude_hooks = true
mcp_audit = true
check_package_existence = true    # slopsquatting detection (npm, pip, go, cargo, brew)

[[ai_firewall.mcp_rules]]
tool = "filesystem_write"
restricted_paths = ["/etc/*", "/usr/*", "~/.ssh/*"]

[ai_firewall.docker]
trusted_registries = ["docker.io", "ghcr.io", "gcr.io", "public.ecr.aws", "registry.k8s.io"]
warn_latest = true                # warn on :latest or untagged images

[budgets]
default_session = "$50"
default_daily = "$200"
alert_at_percent = 75

[budgets.providers.openai]
session = "$30"
daily = "$100"
allowed_models = ["gpt-5.4", "gpt-5.4-mini"]
```

### Exfiltration alerting

```toml
[sentinel.network]
exfiltration_warn_bytes = 5242880      # 5MB — desktop notification
exfiltration_block_bytes = 20971520    # 20MB — critical audit event
exfiltration_window_secs = 60          # sliding window (1-3600s)
```

### CEL policy rules

```toml
[[ai_firewall.mcp_cel_rules]]
expression = 'tool_name == "filesystem_write" && paths.exists(p, p.startsWith("/etc"))'
action = "deny"

[[ai_firewall.mcp_cel_rules]]
expression = 'payload_size > 1048576'
action = "warn"
```

CEL expressions are non-Turing-complete and have no side effects. Available context variables: `tool_name` (string), `paths` (list of strings), `payload_size` (int).

Generate a recommended starting config with `sanctum config --recommended`.

Full configuration reference: see `sanctum config --recommended` for annotated defaults.

## Installation

### From source (recommended for security-conscious users)

```bash
git clone https://github.com/postrv/sanctum-oss
cd sanctum-oss
cargo build --locked --release
# Binaries: target/release/sanctum, target/release/sanctum-daemon
```

Requires Rust 1.94.0+ (pinned in `rust-toolchain.toml`).

### Script installer

```bash
curl -fsSL https://raw.githubusercontent.com/postrv/sanctum-oss/main/scripts/install.sh | sh
```

The installer requires cosign by default. It verifies the signed release manifest against the exact release workflow and tag, then checks both binaries against that manifest. See [SECURITY.md](docs/SECURITY.md) for the verification model.

### Then

```bash
# Add to your ~/.zshrc (or ~/.bashrc, ~/.config/fish/config.fish):
eval "$(sanctum init --shell zsh)"

# Install hooks for the client you use:
sanctum hooks install all
```

See the [Getting Started guide](docs/GETTING_STARTED.md) for a complete walkthrough.

## How it works

Sanctum runs as a background daemon that starts with your shell. The daemon watches the filesystem, monitors processes, and serves an IPC socket for the CLI and hook handlers.

```
  Claude Code                    Your shell
      |                              |
  [pre-bash hook]              [shell hook]
      |                              |
  sanctum hook ----IPC----> sanctum-daemon
                                |    |    |
                          .pth watch | credential watch
                                     |
                              network monitor
```

Hook handlers read the effective policy locally. Some operations also consult the daemon or contact package registries.

## First-class OS containment with nono

Sanctum integrates [nono.sh](https://nono.sh) as its first-class, **fail-closed** OS-kernel sandbox backend (macOS Seatbelt / Linux Landlock):

```bash
# Install nono (macOS via Homebrew, or Linux release binary from https://nono.sh)
brew install nono
nono setup --check-only

# Grant workspace access using Sanctum's compiled policy (fails closed if nono is absent)
sanctum run --sandbox -- claude
```

- With the generated policy and no proxy or host grants, nono grants workspace access and blocks IP networking. Its base filesystem permissions also cover system runtime files.
- With the proxy enabled, `sanctum run` checks the live listener's port and effective policy before launching. Sandboxed MITM clients use nono's session proxy, which forwards allowed destinations through Sanctum. The default domain list covers built-in exact provider names and configured custom hosts. Set `sandbox.allow_network_hosts` for a different list, including regional endpoints. Linux domain filtering requires user and network namespace support. With `proxy.mode = "both"`, the generated sandbox uses the MITM route unless the direct registry listener is enabled.
- The macOS gateway and package registry use a direct loopback grant and require an empty sandbox host list. Seatbelt's port grant also permits listening on other local ports. Linux refuses these direct listener modes because its Landlock grant covers the same TCP port on every IP address. [nono 0.81.0 port grants](https://github.com/nolabs-ai/nono/blob/v0.81.0/docs/cli/usage/flags.mdx#--open-port)
- With the proxy disabled, set `sandbox.profile = "rust-dev"` to use a named nono profile. Review its capabilities before use. Sanctum passes `--allow-cwd` to accept the profile's workspace permission.

Sanctum also runs independently without `nono` for runtime hooks, supply-chain protection, and TLS MITM proxy enforcement.

## Architecture

The eight Rust crates deny unsafe Rust by default, with explicit exceptions for Windows security APIs. The TLS dependency graph includes native cryptography.

| Crate | Purpose |
|-------|---------|
| `sanctum-cli` | CLI interface — `init`, `status`, `doctor`, `scan`, `review`, `run`, `config`, `policy`, `allow`, `budget`, `audit`, `fix`, `hook`, `hooks`, `daemon`, `proxy`, `entropy`, `dummy` |
| `sanctum-daemon` | Background daemon, peer-UID verified IPC server, synchronous reload, event loop |
| `sanctum-sentinel` | `.pth` & `sitecustomize.py` monitoring, quarantine, recursive credential watching, npm/binding.gyp scanning, network anomaly detection |
| `sanctum-firewall` | Shell command inspection, CEL rules, scoped exceptions, credential patterns, Shannon entropy, MCP tool and argument policy, slopsquatting + typosquatting detection |
| `sanctum-budget` | Sub-cent picodollar spend tracking, 12 providers, prompt cache & thinking token parsers, glob model allowlists, locked atomic persistence |
| `sanctum-proxy` | Transparent TLS MITM (Name-Constrained zeroized CA, SSE delta redaction, DNS-pinned SSRF prevention) + HTTP gateway proxy with daemon IPC budget sync |
| `sanctum-types` | Unified Policy Engine v2 schema (`deny_unknown_fields`), layered policy loader & monotonic security floor, threat model, safe filesystem & IPC primitives |
| `sanctum-notify` | Cross-platform desktop notifications (macOS + Linux) with critical-alert rate-limit bypass & bounded helper reaping |

## Security posture

The workspace pins Rust 1.94.0 and commits its dependency lockfile. CI runs unit and integration suites, Clippy, RustSec and license checks, bounded Kani harnesses and parser fuzz targets. The release workflow consumes the binaries built by CI, signs a checksum manifest, and includes CycloneDX inventories for the CLI and daemon.

**Documentation**:
- [SECURITY.md](docs/SECURITY.md) -- Vulnerability reporting and security guarantees
- [THREAT_MODEL.md](docs/THREAT_MODEL.md) -- What Sanctum does and doesn't protect against
- [ARCHITECTURE.md](docs/ARCHITECTURE.md) -- Design decisions with security rationale
- [DEPENDENCY_AUDIT.md](docs/DEPENDENCY_AUDIT.md) -- Every dependency justified

## Contributing

Sanctum is open source under the MIT license. Contributions are welcome.

Before submitting a PR, ensure:
```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features   # must be 0 warnings
cargo test --all --all-features             # must pass
```

The workspace lint configuration is strict by design. If clippy complains, fix the code -- don't suppress the lint.

## License

MIT -- see [LICENSE](LICENSE).
