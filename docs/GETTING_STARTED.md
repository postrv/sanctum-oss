# Getting Started with Sanctum

Install Sanctum, connect your coding agent, and verify which controls are active in your workspace.

## Prerequisites

- macOS (ARM or Intel) or Linux (x86_64)
- Python 3.x (for `.pth` file monitoring)

## Step 1: Install

### From source

```bash
git clone https://github.com/postrv/sanctum-oss
cd sanctum-oss
cargo build --locked --release
# Copy both binaries to your PATH:
sudo cp target/release/sanctum target/release/sanctum-daemon /usr/local/bin/
```

### Via install script

```bash
curl -fsSL https://raw.githubusercontent.com/postrv/sanctum-oss/main/scripts/install.sh | sh
```

The installer requires cosign by default and verifies the signed release manifest before installing both binaries. See [SECURITY.md](SECURITY.md) for details.

### Verify

```bash
sanctum --version
# sanctum 0.6.3
```

## Step 2: Initialise

```bash
cd ~/your-project
sanctum init
```

This detects your Python installations, checks for Claude Code and nono, scans for credential exposure, and creates a `.sanctum/config.toml` configuration file.

## Step 3: Start the daemon

```bash
sanctum daemon start
sanctum status
```

Expected output:
```
Sanctum daemon v0.6.3
  Uptime:     0h 0m 1s
  Watchers:   2 active
  Quarantine: 0 items
```

### Automatic startup

Add shell integration so the daemon starts automatically:

```bash
# For zsh (add to ~/.zshrc):
eval "$(sanctum init --shell zsh)"

# For bash (add to ~/.bashrc):
eval "$(sanctum init --shell bash)"

# For fish (add to ~/.config/fish/config.fish):
sanctum init --shell fish | source
```

## Step 4: Install agent hooks

```bash
sanctum hooks install all      # or: claude | grok | cursor | codex | gemini | windsurf | opencode | cline
```

This configures your installed coding agents — Claude Code (`~/.claude/settings.json`), Grok CLI (`~/.grok/hooks/sanctum.json`), Cursor (`~/.cursor/hooks.json`), Codex (`~/.codex/hooks.json`), Gemini CLI (`~/.gemini/settings.json`), legacy Windsurf Cascade, OpenCode v2, and Cline — to route tool calls through Sanctum's AI firewall. The hooks intercept:
- **pre-bash**: blocks credential exfiltration and unsafe package installs via shell commands
- **pre-write**: blocks credentials from being written to files and `.pth`/`sitecustomize.py` injection
- **pre-read**: blocks reading of sensitive files (SSH keys, `.env`, etc.)
- **pre-mcp**: audits MCP tool calls against policy rules
- **post-bash**: monitors command output for credential leakage
- **post-mcp** scans MCP results for configured injection and credential checks. Claude Code and Grok CLI support model-visible replacement. The Cursor adapter implements the desktop replacement response and has fixture coverage. Legacy Windsurf post hooks report findings.

After upgrading, rerun `sanctum hooks install <client>` for each installed client to refresh its event registrations. Grok CLI loads these hooks after you trust the workspace. Use `grok inspect --json` in the workspace to check active hooks. Grok 1.0.70 honors the adapter’s explicit denial when the Sanctum executable is missing or exits with an error. Grok can allow a tool call when its own hook runner times out. Use the OS sandbox for operations that need enforcement independent of the client.

## Step 5: Set up `nono.sh` OS containment (macOS & Linux)

Sanctum delegates kernel-enforced filesystem and network isolation (macOS Seatbelt / Linux Landlock) to [nono.sh](https://nono.sh) and fails closed by default when `--sandbox` is requested.

1. Install `nono`:
   ```bash
   # macOS (Homebrew)
   brew install nono

   # Linux: download the release binary from https://nono.sh and place it on PATH
   ```
2. Verify kernel sandbox support on your host:
   ```bash
   nono setup --check-only
   ```
3. Launch an agent inside a fail-closed workspace sandbox:
   ```bash
   # Pure workspace isolation (no outbound or loopback network access by default)
   sanctum run --sandbox -- claude
   ```
4. For an agent that needs an LLM connection, enable `[proxy] enabled = true` in the global config. Generate the CA and run the proxy from the workspace in a separate terminal.

   ```bash
   sanctum proxy install-ca
   sanctum proxy start
   ```

   Then launch the client with `sanctum run --sandbox -- <cmd>`. The launcher checks the proxy's port and effective policy before starting the client. Keep the proxy running for the client’s lifetime and choose a workspace outside the Sanctum data directory. These checks assume the host user account and its control files are trusted. In MITM mode nono's session proxy forwards permitted hosts to Sanctum. The generated policy grants read access to the public CA certificate and the loaded global and managed policy files. Linux uses `--isolate net`, which requires user and network namespace creation. Ubuntu 24.04 may require an AppArmor profile for the installed nono executable. [nono namespace setup](https://nono.sh/docs/cli/features/namespace-isolation)

   The default MITM domain list includes built-in exact provider names and configured custom hosts. Set `sandbox.allow_network_hosts = ["api.anthropic.com"]` to supply an explicit list. Include the actual hostname for regional cloud endpoints. A sandboxed launch in `both` mode uses the MITM route unless the direct registry listener is enabled.

   Gateway-only mode and the package registry need direct access to the verified loopback listener. The generated policy supports this on macOS with an empty sandbox host list. Seatbelt also permits binding local listening sockets when this grant is active. On Linux, a port grant would allow connections to that port on any IP address, so Sanctum refuses these modes at sandbox launch. [nono 0.81.0 port grants](https://github.com/nolabs-ai/nono/blob/v0.81.0/docs/cli/usage/flags.mdx#--open-port)

5. To delegate workspace and network permissions to a named nono profile, disable the proxy, run `nono profile list`, and set `sandbox.profile = "rust-dev"` or the name of an installed pack. Sanctum accepts the profile's workspace permission with `--allow-cwd`. Sandboxed proxy routing requires the generated policy.


## Step 6: Verify your setup

```bash
sanctum doctor
```

All checks should show `[PASS]` or `[WARN]` (warnings are for optional components).

## Configuration

View your current configuration:

```bash
sanctum config
```

Print the recommended configuration for review:

```bash
sanctum config --recommended
```

Use the global configuration for trusted settings. Project-local policy can tighten the effective policy. Edit your configuration and check its effective values with:

```bash
sanctum config --edit
sanctum config validate
sanctum config show --effective
```

## Common commands

| Command | Purpose |
|---------|---------|
| `sanctum status` | Show daemon status and active protections |
| `sanctum scan` | Scan current directory for credential exposure |
| `sanctum review` | Review quarantined files |
| `sanctum audit --last 24h` | View recent threat events |
| `sanctum fix list` | List unresolved threats |
| `sanctum budget set --daily "$100"` | Set daily spend limit |
| `sanctum run --sandbox -- claude` | Launch Claude inside the configured OS sandbox |

## Troubleshooting

**"daemon is not running"**
```bash
sanctum daemon start
```

**"sanctum-daemon: command not found"**
Both `sanctum` and `sanctum-daemon` must be in your PATH. If you built from source, copy both binaries:
```bash
sudo cp target/release/sanctum target/release/sanctum-daemon /usr/local/bin/
```

**Hook not firing**
Verify hooks and sandbox health for every agent you use:
```bash
sanctum doctor        # reports daemon, nono sandbox readiness, proxy CA, and all agent hooks
```
If any is missing, reinstall: `sanctum hooks install all`

**Config issues**
Validate your configuration:
```bash
sanctum doctor
```

## Next steps

- Read the [threat model](THREAT_MODEL.md) to understand what Sanctum protects against
- Review the [architecture](ARCHITECTURE.md) for design decisions
- Configure [budget limits](../README.md) for LLM spend control
- Set up [network anomaly detection](THREAT_MODEL.md) with `watch_network = true`
