# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.6.3 | Supported upon publication of signed release assets |
| 0.5.x | Supported |
| 0.4.x | Security fixes |
| <= 0.3.x | Unsupported |

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, please report vulnerabilities via one of:

1. **GitHub Private Advisory**: [Create a private advisory](https://github.com/postrv/sanctum-oss/security/advisories/new) on this repository.

### What to include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if you have one)

### Response timeline

- **Acknowledgement**: Within 48 hours
- **Initial assessment**: Within 5 business days
- **Fix timeline**: Depends on severity
  - Critical: patch within 72 hours
  - High: patch within 7 days
  - Medium/Low: next scheduled release

### Disclosure policy

We follow coordinated disclosure. We will:
1. Confirm the vulnerability and determine its scope
2. Develop and test a fix
3. Release the fix and publish a security advisory
4. Credit the reporter (unless they prefer anonymity)

We ask that you give us reasonable time to address the issue before public disclosure.

## Security considerations

Sanctum is a security tool with elevated filesystem access. We take its own security extremely seriously:

### Code quality

- **Unsafe Rust denied by default.** Windows named-pipe security descriptors and process-handle operations use explicit, scoped exceptions.
- **No `unwrap`/`expect`/`panic`** outside test code (enforced by workspace-level clippy lints)
- **Clippy** runs with warnings denied for all targets and features
- **Rust toolchain pinned** to 1.94.0 via `rust-toolchain.toml` for reproducible builds

### Dependency management

- **`cargo-deny` enforced** via `deny.toml`:
  - Known vulnerabilities denied
  - Yanked crates reported
  - Only permissive licenses allowed (MIT, Apache-2.0, BSD-3-Clause, ISC, Unicode-3.0, CC0-1.0)
  - Copyleft dependencies denied
  - Multiple versions of the same crate warned
  - `openssl-sys` and `libz-sys` explicitly banned. Cryptographic dependencies include native code.
  - Only crates.io registry allowed; unknown registries and git sources denied
- The release includes CycloneDX inventories for both binaries. Dependency review notes are in `docs/DEPENDENCY_AUDIT.md`.

### Runtime security

- **Fail-closed configuration & hook dispatch**: All config structs enforce `#[serde(deny_unknown_fields)]`, bounded finite floats, and strict monotonic security floors for untrusted `.sanctum/config.toml` files. Malformed configs or hook payloads exit with code `2` (Block).
- **Peer-credential IPC authentication**: Unix listeners enforce `0o600` permissions, `SO_PEERCRED` / `getpeereid` UID verification, 64 KB frame caps, server-wide rate limiting, and CSPRNG auth tokens written atomically via temp+rename.
- **PID file ownership and advisory locking**: PID files use `O_CREAT | O_EXCL` ownership tracking (`owns_pid_file`); audit logs, resolution logs, and budget state persistence use exclusive `File::lock()` advisory locks with symlink-safe atomic rotation/rename and `0o600` permissions.
- **Hardened TLS MITM CA**: Proxy CA private keys are redacted in `Debug`, zeroized on `Drop`, written with `O_NOFOLLOW` + `0o600`, and constrained by X.509 `NameConstraints` (`BasicConstraints::Constrained(0)`) to known + configured LLM API domains only.
- **Notification injection & flood hardening**: AppleScript and `notify-send` inputs are sanitized (with `--` argument separator and Pango escaping on Linux), critical alerts bypass rate limiting, and helper subprocesses are bounded and reaped with timeouts.

### CEL policy evaluation

- **Non-Turing-complete**: Universal Policy Engine v2 `[[rules]]` and `[[ai_firewall.mcp_cel_rules]]` CEL expressions have no loops, recursion, or side effects.
- **Fail-closed on evaluation/compile errors**: Controlled via `[fail_mode].on_cel_error` (default `block`), and validated upfront by `sanctum config validate` (including dry-run detection of undeclared variable names).
- **Sandboxed context**: Exposed variables are strictly typed read-only metadata (`command`/`cmd_raw`, `cmd_name`, `cmd_args`, `subcommands`, `path`/`file_path`, `paths`, `in_workspace`, `tool_name`, `server_name`, `harness`, `workspace`, `payload_size`, `has_secret`, `is_dummy`, `package_name`, `package_ecosystem`, `package_age_hours`).

### Testing

- **Workspace tests** covering all eight workspace crates (unit, integration, E2E, loom concurrency)
- **Fuzz testing targets** for security-critical parsers (PTH file analyser, config parser) in `fuzz/fuzz_targets/`
- **Property-based tests** using proptest (6 sentinel + 3 budget) that verify invariants such as analyser totality, determinism, quarantine roundtrip identity, pricing overflow safety, and spend monotonicity
- **Kani bounded model checking.** The thirteen harnesses cover selected arithmetic, startup-file classification and other core properties over the inputs specified in the [proof inventory](../proofs/README.md).

### Binary verification

Set `SANCTUM_VERSION` to a tag with published release assets. For example, use `SANCTUM_VERSION=v0.6.3` after its signed assets are available, or `SANCTUM_VERSION=v0.5.0` for a binary rollback. The v0.6.0, v0.6.1 and v0.6.2 tags have no published binaries. The installer verifies the selected tag's identity. Back up state separately when changing versions. The installer stages both verified binaries in `.sanctum-install` under the installation directory, replaces each file by rename and restores the prior daemon if replacing the CLI fails. After a power loss or forced kill, that directory may remain. Before retrying, confirm the installer has stopped, inspect the installed pair and any `previous-daemon` backup, and move the staging directory aside. Reinstall the desired verified tag to restore a matching pair.

The release workflow signs each binary, the CLI and daemon SBOMs, and the SHA-256 manifest with keyless Sigstore. Each asset has a corresponding `.sigstore.json` bundle. The installer verifies the manifest against the expected issuer and exact tag before comparing the two local binary digests. For supported historical tags, including v0.5.0, the installer can reconstruct a bundle from the detached manifest signature, certificate and Rekor entry. This path requires a cosign version that supports `bundle create`. Verification of a new release requires a successful tagged workflow run. [Sigstore blob verification](https://docs.sigstore.dev/cosign/verifying/verify/)

Download the binary, its bundle, and the following artifacts from the same release. Substitute the exact tag and target.

```bash
tag="${SANCTUM_TAG:?Set SANCTUM_TAG to a release that publishes Sigstore bundles}"
identity="https://github.com/postrv/sanctum-oss/.github/workflows/release.yml@refs/tags/$tag"
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
binary=sanctum-x86_64-unknown-linux-gnu
cosign verify-blob --bundle "$binary.sigstore.json" \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$binary"
```

Cosign is required by default. Setting `SANCTUM_REQUIRE_COSIGN=0` allows checksum-only installation when cosign is absent. In that mode the release download service supplies both the binaries and their expected hashes.
