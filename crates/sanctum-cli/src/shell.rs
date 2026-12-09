//! Shell hook generation for auto-starting the daemon.
//!
//! Generates shell-specific hooks for bash, zsh, and fish that:
//! - Auto-start the daemon on first prompt
//! - Set `SANCTUM_ACTIVE=1` for prompt integrations (Starship, etc.)

/// Supported shells.
#[derive(Debug, Clone, Copy)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    #[allow(clippy::enum_variant_names)]
    PowerShell,
}

/// Generate the shell hook for the given shell.
#[must_use]
pub fn generate_shell_hook(shell: Shell) -> String {
    match shell {
        Shell::Zsh => include_str!("../../../scripts/shell-hook.zsh").to_owned(),
        Shell::Bash => include_str!("../../../scripts/shell-hook.bash").to_owned(),
        Shell::Fish => include_str!("../../../scripts/shell-hook.fish").to_owned(),
        Shell::PowerShell => generate_powershell_hook(),
    }
}

fn generate_powershell_hook() -> String {
    r"# Sanctum PowerShell hook — add to $PROFILE:
#   sanctum init --shell powershell | Invoke-Expression

if (-not $env:SANCTUM_ACTIVE) {
    $null = sanctum daemon status 2>$null
    if ($LASTEXITCODE -ne 0) {
        $null = sanctum daemon start 2>$null
    }
    if ($LASTEXITCODE -eq 0) { $env:SANCTUM_ACTIVE = '1' }
}
"
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_hook_contains_daemon_auto_start() {
        let hook = generate_shell_hook(Shell::Zsh);
        assert!(hook.contains("sanctum daemon start"));
    }

    #[test]
    fn shell_hook_contains_prompt_integration() {
        let hook = generate_shell_hook(Shell::Zsh);
        assert!(hook.contains("SANCTUM_ACTIVE"));
    }

    #[test]
    fn bash_hook_contains_daemon_auto_start() {
        let hook = generate_shell_hook(Shell::Bash);
        assert!(hook.contains("sanctum daemon start"));
    }

    #[test]
    fn fish_hook_contains_daemon_auto_start() {
        let hook = generate_shell_hook(Shell::Fish);
        assert!(hook.contains("sanctum daemon start"));
    }

    #[test]
    fn powershell_hook_contains_daemon_auto_start() {
        let hook = generate_shell_hook(Shell::PowerShell);
        assert!(hook.contains("sanctum daemon status"));
        assert!(hook.contains("sanctum daemon start"));
        assert!(hook.contains("SANCTUM_ACTIVE"));
    }
}
