#!/usr/bin/env zsh
# Sanctum shell hook for zsh
# Add to ~/.zshrc:
#   eval "$(sanctum init --shell zsh)"

_sanctum_hook() {
    if command -v sanctum >/dev/null 2>&1; then
        if sanctum daemon status >/dev/null 2>&1 || sanctum daemon start >/dev/null 2>&1; then
            export SANCTUM_ACTIVE=1
        fi
    fi
}

if [[ -z "${SANCTUM_ACTIVE:-}" ]]; then
    _sanctum_hook
fi
