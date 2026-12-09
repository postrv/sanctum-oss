#!/usr/bin/env bash
# Sanctum shell hook for bash
# Add to ~/.bashrc:
#   eval "$(sanctum init --shell bash)"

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
