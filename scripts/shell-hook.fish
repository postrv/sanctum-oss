# Sanctum shell hook for fish
# Add to ~/.config/fish/config.fish:
#   sanctum init --shell fish | source

if not set -q SANCTUM_ACTIVE
    if command -q sanctum
        if sanctum daemon status >/dev/null 2>&1; or sanctum daemon start >/dev/null 2>&1
            set -gx SANCTUM_ACTIVE 1
        end
    end
end
