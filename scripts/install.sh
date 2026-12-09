#!/bin/sh
# Sanctum installer
# Usage: curl -fsSL https://raw.githubusercontent.com/postrv/sanctum-oss/main/scripts/install.sh | sh
#
# Requires cosign and verifies the release workflow's signed checksum manifest.
# SANCTUM_REQUIRE_COSIGN=0 permits checksum-only verification if cosign is absent.

set -eu

REPO="postrv/sanctum-oss"
INSTALL_DIR="${SANCTUM_INSTALL_DIR:-/usr/local/bin}"
_tmpdir=""

cleanup() {
    if [ -n "$_tmpdir" ] && [ -d "$_tmpdir" ]; then
        rm -rf "$_tmpdir"
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

need_cmd() {
    if ! command -v "$1" > /dev/null 2>&1; then
        err "need '$1' (command not found)"
    fi
}

err() {
    echo "error: $1" >&2
    exit 1
}

main() {
    need_cmd curl
    case "${SANCTUM_REQUIRE_COSIGN:-1}" in
        1) need_cmd cosign ;;
        0) ;;
        *) err "SANCTUM_REQUIRE_COSIGN must be 0 or 1" ;;
    esac

    _arch="$(uname -m)"
    _os="$(uname -s)"

    case "$_os" in
        Linux)  _os="unknown-linux-gnu" ;;
        Darwin) _os="apple-darwin" ;;
        *)      err "unsupported OS: $_os" ;;
    esac

    case "$_arch" in
        x86_64|amd64) _arch="x86_64" ;;
        aarch64|arm64) _arch="aarch64" ;;
        *) err "unsupported architecture: $_arch" ;;
    esac

    _target="${_arch}-${_os}"
    _latest="${SANCTUM_VERSION:-}"
    if [ -z "$_latest" ]; then
        _latest="$(curl --proto '=https' --tlsv1.2 -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | head -1 | cut -d'"' -f4)"
    fi
    case "$_latest" in
        *[!A-Za-z0-9.-]*|'') err "invalid or missing release tag" ;;
        v[0-9]*) ;;
        *) err "expected a version tag beginning with v and a digit" ;;
    esac

    echo "Installing sanctum ${_latest} for ${_target}..."

    _base_url="https://github.com/${REPO}/releases/download/${_latest}"
    _url="${_base_url}/sanctum-${_target}"
    _url_daemon="${_base_url}/sanctum-daemon-${_target}"
    _tmpdir="$(mktemp -d)"

    # Download binaries WITHOUT setting +x until all verification succeeds!
    curl --proto '=https' --tlsv1.2 -fsSL "${_url}" -o "${_tmpdir}/sanctum"
    curl --proto '=https' --tlsv1.2 -fsSL "${_url_daemon}" -o "${_tmpdir}/sanctum-daemon"

    # Layer 1: Mandatory SHA-256 verification
    echo "Downloading checksums..."
    curl --proto '=https' --tlsv1.2 -fsSL "${_base_url}/SHA256SUMS" -o "${_tmpdir}/SHA256SUMS"

    if command -v sha256sum > /dev/null 2>&1; then
        _sha256cmd="sha256sum"
    elif command -v shasum > /dev/null 2>&1; then
        _sha256cmd="shasum -a 256"
    else
        err "need 'sha256sum' or 'shasum' for checksum verification (command not found)"
    fi

    if command -v cosign > /dev/null 2>&1; then
        _bundle="${_tmpdir}/SHA256SUMS.sigstore.json"
        _status="$(curl --proto '=https' --tlsv1.2 -sSL -w '%{http_code}' "${_base_url}/SHA256SUMS.sigstore.json" -o "$_bundle")" \
            || err "could not download the release signature bundle"
        case "$_status" in
            200) ;;
            404)
                # These releases published detached Fulcio signatures and logged them to Rekor.
                case "$_latest" in
                    v0.1.0|v0.2.0|v0.2.2a|v0.3.0|v0.3.1|v0.4.0|v0.4.1|v0.4.2|v0.5.0) ;;
                    *) err "release signature bundle is missing for ${_latest}" ;;
                esac
                curl --proto '=https' --tlsv1.2 -fsSL "${_base_url}/SHA256SUMS.sig" -o "${_tmpdir}/SHA256SUMS.sig"
                curl --proto '=https' --tlsv1.2 -fsSL "${_base_url}/SHA256SUMS.cert" -o "${_tmpdir}/SHA256SUMS.cert"
                cosign bundle create --artifact "${_tmpdir}/SHA256SUMS" \
                    --signature "${_tmpdir}/SHA256SUMS.sig" --certificate "${_tmpdir}/SHA256SUMS.cert" \
                    --rekor-url https://rekor.sigstore.dev --out "$_bundle" \
                    || err "could not assemble the historical signature bundle with its Rekor entry for ${_latest}"
                ;;
            *) err "release signature bundle download returned HTTP ${_status}" ;;
        esac
        cosign verify-blob --bundle "$_bundle" \
            --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${_latest}" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com \
            "${_tmpdir}/SHA256SUMS" || err "release manifest signature verification failed"
    else
        echo "warning: using the explicitly requested checksum-only installation" >&2
    fi

    echo "Verifying checksums..."
    _sanctum_hash="$(tr -d '\r' < "${_tmpdir}/SHA256SUMS" | awk -v f="sanctum-${_target}" '$2 == f || $2 == "*" f { print $1; exit }')"
    _daemon_hash="$(tr -d '\r' < "${_tmpdir}/SHA256SUMS" | awk -v f="sanctum-daemon-${_target}" '$2 == f || $2 == "*" f { print $1; exit }')"

    if [ -z "$_sanctum_hash" ] || [ -z "$_daemon_hash" ]; then
        err "could not find checksums for ${_target} in SHA256SUMS"
    fi

    _actual_sanctum="$($_sha256cmd "${_tmpdir}/sanctum" | awk '{print $1}')"
    _actual_daemon="$($_sha256cmd "${_tmpdir}/sanctum-daemon" | awk '{print $1}')"

    if [ "$_sanctum_hash" != "$_actual_sanctum" ]; then
        err "checksum mismatch for sanctum: expected ${_sanctum_hash}, got ${_actual_sanctum}"
    fi
    if [ "$_daemon_hash" != "$_actual_daemon" ]; then
        err "checksum mismatch for sanctum-daemon: expected ${_daemon_hash}, got ${_actual_daemon}"
    fi
    echo "Checksums verified."

    # Install binaries with executable permissions ONLY after verification succeeds
    install -m 755 "${_tmpdir}/sanctum" "${INSTALL_DIR}/sanctum"
    install -m 755 "${_tmpdir}/sanctum-daemon" "${INSTALL_DIR}/sanctum-daemon"

    echo ""
    echo "Sanctum ${_latest} installed to ${INSTALL_DIR}/"
    echo ""
    echo "Next steps:"
    echo "  sanctum init                 # initialise in current directory"
    echo "  sanctum hooks install all    # install AI agent hooks"
    echo "  sanctum status               # check daemon status"
    echo ""
}

main "$@"
