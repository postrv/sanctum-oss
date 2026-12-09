#!/bin/sh
# Exercise install.sh with local downloads. With a release-assets directory and
# tag, use the real cosign verifier against the signed CI artifacts.
set -eu
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir "$fixture/bin" "$fixture/install"
unset SANCTUM_VERSION
export SANCTUM_INSTALL_DIR="$fixture/install"
export TEST_RELEASE_TAG="${2:-v0.5.0}"
export TEST_ASSETS
case "$(uname -s)" in Darwin) os=apple-darwin ;; Linux) os=unknown-linux-gnu ;; *) exit 1 ;; esac
case "$(uname -m)" in arm64|aarch64) arch=aarch64 ;; x86_64) arch=x86_64 ;; *) exit 1 ;; esac
target="$arch-$os"
live_path=$PATH
export PATH="$fixture/bin:$PATH"
cat > "$fixture/bin/curl" <<'CURL'
#!/bin/sh
set -eu
status_output=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        -w) [ "$2" = '%{http_code}' ]; status_output=1; shift ;;
        https://api.github.com/repos/postrv/sanctum-oss/releases/latest)
            echo "{\"tag_name\": \"$TEST_RELEASE_TAG\"}"
            exit 0 ;;
        https://github.com/postrv/sanctum-oss/releases/download/"$TEST_RELEASE_TAG"/*)
            asset=${1##*/}
            [ "$2" = -o ]
            if [ "$status_output" = 1 ]; then
                [ "$asset" = SHA256SUMS.sigstore.json ]
                if [ -n "${TEST_BUNDLE_STATUS:-}" ]; then
                    printf '%s' "$TEST_BUNDLE_STATUS"
                    exit 0
                elif [ ! -f "$TEST_ASSETS/$asset" ]; then
                    printf 404
                    exit 0
                fi
                printf 200
            fi
            cp "$TEST_ASSETS/$asset" "$3"
            exit ;;
    esac
    shift
done
exit 1
CURL
chmod +x "$fixture/bin/curl"
if [ "$#" -eq 2 ]; then
    TEST_ASSETS=$1
    command -v cosign >/dev/null
else
    TEST_ASSETS="$fixture/assets"
    mkdir "$TEST_ASSETS"
    echo cli > "$TEST_ASSETS/sanctum-$target"
    echo daemon > "$TEST_ASSETS/sanctum-daemon-$target"
    (cd "$TEST_ASSETS" && shasum -a 256 sanctum-*) > "$TEST_ASSETS/SHA256SUMS"
    echo fixture > "$TEST_ASSETS/SHA256SUMS.sigstore.json"
    echo signed > "$TEST_ASSETS/SHA256SUMS.sig"
    echo certificate > "$TEST_ASSETS/SHA256SUMS.cert"
    cat > "$fixture/bin/cosign" <<'COSIGN'
#!/bin/sh
set -eu
if [ "$1" = bundle ]; then
    [ "$#" -eq 12 ]
    [ "$2" = create ] && [ "$3" = --artifact ] && cmp "$4" "$TEST_ASSETS/SHA256SUMS" || exit 1
    [ "$5" = --signature ] && [ "$(cat "$6")" = signed ] || exit 1
    [ "$7" = --certificate ] && [ "$(cat "$8")" = certificate ] || exit 1
    [ "$9" = --rekor-url ] && [ "${10}" = https://rekor.sigstore.dev ] && [ "${11}" = --out ] || exit 1
    [ "${TEST_REKOR_AVAILABLE:-1}" = 1 ]
    echo fixture > "${12}"
    exit 0
fi
[ "$#" -eq 8 ]
[ "$1" = verify-blob ] && [ "$2" = --bundle ] || exit 1
[ "$4" = --certificate-identity ] || exit 1
[ "$5" = "https://github.com/postrv/sanctum-oss/.github/workflows/release.yml@refs/tags/$TEST_RELEASE_TAG" ] || exit 1
[ "$6" = --certificate-oidc-issuer ] && [ "$7" = https://token.actions.githubusercontent.com ] || exit 1
[ "$(cat "$3")" = fixture ] && cmp "$8" "$TEST_ASSETS/SHA256SUMS"
COSIGN
    chmod +x "$fixture/bin/cosign"
fi

expect_install() {
    env "$@" sh "$script_dir/install.sh"
    for binary in sanctum sanctum-daemon; do
        cmp "$SANCTUM_INSTALL_DIR/$binary" "$TEST_ASSETS/$binary-$target"
        test -x "$SANCTUM_INSTALL_DIR/$binary"
        rm "$SANCTUM_INSTALL_DIR/$binary"
    done
}

expect_refusal() {
    if env "$@" sh "$script_dir/install.sh"; then exit 1; fi
    test ! -e "$SANCTUM_INSTALL_DIR/sanctum"
    test ! -e "$SANCTUM_INSTALL_DIR/sanctum-daemon"
}

check_daemon_version() (
    # Keep the same user state and checkout through all three installations.
    export HOME="$fixture/test-home" PATH="$SANCTUM_INSTALL_DIR:$live_path"
    unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_RUNTIME_DIR
    cd "$fixture/workspace"
    case "$2" in
        original) sanctum init ;;
        upgrade) sanctum config validate ;;
    esac
    trap 'sanctum daemon stop >/dev/null 2>&1 || true' EXIT
    sanctum daemon start
    attempts=0
    until sanctum status | grep -Fx "Sanctum daemon v$1"; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt 10 ] || exit 1
        sleep 1
    done
    sanctum daemon stop
    attempts=0
    until sanctum status | grep -Fx "Sanctum daemon: offline"; do
        attempts=$((attempts + 1))
        [ "$attempts" -lt 10 ] || exit 1
        sleep 1
    done
    trap - EXIT
)

if [ "$#" -eq 2 ]; then
    # Fetch the historical release with real curl and verify its logged signature.
    # The current assets are still staged, so the fixture resolves their URLs locally.
    mkdir -m 700 "$fixture/test-home" "$fixture/workspace"
    PATH="$live_path" SANCTUM_VERSION=v0.5.0 sh "$script_dir/install.sh"
    "$SANCTUM_INSTALL_DIR/sanctum" --version | grep -F '0.5.0'
    check_daemon_version 0.5.0 original
    SANCTUM_VERSION="$TEST_RELEASE_TAG" sh "$script_dir/install.sh"
    for binary in sanctum sanctum-daemon; do
        cmp "$SANCTUM_INSTALL_DIR/$binary" "$TEST_ASSETS/$binary-$target"
    done
    "$SANCTUM_INSTALL_DIR/sanctum" --version | grep -F "${TEST_RELEASE_TAG#v}"
    check_daemon_version "${TEST_RELEASE_TAG#v}" upgrade
    PATH="$live_path" SANCTUM_VERSION=v0.5.0 sh "$script_dir/install.sh"
    "$SANCTUM_INSTALL_DIR/sanctum" --version | grep -F '0.5.0'
    check_daemon_version 0.5.0 rollback
else
    expect_install
    echo invalid > "$TEST_ASSETS/SHA256SUMS.sigstore.json"
    expect_refusal

    rm "$TEST_ASSETS/SHA256SUMS.sigstore.json"
    expect_install
    expect_refusal TEST_REKOR_AVAILABLE=0
    expect_refusal TEST_BUNDLE_STATUS=503
    expect_refusal TEST_RELEASE_TAG=v0.6.0

    echo fixture > "$TEST_ASSETS/SHA256SUMS.sigstore.json"
    expect_install SANCTUM_VERSION=v0.6.0 TEST_RELEASE_TAG=v0.6.0
    expect_refusal SANCTUM_VERSION=invalid

    # An upgrade failure after the first rename must restore both installed
    # versions. Simulate only that filesystem failure, using real mv otherwise.
    export TEST_SYSTEM_MV
    TEST_SYSTEM_MV=$(command -v mv)
    cat > "$fixture/bin/mv" <<'MOVE'
#!/bin/sh
if [ "$3" = "$SANCTUM_INSTALL_DIR/sanctum" ]; then exit 1; fi
exec "$TEST_SYSTEM_MV" "$@"
MOVE
    chmod +x "$fixture/bin/mv"
    expect_refusal
    echo old-cli > "$SANCTUM_INSTALL_DIR/sanctum"
    echo old-daemon > "$fixture/prior-daemon"
    ln -s "$fixture/prior-daemon" "$SANCTUM_INSTALL_DIR/sanctum-daemon"
    if sh "$script_dir/install.sh"; then exit 1; fi
    test "$(cat "$SANCTUM_INSTALL_DIR/sanctum")" = old-cli
    test -L "$SANCTUM_INSTALL_DIR/sanctum-daemon"
    test "$(cat "$SANCTUM_INSTALL_DIR/sanctum-daemon")" = old-daemon
    test ! -e "$SANCTUM_INSTALL_DIR/.sanctum-install"
    rm "$fixture/bin/mv"
    expect_install

    echo mismatched > "$TEST_ASSETS/sanctum-daemon-$target"
    expect_refusal
fi
