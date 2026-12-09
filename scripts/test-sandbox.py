"""Exercise the shipped CLI and daemon with the pinned nono kernel backend."""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import io
import os
import platform
from pathlib import Path
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time


# Release asset digests from https://github.com/nolabs-ai/nono/releases/tag/v0.81.0.
DIGESTS = {
    ("Linux", "x86_64"): "7ecc33ff9c349bdfa84b4496e7a7555f67bcc33f1e125c7df9efb653c6c4e569",
    ("Linux", "aarch64"): "a4d87ddb0917ef96224bcc41a2587318d7d0e92441e7ff454696e5980c9f7924",
    ("Darwin", "arm64"): "728b1deefbf6390c9b74fc982efbded1e1c4b37b99dcdefa2e07266dfef4d9e9",
}


def verified_nono(archive):
    system = (platform.system(), platform.machine())
    if system not in DIGESTS:
        raise RuntimeError(f"No pinned nono release for {system}")
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGESTS[system]:
        raise RuntimeError(f"Incorrect SHA256 for the nono v0.81.0 {system} archive")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
        member = bundle.getmember("nono")
        if not member.isfile():
            raise RuntimeError("Expected a regular nono executable in release archive")
        with bundle.extractfile(member) as source:
            return source.read()


@contextmanager
def stage_nono(archive, root, hosted_apparmor):
    executable = verified_nono(archive)
    if not hosted_apparmor:
        tools = root / "tools"
        tools.mkdir(mode=0o700)
        (tools / "nono").write_bytes(executable)
        (tools / "nono").chmod(0o700)
        yield tools
        return

    if platform.system() != "Linux" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("--hosted-apparmor requires a GitHub-hosted Linux runner")
    restriction = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    if restriction.read_text().strip() != "1":
        raise RuntimeError("Ubuntu AppArmor user-namespace restrictions must be enabled for this check")

    def sudo(*args, **kwargs):
        return subprocess.run(["/usr/bin/sudo", "-n", *args], check=True, **kwargs)

    # The profile attachment must never name an executable the runner can replace.
    # Use nono v0.81.0's documented userns profile for this root-owned path only.
    with ExitStack() as cleanup:
        tools = Path(sudo("/usr/bin/mktemp", "-d", "/usr/lib/sanctum-ci-nono.XXXXXXXX",
                          capture_output=True, text=True).stdout.strip())
        cleanup.callback(sudo, "/usr/bin/rmdir", "--", tools)
        binary = tools / "nono"
        cleanup.callback(sudo, "/usr/bin/rm", "-f", "--", binary)
        sudo("/usr/bin/tee", "--", binary, input=executable, stdout=subprocess.DEVNULL)
        profile = (
            "abi <abi/4.0>,\n"
            f"profile {tools.name} {binary} flags=(unconfined) {{\n  userns,\n}}\n"
        ).encode()
        parser = "/usr/sbin/apparmor_parser"
        sudo(parser, "--skip-cache", "--add", input=profile)
        cleanup.callback(sudo, parser, "--skip-cache", "--remove", input=profile)
        sudo("/usr/bin/chmod", "0755", binary, tools)
        print(f"Loaded AppArmor profile {tools.name} for {binary} with host userns restrictions enabled",
              flush=True)
        yield tools


def smoke(binary, tools, root):
    home, work = (root / name for name in ("home", "workspace"))
    (home / ".sanctum").mkdir(parents=True)
    (home / ".sanctum/config.toml").write_text('[fail_mode]\non_daemon_unavailable = "block"\n')
    work.mkdir()
    shutil.copyfile(Path(__file__).with_suffix(".pl"), work / "probe.pl")
    (work / "inside").write_text("workspace-fixture\n")
    (root / "sibling").write_text("sibling-fixture\n")
    # Only the digest-verified backend and system executables are on this PATH.
    env = {"HOME": str(home), "PATH": f"{tools}:/usr/bin:/bin", "LC_ALL": "C"}

    def run(*cmd, expect_error=None):
        result = subprocess.run(
            cmd, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, timeout=35, check=False,
        )
        print(result.stdout, end="", flush=True)
        if expect_error is None:
            result.check_returncode()
        elif result.returncode == 0 or expect_error not in result.stdout:
            raise RuntimeError(f"Expected launch refusal: {expect_error}")
        return result.stdout.splitlines()

    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as proxy_listener,
    ):
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = str(listener.getsockname()[1])

        proxy_listener.bind(("127.0.0.1", 0))
        proxy_listener.listen(4)
        proxy_port = str(proxy_listener.getsockname()[1])

        def probe(mode, *prefix, allowed_port=None):
            probe_args = ["/usr/bin/perl", "probe.pl", mode, port]
            if allowed_port is not None:
                probe_args.append(allowed_port)
            output = run(*prefix, *probe_args)
            if f"sandbox probe passed ({mode})" not in output:
                raise RuntimeError(f"Missing child completion marker for {mode}")

        def with_proxy(check):
            with tempfile.TemporaryFile(mode="w+") as log:
                process = subprocess.Popen(
                    [binary, "proxy", "start"], cwd=work, env=env,
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                )
                try:
                    for _ in range(100):
                        if process.poll() is not None:
                            log.seek(0)
                            raise RuntimeError(f"Proxy startup failed: {log.read()}")
                        try:
                            with socket.create_connection(("127.0.0.1", int(proxy_port)), timeout=0.1):
                                break
                        except ConnectionRefusedError:
                            time.sleep(0.05)
                    else:
                        raise RuntimeError("Proxy did not listen")
                    check()
                finally:
                    process.terminate()
                    process.wait(timeout=10)

        config_file = home / ".sanctum/config.toml"
        policy = '[fail_mode]\non_daemon_unavailable = "block"\n'
        proxy_policy = policy + f"[proxy]\nenabled = true\nlisten_port = {proxy_port}\n"
        probe("control")
        # Ambient backend flags cannot widen the configured grants or route
        # around the Sanctum upstream.
        env["NONO_ALLOW"] = str(root)
        env["NONO_UPSTREAM_BYPASS"] = "localhost"
        try:
            probe("confined", binary, "run", "--sandbox", "--")
            # A listening socket alone is not evidence of a Sanctum policy endpoint.
            config_file.write_text(proxy_policy)
            run(binary, "run", "--sandbox", "--", "/usr/bin/true",
                expect_error="Sanctum proxy is unavailable for this policy")
            proxy_listener.close()

            # The upstream address is local and no service listens on its port:
            # a verified certificate and Sanctum's 502 prove real TLS mediation.
            config_file.write_text(
                proxy_policy + '[proxy.custom_hosts.localhost]\n'
                'provider = "openai"\nallow_private_ip = true\n'
                '[sandbox]\nallow_network_hosts = ["localhost"]\n'
            )
            run(binary, "proxy", "install-ca")
            launch = (binary, "run", "--sandbox", "--")
            def check_mitm():
                # The running process must own the policy, not just the port.
                saved_config = config_file.read_text()
                config_file.write_text(saved_config.replace('["localhost"]', '["api.openai.com"]'))
                try:
                    run(*launch, "/usr/bin/true", expect_error="Sanctum proxy is unavailable for this policy")
                finally:
                    config_file.write_text(saved_config)
                probe("confined", *launch)
                run(*launch, "/usr/bin/curl", "--noproxy", "", "--silent",
                    "--show-error", "--max-time", "5", "--output", "/dev/null",
                    "--write-out", "host-list CONNECT %{http_connect}\n",
                    "https://blocked.invalid", expect_error="host-list CONNECT 403")
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as closed_port:
                    closed_port.bind(("127.0.0.1", 0))
                    url = f"https://localhost:{closed_port.getsockname()[1]}/v1/models"
                    lines = run(*launch, "/usr/bin/curl", "--noproxy", "", "--silent",
                                "--show-error", "--max-time", "8", "--output", "/dev/null",
                                "--write-out", "fixture TLS %{ssl_verify_result} HTTP %{http_code}\n", url)
                    if "fixture TLS 0 HTTP 502" not in lines:
                        raise RuntimeError("Missing verified TLS response from Sanctum")
            with_proxy(check_mitm)

            config_file.write_text(proxy_policy + 'mode = "gateway"\n')
            def check_gateway():
                if platform.system() == "Darwin":
                    probe("confined-proxy", *launch, allowed_port=proxy_port)
                else:
                    run(*launch, "/usr/bin/true",
                        expect_error="sandboxed gateway and registry listeners require macOS")
            with_proxy(check_gateway)
            probe("control")
        finally:
            run(binary, "daemon", "stop")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path, help="directory containing sanctum and sanctum-daemon")
    parser.add_argument("nono_archive", type=Path, help="nono v0.81.0 archive for this host")
    parser.add_argument("--hosted-apparmor", action="store_true",
                        help="qualify the root-owned nono executable with Ubuntu's per-program userns profile")
    args = parser.parse_args()
    for name in ("sanctum", "sanctum-daemon"):
        if not os.access(args.bin_dir / name, os.X_OK):
            parser.error(f"Missing executable {args.bin_dir / name}")
    # Default nono policies can grant system temporary directories. Keep the
    # sibling outside those trees, and the Darwin daemon's socket path short.
    parent = "/Users/Shared" if platform.system() == "Darwin" else os.environ["RUNNER_TEMP"]
    with tempfile.TemporaryDirectory(prefix="sc-", dir=parent) as directory:
        root = Path(directory).resolve()
        with stage_nono(args.nono_archive, root, args.hosted_apparmor) as tools:
            smoke((args.bin_dir / "sanctum").resolve(), tools, root)


if __name__ == "__main__":
    main()
