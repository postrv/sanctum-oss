"""Exercise the shipped CLI and daemon with the pinned nono kernel backend."""

import argparse
import hashlib
import os
import platform
from pathlib import Path
import shutil
import socket
import subprocess
import tarfile
import tempfile


# Release asset digests from https://github.com/nolabs-ai/nono/releases/tag/v0.81.0.
DIGESTS = {
    ("Linux", "x86_64"): "7ecc33ff9c349bdfa84b4496e7a7555f67bcc33f1e125c7df9efb653c6c4e569",
    ("Darwin", "arm64"): "728b1deefbf6390c9b74fc982efbded1e1c4b37b99dcdefa2e07266dfef4d9e9",
}


def stage_nono(archive, tools):
    system = (platform.system(), platform.machine())
    if system not in DIGESTS:
        raise RuntimeError(f"No pinned nono release for {system}")
    if hashlib.sha256(archive.read_bytes()).hexdigest() != DIGESTS[system]:
        raise RuntimeError(f"Incorrect SHA256 for the nono v0.81.0 {system} archive")
    tools.mkdir(mode=0o700)
    with tarfile.open(archive, "r:gz") as bundle:
        member = bundle.getmember("nono")
        if not member.isfile():
            raise RuntimeError("Expected a regular nono executable in release archive")
        with bundle.extractfile(member) as source, (tools / "nono").open("xb") as dest:
            shutil.copyfileobj(source, dest)
    (tools / "nono").chmod(0o700)


def smoke(binary, archive, root):
    home, work, tools = (root / name for name in ("home", "workspace", "tools"))
    stage_nono(archive, tools)
    (home / ".sanctum").mkdir(parents=True)
    (home / ".sanctum/config.toml").write_text('[fail_mode]\non_daemon_unavailable = "block"\n')
    work.mkdir()
    shutil.copyfile(Path(__file__).with_suffix(".pl"), work / "probe.pl")
    (work / "inside").write_text("workspace-fixture\n")
    (root / "sibling").write_text("sibling-fixture\n")
    # Only the digest-verified backend and system executables are on this PATH.
    env = {"HOME": str(home), "PATH": f"{tools}:/usr/bin:/bin", "LC_ALL": "C"}

    def run(*cmd):
        result = subprocess.run(
            cmd, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, timeout=35, check=False,
        )
        print(result.stdout, end="", flush=True)
        result.check_returncode()
        return result.stdout.splitlines()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = str(listener.getsockname()[1])

        def probe(mode, *prefix):
            output = run(*prefix, "/usr/bin/perl", "probe.pl", mode, port)
            if f"sandbox probe passed ({mode})" not in output:
                raise RuntimeError(f"Missing child completion marker for {mode}")

        probe("control")
        try:
            probe("confined", binary, "run", "--sandbox", "--")
            probe("control")
        finally:
            run(binary, "daemon", "stop")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path, help="directory containing sanctum and sanctum-daemon")
    parser.add_argument("nono_archive", type=Path, help="nono v0.81.0 archive for this host")
    args = parser.parse_args()
    for name in ("sanctum", "sanctum-daemon"):
        if not os.access(args.bin_dir / name, os.X_OK):
            parser.error(f"Missing executable {args.bin_dir / name}")
    # Default nono policies can grant system temporary directories. Keep the
    # sibling outside those trees, and the Darwin daemon's socket path short.
    parent = "/Users/Shared" if platform.system() == "Darwin" else os.environ["RUNNER_TEMP"]
    with tempfile.TemporaryDirectory(prefix="sc-", dir=parent) as directory:
        smoke((args.bin_dir / "sanctum").resolve(), args.nono_archive, Path(directory).resolve())


if __name__ == "__main__":
    main()
