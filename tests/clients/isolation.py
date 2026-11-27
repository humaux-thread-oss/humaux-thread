"""Outbound policy and disposable environments for CI OAuth clients."""

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys


USER = "oauth-client-ci"
RUNTIME_KEYS = (
    "BROWSER", "CI", "GITHUB_ACTIONS", "OAUTH_TEST_CODE_SOCKET", "OAUTH_TEST_EMAIL",
    "OAUTH_TEST_ORIGIN", "OAUTH_TEST_WORKSPACE", "OAUTH_CLIENT_FAULT",
    "HUMAUX_GATEWAY_AUTH_OAUTH_ACCESS_TTL_SECONDS",
)


def shared_dir(path):
    # Both the trusted harness and the unprivileged client write this disposable state.
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o777)
    return path


def isolated_env(source, root, *, runtime=False):
    home = shared_dir(root / "home")
    cache = shared_dir(root / "cache")
    temp = shared_dir(root / "tmp")
    config = shared_dir(root / "config")
    return {
        **{key: source[key] for key in RUNTIME_KEYS if runtime and key in source},
        "PATH": source["PATH"],
        "LANG": "C.UTF-8",
        "HOME": str(home),
        "XDG_CACHE_HOME": str(cache),
        "XDG_CONFIG_HOME": str(config),
        "XDG_DATA_HOME": str(home / "data"),
        "XDG_STATE_HOME": str(home / "state"),
        "TMPDIR": str(temp),
        "RUNNER_TEMP": str(temp),
        "PYTHONNOUSERSITE": "1",
        "PIP_CONFIG_FILE": os.devnull,
        "PIP_CACHE_DIR": str(cache / "pip"),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "npm_config_cache": str(cache / "npm"),
        "npm_config_userconfig": str(config / "npm-user.rc"),
        "npm_config_globalconfig": str(config / "npm-global.rc"),
        "npm_config_global": "false",
        "npm_config_prefix": str(home / "npm"),
    }


def client_command(command, env):
    user = pwd.getpwnam(USER)
    # Drop Docker/sudo groups and privilege gains before executing any vendor code.
    # sudo can replace PATH and strip TMPDIR even under -E. Both values are fixture paths.
    return [
        "/usr/bin/sudo", "-n", "-E", "--", "/usr/bin/setpriv",
        f"--reuid={user.pw_uid}", f"--regid={user.pw_gid}", "--clear-groups",
        "--no-new-privs", "--", "/usr/bin/env", f"PATH={env['PATH']}",
        f"TMPDIR={env['TMPDIR']}", *command,
    ]


def stop_clients():
    # The harness runs one vendor journey at a time on a job-private UID.
    result = subprocess.run(["/usr/bin/sudo", "-n", "/usr/bin/pkill", "-KILL", "-u", USER],
                            capture_output=True, timeout=10)
    if result.returncode not in (0, 1):
        raise RuntimeError("Could not reap isolated client processes")


@contextmanager
def preflight(stage):
    try:
        yield
    except (OSError, ValueError, LookupError, subprocess.SubprocessError) as error:
        sys.exit(f"OAuth isolation check failed [{stage}]: {type(error).__name__}")


def verify_isolation(fault):
    data_ports = (5432, 6333, 6334)
    with preflight("create-client-identity"):
        subprocess.run(["sudo", "-n", "useradd", "--no-create-home", "--shell",
                        "/usr/sbin/nologin", USER], check=True, capture_output=True)
        uid = pwd.getpwnam(USER).pw_uid
    if fault != "egress":
        for family, tool, loopback in (("ipv4", "iptables", "127.0.0.1"),
                                       ("ipv6", "ip6tables", "::1")):
            rule = ["sudo", "-n", tool, "-w", "-I", "OUTPUT", "-m", "owner",
                    "--uid-owner", str(uid)]
            for name, args in (
                ("destination", ["!", "-d", loopback]),
                ("interface", ["!", "-o", "lo"]),
                ("data-ports", ["-p", "tcp", "-m", "multiport",
                                "--dports", ",".join(map(str, data_ports))]),
            ):
                with preflight(f"install-{family}-{name}-rule"):
                    subprocess.run([*rule, *args, "-j", "REJECT"], check=True, capture_output=True)

    with preflight("prepare-probe-directories"):
        env = isolated_env(os.environ, Path(os.environ["OAUTH_CLIENT_TEMP"]) / "policy-probe")
        expected_home = env["HOME"]
        if fault == "home":
            env["HOME"] = os.environ["HOME"]
        if fault == "tmp-write":
            Path(env["TMPDIR"]).chmod(0o755)

    # #784: use addresses owned by the runner, including on runners with no public IPv6.
    ipv6_address = "fd00:784::1"
    with preflight("prepare-ipv6-witness-address"):
        subprocess.run(["sudo", "-n", "ip", "-6", "address", "add",
                        f"{ipv6_address}/128", "dev", "lo", "nodad"],
                       check=True, capture_output=True)
    with preflight("select-ipv4-witness-address"):
        route = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "get", "192.0.2.1"],
                                                  stderr=subprocess.DEVNULL))
        ipv4_address = route[0]["prefsrc"]

    allowed = {}
    egress = {}
    data = {f"data-port-{port}": ("127.0.0.1", port) for port in data_ports}
    with ExitStack() as listeners:
        for family, af, bind, loopback, address in (
            ("ipv4", socket.AF_INET, "0.0.0.0", "127.0.0.1", ipv4_address),
            ("ipv6", socket.AF_INET6, "::", "::1", ipv6_address),
        ):
            with preflight(f"listen-{family}"):
                listener = listeners.enter_context(socket.create_server((bind, 0), family=af))
                port = listener.getsockname()[1]
                allowed[f"loopback-{family}"] = (loopback, port)
                egress[f"non-loopback-{family}"] = (address, port)
        for name, endpoint in {**allowed, **egress, **data}.items():
            with preflight(f"trusted-{name}"):
                with socket.create_connection(endpoint, timeout=3):
                    pass

        program = """
import os, socket, sys, json
from pathlib import Path

def fail(stage):
    print(stage, flush=True)
    sys.exit(10)

if os.getuid() != int(sys.argv[1]) or os.getgroups():
    fail("client-identity")
if os.environ.get("HOME") != sys.argv[2]:
    fail("client-home")
for key in ("HOME", "TMPDIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"):
    try:
        (Path(os.environ[key]) / "write-probe").touch()
    except (OSError, KeyError):
        fail(f"client-write-{key}")

allowed, egress, data = json.loads(sys.argv[3])
for stage, endpoint in allowed.items():
    try:
        with socket.create_connection(endpoint, timeout=3):
            pass
    except OSError:
        fail(stage)

for blocked in (egress, data):
    reached = []
    for stage, endpoint in blocked.items():
        try:
            with socket.create_connection(endpoint, timeout=3):
                reached.append(stage)
        except ConnectionRefusedError:
            pass
        except OSError:
            fail(f"{stage}-rejection-unverified")
    if reached:
        fail(", ".join(reached) + " reachable")
"""
        with preflight("probe-launcher"):
            result = subprocess.run(
                client_command([sys.executable, "-c", program, str(uid), expected_home,
                                json.dumps((allowed, egress, data))], env),
                env=env, capture_output=True, text=True, timeout=35,
            )
    if result.returncode == 10 and result.stdout.strip():
        sys.exit(f"OAuth isolation check failed [{result.stdout.strip()}]")
    if result.returncode:
        sys.exit(f"OAuth isolation check failed [probe-launcher]: exit {result.returncode}")
    if fault in {"egress", "home", "tmp-write"}:
        sys.exit(f"OAuth isolation check failed [negative-control]: {fault} was not detected")
    print("OAuth isolation check passed: client directories writable, IPv4/IPv6 loopback reachable, "
          "IPv4/IPv6 non-loopback and data ports 5432/6333/6334 refused")


if __name__ == "__main__":
    verify_isolation(os.environ["OAUTH_CLIENT_FAULT"])
