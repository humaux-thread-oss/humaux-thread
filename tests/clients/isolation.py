"""Outbound policy and disposable environments for CI OAuth clients."""

from contextlib import closing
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


def verify_isolation(fault):
    subprocess.run(["sudo", "-n", "useradd", "--no-create-home", "--shell", "/usr/sbin/nologin",
                    USER], check=True)
    uid = pwd.getpwnam(USER).pw_uid
    if fault != "egress":
        for tool, loopback in (("iptables", "127.0.0.1"), ("ip6tables", "::1")):
            rule = ["sudo", "-n", tool, "-w", "-I", "OUTPUT", "-m", "owner",
                    "--uid-owner", str(uid)]
            subprocess.run([*rule, "!", "-d", loopback, "-j", "REJECT"], check=True)
            subprocess.run([*rule, "!", "-o", "lo", "-j", "REJECT"], check=True)
            # The harness owns the database fixtures. Clients reach only the OAuth fixtures.
            subprocess.run([*rule, "-p", "tcp", "-m", "multiport",
                            "--dports", "5432,6333,6334", "-j", "REJECT"], check=True)

    # This address belongs to the runner itself. The witness exercises a real socket
    # without sending a packet or depending on an Internet service.
    route = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "get", "192.0.2.1"]))
    address = route[0]["prefsrc"]
    env = isolated_env(os.environ, Path(os.environ["OAUTH_CLIENT_TEMP"]) / "policy-probe")
    expected_home = env["HOME"]
    if fault == "home":
        env["HOME"] = os.environ["HOME"]
    if fault == "tmp-write":
        Path(env["TMPDIR"]).chmod(0o755)
    with closing(socket.create_server(("0.0.0.0", 0))) as listener:
        port = listener.getsockname()[1]
        with socket.create_connection((address, port), timeout=3):
            pass
        program = """
import os, socket, sys
from pathlib import Path
if os.getuid() != int(sys.argv[1]) or os.getgroups():
    sys.exit(2)
if os.environ["HOME"] != sys.argv[4]:
    sys.exit(4)
try:
    for key in ("HOME", "TMPDIR", "XDG_CACHE_HOME"):
        (Path(os.environ[key]) / "write-probe").touch()
except OSError:
    sys.exit(5)
port = int(sys.argv[3])
try:
    with socket.create_connection(('127.0.0.1', port), timeout=3):
        pass
except OSError:
    sys.exit(6)
try:
    with socket.create_connection((sys.argv[2], port), timeout=3):
        pass
except OSError:
    sys.exit(0)
sys.exit(3)
"""
        result = subprocess.run(
            client_command([sys.executable, "-c", program, str(uid), address, str(port), expected_home], env),
            env=env, capture_output=True, timeout=12,
        )
    if result.returncode:
        reason = {
            2: "client identity did not drop to the job UID",
            3: "isolated client reached non-loopback",
            4: "client HOME was not the disposable directory",
            5: "client could not write its disposable directories",
            6: "client could not reach loopback",
        }.get(result.returncode, f"probe launcher exited {result.returncode}")
        sys.exit(f"OAuth isolation check failed: {reason}")
    print("OAuth isolation check passed: disposable HOME and cache writable, loopback reachable, non-loopback blocked")


if __name__ == "__main__":
    verify_isolation(os.environ["OAUTH_CLIENT_FAULT"])
