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
        "npm_config_userconfig": os.devnull,
        "npm_config_globalconfig": os.devnull,
        "npm_config_global": "false",
        "npm_config_prefix": str(home / "npm"),
    }


def client_command(command, env):
    user = pwd.getpwnam(USER)
    # Drop Docker/sudo groups and privilege gains before executing any vendor code.
    # sudo's secure_path can replace PATH, so restore the harness's exact tool path.
    return [
        "/usr/bin/sudo", "-n", "-E", "--", "/usr/bin/setpriv",
        f"--reuid={user.pw_uid}", f"--regid={user.pw_gid}", "--clear-groups",
        "--no-new-privs", "--", "/usr/bin/env", f"PATH={env['PATH']}", *command,
    ]


def verify_egress(fault):
    subprocess.run(["sudo", "-n", "useradd", "--no-create-home", "--shell", "/usr/sbin/nologin",
                    USER], check=True)
    uid = pwd.getpwnam(USER).pw_uid
    if not fault:
        rules = f"""table inet oauth_clients {{
            chain output {{
                type filter hook output priority filter; policy accept;
                meta skuid {uid} oifname "lo" ip daddr 127.0.0.1 accept
                meta skuid {uid} oifname "lo" ip6 daddr ::1 accept
                meta skuid {uid} counter reject
            }}
        }}"""
        subprocess.run(["sudo", "-n", "nft", "-f", "-"], input=rules, text=True, check=True)

    # This address belongs to the runner itself. The witness exercises a real socket
    # without sending a packet or depending on an Internet service.
    route = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "get", "192.0.2.1"]))
    address = route[0]["prefsrc"]
    env = isolated_env(os.environ, Path(os.environ["RUNNER_TEMP"]) / "oauth-policy-probe")
    with closing(socket.create_server(("0.0.0.0", 0))) as listener:
        port = listener.getsockname()[1]
        with socket.create_connection((address, port), timeout=3):
            pass
        program = """
import os, socket, sys
if os.getuid() != int(sys.argv[1]) or os.getgroups():
    sys.exit(2)
port = int(sys.argv[3])
with socket.create_connection(('127.0.0.1', port), timeout=3):
    pass
try:
    with socket.create_connection((sys.argv[2], port), timeout=3):
        pass
except OSError:
    sys.exit(0)
sys.exit(3)
"""
        result = subprocess.run(
            client_command([sys.executable, "-c", program, str(uid), address, str(port)], env),
            env=env, capture_output=True, timeout=12,
        )
    if result.returncode == 3:
        sys.exit("OAuth egress check failed: isolated client reached non-loopback")
    if result.returncode:
        sys.exit("OAuth egress check failed: client identity or loopback unavailable")
    print("OAuth egress check passed: loopback reachable, non-loopback blocked")


if __name__ == "__main__":
    verify_egress(os.environ["OAUTH_CLIENT_FAULT"] == "egress")
