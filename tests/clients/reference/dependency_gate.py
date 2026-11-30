import argparse
import ast
from importlib.metadata import distributions
import json
from pathlib import Path
import re
import tomllib
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
PIN = re.compile(r"([a-z0-9-]+)==([0-9][a-zA-Z0-9.+!-]*) --hash=sha256:([a-f0-9]{64})")

PYTHON_TEST_LICENSE = (
    "typing-extensions",
    "4.16.0",
    "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8",
    "PSF-2.0",
)


def normalized(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def allowed_license(expression, whitelist):
    if not isinstance(expression, str):
        return False
    tokens = re.findall(r"[A-Za-z0-9.+:-]+|[()]", expression)
    if "".join(tokens) != "".join(expression.split()):
        return False
    operators = {"AND": "and", "OR": "or", "(": "(", ")": ")"}
    code = " ".join(operators.get(token, str(token in whitelist)) for token in tokens)

    def satisfied(node):
        if isinstance(node, ast.Constant):
            return node.value is True
        if isinstance(node, ast.BoolOp):
            aggregate = all if isinstance(node.op, ast.And) else any
            return aggregate(satisfied(value) for value in node.values)
        return False

    try:
        return satisfied(ast.parse(code, mode="eval").body)
    except SyntaxError:
        return False


def npm_inventory():
    lock = json.loads((HERE / "package-lock.json").read_text())["packages"]
    for name, pin in lock.items():
        if not name:
            continue
        path = Path(name)
        if path.parts[0] != "node_modules" or ".." in path.parts:
            raise ValueError(f"npm package path outside lock inventory: {name}")
        if not re.fullmatch(r"sha512-[A-Za-z0-9+/]+={0,2}", pin.get("integrity", "")):
            raise ValueError(f"npm lock missing SHA-512 integrity: {name}")
        installed = json.loads((HERE / path / "package.json").read_text())
        if installed["version"] != pin["version"]:
            raise ValueError(f"npm installed version differs from lock: {name}")
        yield installed["name"], pin["version"], installed.get("license")


def python_inventory():
    pins = {}
    for line in (HERE / "requirements.lock").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        match = PIN.fullmatch(line)
        if match is None or match[1] in pins:
            raise ValueError("Python wheel lock needs one hashed pin per distribution")
        pins[match[1]] = match[2], match[3]
    installed = {}
    for wheel in distributions():
        name = normalized(wheel.metadata["Name"])
        if name in installed:
            raise ValueError(f"duplicate installed Python distribution: {name}")
        license_ = wheel.metadata.get("License-Expression") or wheel.metadata.get("License")
        installed[name] = wheel.version, license_
    if not pins or {name: version for name, (version, _) in installed.items()} != {
        name: version for name, (version, _) in pins.items()
    }:
        raise ValueError("installed Python distributions differ from the wheel lock")
    return installed, pins


def pypi_release(name, version):
    with urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=15) as reply:
        release = json.load(reply)
    info = release["info"]
    if normalized(info["name"]) != name or info["version"] != version:
        raise ValueError(f"PyPI release identity mismatch: {name} {version}")
    return {"version": version, "vulnerabilities": release["vulnerabilities"]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deny_toml", type=Path)
    parser.add_argument("pypi_receipt", type=Path)
    parser.add_argument("--replay", action="store_true")
    args = parser.parse_args()
    with args.deny_toml.open("rb") as config:
        allowed = frozenset(tomllib.load(config)["licenses"]["allow"])
    npm = list(npm_inventory())
    python, wheel_pins = python_inventory()
    if args.replay:
        releases = json.loads(args.pypi_receipt.read_text())
    else:
        releases = {name: pypi_release(name, python[name][0]) for name in sorted(python)}
        args.pypi_receipt.write_text(json.dumps(releases, sort_keys=True, indent=2) + "\n")
    if {name: release["version"] for name, release in releases.items()} != {
        name: version for name, (version, _) in python.items()
    }:
        raise ValueError("PyPI advisory receipt does not cover the complete Python wheel lock")

    errors = []
    for ecosystem, packages in (
        ("npm", npm), ("PyPI", [(name, *entry) for name, entry in python.items()]),
    ):
        for name, version, expression in sorted(packages):
            test_only = ecosystem == "PyPI" and (name, *wheel_pins[name], expression) == PYTHON_TEST_LICENSE
            if test_only:
                print(f"PyPI {name} {version} license {expression!r} allowed for the pinned test wheel")
                continue
            print(f"{ecosystem} {name} {version} license {expression!r}")
            if not allowed_license(expression, allowed):
                errors.append(f"{ecosystem} {name} {version}: license {expression!r} rejected by deny.toml")
    for name, release in releases.items():
        for advisory in release["vulnerabilities"]:
            if advisory["withdrawn"] is None:
                errors.append(f"PyPI {name} {release['version']}: advisory {advisory['id']}")
    for error in errors:
        print(f"FAIL {error}")
    print(f"Dependency gate checked {len(npm)} npm and {len(python)} Python packages")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
