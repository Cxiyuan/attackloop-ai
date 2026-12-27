#!/usr/bin/env python3
"""Local regression test for check-bbot-dns-disabled-modules.py.

The build-time check runs against the bbot installed in the image (bbot 3.1.0 from
requirements-bbot.lock). That wheel is not available outside the image, so this
test builds a synthetic bbot package that mirrors the metadata the checker reads
(bbot/defaults.yml, bbot/modules/*.py class-level watched_events, including a
subpackage module and a suite directory) and asserts the checker's verdicts.

Cases:

- the repository's dry-run config (deploy/bbot/bbot.yml plus
  deploy/bbot/dry-run-overrides.yml, concatenated exactly as the Dockerfile does)
  is accepted for the image module list;
- dropping `speculate: false` fails and names speculate, i.e. the CI failure this
  checker exists to prevent;
- a hypothetical new default-enabled internal module that watches DNS_NAME fails
  and names the exact key to add;
- leaving dnsresolve enabled while dns.disable is true fails, because bbot would
  soft-fail its setup and the strict log checker rejects that record;
- an internal module inside a nested package (bbot loads bbot/modules/internal
  recursively) is found and checked like a top-level one;
- a suite member (a lightfuzz submodule) that watches DNS_NAME fails the check for
  the suite name, because bbot expands the suite and bakes every member;
- portscan in the -m list fails;
- an unknown module name fails instead of being skipped;
- a config without dns.disable: true is refused.

Run with a Python that has PyYAML:

    python scripts/release/test-check-bbot-dns-disabled-modules.py
"""

import os
import pathlib
import subprocess
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts" / "release" / "check-bbot-dns-disabled-modules.py"
IMAGE_CONFIG = ROOT / "deploy" / "bbot" / "bbot.yml"
OVERRIDES = ROOT / "deploy" / "bbot" / "dry-run-overrides.yml"
MODULES = "wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs,fingerprintx,legba,medusa,nuclei"

DEFAULTS = """\
home: ~/.bbot
dns:
  disable: false
speculate: true
excavate: true
dnsresolve: true
cloudcheck: true
aggregate: true
"""

INTERNAL_MODULES = {
    "aggregate": 'class aggregate(BaseInternalModule):\n    watched_events = []\n',
    "cloudcheck": 'class cloudcheck(BaseInternalModule):\n    watched_events = ["*"]\n',
    "dnsresolve": 'class dnsresolve(BaseInternalModule):\n    watched_events = ["*"]\n',
    "excavate": 'class excavate(BaseInternalModule):\n    watched_events = ["HTTP_RESPONSE", "RAW_TEXT"]\n',
    # The module that broke the CI dry-run: enabled by default, watches DNS_NAME.
    "speculate": (
        "class speculate(BaseInternalModule):\n"
        "    watched_events = [\n"
        '        "IP_RANGE",\n'
        '        "URL",\n'
        '        "DNS_NAME",\n'
        '        "IP_ADDRESS",\n'
        "    ]\n"
    ),
}

# Stand-in for a future default-enabled internal module; written by the test.
NEW_INTERNAL_MODULE = 'class newdns(BaseInternalModule):\n    watched_events = ["DNS_NAME"]\n'

SCAN_MODULES = {
    "wafw00f.py": 'class wafw00f(BaseModule):\n    watched_events = ["URL"]\n',
    "paramminer_getparams.py": (
        'class paramminer_getparams(BaseModule):\n    watched_events = ["HTTP_RESPONSE", "WEB_PARAMETER"]\n'
    ),
    "sslcert.py": 'class sslcert(BaseModule):\n    watched_events = ["OPEN_TCP_PORT"]\n',
    "gowitness.py": 'class gowitness(BaseModule):\n    watched_events = ["URL", "SOCIAL"]\n',
    "retirejs.py": 'class retirejs(BaseModule):\n    watched_events = ["URL_UNVERIFIED"]\n',
    "fingerprintx.py": 'class fingerprintx(BaseModule):\n    watched_events = ["OPEN_TCP_PORT"]\n',
    "medusa.py": 'class medusa(BaseModule):\n    watched_events = ["PROTOCOL"]\n',
    "nuclei.py": 'class nuclei(BaseModule):\n    watched_events = ["URL"]\n',
    "portscan.py": 'class portscan(BaseModule):\n    watched_events = ["IP_ADDRESS", "IP_RANGE", "DNS_NAME"]\n',
    "lightfuzz/lightfuzz.py": 'class lightfuzz(BaseModule):\n    watched_events = ["URL", "WEB_PARAMETER"]\n',
    "deadly/legba.py": 'class legba(BaseModule):\n    watched_events = ["PROTOCOL"]\n',
}


def build_fake_bbot(tmpdir: pathlib.Path) -> pathlib.Path:
    package = tmpdir / "bbot"
    (package / "modules" / "internal").mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "defaults.yml").write_text(DEFAULTS, encoding="utf-8")
    (package / "modules" / "__init__.py").write_text("", encoding="utf-8")
    (package / "modules" / "internal" / "__init__.py").write_text("", encoding="utf-8")
    (package / "modules" / "internal" / "base.py").write_text(
        "class BaseInternalModule:\n    pass\n", encoding="utf-8"
    )
    for name, source in INTERNAL_MODULES.items():
        (package / "modules" / "internal" / f"{name}.py").write_text(source, encoding="utf-8")
    for name, source in SCAN_MODULES.items():
        path = package / "modules" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    return tmpdir


def dry_run_config(tmpdir: pathlib.Path, extra: str = "") -> pathlib.Path:
    """The throwaway config, built the way the Dockerfile builds it."""
    text = IMAGE_CONFIG.read_text(encoding="utf-8") + OVERRIDES.read_text(encoding="utf-8") + extra
    path = tmpdir / "bbot.yml"
    path.write_text(text, encoding="utf-8")
    return path


def overrides_without(key_line: str) -> str:
    """The override file with one top-level key removed (to provoke a failure)."""
    kept = [
        line
        for line in OVERRIDES.read_text(encoding="utf-8").splitlines()
        if line.strip() != key_line
    ]
    return "\n".join(kept) + "\n"


def check(pythonpath: pathlib.Path, modules: str, config: pathlib.Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(pythonpath)
    return subprocess.run(
        [sys.executable, str(CHECKER), modules, str(config)],
        capture_output=True,
        text=True,
        env=env,
    )


def main() -> int:
    overrides = yaml.safe_load(OVERRIDES.read_text(encoding="utf-8"))
    assert overrides.get("speculate") is False, "deploy/bbot/dry-run-overrides.yml must set speculate: false"
    assert overrides.get("dnsresolve") is False, (
        "deploy/bbot/dry-run-overrides.yml must set dnsresolve: false; bbot soft-fails "
        "dnsresolve setup while dns.disable is true"
    )
    assert overrides.get("dns", {}).get("disable") is True, "dry-run overrides must set dns.disable: true"

    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)
        package_root = build_fake_bbot(tmpdir)
        config = dry_run_config(tmpdir)

        # 1. The shipped config and module list pass, and speculate is reported off.
        proc = check(package_root, MODULES, config)
        assert proc.returncode == 0, proc.stderr
        enabled = proc.stdout.split("(", 1)[1].split(")", 1)[0].split(",")
        assert "speculate" not in enabled, f"speculate must be off via the overrides: {proc.stdout.strip()}"
        assert "dnsresolve" not in enabled, (
            f"dnsresolve must be off via the overrides: {proc.stdout.strip()}"
        )
        assert "excavate" in enabled, f"internal modules must be covered: {proc.stdout.strip()}"

        # 2. Without `speculate: false` the check fails and names speculate.
        no_speculate = dry_run_config(tmpdir, "\nspeculate: true\n")
        proc = check(package_root, MODULES, no_speculate)
        assert proc.returncode == 1, f"expected failure without speculate: false, got {proc.returncode}"
        assert "speculate" in proc.stderr, proc.stderr
        assert "dry-run-overrides.yml" in proc.stderr, "the failure must say where to add the key"

        # 3. A new default-enabled internal module is caught before bbot runs.
        (package_root / "bbot" / "modules" / "internal" / "newdns.py").write_text(
            NEW_INTERNAL_MODULE, encoding="utf-8"
        )
        proc = check(package_root, MODULES, config)
        assert proc.returncode == 1, "newdns watches DNS_NAME and must fail the check"
        assert "newdns" in proc.stderr, proc.stderr

        # 4. Disabling that module in the config makes it pass again.
        newdns_off = dry_run_config(tmpdir, "\nnewdns: false\n")
        proc = check(package_root, MODULES, newdns_off)
        assert proc.returncode == 0, proc.stderr

        # 4b. Leaving dnsresolve enabled fails: bbot soft-fails its setup while
        # dns.disable is true and the strict log checker rejects "Setup soft-failed".
        resolver_on = tmpdir / "resolver-on.yml"
        resolver_on.write_text(
            IMAGE_CONFIG.read_text(encoding="utf-8")
            + overrides_without("dnsresolve: false")
            + "newdns: false\n",
            encoding="utf-8",
        )
        proc = check(package_root, MODULES, resolver_on)
        assert proc.returncode == 1, f"an enabled dnsresolve must fail the check, got {proc.returncode}"
        assert "dnsresolve" in proc.stderr, proc.stderr
        assert "dry-run-overrides.yml" in proc.stderr, "the failure must say where to add the key"

        # 5. portscan in the -m list is rejected.
        proc = check(package_root, MODULES + ",portscan", newdns_off)
        assert proc.returncode == 1, "portscan watches DNS_NAME and must fail the check"
        assert "portscan" in proc.stderr, proc.stderr

        # 6. An unknown module name is an error, not a silent skip.
        proc = check(package_root, MODULES + ",nosuchmodule", newdns_off)
        assert proc.returncode == 1, "an unresolvable module name must fail the check"
        assert "nosuchmodule" in proc.stderr, proc.stderr

        # 7. A config without dns.disable: true is refused.
        proc = check(package_root, MODULES, IMAGE_CONFIG)
        assert proc.returncode == 2, f"expected usage failure for a DNS-enabled config, got {proc.returncode}"
        assert "dns.disable" in proc.stderr, proc.stderr

        # 8. Wrong argument count is a usage error.
        env = dict(os.environ)
        env["PYTHONPATH"] = str(package_root)
        proc = subprocess.run(
            [sys.executable, str(CHECKER), MODULES], capture_output=True, text=True, env=env
        )
        assert proc.returncode == 2, f"expected usage exit for one argument, got {proc.returncode}"
        assert "usage:" in proc.stderr, proc.stderr

        # 9. An internal module inside a nested package is found and checked: bbot
        #    walks bbot/modules/internal recursively, so a subpackage module is
        #    enabled by default exactly like a top-level one.
        nested = package_root / "bbot" / "modules" / "internal" / "subpkg"
        nested.mkdir()
        (nested / "__init__.py").write_text("", encoding="utf-8")
        (nested / "nested.py").write_text(
            'class nested(BaseInternalModule):\n    watched_events = ["DNS_NAME"]\n',
            encoding="utf-8",
        )
        proc = check(package_root, MODULES, newdns_off)
        assert proc.returncode == 1, "a nested internal module watching DNS_NAME must fail the check"
        assert "nested" in proc.stderr, proc.stderr
        nested_off = dry_run_config(tmpdir, "\nnewdns: false\nnested: false\n")
        proc = check(package_root, MODULES, nested_off)
        assert proc.returncode == 0, proc.stderr

        # 10. A suite member that watches DNS_NAME fails for the suite name: bbot
        #     expands the suite and preset.bake() checks every member.
        members = package_root / "bbot" / "modules" / "lightfuzz" / "submodules"
        members.mkdir(parents=True)
        (members / "member.py").write_text(
            'class member(BaseModule):\n    watched_events = ["DNS_NAME"]\n', encoding="utf-8"
        )
        proc = check(package_root, MODULES, nested_off)
        assert proc.returncode == 1, "a suite member watching DNS_NAME must fail the check"
        assert "lightfuzz" in proc.stderr, proc.stderr

    print("check-bbot-dns-disabled-modules tests: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
