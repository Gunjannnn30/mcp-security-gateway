"""The command line entrypoint: version, demo, and policy overrides."""

import json
import subprocess
import sys

from mcp_security_gateway import __version__
from mcp_security_gateway.cli import main


def test_version_flag(capsys):
    with __import__("pytest").raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_demo_runs_and_matches_every_expected_decision(tmp_path, capsys):
    code = main(["demo", "--log-file", str(tmp_path / "security.log")])
    out = capsys.readouterr().out
    assert code == 0
    assert "4/4 cases matched the expected decision" in out
    assert "decision: allow" in out
    assert "decision: block" in out

    entries = [json.loads(line) for line in (tmp_path / "security.log").read_text().splitlines()]
    assert [entry["decision"] for entry in entries] == ["allow", "block", "block", "block"]


def test_custom_policy_file_is_used(tmp_path, capsys):
    policy = tmp_path / "policies.yaml"
    policy.write_text(
        """
tools:
  weather:
    allow:
      network: ["api.weatherapi.com"]
    deny:
      file: ["*"]
      process: ["*"]
""",
        encoding="utf-8",
    )
    code = main(
        [
            "demo",
            "--policies",
            str(policy),
            "--log-file",
            str(tmp_path / "security.log"),
        ]
    )
    out = capsys.readouterr().out
    # Same four cases still pass, using the caller's policy file.
    assert code == 0
    assert str(policy) in out


def test_module_entrypoint_prints_version():
    result = subprocess.run(
        [sys.executable, "-m", "mcp_security_gateway", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert __version__ in result.stdout
