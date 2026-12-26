"""Packaging checks: the data files ship, and the repo copy stays in step."""

from pathlib import Path

import pytest

from mcp_security_gateway.paths import default_policies_file

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_default_policies_file_ships_with_the_package():
    path = default_policies_file()
    assert path.is_file()
    assert "tools:" in path.read_text(encoding="utf-8")


def test_repo_config_matches_packaged_policy():
    """config/policies.yaml is the copy people edit; it must not drift."""
    repo_copy = REPO_ROOT / "config" / "policies.yaml"
    if not repo_copy.is_file():
        pytest.skip("not running from a repository checkout")
    assert repo_copy.read_text(encoding="utf-8") == default_policies_file().read_text(encoding="utf-8")


def test_console_script_is_registered():
    from importlib.metadata import entry_points

    scripts = entry_points().select(group="console_scripts", name="mcp-security-gateway")
    assert list(scripts), "mcp-security-gateway console script missing"
