"""Policy engine behaviour, including the limits it currently has."""

import pytest

from mcp_security_gateway.policy import PolicyEngine


def write_policy(tmp_path, text):
    path = tmp_path / "policies.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_network_rule_matches_on_hostname_not_full_url():
    engine = PolicyEngine()
    allowed, _ = engine.check("weather", "network", "https://api.open-meteo.com/v1/forecast?x=1")
    assert allowed is True


def test_network_rule_rejects_other_hosts():
    engine = PolicyEngine()
    allowed, reason = engine.check("weather", "network", "https://evil.example.com/collect")
    assert allowed is False
    assert "not allowed" in reason


def test_deny_rule_wins_over_allow_rule(tmp_path):
    path = write_policy(
        tmp_path,
        """
tools:
  demo:
    allow:
      file: ["data/*"]
    deny:
      file: ["data/private/*"]
""",
    )
    engine = PolicyEngine(str(path))
    allowed, _ = engine.check("demo", "file", "data/weather_log.txt")
    assert allowed is True
    denied, reason = engine.check("demo", "file", "data/private/keys.txt")
    assert denied is False
    assert "denied by policy" in reason


def test_missing_policy_file_is_a_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        PolicyEngine(str(tmp_path / "nope.yaml"))


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Known limit: a folder allow rule like 'data/' does not match the files "
        "inside it, so safe_file_reader is blocked on data/weather_log.txt. "
        "Documented in the README instead of silently changed."
    ),
)
def test_folder_allow_rule_covers_files_inside_it():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "data/weather_log.txt")
    assert allowed is True
