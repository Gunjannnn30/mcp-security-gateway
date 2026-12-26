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


def test_folder_allow_rule_covers_files_inside_it():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "data/weather_log.txt")
    assert allowed is True


def test_folder_allow_rule_also_covers_nested_folders():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "data/2026/january/report.txt")
    assert allowed is True


def test_folder_allow_rule_accepts_windows_separators():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "data\\weather_log.txt")
    assert allowed is True


def test_folder_allow_rule_does_not_leak_to_sibling_folders():
    engine = PolicyEngine()
    for path in (
        "database/weather_log.txt",
        "data2/weather_log.txt",
        "data_backup/weather_log.txt",
        "../data/weather_log.txt",
        "/etc/data/weather_log.txt",
    ):
        allowed, reason = engine.check("safe_file_reader", "file", path)
        assert allowed is False, f"{path} should stay blocked"
        assert "not allowed" in reason


def test_folder_deny_rule_blocks_files_inside_it(tmp_path):
    path = write_policy(
        tmp_path,
        """
tools:
  demo:
    allow:
      file: ["*"]
    deny:
      file: ["secrets/"]
""",
    )
    engine = PolicyEngine(str(path))
    assert engine.check("demo", "file", "data/weather_log.txt")[0] is True
    denied, reason = engine.check("demo", "file", "secrets/keys.txt")
    assert denied is False
    assert "denied by policy" in reason


# A ".." segment is collapsed before matching, so a traversal cannot borrow the
# folder rule, and a path that collapses back inside the folder is allowed.


def test_traversal_out_of_the_folder_is_blocked():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "data/../etc/shadow")
    assert allowed is False


def test_traversal_that_collapses_back_inside_is_allowed():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "data/../data/weather_log.txt")
    assert allowed is True


def test_leading_parent_segment_stays_outside_the_folder():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "../data/weather_log.txt")
    assert allowed is False


def test_nested_parent_segment_that_collapses_inside_is_allowed():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "data/reports/../weather_log.txt")
    assert allowed is True


def test_absolute_paths_stay_outside_the_folder():
    engine = PolicyEngine()
    allowed, _ = engine.check("safe_file_reader", "file", "/data/weather_log.txt")
    assert allowed is False
