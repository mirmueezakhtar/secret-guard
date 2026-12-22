import json
import os
import subprocess
from pathlib import Path

import pytest

from secret_guard import Config, parse_diff, scan_line
from secret_guard.cli import main
from secret_guard.patterns import PATTERNS
from secret_guard.scanner import blocked_filename, looks_random

# Built at runtime so this file never contains a literal token
AWS = "AKIA" + "Q3EGRZLHZN" + "7VXY2B"
GH = "ghp_" + "x9Kq2LmN8pR4sT6vW1yZ3bC5dF7hJ0kM2nP4"
STRIPE = "sk_" + "live_" + "51Hc8bK2eZvKYlo2C9xRt4Wq"
SLACK_HOOK = "https://hooks.slack.com/services/" + "T024BE7LD/B08ABCDEF12/" + "Abc123Def456Ghi789Jkl012"


def cfg(tmp_path=Path("."), **kw):
    return Config(tmp_path, **kw)


def rules(line):
    return [f.rule for f in scan_line(line, "x.py", 1, cfg())]


def test_more_than_100_rules():
    assert len(PATTERNS) >= 100


@pytest.mark.parametrize("line,rule", [
    (f'aws_key = "{AWS}"', "aws-access-key-id"),
    (f"token: {GH}", "github-pat"),
    (f"STRIPE_KEY={STRIPE}", "stripe-secret"),
    (f'webhook = "{SLACK_HOOK}"', "slack-webhook"),
    ("db = 'postgres://app:" + "Zx9#kq2Lm" + "@db.internal:5432/shop'", "db-url-password"),
    ("-----BEGIN OPENSSH " + "PRIVATE KEY-----", "private-key"),
])
def test_providers(line, rule):
    assert rule in rules(line)


def test_generic_password_needs_randomness():
    assert rules('password = "changeme123"') == []
    assert rules('password = "' + "Tq8#mW2zLp9v" + '"') == ["generic-password"]


def test_placeholders_and_env_refs_ignored():
    assert rules('api_key = "${OPENAI_API_KEY}"') == []
    assert rules('secret = "your-secret-key-goes-here-please"') == []


def test_allow_comment():
    assert rules(f'key = "{AWS}"  # secret-guard: allow') == []


def test_entropy_catches_unknown_format():
    blob = "Zm9vYmFy" + "Qk1QZXc3OHhLcTJhOVJ0" + "VnBXeUxtTjRzRGZHaEpr"
    assert rules(f'token = "{blob}"') == ["high-entropy"]
    assert scan_line(f'token = "{blob}"', "x.py", 1, cfg(entropy=False)) == []


def test_hex_hashes_not_flagged():
    assert rules('"integrity": "' + "a" * 8 + "3f9c2b7e1d4a6f8b0c2e4d6f8a1b3c5d7e9f1a2b" + '"') == []


def test_redaction():
    f = scan_line(f"k={GH}", "x", 1, cfg())[0]
    assert GH not in f.redacted and f.redacted.startswith("ghp_")


def test_blocked_files():
    assert blocked_filename(".env") and blocked_filename("config/.env.production")
    assert blocked_filename("id_rsa") and blocked_filename("certs/server.key")
    assert not blocked_filename(".env.example") and not blocked_filename("id_rsa.pub")


def test_looks_random():
    assert not looks_random("aaaaaaaaaaaaaaaaaaaa")
    assert looks_random("aZ3kq9Lm2Px7Rt4V")


def test_diff_only_added_lines():
    diff = ("+++ b/app.py\n@@ -10,0 +11,2 @@\n"
            f"+KEY = '{AWS}'\n"
            "+print('hi')\n"
            "+++ b/.env\n@@ -0,0 +1 @@\n+DEBUG=1\n")
    findings, blocked = parse_diff(diff, cfg())
    assert [(f.file, f.line) for f in findings] == [("app.py", 11)]
    assert blocked == [".env"]
    removed = f"+++ b/app.py\n@@ -3 +3 @@\n-KEY = '{AWS}'\n"
    assert parse_diff(removed, cfg()) == ([], [])


def git(repo, *a):
    subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "t@example.com")
    git(tmp_path, "config", "user.name", "t")
    git(tmp_path, "config", "commit.gpgsign", "false")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_staged_blocks_and_passes(repo, capsys):
    (repo / "ok.py").write_text("print('hello')\n")
    git(repo, "add", "ok.py")
    assert main(["staged"]) == 0
    (repo / "bad.py").write_text(f"TOKEN = '{GH}'\n")
    git(repo, "add", "bad.py")
    assert main(["--no-color", "staged"]) == 1
    assert "bad.py:1" in capsys.readouterr().out


def test_history_finds_removed_secret(repo, capsys):
    (repo / "c.py").write_text(f"k = '{STRIPE}'\n")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "oops")
    (repo / "c.py").write_text("k = os.environ['STRIPE']\n")
    git(repo, "commit", "-qam", "fix")
    assert main(["-f", "json", "history"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["rule"] == "stripe-secret" and len(data["findings"][0]["commit"]) == 40


def test_baseline(repo, capsys):
    (repo / "legacy.py").write_text(f"KEY = '{AWS}'\n")
    assert main(["scan"]) == 1
    assert main(["baseline"]) == 0
    assert main(["scan"]) == 0
    (repo / "new.py").write_text(f"T = '{GH}'\n")
    assert main(["scan"]) == 1


def test_ignore_file(repo):
    (repo / "fixtures").mkdir()
    (repo / "fixtures" / "keys.txt").write_text(f"{AWS}\n")
    (repo / ".secretguardignore").write_text("fixtures/*\n")
    assert main(["scan"]) == 0


def test_install_hook(repo):
    assert main(["install-hook"]) == 0
    hook = repo / ".git" / "hooks" / "pre-commit"
    assert "secret-guard staged" in hook.read_text() and os.access(hook, os.X_OK)


def test_sarif(repo, capsys):
    (repo / "a.py").write_text(f"x = '{GH}'\n")
    main(["-f", "sarif", "scan"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["runs"][0]["results"][0]["ruleId"] == "github-pat"
    assert GH not in json.dumps(doc)


def test_binary_and_empty_secret_files_are_blocked(repo, capsys):
    (repo / "store.p12").write_bytes(b"\0\1\2" * 50)
    (repo / ".env").write_text("")
    subprocess.run(["git", "add", "-A", "-f"], cwd=repo, check=True)
    assert main(["-f", "json", "staged"]) == 1
    assert set(json.loads(capsys.readouterr().out)["blocked_files"]) == {"store.p12", ".env"}


def test_line_that_looks_like_a_diff_header(repo, capsys):
    (repo / "a.txt").write_text(f"++ b/fake.png\nkey {AWS}\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    assert main(["-f", "json", "staged"]) == 1
    found = json.loads(capsys.readouterr().out)["findings"]
    assert [(f["file"], f["line"]) for f in found] == [("a.txt", 2)]


def test_other_diff_settings_and_urdu_file_names(repo, capsys):
    subprocess.run(["git", "config", "diff.noprefix", "true"], cwd=repo, check=True)
    (repo / "نوٹ.txt").write_text(f"key {AWS}\n", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    assert main(["-f", "json", "staged"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["file"] == "نوٹ.txt"


def test_staged_in_a_subfolder_uses_the_ignore_file_of_the_repo(repo, monkeypatch):
    (repo / "sub").mkdir()
    (repo / "sub" / "a.txt").write_text(f"key {AWS}\n")
    (repo / ".secretguardignore").write_text("sub/*\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    monkeypatch.chdir(repo / "sub")
    assert main(["staged"]) == 0


def test_scan_leaves_out_what_git_ignores(repo, capsys):
    (repo / ".gitignore").write_text(".env\n")
    (repo / ".env").write_text(f"KEY={AWS}\n")
    assert main(["scan"]) == 0
    assert main(["scan", "--all-files"]) == 1


def test_damaged_baseline(repo, capsys):
    (repo / ".secret-guard-baseline.json").write_text("{")
    assert main(["scan"]) == 2
