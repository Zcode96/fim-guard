import json
import os
from pathlib import Path

import pytest

from fim_guard.cli import EXIT_BAD_BASELINE, EXIT_CHANGES, main
from fim_guard.core import BaselineError, check, create_baseline, is_excluded, save_baseline, scan, sha256_file

KEY = b"test-key-0123456789abcdef"


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "site"
    (root / "css").mkdir(parents=True)
    (root / "index.html").write_text("<h1>hello</h1>")
    (root / "css" / "app.css").write_text("body{}")
    (root / "debug.log").write_text("noise")
    return root


def make_baseline(root, tmp_path, exclude=None):
    path = tmp_path / "baseline.json"
    save_baseline(create_baseline(root, KEY, exclude), path)
    return path


def test_sha256_matches_known_value(tmp_path):
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    assert sha256_file(f) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_exclude_patterns():
    assert is_excluded("logs/app.log", ["*.log"])
    assert is_excluded(".git/config", [".git"])
    assert not is_excluded("src/app.py", ["*.log", ".git"])


def test_scan_skips_excluded(site):
    assert set(scan(site, ["*.log"])) == {"index.html", "css/app.css"}


def test_clean_check(site, tmp_path):
    assert check(site, make_baseline(site, tmp_path), KEY).clean


def test_detects_added_removed_modified(site, tmp_path):
    baseline = make_baseline(site, tmp_path, ["*.log"])
    (site / "index.html").write_text("<h1>hacked</h1>")
    (site / "css" / "app.css").unlink()
    (site / "shell.php").write_text("<?php system($_GET['c']); ?>")
    (site / "debug.log").write_text("changed but excluded")
    c = check(site, baseline, KEY)
    assert (c.added, c.removed, c.modified) == (["shell.php"], ["css/app.css"], ["index.html"])


def test_same_size_change_is_detected(site, tmp_path):
    baseline = make_baseline(site, tmp_path)
    (site / "index.html").write_text("<h1>hellO</h1>")  # same length, different content
    assert check(site, baseline, KEY).modified == ["index.html"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_detects_permission_change(site, tmp_path):
    baseline = make_baseline(site, tmp_path)
    os.chmod(site / "index.html", 0o777)
    c = check(site, baseline, KEY)
    assert c.permissions and c.permissions[0][0] == "index.html" and c.permissions[0][2] == "0o777"


def test_tampered_baseline_is_rejected(site, tmp_path):
    baseline = make_baseline(site, tmp_path)
    data = json.loads(baseline.read_text())
    data["payload"]["files"]["index.html"]["sha256"] = "0" * 64
    baseline.write_text(json.dumps(data))
    with pytest.raises(BaselineError):
        check(site, baseline, KEY)


def test_wrong_key_is_rejected(site, tmp_path):
    baseline = make_baseline(site, tmp_path)
    with pytest.raises(BaselineError):
        check(site, baseline, b"a-different-key-entirely")


@pytest.mark.skipif(os.name == "nt", reason="symlinks need admin rights on Windows")
def test_symlinks_are_recorded_not_followed(site, tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("outside the monitored folder")
    (site / "link").symlink_to(secret)
    entry = scan(site)["link"]
    assert entry["symlink"] == str(secret) and "sha256" not in entry


def test_cli_exit_codes(site, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("FIM_KEY", KEY.decode())
    b = str(tmp_path / "b.json")
    assert main(["init", str(site), "-b", b]) == 0
    assert main(["check", str(site), "-b", b]) == 0
    (site / "new.txt").write_text("x")
    assert main(["check", str(site), "-b", b, "--json"]) == EXIT_CHANGES
    assert '"new.txt"' in capsys.readouterr().out
    Path(b).write_text("{}")
    assert main(["check", str(site), "-b", b]) == EXIT_BAD_BASELINE


def test_cli_requires_key(site, monkeypatch):
    monkeypatch.delenv("FIM_KEY", raising=False)
    assert main(["init", str(site)]) == 1
