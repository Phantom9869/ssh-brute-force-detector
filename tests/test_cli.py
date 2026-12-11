import json
from datetime import datetime, timedelta

import pytest

import ssh_detector


def _log(tmp_path, count=6, ip="203.0.113.9"):
    now = datetime.now()
    lines = []
    for i in range(count):
        ts = (now - timedelta(minutes=count - i)).strftime("%b %d %H:%M:%S")
        lines.append(f"{ts} h sshd[{100 + i}]: Failed password for root from {ip} port 4000 ssh2")
    path = tmp_path / "auth.log"
    path.write_text("\n".join(lines) + "\n")
    return path


def test_cli_prints_report_for_log_argument(tmp_path, capsys):
    log = _log(tmp_path)
    assert ssh_detector.main([str(log)]) == 0
    out = capsys.readouterr().out
    assert "203.0.113.9" in out
    assert "Choose (1/2/3)" not in out


def test_cli_threshold_changes_what_is_flagged(tmp_path, capsys):
    log = _log(tmp_path, count=6)
    assert ssh_detector.main([str(log), "-t", "10"]) == 0
    assert "No suspicious IPs found" in capsys.readouterr().out


def test_cli_whitelist_hides_ip(tmp_path, capsys):
    log = _log(tmp_path)
    assert ssh_detector.main([str(log), "--whitelist", "203.0.113.0/24"]) == 0
    assert "No suspicious IPs found" in capsys.readouterr().out


def test_cli_quiet_json_writes_report_without_printing(tmp_path, capsys):
    log = _log(tmp_path)
    out_path = tmp_path / "report.json"
    assert ssh_detector.main([str(log), "-q", "-o", str(out_path)]) == 0
    assert capsys.readouterr().out == ""
    data = json.loads(out_path.read_text())
    assert data["ips"][0]["ip"] == "203.0.113.9"
    assert data["ips"][0]["failed"] == 6


def test_cli_window_drops_old_attempts(tmp_path, capsys):
    log = _log(tmp_path)
    old = (datetime.now() - timedelta(days=3)).strftime("%b %d %H:%M:%S")
    log.write_text("".join(
        f"{old} h sshd[{200 + i}]: Failed password for root from 198.51.100.4 port 5000 ssh2\n"
        for i in range(8)
    ))
    assert ssh_detector.main([str(log), "-w", "60"]) == 0
    assert "No suspicious IPs found" in capsys.readouterr().out


def test_cli_missing_log_returns_1(tmp_path, capsys):
    assert ssh_detector.main([str(tmp_path / "nope.log")]) == 1
    assert "not found" in capsys.readouterr().err


def test_cli_bad_threshold_returns_1(tmp_path, capsys):
    log = _log(tmp_path)
    assert ssh_detector.main([str(log), "-t", "0"]) == 1
    assert "Threshold" in capsys.readouterr().err


def test_cli_bad_whitelist_returns_1(tmp_path, capsys):
    log = _log(tmp_path)
    assert ssh_detector.main([str(log), "--whitelist", "not-an-ip"]) == 1
    assert "whitelist" in capsys.readouterr().err


def test_cli_help_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        ssh_detector.main(["--help"])
    assert exc.value.code == 0
    assert "--threshold" in capsys.readouterr().out
