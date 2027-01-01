"""Dropbear SSH server logs are counted alongside OpenSSH logs."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

import ssh_detector
from ssh_detector import analyze_log

SCRIPT = Path(ssh_detector.__file__)
IP = "203.0.113.50"


def write_log(tmp_path, lines):
    path = tmp_path / "auth.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def failed_for(result, ip):
    report = result.reports.get(ip)
    return 0 if report is None else report.failed


@pytest.mark.parametrize("message,user", [
    ("Bad password attempt for 'root' from 203.0.113.50:4001", "root"),
    ("Too-long password attempt for 'root' from 203.0.113.50:4001", "root"),
    ("Bad PAM password attempt for 'admin' from 203.0.113.50:4001", "admin"),
    ("Pubkey auth bad signature for 'root' with key sha256!! abc123 from 203.0.113.50:4001", "root"),
])
def test_dropbear_failed_attempts_are_parsed(message, user):
    attempt = ssh_detector._parse_line(f"Jan  1 10:00:00 router dropbear[700]: {message}")
    assert attempt is not None
    assert (attempt.user, attempt.ip, attempt.port) == (user, IP, 4001)
    assert not attempt.success
    assert attempt.pid == "700"


@pytest.mark.parametrize("message", [
    "Password auth succeeded for 'root' from 203.0.113.50:4002",
    "PAM password auth succeeded for 'root' from 203.0.113.50:4002",
    "Pubkey auth succeeded for 'root' with ssh-ed25519 key sha256!! xyz from 203.0.113.50:4002",
])
def test_dropbear_successful_logins_are_parsed(message):
    attempt = ssh_detector._parse_line(f"Jan  1 10:00:00 router dropbear[701]: {message}")
    assert attempt is not None
    assert attempt.success
    assert attempt.user == "root"
    assert attempt.ip == IP


def test_dropbear_partial_success_is_not_a_login():
    line = ("Jan  1 10:00:00 router dropbear[702]: Password auth succeeded for 'root' "
            "from 203.0.113.50:4003, extra auth required")
    assert ssh_detector._parse_line(line) is None


def test_dropbear_ipv6_address_with_port():
    line = "Jan  1 10:00:00 router dropbear[703]: Bad password attempt for 'root' from 2001:db8::7:4004"
    attempt = ssh_detector._parse_line(line)
    assert attempt is not None
    assert (attempt.ip, attempt.port) == ("2001:db8::7", 4004)


def test_dropbear_mapped_ipv4_is_normalised():
    line = "Jan  1 10:00:00 router dropbear[704]: Bad password attempt for 'root' from ::ffff:203.0.113.50:4005"
    attempt = ssh_detector._parse_line(line)
    assert attempt is not None
    assert attempt.ip == IP


def test_dropbear_iso_timestamp():
    line = "2026-12-31T10:00:00+05:30 router dropbear[705]: Bad password attempt for 'root' from 203.0.113.50:4006"
    attempt = ssh_detector._parse_line(line)
    assert attempt is not None
    assert attempt.ip == IP


@pytest.mark.parametrize("message,user", [
    ("Login attempt for nonexistent user from 203.0.113.50:4007", "(unknown)"),
    ("Login attempt for nonexistent user 'ghost' from 203.0.113.50:4007", "ghost"),
    ("Login attempt with wrong user bob from 203.0.113.50:4007", "bob"),
])
def test_dropbear_user_check_notices_are_probes(message, user):
    attempt = ssh_detector._parse_line(f"Jan  1 10:00:00 router dropbear[706]: {message}")
    assert attempt is not None
    assert attempt.probe
    assert attempt.user == user
    assert attempt.ip == IP


@pytest.mark.parametrize("message", [
    "Child connection from 203.0.113.50:4008",
    "Exit before auth from <203.0.113.50:4008>: Exited normally",
    "Bad password attempt for 'root' from not-an-address:4008",
    "Bad password attempt for 'root' from 203.0.113.50",
])
def test_other_dropbear_lines_are_ignored(message):
    assert ssh_detector._parse_line(f"Jan  1 10:00:00 router dropbear[707]: {message}") is None


def test_dropbear_failures_reach_the_threshold(tmp_path):
    lines = [
        f"Jan  1 10:00:0{i} router dropbear[{800 + i}]: Bad password attempt for 'root' from {IP}:{4100 + i}"
        for i in range(5)
    ]
    result = analyze_log(write_log(tmp_path, lines), threshold=5)
    assert failed_for(result, IP) == 5
    assert [r.ip for r in result.suspicious] == [IP]


def test_nonexistent_user_notice_counts_once_per_connection(tmp_path):
    lines = [f"Jan  1 10:01:00 router dropbear[900]: Login attempt for nonexistent user from {IP}:4200"]
    lines += [
        f"Jan  1 10:01:0{i} router dropbear[900]: Bad password attempt for 'admin' from {IP}:4200"
        for i in range(1, 4)
    ]
    result = analyze_log(write_log(tmp_path, lines), threshold=3)
    assert failed_for(result, IP) == 3
    assert result.reports[IP].usernames == {"admin"}


def test_nonexistent_user_notices_from_separate_connections_all_count(tmp_path):
    lines = [
        f"Jan  1 10:02:0{i} router dropbear[{910 + i}]: Login attempt for nonexistent user from {IP}:{4300 + i}"
        for i in range(4)
    ]
    result = analyze_log(write_log(tmp_path, lines), threshold=4)
    assert failed_for(result, IP) == 4


def test_dropbear_success_after_failures_is_a_breach(tmp_path):
    lines = [
        f"Jan  1 10:03:0{i} router dropbear[{920 + i}]: Bad password attempt for 'root' from {IP}:{4400 + i}"
        for i in range(4)
    ]
    lines.append(f"Jan  1 10:03:09 router dropbear[930]: Password auth succeeded for 'root' from {IP}:4410")
    result = analyze_log(write_log(tmp_path, lines), threshold=3)
    assert [r.ip for r in result.breaches] == [IP]


def test_folded_dropbear_failures_count_each_repeat(tmp_path):
    lines = [
        f"Jan  1 10:04:00 router dropbear[940]: Bad password attempt for 'root' from {IP}:4500",
        f"Jan  1 10:04:05 router dropbear[940]: message repeated 4 times: [ Bad password attempt for 'root' from {IP}:4500]",
    ]
    result = analyze_log(write_log(tmp_path, lines), threshold=5)
    assert failed_for(result, IP) == 5


def test_dropbear_and_openssh_failures_from_one_ip_add_up(tmp_path):
    lines = [
        f"Jan  1 10:05:00 router dropbear[950]: Bad password attempt for 'root' from {IP}:4600",
        f"Jan  1 10:05:01 router dropbear[951]: Bad password attempt for 'root' from {IP}:4601",
        f"Jan  1 10:05:02 router sshd[952]: Failed password for root from {IP} port 4602 ssh2",
    ]
    result = analyze_log(write_log(tmp_path, lines), threshold=3)
    assert failed_for(result, IP) == 3


def test_cli_reports_dropbear_suspect(tmp_path):
    lines = [
        f"Jan  1 10:06:0{i} router dropbear[{960 + i}]: Bad password attempt for 'root' from {IP}:{4700 + i}"
        for i in range(5)
    ]
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), write_log(tmp_path, lines)],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0
    assert "SUSPECT" in proc.stdout
    assert IP in proc.stdout


def test_cli_dropbear_json_report(tmp_path):
    lines = [
        f"Jan  1 10:07:0{i} router dropbear[{970 + i}]: Bad password attempt for 'root' from {IP}:{4800 + i}"
        for i in range(5)
    ]
    out = tmp_path / "report.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), write_log(tmp_path, lines), "--quiet", "--json", str(out)],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0
    data = json.loads(out.read_text())
    assert data["suspicious_count"] == 1
    assert data["ips"][0]["ip"] == IP
