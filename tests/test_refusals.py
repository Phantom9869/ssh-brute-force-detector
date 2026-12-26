"""Logins refused by sshd before any password check are counted as failures."""

import ssh_detector


def write_log(tmp_path, lines):
    path = tmp_path / "auth.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def failed_for(result, ip):
    report = result.reports.get(ip)
    return 0 if report is None else report.failed


REASONS = [
    "not listed in AllowUsers",
    "listed in DenyUsers",
    "none of user's groups are listed in AllowGroups",
    "a group is listed in DenyGroups",
    "not in any group",
]


def test_each_refusal_reason_is_parsed():
    for reason in REASONS:
        line = f"Dec 26 10:00:01 server sshd[3001]: User root from 203.0.113.9 not allowed because {reason}"
        attempt = ssh_detector._parse_line(line)
        assert attempt is not None, reason
        assert attempt.user == "root"
        assert attempt.ip == "203.0.113.9"
        assert not attempt.success
        assert attempt.refusal


def test_refusals_alone_reach_the_threshold(tmp_path):
    lines = [
        f"Dec 26 10:00:0{i} server sshd[{3100 + i}]: User root from 203.0.113.9 "
        "not allowed because not listed in AllowUsers"
        for i in range(5)
    ]
    result = ssh_detector.analyze_log(write_log(tmp_path, lines), threshold=5)
    assert failed_for(result, "203.0.113.9") == 5
    assert [r.ip for r in result.suspicious] == ["203.0.113.9"]
    assert result.reports["203.0.113.9"].usernames == {"root"}


def test_refusal_for_ipv6_address(tmp_path):
    lines = [
        f"Dec 26 10:00:0{i} server sshd[{3200 + i}]: User admin from 2001:db8::7 "
        "not allowed because listed in DenyUsers"
        for i in range(3)
    ]
    result = ssh_detector.analyze_log(write_log(tmp_path, lines))
    assert failed_for(result, "2001:db8::7") == 3


def test_refusal_with_iso_timestamp(tmp_path):
    line = ("2026-04-20T10:00:01 server sshd-session[3300]: User root from 203.0.113.9 "
            "not allowed because not listed in AllowUsers")
    result = ssh_detector.analyze_log(write_log(tmp_path, [line]))
    assert failed_for(result, "203.0.113.9") == 1


def test_refusal_after_invalid_user_notice_counts_once(tmp_path):
    lines = [
        "Dec 26 10:00:01 server sshd[3400]: Invalid user oracle from 203.0.113.9 port 50000",
        "Dec 26 10:00:01 server sshd[3400]: User oracle from 203.0.113.9 not allowed because not listed in AllowUsers",
    ]
    result = ssh_detector.analyze_log(write_log(tmp_path, lines))
    assert failed_for(result, "203.0.113.9") == 1


def test_refusal_in_session_with_failed_password_counts_once(tmp_path):
    lines = [
        "Dec 26 10:00:01 server sshd[3500]: Failed password for root from 203.0.113.9 port 50000 ssh2",
        "Dec 26 10:00:02 server sshd[3500]: User root from 203.0.113.9 not allowed because account is locked",
    ]
    result = ssh_detector.analyze_log(write_log(tmp_path, lines))
    assert failed_for(result, "203.0.113.9") == 1


def test_refusal_then_preauth_close_counts_once(tmp_path):
    lines = [
        "Dec 26 10:00:01 server sshd[3600]: User root from 203.0.113.9 not allowed because not listed in AllowUsers",
        "Dec 26 10:00:01 server sshd[3600]: Connection closed by 203.0.113.9 port 50000 [preauth]",
        "Dec 26 10:00:01 server sshd[3600]: Disconnected from authenticating user root 203.0.113.9 port 50000 [preauth]",
    ]
    result = ssh_detector.analyze_log(write_log(tmp_path, lines))
    assert failed_for(result, "203.0.113.9") == 1


def test_refusals_from_separate_sessions_are_not_merged(tmp_path):
    lines = [
        "Dec 26 10:00:01 server sshd[3700]: User root from 203.0.113.9 not allowed because not listed in AllowUsers",
        "Dec 26 10:00:02 server sshd[3701]: User root from 203.0.113.9 not allowed because not listed in AllowUsers",
    ]
    result = ssh_detector.analyze_log(write_log(tmp_path, lines))
    assert failed_for(result, "203.0.113.9") == 2


def test_folded_refusals_count_each_repeat(tmp_path):
    lines = [
        "Dec 26 10:00:01 server sshd[3800]: User root from 203.0.113.9 not allowed because not listed in AllowUsers",
        "Dec 26 10:00:05 server sshd[3800]: message repeated 3 times: [ User root from 203.0.113.9 not allowed because not listed in AllowUsers]",
    ]
    result = ssh_detector.analyze_log(write_log(tmp_path, lines))
    assert failed_for(result, "203.0.113.9") == 4


def test_success_after_refusals_is_a_breach(tmp_path):
    lines = [
        f"Dec 26 10:00:0{i} server sshd[{3900 + i}]: User root from 203.0.113.9 "
        "not allowed because not listed in AllowUsers"
        for i in range(5)
    ]
    lines.append("Dec 26 10:00:09 server sshd[3910]: Accepted password for deploy from 203.0.113.9 port 50010 ssh2")
    result = ssh_detector.analyze_log(write_log(tmp_path, lines), threshold=5)
    assert [r.ip for r in result.breaches] == ["203.0.113.9"]


def test_refusal_without_address_is_ignored():
    line = "Dec 26 10:00:01 server sshd[3950]: User root not allowed because account is locked"
    assert ssh_detector._parse_line(line) is None


def test_unrelated_not_allowed_text_is_ignored():
    line = "Dec 26 10:00:01 server sshd[3951]: /etc/ssh/sshd_config line 3: Directive 'Port' is not allowed within a Match block"
    assert ssh_detector._parse_line(line) is None
