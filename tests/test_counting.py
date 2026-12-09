from pathlib import Path

import ssh_detector as d


def write(tmp_path: Path, lines: list[str]) -> str:
    p = tmp_path / "auth.log"
    p.write_text("\n".join(lines) + "\n")
    return str(p)


def test_invalid_user_probe_is_not_counted_twice(tmp_path):
    # One real sshd session: a notice, three password tries, then a disconnect.
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[500]: Invalid user admin from 203.0.113.9 port 4000",
        "Nov 20 10:00:01 h sshd[500]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2",
        "Nov 20 10:00:03 h sshd[500]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2",
        "Nov 20 10:00:05 h sshd[500]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2",
    ])
    result = d.analyze_log(log, threshold=1)
    assert result.reports["203.0.113.9"].failed == 3


def test_invalid_user_notice_alone_still_counts(tmp_path):
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[501]: Invalid user deploy from 198.51.100.7 port 4001",
        "Nov 20 10:00:10 h sshd[502]: Invalid user deploy from 198.51.100.7 port 4002",
    ])
    assert d.analyze_log(log, threshold=1).reports["198.51.100.7"].failed == 2


def test_separate_sessions_are_not_merged(tmp_path):
    # Different pids: the notice of session 601 is not covered by session 600's failure.
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[600]: Failed password for invalid user bob from 192.0.2.1 port 1 ssh2",
        "Nov 20 10:00:01 h sshd[601]: Invalid user bob from 192.0.2.1 port 2",
    ])
    assert d.analyze_log(log, threshold=1).reports["192.0.2.1"].failed == 2


def test_different_usernames_are_not_merged(tmp_path):
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[700]: Invalid user alice from 192.0.2.5 port 1",
        "Nov 20 10:00:01 h sshd[700]: Failed password for invalid user carol from 192.0.2.5 port 1 ssh2",
    ])
    assert d.analyze_log(log, threshold=1).reports["192.0.2.5"].failed == 2


def test_pid_is_parsed_from_sshd_and_session_tags():
    a = d._parse_line("Nov 20 10:00:00 h sshd[42]: Failed password for root from 1.2.3.4 port 22 ssh2")
    assert a.pid == "42" and a.probe is False
    b = d._parse_line("Nov 20 10:00:00 h sshd[43]: Invalid user x from 1.2.3.4 port 22")
    assert b.pid == "43" and b.probe is True
    c = d._parse_line("Nov 20 10:00:00 h sshd: Failed password for root from 1.2.3.4 port 22 ssh2")
    assert c.pid is None


def test_breach_detection_unchanged_by_dedupe(tmp_path):
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[1]: Failed password for alice from 192.0.2.50 port 1 ssh2",
        "Nov 20 10:00:01 h sshd[2]: Failed password for alice from 192.0.2.50 port 1 ssh2",
        "Nov 20 10:00:09 h sshd[3]: Accepted password for alice from 192.0.2.50 port 1 ssh2",
    ])
    result = d.analyze_log(log, threshold=2)
    assert [r.ip for r in result.breaches] == ["192.0.2.50"]


def test_failed_publickey_and_keyboard_interactive_count(tmp_path):
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[10]: Failed publickey for alice from 203.0.113.20 port 22 ssh2",
        "Nov 20 10:00:01 h sshd[11]: Failed keyboard-interactive for alice from 203.0.113.20 port 22 ssh2",
        "Nov 20 10:00:02 h sshd[12]: Failed keyboard-interactive/pam for alice from 203.0.113.20 port 22 ssh2",
        "Nov 20 10:00:03 h sshd[13]: Failed none for alice from 203.0.113.20 port 22 ssh2",
        "Nov 20 10:00:04 h sshd[14]: Failed password for alice from 203.0.113.20 port 22 ssh2",
    ])
    result = d.analyze_log(log, threshold=5)
    assert result.reports["203.0.113.20"].failed == 5
    assert [r.ip for r in result.suspicious] == ["203.0.113.20"]


def test_failed_publickey_for_invalid_user_is_deduped_with_probe(tmp_path):
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[20]: Invalid user bob from 198.51.100.7 port 22",
        "Nov 20 10:00:00 h sshd[20]: Failed publickey for invalid user bob from 198.51.100.7 port 22 ssh2",
        "Nov 20 10:00:02 h sshd[21]: Invalid user bob from 198.51.100.7 port 22",
        "Nov 20 10:00:02 h sshd[21]: Failed publickey for invalid user bob from 198.51.100.7 port 22 ssh2",
        "Nov 20 10:00:04 h sshd[22]: Invalid user bob from 198.51.100.7 port 22",
        "Nov 20 10:00:04 h sshd[22]: Failed publickey for invalid user bob from 198.51.100.7 port 22 ssh2",
    ])
    result = d.analyze_log(log, threshold=3)
    assert result.reports["198.51.100.7"].failed == 3


def test_parse_line_reads_failed_publickey():
    a = d._parse_line(
        "Nov 20 10:00:00 h sshd[42]: Failed publickey for root from 192.0.2.8 port 2222 ssh2"
    )
    assert a is not None
    assert a.success is False and a.probe is False
    assert a.ip == "192.0.2.8" and a.user == "root" and a.port == 2222


def test_accepted_keyboard_interactive_and_none_count_as_success(tmp_path):
    # These methods already count as failures; a later success must too,
    # otherwise a PAM or "none" login after guessing is missed as a breach.
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[30]: Failed password for alice from 203.0.113.40 port 22 ssh2",
        "Nov 20 10:00:01 h sshd[31]: Failed password for alice from 203.0.113.40 port 22 ssh2",
        "Nov 20 10:00:02 h sshd[32]: Accepted keyboard-interactive/pam for alice from 203.0.113.40 port 22 ssh2",
        "Nov 20 10:00:10 h sshd[40]: Failed publickey for bob from 198.51.100.40 port 22 ssh2",
        "Nov 20 10:00:11 h sshd[41]: Failed publickey for bob from 198.51.100.40 port 22 ssh2",
        "Nov 20 10:00:12 h sshd[42]: Accepted none for bob from 198.51.100.40 port 22 ssh2",
    ])
    result = d.analyze_log(log, threshold=2)
    assert result.reports["203.0.113.40"].succeeded == 1
    assert result.reports["198.51.100.40"].succeeded == 1
    assert {r.ip for r in result.breaches} == {"203.0.113.40", "198.51.100.40"}


def test_parse_line_reads_accepted_keyboard_interactive():
    a = d._parse_line(
        "Nov 20 10:00:00 h sshd[42]: Accepted keyboard-interactive/pam for alice from 192.0.2.8 port 2222 ssh2"
    )
    assert a is not None
    assert a.success is True and a.probe is False
    assert a.ip == "192.0.2.8" and a.user == "alice" and a.port == 2222



def test_timeout_before_authentication_counts(tmp_path):
    # Clients that stall before sending a username still belong in the
    # failed-attempt tally; sshd logs no Failed-password line for them.
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[10]: Timeout before authentication for 203.0.113.50 port 22 [preauth]",
        "Nov 20 10:00:01 h sshd[11]: error: Timeout before authentication for 203.0.113.50 port 22 [preauth]",
        "Nov 20 10:00:02 h sshd[12]: fatal: Timeout before authentication for 203.0.113.50 port 22 [preauth]",
    ])
    result = d.analyze_log(log, threshold=3)
    report = result.reports["203.0.113.50"]
    assert report.failed == 3
    assert report.usernames == {"(unknown)"}
    assert [r.ip for r in result.suspicious] == ["203.0.113.50"]


def test_parse_line_reads_timeout_before_authentication():
    a = d._parse_line(
        "Nov 20 10:00:00 h sshd[42]: Timeout before authentication for 192.0.2.8 port 2222 [preauth]"
    )
    assert a is not None
    assert a.success is False and a.probe is False
    assert a.ip == "192.0.2.8" and a.user == "(unknown)" and a.port == 2222
    assert a.pid == "42"


def test_parse_line_reads_timeout_for_ipv6():
    a = d._parse_line(
        "Nov 20 10:00:00 h sshd[9]: Timeout before authentication for 2001:db8::8 port 22 [preauth]"
    )
    assert a is not None
    assert a.ip == "2001:db8::8" and a.success is False

def test_preauth_disconnect_alone_counts(tmp_path):
    # A client that drops during preauth leaves no Failed-password line.
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[10]: Disconnected from authenticating user root 203.0.113.60 port 22 [preauth]",
        "Nov 20 10:00:01 h sshd[11]: Connection closed by authenticating user root 203.0.113.60 port 22 [preauth]",
        "Nov 20 10:00:02 h sshd[12]: Connection reset by invalid user admin 203.0.113.60 port 22 [preauth]",
    ])
    result = d.analyze_log(log, threshold=3)
    report = result.reports["203.0.113.60"]
    assert report.failed == 3
    assert report.usernames == {"root", "admin"}
    assert [r.ip for r in result.suspicious] == ["203.0.113.60"]


def test_preauth_disconnect_is_not_counted_twice_with_failure(tmp_path):
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[500]: Invalid user admin from 203.0.113.9 port 4000",
        "Nov 20 10:00:01 h sshd[500]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2",
        "Nov 20 10:00:03 h sshd[500]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2",
        "Nov 20 10:00:05 h sshd[500]: Failed password for invalid user admin from 203.0.113.9 port 4000 ssh2",
        "Nov 20 10:00:06 h sshd[500]: Connection closed by invalid user admin 203.0.113.9 port 4000 [preauth]",
        "Nov 20 10:00:06 h sshd[500]: Disconnected from invalid user admin 203.0.113.9 port 4000 [preauth]",
    ])
    result = d.analyze_log(log, threshold=1)
    assert result.reports["203.0.113.9"].failed == 3


def test_closed_and_disconnected_same_session_count_once(tmp_path):
    log = write(tmp_path, [
        "Nov 20 10:00:00 h sshd[20]: Connection closed by 198.51.100.8 port 22 [preauth]",
        "Nov 20 10:00:00 h sshd[20]: Disconnected from 198.51.100.8 port 22 [preauth]",
    ])
    assert d.analyze_log(log, threshold=1).reports["198.51.100.8"].failed == 1


def test_parse_line_reads_preauth_disconnects():
    a = d._parse_line(
        "Nov 20 10:00:00 h sshd[42]: Disconnected from authenticating user root 192.0.2.8 port 2222 [preauth]"
    )
    assert a is not None
    assert a.success is False and a.epilogue is True
    assert a.ip == "192.0.2.8" and a.user == "root" and a.port == 2222

    b = d._parse_line(
        "Nov 20 10:00:00 h sshd[43]: Connection closed by 192.0.2.8 port 2222 [preauth]"
    )
    assert b is not None
    assert b.success is False and b.epilogue is True
    assert b.ip == "192.0.2.8" and b.user == "(unknown)" and b.port == 2222


def test_parse_line_ignores_normal_logout():
    # After a successful login sshd logs "Disconnected from user", not
    # "authenticating user" or "invalid user", and not [preauth].
    assert d._parse_line(
        "Nov 20 10:00:00 h sshd[42]: Disconnected from user alice 192.0.2.8 port 2222"
    ) is None


def test_parse_line_reads_preauth_disconnect_for_ipv6():
    a = d._parse_line(
        "Nov 20 10:00:00 h sshd[9]: Disconnected from authenticating user root 2001:db8::8 port 22 [preauth]"
    )
    assert a is not None
    assert a.ip == "2001:db8::8" and a.success is False and a.user == "root"


def test_rsyslog_repeated_message_counts_each_folded_failure(tmp_path):
    # rsyslog's repeated-message reduction writes the first line, then later
    # "message repeated N times: [ ... ]" for the N identical lines it folded.
    log = write(tmp_path, [
        "Dec  9 10:00:00 h sshd[800]: Failed password for root from 203.0.113.30 port 6000 ssh2",
        "Dec  9 10:00:05 h sshd[800]: message repeated 5 times: [ Failed password for root from 203.0.113.30 port 6000 ssh2]",
    ])
    assert d.analyze_log(log, threshold=1).reports["203.0.113.30"].failed == 6


def test_sysklogd_last_message_repeated_counts_each_folded_failure(tmp_path):
    log = write(tmp_path, [
        "Dec  9 10:00:00 h sshd[801]: Failed password for admin from 203.0.113.31 port 6001 ssh2",
        "Dec  9 10:00:05 h last message repeated 3 times",
    ])
    assert d.analyze_log(log, threshold=1).reports["203.0.113.31"].failed == 4


def test_repeated_invalid_user_failures_are_not_double_counted_with_probe(tmp_path):
    log = write(tmp_path, [
        "Dec  9 10:01:00 h sshd[802]: Invalid user deploy from 203.0.113.32 port 6002",
        "Dec  9 10:01:01 h sshd[802]: Failed password for invalid user deploy from 203.0.113.32 port 6002 ssh2",
        "Dec  9 10:01:05 h sshd[802]: message repeated 4 times: [ Failed password for invalid user deploy from 203.0.113.32 port 6002 ssh2]",
    ])
    assert d.analyze_log(log, threshold=1).reports["203.0.113.32"].failed == 5


def test_repeated_preauth_disconnect_adds_to_same_session(tmp_path):
    log = write(tmp_path, [
        "Dec  9 10:03:00 h sshd[803]: Connection closed by authenticating user carol 203.0.113.33 port 6003 [preauth]",
        "Dec  9 10:03:05 h sshd[803]: message repeated 2 times: [ Connection closed by authenticating user carol 203.0.113.33 port 6003 [preauth]]",
    ])
    assert d.analyze_log(log, threshold=1).reports["203.0.113.33"].failed == 3


def test_repeated_non_ssh_message_is_ignored(tmp_path):
    log = write(tmp_path, [
        "Dec  9 10:04:00 h CRON[900]: pam_unix(cron:session): session opened for user root",
        "Dec  9 10:04:05 h CRON[900]: message repeated 7 times: [ pam_unix(cron:session): session opened for user root]",
        "Dec  9 10:04:06 h last message repeated 2 times",
    ])
    assert d.analyze_log(log, threshold=1).reports == {}


def test_huge_repeat_count_is_capped(tmp_path):
    log = write(tmp_path, [
        "Dec  9 10:05:00 h sshd[804]: message repeated 99999999999999999999 times: [ Failed password for root from 203.0.113.34 port 6004 ssh2]",
    ])
    assert d.analyze_log(log, threshold=1).reports["203.0.113.34"].failed == d._MAX_REPEATS
