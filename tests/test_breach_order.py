"""A login that succeeded before the failures must not hide a later breach."""

from pathlib import Path

import ssh_detector as d


def write(tmp_path: Path, lines: list[str]) -> str:
    p = tmp_path / "auth.log"
    p.write_text("\n".join(lines) + "\n")
    return str(p)


EARLIER_OK = "Nov 20 09:00:00 h sshd[90]: Accepted publickey for alice from 203.0.113.5 port 4000 ssh2"
FAILS = [
    f"Nov 20 10:00:0{i} h sshd[100]: Failed password for root from 203.0.113.5 port 5000 ssh2"
    for i in range(1, 6)
]
LATER_OK = "Nov 20 10:00:06 h sshd[101]: Accepted password for root from 203.0.113.5 port 5001 ssh2"


def test_success_before_failures_does_not_hide_later_breach(tmp_path):
    log = write(tmp_path, [EARLIER_OK, *FAILS, LATER_OK])
    result = d.analyze_log(log)
    report = result.reports["203.0.113.5"]
    assert report.failed == 5 and report.succeeded == 2
    assert report.breach_likely is True
    assert [r.ip for r in result.breaches] == ["203.0.113.5"]


def test_success_only_before_failures_is_not_a_breach(tmp_path):
    log = write(tmp_path, [EARLIER_OK, *FAILS])
    result = d.analyze_log(log)
    assert result.reports["203.0.113.5"].breach_likely is False
    assert result.breaches == []


def test_several_successes_before_failures_then_one_after(tmp_path):
    earlier = [
        "Nov 20 08:00:00 h sshd[80]: Accepted publickey for alice from 203.0.113.5 port 3999 ssh2",
        EARLIER_OK,
    ]
    log = write(tmp_path, [*earlier, *FAILS, LATER_OK])
    assert d.analyze_log(log).reports["203.0.113.5"].breach_likely is True


def test_classic_failures_then_success_still_a_breach(tmp_path):
    log = write(tmp_path, [*FAILS, LATER_OK])
    assert d.analyze_log(log).reports["203.0.113.5"].breach_likely is True


def test_success_then_failures_then_success_ipv6(tmp_path):
    log = write(tmp_path, [
        "Nov 20 09:00:00 h sshd[90]: Accepted publickey for alice from 2001:db8::5 port 4000 ssh2",
        *[f"Nov 20 10:00:0{i} h sshd[100]: Failed password for root from 2001:db8::5 port 5000 ssh2"
          for i in range(1, 6)],
        "Nov 20 10:00:06 h sshd[101]: Accepted password for root from 2001:db8::5 port 5001 ssh2",
    ])
    assert [r.ip for r in d.analyze_log(log).breaches] == ["2001:db8::5"]


def test_success_at_same_second_as_first_failure_is_not_after_it(tmp_path):
    log = write(tmp_path, [
        "Nov 20 10:00:01 h sshd[100]: Failed password for root from 203.0.113.5 port 5000 ssh2",
        "Nov 20 10:00:01 h sshd[101]: Accepted password for root from 203.0.113.5 port 5001 ssh2",
    ])
    assert d.analyze_log(log, threshold=1).reports["203.0.113.5"].breach_likely is False


def test_breach_below_threshold_is_not_listed(tmp_path):
    # Still needs to reach the threshold to be reported as suspicious.
    log = write(tmp_path, [EARLIER_OK, FAILS[0], LATER_OK])
    result = d.analyze_log(log, threshold=5)
    assert result.reports["203.0.113.5"].breach_likely is True
    assert result.breaches == []


def test_json_report_marks_later_breach(tmp_path):
    log = write(tmp_path, [EARLIER_OK, *FAILS, LATER_OK])
    data = d.analyze_log(log).to_dict()
    assert data["breach_count"] == 1
    assert data["ips"][0]["breach_likely"] is True
