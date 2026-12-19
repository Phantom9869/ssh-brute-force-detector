from pathlib import Path

import ssh_detector as d


def write(tmp_path: Path, lines):
    p = tmp_path / "auth.log"
    p.write_text("\n".join(lines) + "\n")
    return str(p)


def fails(ip, n, user="root", start=0):
    return [
        f"Nov 20 10:00:{start + i:02d} h sshd[{900 + i}]: Failed password for {user} from {ip} port 22 ssh2"
        for i in range(n)
    ]


def test_mapped_ipv4_is_reported_as_ipv4(tmp_path):
    result = d.analyze_log(write(tmp_path, fails("::ffff:203.0.113.12", 5)), threshold=5)
    assert [r.ip for r in result.suspicious] == ["203.0.113.12"]


def test_mapped_and_plain_spellings_are_counted_together(tmp_path):
    lines = fails("::ffff:203.0.113.12", 3) + fails("203.0.113.12", 3, start=10)
    result = d.analyze_log(write(tmp_path, lines), threshold=5)
    assert list(result.reports) == ["203.0.113.12"]
    assert [r.failed for r in result.suspicious] == [6]


def test_mapped_hex_spelling_is_counted_together(tmp_path):
    # ::ffff:cb00:710c is ::ffff:203.0.113.12 written in hex.
    lines = fails("::ffff:cb00:710c", 3) + fails("203.0.113.12", 2, start=10)
    result = d.analyze_log(write(tmp_path, lines), threshold=5)
    assert [r.failed for r in result.suspicious] == [5]


def test_ipv4_whitelist_covers_the_mapped_spelling(tmp_path):
    lines = fails("::ffff:203.0.113.12", 6) + fails("198.51.100.4", 6, start=10)
    result = d.analyze_log(write(tmp_path, lines), threshold=5, whitelist={"203.0.113.0/24"})
    assert [r.ip for r in result.suspicious] == ["198.51.100.4"]


def test_mapped_whitelist_entry_covers_the_ipv4_address(tmp_path):
    log = write(tmp_path, fails("203.0.113.12", 6))
    assert d.analyze_log(log, threshold=5, whitelist={"::ffff:203.0.113.12"}).suspicious == []
    assert d.analyze_log(log, threshold=5, whitelist={"::ffff:203.0.113.0/120"}).suspicious == []


def test_mapped_subnet_is_the_ipv4_slash_24():
    assert d.IPReport(ip="203.0.113.12").subnet == "203.0.113.0/24"


def test_real_ipv6_addresses_are_unchanged(tmp_path):
    lines = fails("::1", 5) + fails("2001:db8::ffff:1", 5, start=10)
    result = d.analyze_log(write(tmp_path, lines), threshold=5)
    assert sorted(r.ip for r in result.suspicious) == ["2001:db8::ffff:1", "::1"]


def test_short_mapped_prefix_is_not_turned_into_ipv4():
    # /64 spans far more than the mapped range, so it stays IPv6.
    assert d._unmap_network("::ffff:0:0/64").version == 6
    assert not d.is_whitelisted("203.0.113.12", {"::/64"})
