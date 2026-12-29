"""Gzip-compressed logs, such as rotated auth.log.N.gz files."""

import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest

from ssh_detector import analyze_log, main

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "ssh_detector.py"
SAMPLE = (ROOT / "sample_auth.log").read_bytes()


def _gz(path: Path, data: bytes = SAMPLE) -> Path:
    path.write_bytes(gzip.compress(data))
    return path


def _fails(result, ip):
    return result.reports[ip].failed


def test_gzip_log_is_analysed_like_the_plain_log(tmp_path):
    plain = tmp_path / "auth.log"
    plain.write_bytes(SAMPLE)
    packed = _gz(tmp_path / "auth.log.2.gz")
    a = analyze_log(str(plain))
    b = analyze_log(str(packed))
    assert b.total_lines == a.total_lines == 10
    assert {ip: r.failed for ip, r in b.reports.items()} == {ip: r.failed for ip, r in a.reports.items()}
    assert [r.ip for r in b.suspicious] == ["192.168.1.101"]


def test_gzip_is_detected_by_content_not_name(tmp_path):
    packed = _gz(tmp_path / "auth.log.1")
    result = analyze_log(str(packed))
    assert [r.ip for r in result.suspicious] == ["192.168.1.101"]


def test_plain_log_named_gz_is_still_read_as_text(tmp_path):
    plain = tmp_path / "auth.log.gz"
    plain.write_bytes(SAMPLE)
    result = analyze_log(str(plain))
    assert [r.ip for r in result.suspicious] == ["192.168.1.101"]


def test_gzip_log_with_iso_and_ipv6_lines(tmp_path):
    text = "".join(
        f"2026-04-20T10:00:0{i} server sshd[42]: Failed password for root from 2001:db8::5 port 22 ssh2\n"
        for i in range(6)
    )
    packed = _gz(tmp_path / "secure.gz", text.encode())
    result = analyze_log(str(packed))
    assert _fails(result, "2001:db8::5") == 6


def test_gzip_log_with_invalid_utf8_does_not_crash(tmp_path):
    packed = _gz(tmp_path / "auth.log.gz", SAMPLE + b"\xff\xfe junk\n")
    result = analyze_log(str(packed))
    assert result.total_lines == 11


def test_concatenated_gzip_members_are_all_read(tmp_path):
    half = SAMPLE.splitlines(keepends=True)
    data = gzip.compress(b"".join(half[:6])) + gzip.compress(b"".join(half[6:]))
    packed = tmp_path / "auth.log.gz"
    packed.write_bytes(data)
    result = analyze_log(str(packed))
    assert result.total_lines == 10
    assert _fails(result, "192.168.1.101") == 6


def test_empty_gzip_log_has_no_lines(tmp_path):
    packed = _gz(tmp_path / "empty.gz", b"")
    result = analyze_log(str(packed))
    assert result.total_lines == 0
    assert result.suspicious == []


@pytest.mark.parametrize("cut", [0, 5, 12])
def test_truncated_gzip_log_is_a_clear_error(tmp_path, cut):
    data = gzip.compress(SAMPLE)
    packed = tmp_path / "auth.log.gz"
    packed.write_bytes(data[: len(data) - cut - 1] if cut else data[:4])
    with pytest.raises(ValueError, match="decompress"):
        analyze_log(str(packed))


def test_corrupt_gzip_body_is_a_clear_error(tmp_path):
    data = bytearray(gzip.compress(SAMPLE))
    data[12] ^= 0xFF
    data[15] ^= 0x55
    packed = tmp_path / "auth.log.gz"
    packed.write_bytes(bytes(data))
    with pytest.raises(ValueError, match="decompress"):
        analyze_log(str(packed))


def test_cli_gzip_log_prints_suspect(tmp_path, capsys):
    packed = _gz(tmp_path / "auth.log.2.gz")
    assert main([str(packed)]) == 0
    out = capsys.readouterr().out
    assert "SUSPECT" in out
    assert "192.168.1.101" in out


def test_cli_gzip_log_json_report(tmp_path):
    packed = _gz(tmp_path / "auth.log.2.gz")
    out = tmp_path / "report.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), str(packed), "--quiet", "--json", str(out)],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0
    data = json.loads(out.read_text())
    assert "192.168.1.101" in json.dumps(data)


def test_cli_truncated_gzip_exits_1_without_traceback(tmp_path):
    packed = tmp_path / "auth.log.gz"
    packed.write_bytes(gzip.compress(SAMPLE)[:-6])
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), str(packed)],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 1
    assert "decompress" in proc.stderr
    assert "Traceback" not in proc.stderr
