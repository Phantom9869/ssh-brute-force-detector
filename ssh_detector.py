# ssh_brute_detector.py
from __future__ import annotations

import re
import gzip
import zlib
import json
import sys
import argparse
import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

# ── Data ──────────────────────────────────────────────────────────────

@dataclass
class Attempt:
    timestamp: datetime
    ip:        str
    user:      str
    port:      int
    success:   bool
    pid:       str | None = None   # sshd process id, when the line carries one
    probe:     bool = False        # an "Invalid user" notice rather than a password try
    epilogue:  bool = False        # preauth disconnect/close, often after a Failed line
    repeats:   int = 1             # messages folded into this line by syslog
    summary:   bool = False        # came from a syslog "message repeated" line
    refusal:   bool = False        # a "User ... not allowed because" refusal
    dropbear:  bool = False        # logged by Dropbear rather than OpenSSH

@dataclass
class IPReport:
    ip:       str
    attempts: list[Attempt] = field(default_factory=list)

    @property
    def failed(self) -> int:
        return sum(a.repeats for a in self.attempts if not a.success)

    @property
    def succeeded(self) -> int:
        return sum(a.repeats for a in self.attempts if a.success)

    @property
    def usernames(self) -> set[str]:
        return {a.user for a in self.attempts if not a.success}

    @property
    def first_seen(self) -> datetime:
        return min(a.timestamp for a in self.attempts)

    @property
    def last_seen(self) -> datetime:
        return max(a.timestamp for a in self.attempts)

    @property
    def duration(self) -> timedelta:
        return self.last_seen - self.first_seen

    @property
    def rate_per_min(self) -> float:
        mins = self.duration.total_seconds() / 60
        return round(self.failed / mins, 1) if mins > 0 else float(self.failed)

    @property
    def subnet(self) -> str:
        """The /24 (IPv4) or /64 (IPv6) the address belongs to."""
        prefix = 24 if ipaddress.ip_address(self.ip).version == 4 else 64
        return str(ipaddress.ip_network(f"{self.ip}/{prefix}", strict=False))

    @property
    def breach_likely(self) -> bool:
        """A success that arrived after at least one failure = probable breach.

        Any later success counts, not only the first one: an IP that logged in
        normally earlier in the day and was brute forced afterwards still shows
        a success following the failures.
        """
        failures  = [a for a in self.attempts if not a.success]
        successes = [a for a in self.attempts if a.success]
        if not failures or not successes:
            return False
        return max(s.timestamp for s in successes) > min(f.timestamp for f in failures)

def _unmap(addr):
    """Return the IPv4 address behind an IPv4-mapped IPv6 address.

    sshd on a dual-stack socket can log an IPv4 client as ``::ffff:a.b.c.d``.
    That is the same host as ``a.b.c.d``, so it is stored and compared as IPv4.
    """
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _unmap_network(entry: str):
    """Parse a whitelist entry, turning a mapped-IPv6 range into IPv4.

    ``::ffff:10.0.0.0/104`` covers the same hosts as ``10.0.0.0/8``. A mapped
    prefix shorter than /96 also spans addresses that are not mapped, so it is
    left as IPv6.
    """
    net = ipaddress.ip_network(entry, strict=False)
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped is not None:
        base = net.network_address.ipv4_mapped
        return ipaddress.ip_network(f"{base}/{net.prefixlen - 96}", strict=False)
    return net


def is_whitelisted(ip: str, whitelist: set[str]) -> bool:
    """True if ip equals, or falls inside, any whitelist entry (address or CIDR)."""
    addr = _unmap(ipaddress.ip_address(ip))
    for entry in whitelist:
        net = _unmap_network(entry)
        if net.version == addr.version and addr in net:
            return True
    return False

@dataclass
class ScanResult:
    log_file:    str
    threshold:   int
    scanned_at:  datetime
    total_lines: int
    reports:     dict[str, IPReport]
    whitelist:   set[str]

    @property
    def suspicious(self) -> list[IPReport]:
        return sorted(
            [r for ip, r in self.reports.items()
             if r.failed >= self.threshold and not is_whitelisted(ip, self.whitelist)],
            key=lambda r: r.failed, reverse=True,
        )

    @property
    def breaches(self) -> list[IPReport]:
        return [r for r in self.suspicious if r.breach_likely]

    @property
    def subnet_clusters(self) -> dict[str, list[str]]:
        """Multiple IPs from the same /24 (IPv4) or /64 (IPv6) = likely coordinated attack."""
        clusters: dict[str, list[str]] = defaultdict(list)
        for r in self.suspicious:
            clusters[r.subnet].append(r.ip)
        return {s: ips for s, ips in clusters.items() if len(ips) > 1}

    def to_dict(self) -> dict:
        return {
            "log_file":         self.log_file,
            "scanned_at":       self.scanned_at.isoformat(),
            "total_lines":      self.total_lines,
            "threshold":        self.threshold,
            "suspicious_count": len(self.suspicious),
            "breach_count":     len(self.breaches),
            "ips": [
                {
                    "ip":            r.ip,
                    "failed":        r.failed,
                    "succeeded":     r.succeeded,
                    "usernames":     sorted(r.usernames),
                    "first_seen":    r.first_seen.isoformat(),
                    "last_seen":     r.last_seen.isoformat(),
                    "rate_per_min":  r.rate_per_min,
                    "breach_likely": r.breach_likely,
                }
                for r in self.suspicious
            ],
            "subnet_clusters": self.subnet_clusters,
        }

# ── Log parsing ───────────────────────────────────────────────────────

# Handles syslog stamps ("Jan  5 14:23:01", "Jan 15 14:23:01") and ISO-8601
# stamps ("2026-04-20T10:00:01", with optional fraction and UTC offset), as
# written by rsyslog's RFC 3339 template and journald exports.
_TS = (
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

_PID_RE = re.compile(r"(?:sshd(?:-session)?|dropbear)\[(\d+)\]")

_FAILED_RE   = re.compile(_TS + r".*Failed (?:password|publickey|keyboard-interactive(?:/\w+)?|none) for (?:invalid user )?(\S+) from ([0-9A-Fa-f:.]+) port (\d+)")
_INVALID_RE  = re.compile(_TS + r".*Invalid user (\S+) from ([0-9A-Fa-f:.]+)(?:\s+port (\d+))?")
_ACCEPTED_RE = re.compile(_TS + r".*Accepted (?:password|publickey|keyboard-interactive(?:/\w+)?|none) for (\S+) from ([0-9A-Fa-f:.]+) port (\d+)")
# sshd refuses a login outright when the account is blocked by AllowUsers,
# DenyUsers, AllowGroups, DenyGroups, or the account is locked.
# No password is ever checked, so none of the Failed lines appear.
_NOT_ALLOWED_RE = re.compile(
    _TS + r".*\bUser (\S+) from ([0-9A-Fa-f:.]+) not allowed because "
)
# sshd logs this when a client stalls before sending any credentials.
# The address comes before the port, and there is no username.
_TIMEOUT_RE  = re.compile(_TS + r".*Timeout before authentication for ([0-9A-Fa-f:.]+) port (\d+)")
# A client that drops during preauth. "Disconnected from user" without
# "authenticating" or "invalid" is a normal logout and must not match.
_DISCONNECT_USER_RE = re.compile(
    _TS + r".*(?:Disconnected from|Connection (?:closed|reset) by) "
    r"(?:authenticating|invalid) user (\S+) ([0-9A-Fa-f:.]+) port (\d+)"
)
_DISCONNECT_HOST_RE = re.compile(
    _TS + r".*(?:Disconnected from|Connection (?:closed|reset) by) "
    r"([0-9A-Fa-f:.]+) port (\d+) \[preauth\]"
)

_ISO_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(Z|[+-]\d{2}:?\d{2})?$"
)

def _parse_ts(raw: str, now: datetime | None = None) -> datetime | None:
    """
    Turn a log timestamp into a naive local datetime, or None if it can't be read.

    Syslog stamps carry no year, so assume the current one, falling back to the
    previous year when that would put the entry in the future (a December line
    read in January) or the date doesn't exist (Feb 29 in a non-leap year).
    """
    now = now or datetime.now()
    raw = raw.strip()

    m = _ISO_RE.match(raw)
    if m:
        date, clock, tz = m.groups()
        if tz == "Z":
            tz = "+00:00"
        elif tz and ":" not in tz:
            tz = tz[:3] + ":" + tz[3:]
        try:
            parsed = datetime.fromisoformat(f"{date}T{clock}{tz or ''}")
        except ValueError:
            return None
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone().replace(tzinfo=None)
        return parsed

    normalized = " ".join(raw.split())   # collapse "Jan  5" -> "Jan 5"
    for year in (now.year, now.year - 1):
        try:
            parsed = datetime.strptime(f"{year} {normalized}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        if parsed <= now + timedelta(days=1):
            return parsed
    return None

def _attempt(ts_str: str, user: str, ip: str, port: int, success: bool, line: str, *, probe: bool) -> Attempt | None:
    ts = _parse_ts(ts_str)
    if ts is None:
        return None
    try:
        # reject junk, normalise IPv6, and fold ::ffff:a.b.c.d into a.b.c.d
        ip = str(_unmap(ipaddress.ip_address(ip)))
    except ValueError:
        return None
    pid = _PID_RE.search(line)
    return Attempt(
        ts, ip, user, port, success,
        pid=pid.group(1) if pid else None,
        probe=probe,
    )


# rsyslog's repeated-message reduction (and sysklogd's "last message repeated")
# folds identical consecutive lines into one summary line. The bracketed form
# repeats the original message, so it can be expanded back into that many tries.
_REPEATED_RE = re.compile(
    _TS + r".*?\bmessage repeated (\d+) times: \[\s?(.*)\s?\]\s*$"
)
_LAST_REPEATED_RE = re.compile(
    _TS + r".*?\blast message repeated (\d+) times\s*$"
)
_MAX_REPEATS = 1_000_000


def _expand_repeated(lines: list[str]) -> list[tuple[str, int, bool]]:
    """Pair each log line with how many messages it stands for.

    "message repeated N times: [ MSG ]" becomes MSG with a count of N.
    "last message repeated N times" carries no text, so the line before it is
    counted N more times.
    """
    out: list[tuple[str, int, bool]] = []
    for line in lines:
        m = _REPEATED_RE.search(line)
        if m:
            # Keep the original prefix (timestamp, host, sshd[pid]) so the
            # rebuilt line parses exactly like the message it stands for.
            marker = line.rfind("message repeated", 0, m.start(2))
            prefix = line[:marker]
            rebuilt = prefix + m.group(3)
            out.append((rebuilt, min(int(m.group(2)), _MAX_REPEATS), True))
            continue
        m = _LAST_REPEATED_RE.search(line)
        if m:
            if out:
                prev, n, summ = out[-1]
                out[-1] = (prev, n + min(int(m.group(2)), _MAX_REPEATS), summ)
            continue
        out.append((line, 1, False))
    return out


def _parse_line(line: str) -> Attempt | None:
    if "dropbear[" in line:
        return _parse_dropbear_line(line)
    for pattern, success in (
        (_FAILED_RE,   False),
        (_INVALID_RE,  False),
        (_ACCEPTED_RE, True),
    ):
        m = pattern.search(line)
        if m:
            port = int(m.group(4)) if m.group(4) else 22
            return _attempt(
                m.group(1), m.group(2), m.group(3), port, success, line,
                probe=pattern is _INVALID_RE,
            )
    m = _NOT_ALLOWED_RE.search(line)
    if m:
        a = _attempt(
            m.group(1), m.group(2), m.group(3), 22, False, line,
            probe=False,
        )
        if a is not None:
            a.refusal = True
        return a
    m = _TIMEOUT_RE.search(line)
    if m:
        return _attempt(
            m.group(1), "(unknown)", m.group(2), int(m.group(3)), False, line,
            probe=False,
        )
    m = _DISCONNECT_USER_RE.search(line)
    if m:
        a = _attempt(
            m.group(1), m.group(2), m.group(3), int(m.group(4)), False, line,
            probe=False,
        )
        if a is not None:
            a.epilogue = True
        return a
    m = _DISCONNECT_HOST_RE.search(line)
    if m:
        a = _attempt(
            m.group(1), "(unknown)", m.group(2), int(m.group(3)), False, line,
            probe=False,
        )
        if a is not None:
            a.epilogue = True
        return a
    return None

# Dropbear, the SSH server common on OpenWrt routers and embedded devices,
# writes different messages from OpenSSH, and puts the client address and
# port together as IP:PORT (IPv6 addresses are not bracketed).
_DROPBEAR_FAILED_RE = re.compile(
    _TS + r".*\bdropbear\[\d+\]: (?:Bad password attempt|Too-long password attempt"
    r"|Bad PAM password attempt) for '(.+)' from (\S+)\s*$"
)
_DROPBEAR_PUBKEY_BAD_RE = re.compile(
    _TS + r".*\bdropbear\[\d+\]: Pubkey auth bad signature for '(.+)' with key .+ from (\S+)\s*$"
)
# Logged once per connection, before the password tries for that user.
_DROPBEAR_PROBE_RE = re.compile(
    _TS + r".*\bdropbear\[\d+\]: (?:Login attempt for nonexistent user"
    r"(?: '([^']+)')?|Login attempt with wrong user ([^ ']+)) from (\S+)\s*$"
)
_DROPBEAR_OK_RE = re.compile(
    _TS + r".*\bdropbear\[\d+\]: (?:Password auth succeeded|PAM password auth succeeded"
    r"|Pubkey auth succeeded) for '(.+)' .*\bfrom (\S+?)(, extra auth required)?\s*$"
)


def _split_dropbear_addr(text: str) -> tuple[str, int] | None:
    """Split Dropbear's IP:PORT into (address, port), or None if it is not one.

    An IPv6 address holds colons of its own, so the port is whatever follows
    the last colon, and the address is only accepted if it parses.
    """
    host, sep, port_text = text.rpartition(":")
    if not sep or not port_text.isascii() or not port_text.isdigit():
        return None
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return None
    return host, int(port_text)


def _parse_dropbear_line(line: str) -> Attempt | None:
    if "dropbear[" not in line:
        return None
    for pattern, success, probe in (
        (_DROPBEAR_FAILED_RE, False, False),
        (_DROPBEAR_PUBKEY_BAD_RE, False, False),
        (_DROPBEAR_PROBE_RE, False, True),
        (_DROPBEAR_OK_RE, True, False),
    ):
        m = pattern.search(line)
        if not m:
            continue
        # A partial success still needs another factor, so it is not a login.
        if success and m.group(4):
            return None
        if pattern is _DROPBEAR_PROBE_RE:
            # Group 2: quoted name on older builds. Group 3: the "wrong user" name.
            user = m.group(2) or m.group(3) or "(unknown)"
            addr = m.group(4)
        else:
            user, addr = m.group(2), m.group(3)
        where = _split_dropbear_addr(addr)
        if where is None:
            return None
        attempt = _attempt(m.group(1), user, where[0], where[1], success, line, probe=probe)
        if attempt is not None:
            attempt.dropbear = True
        return attempt
    return None


# ── Core ──────────────────────────────────────────────────────────────

def _read_log_text(path: Path) -> str:
    """Read a log as text, decompressing it first when it is gzip-compressed.

    Rotated logs such as auth.log.2.gz are gzip files. Read as plain text
    they decode to junk, so every line is skipped and the report says no
    suspicious IPs were found. Gzip is recognised by its magic bytes, not
    the file name, so a compressed log saved under any name still works.
    """
    raw = path.read_bytes()
    if raw.startswith(b"\x1f\x8b"):
        try:
            raw = gzip.decompress(raw)
        except (OSError, EOFError, ValueError, zlib.error) as exc:
            raise ValueError(
                f"Could not decompress gzip log '{path}': {exc}"
            ) from None
    # Logs can hold stray non-UTF-8 bytes (attackers control usernames), so
    # decode leniently rather than crash on the first one.
    return raw.decode("utf-8", errors="replace")


def analyze_log(
    log_file:    str,
    threshold:   int = 5,
    whitelist:   set[str] | None = None,
    time_window: int | None = None,
) -> ScanResult:
    """
    Parse an SSH auth log and return a structured ScanResult.

    Args:
        log_file:    Path to log file (auth.log, syslog, journald export).
        threshold:   Min failed attempts before an IP is flagged suspicious.
        whitelist:   IPs or CIDR ranges to ignore (jump host, monitoring, office network).
        time_window: Only count attempts within the last N minutes.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
        raise ValueError("Threshold must be an integer of at least 1.")
    if time_window is not None and (
        isinstance(time_window, bool) or not isinstance(time_window, int) or time_window < 1
    ):
        raise ValueError("Time window must be a positive number of minutes.")
    whitelist = set(whitelist or ())
    for entry in whitelist:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise ValueError(f"Invalid whitelist entry (expected IP or CIDR): '{entry}'") from None
    if not isinstance(log_file, (str, Path)) or not str(log_file).strip():
        raise ValueError("Log file path cannot be blank.")
    reports: dict[str, IPReport] = {}

    try:
        lines = _read_log_text(Path(log_file)).splitlines()
    except FileNotFoundError:
        raise FileNotFoundError(f"Log file not found: '{log_file}'") from None
    except PermissionError:
        raise PermissionError(
            f"Permission denied reading '{log_file}' (try sudo, or copy the log first)"
        ) from None
    except IsADirectoryError:
        raise IsADirectoryError(f"'{log_file}' is a directory, not a log file") from None

    cutoff = datetime.now() - timedelta(minutes=time_window) if time_window else None

    parsed = []
    for line, repeats, summary in _expand_repeated(lines):
        attempt = _parse_line(line)
        if attempt is not None:
            attempt.repeats = repeats
            attempt.summary = summary
            parsed.append(attempt)

    # sshd logs a probe of an unknown account twice: "Invalid user X from ..."
    # and then "Failed password for invalid user X from ..." for each try. Count
    # the password failures and drop the notice they already account for.
    tried = {(a.pid, a.ip, a.user) for a in parsed
             if not a.probe and not a.success and not a.epilogue}
    # Dropbear's nonexistent-user notice names no user, so it is matched to
    # the password tries of the same connection (same process id) instead.
    db_tried = {(a.pid, a.ip) for a in parsed
                if a.dropbear and not a.probe and not a.success and a.pid}
    parsed = [
        a for a in parsed
        if not (a.probe and (
            (a.pid, a.ip) in db_tried if a.dropbear
            else (a.pid, a.ip, a.user) in tried
        ))
    ]

    # A refused account (AllowUsers, DenyUsers, locked account, ...) may be
    # logged in the same session as an "Invalid user" notice or a Failed
    # line. Count the refusal only when nothing else in that session was.
    session_keys = {(a.pid, a.ip) for a in parsed if not a.refusal and a.pid}
    user_keys = {(a.pid, a.ip, a.user) for a in parsed if not a.refusal}
    kept_refusals = []
    for a in parsed:
        if a.refusal:
            if a.pid and (a.pid, a.ip) in session_keys:
                continue
            if not a.pid and (a.pid, a.ip, a.user) in user_keys:
                continue
        kept_refusals.append(a)
    parsed = kept_refusals

    # A preauth disconnect is often logged after Failed/Invalid lines for
    # the same session. Keep it only when it is the only evidence of the try.
    counted_keys = {(a.pid, a.ip, a.user) for a in parsed if not a.epilogue}
    counted_sessions = {(a.pid, a.ip) for a in parsed if not a.epilogue and a.pid}
    kept = []
    seen_epilogue: dict = {}
    for a in parsed:
        if a.epilogue:
            if (a.pid, a.ip, a.user) in counted_keys:
                continue
            if a.pid and (a.pid, a.ip) in counted_sessions:
                continue
            key = (a.pid, a.ip) if a.pid else (a.pid, a.ip, a.user, a.timestamp)
            if key in seen_epilogue:
                # A syslog "message repeated" line for the same disconnect
                # stands for more drops, so add its count to the kept one.
                # Two differently worded disconnect lines are still one drop.
                if a.summary:
                    seen_epilogue[key].repeats += a.repeats
                continue
            seen_epilogue[key] = a
        kept.append(a)
    parsed = kept

    for attempt in parsed:
        if cutoff and attempt.timestamp < cutoff:
            continue
        if attempt.ip not in reports:
            reports[attempt.ip] = IPReport(ip=attempt.ip)
        reports[attempt.ip].attempts.append(attempt)

    return ScanResult(
        log_file=log_file,
        threshold=threshold,
        scanned_at=datetime.now(),
        total_lines=len(lines),
        reports=reports,
        whitelist=whitelist,
    )

# ── Display ───────────────────────────────────────────────────────────

_W = 62

def safe(text: str, limit: int = 64) -> str:
    """
    Make attacker-controlled text (usernames come straight from the log) safe
    to print: control characters, including ESC, are shown as \\xNN escapes so
    they can't rewrite the terminal, and very long values are truncated.
    """
    out = "".join(
        c if c.isprintable() else f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}"
        for c in text
    )
    return out if len(out) <= limit else out[: limit - 1] + "…"

def display(result: ScanResult) -> None:
    print(f"\n{'─'*_W}")
    print(f"  SSH Brute Force Detector")
    print(f"  Log     : {safe(result.log_file, 200)}")
    print(f"  Lines   : {result.total_lines:,}")
    print(f"  Scanned : {result.scanned_at.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Thresh  : ≥{result.threshold} failed attempts")
    print(f"{'─'*_W}\n")

    suspicious = result.suspicious
    if not suspicious:
        print("  ✅ No suspicious IPs found.\n")
        return

    # ── Summary table ──
    ipw = max(18, *(len(r.ip) for r in suspicious))   # IPv6 addresses are wider
    print(f"  {'IP':<{ipw}} {'FAILS':>6} {'OK':>4} {'RATE/min':>9}  STATUS")
    print(f"  {'─'*(_W-2)}")
    for r in suspicious:
        tag = "🔴 BREACH " if r.breach_likely else "⚠️  SUSPECT"
        print(f"  {r.ip:<{ipw}} {r.failed:>6} {r.succeeded:>4} {r.rate_per_min:>8.1f}  {tag}")

    # ── Per-IP detail ──
    print(f"\n{'─'*_W}")
    print("  DETAIL\n")
    for r in suspicious:
        span  = str(r.duration).split(".")[0]
        users = ", ".join(safe(u) for u in sorted(r.usernames)) or "—"
        print(f"  ▸ {r.ip}")
        print(f"    Usernames tried : {users}")
        print(f"    First seen      : {r.first_seen.strftime('%b %d %H:%M:%S')}")
        print(f"    Last seen       : {r.last_seen.strftime('%b %d %H:%M:%S')}")
        print(f"    Attack window   : {span}")
        if r.breach_likely:
            print(f"    🔴 Successful login after failures — investigate immediately!")
        print(f"    Block cmd       : sudo ufw deny from {r.ip}\n")

    # ── Subnet clusters ──
    clusters = result.subnet_clusters
    if clusters:
        print(f"{'─'*_W}")
        print("  COORDINATED CLUSTERS (multiple IPs from same /24)\n")
        for subnet, ips in clusters.items():
            print(f"  ▸ {subnet}  ({len(ips)} IPs)")
            for ip in ips:
                print(f"      {ip}")
            print(f"    Block subnet : sudo ufw deny from {subnet}\n")

    # ── Breach summary ──
    if result.breaches:
        print(f"{'─'*_W}")
        print(f"  🔴 LIKELY BREACHES ({len(result.breaches)})\n")
        for r in result.breaches:
            print(f"    {r.ip}  —  {r.succeeded} login(s) succeeded after {r.failed} failures")
        print()

    # ── Footer ──
    print(f"{'─'*_W}")
    print(f"  Suspicious IPs  : {len(suspicious)}")
    print(f"  Likely breaches : {len(result.breaches)}")
    print(f"  Subnet clusters : {len(clusters)}")
    print(f"{'─'*_W}\n")

# ── Sample log generator ──────────────────────────────────────────────

def generate_sample_log(path: str = "sample_auth.log") -> None:
    """Write a realistic auth.log that exercises every detector feature."""
    now = datetime.now()
    def ts(minutes_ago: int = 0) -> str:
        return (now - timedelta(minutes=minutes_ago)).strftime("%b %d %H:%M:%S")

    entries: list[str] = []

    # 1. Classic brute force: 20 attempts on root from one IP
    for i in range(20):
        entries.append(
            f"{ts(60 - i*2)} server sshd[1001]: Failed password for root "
            f"from 192.168.1.50 port 54321 ssh2"
        )
    # 2. Distributed attack: 3 IPs from the same /24, 6 failures each → subnet cluster
    for j in range(3):
        for i in range(6):
            entries.append(
                f"{ts(45 - i - j*7)} server sshd[1002]: Failed password for admin "
                f"from 10.0.0.{100+j} port 12345 ssh2"
            )
    # 3. Invalid user probing
    for i in range(8):
        entries.append(
            f"{ts(30 - i)} server sshd[1003]: Invalid user deploy "
            f"from 172.16.0.99 port 44444"
        )
    # 4. Breach: 6 failures then a successful login
    for i in range(6):
        entries.append(
            f"{ts(15 - i)} server sshd[1004]: Failed password for alice "
            f"from 203.0.113.42 port 9999 ssh2"
        )
    entries.append(
        f"{ts(8)} server sshd[1004]: Accepted password for alice "
        f"from 203.0.113.42 port 9999 ssh2"
    )
    # 5. Legitimate user: 1 typo then success (stays below threshold)
    entries.append(f"{ts(3)} server sshd[1005]: Failed password for bob from 198.51.100.1 port 11111 ssh2")
    entries.append(f"{ts(2)} server sshd[1005]: Accepted password for bob from 198.51.100.1 port 11111 ssh2")

    Path(path).write_text("\n".join(entries) + "\n")
    print(f"  Sample log → '{path}'  ({len(entries)} lines)\n")

# ── JSON export ───────────────────────────────────────────────────────

def save_report(result: ScanResult, path: str, quiet: bool = False) -> None:
    dest = Path(path)
    if dest.is_dir():
        raise IsADirectoryError(f"'{path}' is a directory, not a file")
    dest.write_text(json.dumps(result.to_dict(), indent=2))
    if not quiet:
        print(f"  JSON report saved → '{path}'")

# ── Entry point ───────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh_detector.py",
        description="Detect SSH brute force attacks in a Linux auth log.",
    )
    parser.add_argument("log", help="path to the log file (auth.log, secure, journald export)")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                        help="failed attempts before an IP is flagged (default: 5)")
    parser.add_argument("-w", "--window", type=int, default=None, metavar="MINUTES",
                        help="only count attempts from the last MINUTES minutes")
    parser.add_argument("--whitelist", default="", metavar="LIST",
                        help="comma-separated IPs or CIDRs to ignore, e.g. 10.0.0.0/8,192.0.2.1")
    parser.add_argument("-o", "--json", default=None, metavar="PATH",
                        help="also save the report as JSON to PATH")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="do not print the report (useful with --json)")
    return parser


def run_cli(argv: list[str]) -> int:
    """Non-interactive mode: analyse the log named on the command line."""
    args = build_parser().parse_args(argv)
    try:
        result = analyze_log(
            args.log,
            threshold=args.threshold,
            whitelist=set(ip.strip() for ip in args.whitelist.split(",") if ip.strip()) or None,
            time_window=args.window,
        )
        if not args.quiet:
            display(result)
        if args.json:
            save_report(result, args.json, quiet=args.quiet)
        return 0
    except (OSError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    """Interactive prompt, or command-line mode when arguments are given.

    Returns a process exit code.
    """
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv:
        try:
            return run_cli(argv)
        except KeyboardInterrupt:
            print()
            return 130
    try:
        print("SSH Brute Force Detector")
        print("  1. /var/log/auth.log")
        print("  2. Custom log file")
        print("  3. Generate sample log + analyze")
        choice = input("\nChoose (1/2/3): ").strip()

        if choice == "1":
            log = "/var/log/auth.log"
        elif choice == "2":
            log = input("Log file path: ").strip()
        elif choice == "3":
            log = "sample_auth.log"
            generate_sample_log(log)
        else:
            print("Invalid choice.")
            return 1

        thresh_raw = input("Threshold      [5]: ").strip()
        win    = input("Time window mins (blank = all): ").strip()
        wl     = input("Whitelist IPs/CIDRs, comma-separated (blank = none): ").strip()
        out    = input("Save JSON report to (blank = skip): ").strip() or None

        thresh = int(thresh_raw or 5)
        result = analyze_log(
            log,
            threshold=thresh,
            whitelist=set(ip.strip() for ip in wl.split(",") if ip.strip()) if wl else None,
            time_window=int(win) if win else None,
        )
        display(result)
        if out:
            save_report(result, out)
        return 0
    except (EOFError, KeyboardInterrupt):
        print()
        return 130
    except (OSError, ValueError) as e:
        print(f"Error: {e}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
