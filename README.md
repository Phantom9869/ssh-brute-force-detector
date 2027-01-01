# SSH Brute Force Detector
A Python tool that analyzes Linux auth logs to detect SSH brute force attacks.

## Usage
python3 ssh_detector.py

Choose option 1 for the real auth log (`/var/log/auth.log`, usually needs `sudo`),
option 2 for any log file, or option 3 to generate a sample log and analyze it.
Requires Python 3.9+ and nothing outside the standard library.

You can also skip the prompts and pass the log file on the command line:

```bash
python3 ssh_detector.py /var/log/auth.log
python3 ssh_detector.py auth.log --threshold 10 --window 60 --whitelist 10.0.0.0/8
python3 ssh_detector.py auth.log --quiet --json report.json
```

Options: `-t/--threshold`, `-w/--window MINUTES`, `--whitelist LIST`, `-o/--json PATH`, `-q/--quiet`.
Running with no arguments keeps the interactive prompts.

## How it works
- Parses auth log for repeated failed SSH login attempts
- Counts a timeout before authentication as a failed attempt (no username is logged)
- Counts a refused login (`User root from 203.0.113.9 not allowed because not listed in AllowUsers`, and the DenyUsers, AllowGroups, DenyGroups and locked-account refusals) as a failed attempt, unless the same session already logged an attempt
- Flags IPs that exceed the threshold (default: 5 attempts)
- Flags a likely breach when a login succeeds after failures from the same IP
- Groups several offending IPs from one /24 (IPv4) or /64 (IPv6) as a coordinated cluster
- Recommends UFW firewall commands to block suspicious IPs
- Optionally saves a JSON report

## Supported input
- Timestamps: syslog (`Nov 20 10:00:01`) and ISO-8601 (`2026-11-20T10:00:01`, with optional fraction and UTC offset)
- Addresses: IPv4 and IPv6. An IPv4-mapped IPv6 address (`::ffff:203.0.113.12`) is treated as the IPv4 address, so its attempts are counted with `203.0.113.12` and an IPv4 whitelist entry covers it
- Whitelist: IPs or CIDR ranges, for example `10.0.0.0/8, 2001:db8::/32`
- Unknown-username probes are counted once per attempt, even though sshd logs them twice
- A client that times out before authentication is counted as a failed attempt
- Syslog's folded repeats (`message repeated N times: [ ... ]` and `last message repeated N times`) are counted as N attempts
- Dropbear logs (common on OpenWrt routers and other embedded devices): failed attempts (`Bad password attempt`, `Too-long password attempt`, `Bad PAM password attempt`, `Pubkey auth bad signature`), the once-per-connection `Login attempt for nonexistent user` and `Login attempt with wrong user` notices, and successful password, PAM and pubkey logins. A partial success (`extra auth required`) is not counted as a login
- Gzip-compressed logs, such as rotated auth.log.2.gz files, are decompressed and analysed directly. A damaged gzip file gives a clear error instead of an empty report
- Usernames come from the log, so control characters are escaped before they reach your terminal

## Tests
python3 -m pip install pytest
python3 -m pytest
