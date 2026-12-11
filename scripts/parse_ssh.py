import re, csv, sys
from datetime import datetime

# Syslog has no year. The file's last-modified date (Jan 2018) and 28-day span
# suggest the log starts Dec 2017. This is an assumption: state it in the report.
YEAR = 2017

LINE = re.compile(r'^(\w{3})\s+(\d+)\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+sshd\[(\d+)\]:\s+(.*)$')
PATTERNS = [
    ("failed_password",   re.compile(r'Failed password for (?:invalid user )?(\S+) from (\S+) port')),
    ("accepted_password", re.compile(r'Accepted password for (\S+) from (\S+) port')),
    ("invalid_user",      re.compile(r'Invalid user (.*?) from (\S+)')),
]

src = sys.argv[1] if len(sys.argv) > 1 else "data/raw/SSH.log"
year, prev_month, rows, total = YEAR, None, [], 0

with open(src, errors="replace") as f:
    for line in f:
        total += 1
        m = LINE.match(line)
        if not m:
            continue
        mon, day, t, host, pid, msg = m.groups()
        ts = datetime.strptime(f"{year} {mon} {day} {t}", "%Y %b %d %H:%M:%S")
        if prev_month and ts.month < prev_month:   # December -> January rollover
            year += 1
            ts = ts.replace(year=year)
        prev_month = ts.month
        for event, rx in PATTERNS:
            p = rx.search(msg)
            if p:
                rows.append([ts.isoformat(), pid, event, p.group(1), p.group(2)])
                break

with open("output/ssh_events.csv", "w", newline="") as out:
    w = csv.writer(out)
    w.writerow(["timestamp", "pid", "event", "user", "ip"])
    w.writerows(rows)

print(f"Read {total} lines, extracted {len(rows)} auth events")
