import re, csv
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

LOG = Path("data/sample/access.log")
OUT = Path("output/web_findings.csv")
OUT.parent.mkdir(exist_ok=True)

LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) (\S+) "([^"]*)" "([^"]*)"')
SCANNER_UA = ("sqlmap", "nikto", "gobuster", "dirbuster", "dirb", "wfuzz",
              "nmap", "masscan", "acunetix", "nessus", "zgrab", "hydra")
SQLI = re.compile(r"(union\s+select|or\s+1\s*=\s*1|'\s*or\s*'|information_schema|"
                  r"sleep\s*\(|benchmark\s*\(|drop\s+table|;\s*--|'\s*--)", re.I)
LOGIN_PATHS = ("/login", "/wp-login.php", "/admin/login", "/user/login")
SHELL_PATH = re.compile(r"(upload|uploads|files)/.*\.(php|phtml|jsp|aspx?)$|"
                        r"(shell|c99|r57|webshell|cmd)\.(php|jsp|aspx?)$", re.I)
SHELL_QUERY = re.compile(r"(cmd|exec|command)=|whoami|/etc/passwd", re.I)

events, skipped = [], 0
for raw in LOG.read_text(errors="replace").splitlines():
    m = LINE.match(raw)
    if not m:
        skipped += 1
        continue
    ip, ts, method, url, status, size, ref, ua = m.groups()
    t = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
    path, _, query = url.partition("?")
    events.append(dict(ip=ip, t=t, method=method, url=url, path=path,
                       query=unquote_plus(query), status=int(status), ua=ua))

print(f"Lines read: {len(events) + skipped}  parsed: {len(events)}  skipped: {skipped}")

by_ip = defaultdict(list)
for e in events:
    by_ip[e["ip"]].append(e)

findings = []
def add(ip, evs, rule, mitre, sev, note):
    findings.append(dict(first_seen=min(e["t"] for e in evs).strftime("%H:%M:%S"),
                         last_seen=max(e["t"] for e in evs).strftime("%H:%M:%S"),
                         ip=ip, rule=rule, mitre=mitre, severity=sev,
                         count=len(evs), evidence=note))

for ip, evs in by_ip.items():
    # Rule 1: scanning (scanner user-agent or many 404s)
    ua_hits = [e for e in evs if any(s in e["ua"].lower() for s in SCANNER_UA)]
    nf = [e for e in evs if e["status"] == 404]
    if ua_hits:
        add(ip, ua_hits, "Scanner user-agent", "T1595.002", "Medium", ua_hits[0]["ua"][:60])
    if len(nf) >= 20:
        add(ip, nf, "Directory scanning (404 burst)", "T1595.003", "Medium",
            f"{len(nf)} requests returned 404")

    # Rule 2: SQL injection in the URL
    sq = [e for e in evs if SQLI.search(e["query"]) or SQLI.search(unquote_plus(e["path"]))]
    if sq:
        add(ip, sq, "SQL injection attempt", "T1190", "High", sq[0]["url"][:80])

    # Rule 3: login brute force (many POSTs to a login page)
    lp = [e for e in evs if e["method"] == "POST" and e["path"].lower().startswith(LOGIN_PATHS)]
    if len(lp) >= 10:
        codes = defaultdict(int)
        for e in lp:
            codes[e["status"]] += 1
        add(ip, lp, "Login brute force", "T1110.001", "High",
            "status codes: " + ", ".join(f"{k}x{v}" for k, v in sorted(codes.items())))
        # Rule 4: success after brute force (redirect/200 after failures, then admin pages)
        last_login = max(e["t"] for e in lp)
        admin = [e for e in evs if e["path"].lower().startswith("/admin")
                 and e["status"] == 200 and e["t"] >= last_login]
        if admin:
            add(ip, admin, "Admin access after brute force (possible compromise)",
                "T1078", "Critical", f"{admin[0]['path']} returned 200")

    # Rule 5: web shell upload / use
    ws = [e for e in evs if SHELL_PATH.search(e["path"]) or SHELL_QUERY.search(e["query"])
          or (e["method"] == "POST" and "upload" in e["path"].lower())]
    if ws:
        add(ip, ws, "Web shell upload / use", "T1505.003", "Critical",
            f"{ws[0]['method']} {ws[0]['url'][:70]}")

findings.sort(key=lambda f: f["first_seen"])
with OUT.open("w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(findings[0].keys()))
    w.writeheader()
    w.writerows(findings)

print(f"\n{len(findings)} findings written to {OUT}\n")
print(f"{'Time':<9} {'IP':<15} {'Severity':<9} {'MITRE':<10} Rule")
for f in findings:
    print(f"{f['first_seen']:<9} {f['ip']:<15} {f['severity']:<9} {f['mitre']:<10} {f['rule']} ({f['count']})")
print("\nStatus codes for login POSTs per IP (to confirm failure vs success):")
for ip, evs in by_ip.items():
    lp = [e for e in evs if e["method"] == "POST" and e["path"].lower().startswith(LOGIN_PATHS)]
    if lp:
        c = defaultdict(int)
        for e in lp:
            c[e["status"]] += 1
        print(f"  {ip}: {dict(c)}")