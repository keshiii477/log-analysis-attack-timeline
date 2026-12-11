"""Generate a SYNTHETIC Apache access log containing a simulated attack.
All IPs are RFC 5737 documentation ranges. No real system is involved."""
import random
from datetime import datetime, timedelta

random.seed(42)
DAY = datetime(2026, 3, 14)
ATTACKER = "198.51.100.23"
NORMAL_IPS = [f"203.0.113.{i}" for i in range(1, 41)]
PAGES = ["/", "/index.html", "/products.php?id=1", "/products.php?id=2",
         "/about.html", "/contact.html", "/login", "/css/site.css"]
AGENTS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
          "Mozilla/5.0 (X11; Linux x86_64)",
          "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)"]
lines = []

def add(ts, ip, method, path, status, size, agent):
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    lines.append((ts, f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'))

# 1. Normal traffic, 09:00-18:00
for _ in range(1500):
    ts = DAY + timedelta(hours=9, seconds=random.randint(0, 9 * 3600))
    add(ts, random.choice(NORMAL_IPS), "GET", random.choice(PAGES),
        random.choices([200, 404], [97, 3])[0], random.randint(500, 9000), random.choice(AGENTS))

# 2. Recon: directory scanning at 10:02
t = DAY + timedelta(hours=10, minutes=2)
for p in ["/admin/", "/phpmyadmin/", "/.git/config", "/backup.zip", "/wp-login.php",
          "/config.php", "/server-status", "/.env", "/test/", "/old/"] * 6:
    t += timedelta(seconds=random.randint(1, 3))
    add(t, ATTACKER, "GET", p, 403 if p == "/admin/" else 404, 196, "Nikto/2.5.0")

# 3. SQL injection at 10:15
t = DAY + timedelta(hours=10, minutes=15)
for payload in ["1'", "1%27%20OR%20%271%27%3D%271",
                "1%20UNION%20SELECT%20username,password%20FROM%20users--",
                "1%20AND%20SLEEP(5)--", "1%20UNION%20SELECT%20NULL,version()--"]:
    t += timedelta(seconds=random.randint(5, 20))
    add(t, ATTACKER, "GET", f"/products.php?id={payload}",
        500 if payload == "1'" else 200, random.randint(300, 4000), "sqlmap/1.8")

# 4. Login brute force at 10:40, success on the 41st try
t = DAY + timedelta(hours=10, minutes=40)
for _ in range(40):
    t += timedelta(seconds=random.randint(1, 4))
    add(t, ATTACKER, "POST", "/login", 401, 512, "python-requests/2.31")
t += timedelta(seconds=3)
add(t, ATTACKER, "POST", "/login", 200, 1024, "python-requests/2.31")

# 5. Post-compromise: admin access and web shell at 10:48
t = DAY + timedelta(hours=10, minutes=48)
ua = AGENTS[0]
add(t, ATTACKER, "GET", "/admin/", 200, 2048, ua)
add(t + timedelta(seconds=30), ATTACKER, "POST", "/admin/upload.php", 200, 150, ua)
add(t + timedelta(seconds=75), ATTACKER, "GET", "/uploads/shell.php?cmd=whoami", 200, 20, ua)
add(t + timedelta(seconds=90), ATTACKER, "GET", "/uploads/shell.php?cmd=cat%20/etc/passwd", 200, 900, ua)

lines.sort(key=lambda x: x[0])
with open("data/sample/access.log", "w") as f:
    for _, line in lines:
        f.write(line + "\n")
print(f"Wrote {len(lines)} lines")