import pandas as pd

THRESHOLD = 20   # failed attempts from one IP before it is flagged
COLS = ["first_seen", "last_seen", "source", "ip", "stage", "mitre", "severity", "events", "detail"]

df = pd.read_csv("output/ssh_events.csv", parse_dates=["timestamp"])
fails = df[df.event == "failed_password"]
ok = df[df.event == "accepted_password"]

print(f"Failed attempts : {len(fails)} from {fails.ip.nunique()} unique IPs")
print(f"Accepted logins : {len(ok)} from {ok.ip.nunique()} unique IPs")

rows = []
for ip, g in fails.groupby("ip"):
    if len(g) < THRESHOLD:
        continue
    users = g.user.nunique()
    if users >= 10:
        stage, mitre = "Password spraying / user enumeration", "T1110.003"
    else:
        stage, mitre = "SSH brute force", "T1110.001"
    sev = "High" if len(g) >= 100 else "Medium"
    rows.append([g.timestamp.min(), g.timestamp.max(), "ssh", ip, stage, mitre, sev,
                 len(g), f"{users} distinct usernames tried"])
    # Did this IP log in successfully after it started failing?
    hit = ok[(ok.ip == ip) & (ok.timestamp >= g.timestamp.min())]
    if not hit.empty:
        rows.append([hit.timestamp.min(), hit.timestamp.max(), "ssh", ip,
                     "Successful login after brute force", "T1078", "Critical",
                     len(hit), "accounts: " + ", ".join(sorted(hit.user.unique()))])

out = pd.DataFrame(rows, columns=COLS).sort_values("events", ascending=False)
out.to_csv("output/ssh_findings.csv", index=False)

brute = out[out.stage != "Successful login after brute force"]
comp = out[out.stage == "Successful login after brute force"]
print(f"\nIPs flagged as brute force / spraying : {len(brute)}")
print(f"IPs with a successful login afterwards: {len(comp)}")

print("\nTop 10 attacking IPs:")
print(brute.head(10)[["ip", "stage", "severity", "events", "detail"]].to_string(index=False))

print("\nSuccessful logins after brute force:")
if comp.empty:
    print("None found")
else:
    print(comp[["ip", "first_seen", "severity", "events", "detail"]].to_string(index=False))