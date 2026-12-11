import pandas as pd

df = pd.read_csv("output/ssh_events.csv", parse_dates=["timestamp"])
ok = df[df.event == "accepted_password"]
fails = df[df.event == "failed_password"]
fail_counts = fails.groupby("ip").size()

prof = ok.groupby("ip").agg(
    logins=("user", "size"),
    accounts=("user", lambda s: ", ".join(sorted(s.unique()))),
    first=("timestamp", "min"),
    last=("timestamp", "max"),
)
prof["failed_attempts_same_ip"] = prof.index.map(lambda i: int(fail_counts.get(i, 0)))
prof = prof.sort_values("logins", ascending=False)

print(prof.to_string())
prof.to_csv("output/accepted_logins_profile.csv")
print(f"\nIPs with accepted logins: {len(prof)}")
print(f"Of those, IPs that also had failed attempts: {(prof.failed_attempts_same_ip > 0).sum()}")