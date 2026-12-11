import csv
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SRC = Path("output/web_findings.csv")
rows = list(csv.DictReader(SRC.open()))

def secs(t):
    h, m, s = map(int, t.split(":"))
    return h * 3600 + m * 60 + s

colors = {"Medium": "#EF9F27", "High": "#E24B4A", "Critical": "#7A1F1F"}
rows.sort(key=lambda r: secs(r["first_seen"]))
t0 = secs(rows[0]["first_seen"])

fig, ax = plt.subplots(figsize=(11, 4.5))
for i, r in enumerate(rows):
    a = (secs(r["first_seen"]) - t0) / 60
    b = (secs(r["last_seen"]) - t0) / 60
    ax.barh(i, max(b - a, 0.4), left=a, color=colors[r["severity"]], height=0.55)
    ax.text(max(b, a + 0.4) + 0.6, i,
            f'{r["first_seen"]}  {r["mitre"]}  ({r["count"]})', va="center", fontsize=8)
ax.set_yticks(range(len(rows)))
ax.set_yticklabels([r["rule"] for r in rows], fontsize=8)
ax.invert_yaxis()
ax.set_xlabel(f"Minutes after first activity ({rows[0]['first_seen']})")
ax.set_title(f"Web attack timeline - source {rows[0]['ip']}")
ax.set_xlim(0, (secs(rows[-1]["last_seen"]) - t0) / 60 + 20)
handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in colors.values()]
ax.legend(handles, colors.keys(), title="Severity", loc="lower left", fontsize=8)
plt.tight_layout()
plt.savefig("output/timeline.png", dpi=200)

# MITRE ATT&CK table: web findings plus the SSH detections from Step 6
tactic = {"T1595.002": "Reconnaissance", "T1595.003": "Reconnaissance",
          "T1190": "Initial Access", "T1110.001": "Credential Access",
          "T1110.003": "Credential Access", "T1078": "Initial Access / Persistence",
          "T1505.003": "Persistence"}
table = [(r["first_seen"], r["rule"], r["mitre"], tactic.get(r["mitre"], ""), r["severity"])
         for r in rows]
table += [("(28 days)", "SSH brute force (108 IPs)", "T1110.001", "Credential Access", "High/Medium"),
          ("(28 days)", "SSH password spraying (90 IPs)", "T1110.003", "Credential Access", "High/Medium")]
with open("output/mitre_table.csv", "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["Time", "Activity", "Technique", "Tactic", "Severity"])
    w.writerows(table)

print(f"{'Time':<10} {'Technique':<10} {'Tactic':<28} {'Severity':<12} Activity")
for t, a, m, tc, sv in table:
    print(f"{t:<10} {m:<10} {tc:<28} {sv:<12} {a}")
print("\nSaved output/timeline.png and output/mitre_table.csv")