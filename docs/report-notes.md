# Report notes

## Step log
- Installed Git 2.56.1, Python 3.14.4, pandas 3.0.2, matplotlib 3.10.8 (Windows)
- Created GitHub repo log-analysis-attack-timeline and cloned it locally
- Downloaded Loghub OpenSSH dataset (SSH.tar.gz, 4.4 MB; extracted SSH.log, 71 MB, 655,147 lines) from Zenodo via the Loghub GitHub page
- Note: SSH log has no year in its timestamps (e.g. "Dec 10 06:55:46"), so a year must be assumed during parsing
- Generated a synthetic Apache access log with scripts/generate_web_logs.py (random seed 42, reserved documentation IPs 203.0.113.x and 198.51.100.x)
- Recorded SHA-256 hashes of the datasets in docs/evidence_hashes.txt
- Wrote scripts/parse_ssh.py: regex parser that reads SSH.log and writes output/ssh_events.csv (timestamp, pid, event, user, ip)
- Assumed year 2017 (rolling to 2018 in January) because syslog has no year; inferred from the file's last-modified date of 7 Jan 2018 and the 28.4-day span
- Parser result: Read 655,147 lines, extracted 212,170 auth events
- Event counts: 197,394 failed_password, 14,594 invalid_user, 182 accepted_password

## Observations
- About 197,000 failed logins against only 182 successful ones (roughly 1 success per 1,000 failures), the typical shape of an internet-wide brute-force campaign
- Early entries show common usernames (webmaster, test9, root, chen) tried from several different IPs, which indicates automated guessing

## Challenges
- Syslog timestamps contain no year, so the year was inferred and the December-to-January rollover had to be handled in code
- The 14,594 invalid_user events and the failed_password events overlap in time (the same attempt can produce both), so they are counted as separate event types, not as separateLog parsing. The public Loghub OpenSSH dataset (655,147 lines covering about 28 days) was parsed with a custom Python script (parse_ssh.py). The script uses regular expressions to extract authentication events (failed passwords, invalid usernames and accepted passwords) and writes them to a structured CSV file containing the timestamp, process ID, event type, username and source IP. A total of 212,170 authentication events were extracted: 197,394 failed password attempts, 14,594 invalid user attempts and 182 accepted logins. Because syslog timestamps do not contain a year, the year 2017 was assumed (inferred from the file's modification date and the 28-day span), and the script increments the year at the December-to-January rollover. attacks
- Wrote scripts/detect_ssh.py: groups failed logins by source IP, flags IPs with 20 or more failures, classifies as brute force (under 10 usernames, T1110.001) or password spraying (10 or more usernames, T1110.003), and checks for a later successful login from the same IP (T1078)
- Detection result: 197,394 failed attempts from 1,007 unique IPs; 182 accepted logins from 42 unique IPs
- 198 IPs flagged; 0 flagged IPs had a successful login afterwards
- Top 10 attacking IPs account for 130,017 failed attempts (about 66% of all failures); top IP 59.63.188.30 made 28,766 attempts against 1 username between 2018-01-03 10:07 and 2018-01-05 12:22
- Observation: 139.219.191.138 and 183.62.140.253 each made exactly 10,852 attempts across 51 usernames, which suggests the same tool or wordlist

## Challenges (add)
- Severity is based only on attempt volume (100 or more = High), so it does not account for the targeted account's privilege or the attacker's sophistication
- A fixed threshold of 20 failures can miss slow ("low and slow") attackers; the 42 IPs with accepted logins were profiled separately for this reason
