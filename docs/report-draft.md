# Log Analysis and Attack Timeline: Report Draft

## 1. Abstract
(write last)

## 2. Objectives
(write later)

## 3. Tools and Lab Setup
Git 2.56.1, Python 3.14.4, pandas 3.0.2, matplotlib 3.10.8 on Windows. Data: Loghub OpenSSH dataset (public) and a synthetic Apache access log generated with scripts/generate_web_logs.py. Splunk (to be added).

## 4. Methodology
### 4.1 Log parsing (SSH)
The public Loghub OpenSSH dataset (655,147 lines covering about 28 days) was parsed with a custom Python script (parse_ssh.py). The script uses regular expressions to extract authentication events (failed passwords, invalid usernames and accepted passwords) and writes them to a structured CSV file containing the timestamp, process ID, event type, username and source IP. A total of 212,170 authentication events were extracted: 197,394 failed password attempts, 14,594 invalid user attempts and 182 accepted logins. Because syslog timestamps do not contain a year, the year 2017 was assumed (inferred from the file's modification date and the 28-day span), and the script increments the year at the December-to-January rollover.

## 5. Screenshots
(list screenshots 01 to 17 here as you take them)

## 6. Findings
### 6.1 SSH brute-force activity
Analysis of 212,170 authentication events showed 197,394 failed password attempts from 1,007 unique source IPs, against 182 successful logins from 42 IPs. A detection rule flagging any IP with 20 or more failed attempts identified 198 attacking IPs. Activity was highly concentrated: the ten most active IPs generated 130,017 failures, about 66% of the total. The most active IP (59.63.188.30) made 28,766 attempts against a single username over roughly two days. Most flagged IPs repeatedly guessed passwords for one account (MITRE T1110.001), while some tried many usernames (T1110.003, password spraying); two IPs produced identical counts of 10,852 attempts across 51 usernames, suggesting a shared tool or coordinated campaign. No flagged IP achieved a successful login afterwards, so no compromise by these sources was detected.

### 6.2 Successful logins
The log contained 182 successful password logins from 42 source IPs across nine accounts. None of the 198 IPs flagged for brute force achieved a login, and 34 of the 42 successful-login IPs had no failed attempts at all. Eight IPs had both failures and successes, with 25 failures in total (maximum 7 per IP), well below the detection threshold and consistent with mistyped passwords. Four items were flagged for analyst verification rather than treated as confirmed compromise: 218.17.80.182 (account zachary), 123.255.103.142 and 67.160.100.130 (account curi), and 73.239.249.49 (account tzhao). Confirming them would require asset-owner interviews or geolocation and threat-intelligence enrichment, which were outside the scope of this lab.

### 6.3 Web attacks
(add after Phase 6)

## 7. Severity and Impact
(add after the timeline is built)

## 8. Challenges
- Syslog timestamps contain no year, so the year was inferred and the December-to-January rollover had to be handled in code.
- A fixed threshold of 20 failures can miss slow ("low and slow") attackers, so the 42 IPs with accepted logins were profiled separately.
- Without a user directory or geolocation data, logins cannot be confirmed as legitimate from logs alone, so findings are reported as "requires verification".

## 9. Learning Outcomes
(write last)

## 10. Conclusion
(write last)

## 11. References
- Zhu, J., He, S., He, P., Liu, J., Lyu, M. R. Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics. IEEE ISSRE, 2023.
- MITRE ATT&CK: https://attack.mitre.org