# Report notes
## Step log
- Installed Git 2.56.1, Python 3.14.4, pandas 3.0.2, matplotlib 3.10.8 (Windows)
- Created GitHub repo log-analysis-attack-timeline and cloned it locally
- Downloaded Loghub OpenSSH dataset (SSH.tar.gz, 4.4 MB; extracted SSH.log, 71 MB, 655,146 lines) from Zenodo via the Loghub GitHub page
- Note: SSH log has no year in its timestamps (e.g. "Dec 10 06:55:46"), so a year must be assumed during parsing
- Generated a synthetic Apache access log with scripts/generate_web_logs.py (random seed 42, reserved documentation IPs 203.0.113.x and 198.51.100.x)
- Recorded SHA-256 hashes of the datasets in docs/evidence_hashes.txt