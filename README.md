# SSH Brute-Force Triage

Lightweight Python CLI tool for L1 SOC analysts to parse Linux `auth.log` files, detect SSH brute-force attempts, and flag **high-risk correlations** where an attacking IP later achieves a successful login.

## Features
- Detects failed SSH password attempts and aggregates counts per source IP
- Tracks targeted usernames (including `invalid user` probes)
- Correlates brute-force activity with `Accepted password/publickey` events
- Automatically defangs IP addresses (`[.]`) for safe reporting
- Outputs severity rating and actionable L1 next steps

## Requirements
- Python 3.8+ (uses standard library only)

## Usage
```bash
python ssh_triage.py samples/sample_auth.log --threshold 5
```

On Windows PowerShell:
```powershell
py .\ssh_triage.py .\samples\sample_auth.log --threshold 5
```

## Example Output
```text
=== SSH AUTH LOG TRIAGE REPORT: samples/sample_auth.log ===

Threshold: >= 5 failed attempts

Source IP      : 185[.]220[.]101[.]45
Failed Attempts: 5
Targeted Users : admin, root
Accepted Users : deploy
Severity       : CRITICAL (Brute-force + Successful Login)
Next Steps     : Escalate to L2/IR, isolate host or revoke session, block IP at firewall, check user persistence.
--------------------------------------------------
```

## Why It Matters (SOC / Blue Team)
Helps L1 analysts cut through noisy authentication logs and immediately separate routine brute-force scans from critical account compromise incidents.

## Disclaimer
For educational, defensive, and authorized lab analysis purposes only.
