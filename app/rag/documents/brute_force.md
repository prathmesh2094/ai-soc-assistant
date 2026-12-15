# Brute Force Attack Playbook

## Description
A brute force attack attempts to gain unauthorized access by trying many passwords or passphrases.

## Detection Signals
- High number of failed login attempts from the same source IP
- Login attempts targeting SSH (port 22), RDP (3389), or web admin panels
- Sudden spike in source IP frequency
- Attempts outside normal working hours

## Investigation Steps
1. Check whether any login attempt succeeded from the source IP.
2. Review authentication logs for targeted accounts.
3. Check whether the source IP has appeared in prior incidents.

## Response Recommendations
- Block the source IP at the firewall if the activity is confirmed malicious.
- Force a password reset for targeted accounts.
- Enable multi-factor authentication for SSH or admin access.
- Monitor for follow-up activity from the same IP.