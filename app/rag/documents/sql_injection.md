# SQL Injection Playbook

## Description
SQL injection attempts to manipulate database queries by injecting malicious input through application fields.

## Detection Signals
- Requests targeting database ports or login forms with suspicious payloads
- Elevated failed logins on database-backed services
- Patterns such as `' OR 1=1 --` or UNION SELECT
- Activity from external IPs to database-facing assets

## Investigation Steps
1. Review web application firewall logs.
2. Check database logs for unauthorized queries or errors.
3. Inspect input fields and sanitization logic.

## Response Recommendations
- Sanitize and parameterize all input fields.
- Review database access logs for unauthorized reads or writes.
- Block the source IP if malicious activity is confirmed.
- Apply WAF rules and update the application if a vulnerability is found.