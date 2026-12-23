---
document_id: auth_valid_account_abuse
title: Valid Account Abuse Investigation
document_type: playbook
category: authentication
version: "1.0"
mitre_techniques: ["T1078"]
---
# Valid Account Abuse Investigation

## Description

Valid account abuse means unauthorized or inappropriate use of an existing legitimate account. A successful login proves authentication success only; it does not establish the identity or intent of the person responsible. [MITRE-T1078]

## Detection Signals

- Successful authentications inconsistent with the identity's established device, service, location or usage baseline.
- Unexpected privileged account access, changes to authentication factors, or suspicious session activity.
- Corroborating security alerts or user-reported unrecognized access. [MITRE-T1078; OWASP-MFA]

## Required Evidence

- Account identifier and expected role; authentication success or session evidence.
- Service, timestamp, source, trusted device context, MFA outcome and baseline when available.
- Authorized change records, identity-owner verification, and post-login audit evidence. [OWASP-LOG; MITRE-T1078]

## Investigation Steps

1. Confirm that successful authentication or other use of a valid identity is actually recorded.
2. Compare access with account role, known devices, approved changes and normal behavior.
3. Review MFA and recovery changes, session activity and relevant privilege events.
4. Seek independent corroboration through authorized audit data or account-owner verification.
5. Record what is observed and what remains inferred. Do not classify failed logins alone as valid account abuse. [MITRE-T1078; OWASP-AUTH]

## False Positive Scenarios

- Travel, remote work, VPN changes or a new approved device.
- Authorized emergency access, role changes or maintenance by service accounts.
- Shared accounts or inaccurate IP geolocation.

## Evidence Limitations

- Authentication success does not establish compromise, ownership or human intent.
- Missing activity logs cannot rule out additional access or establish that a session caused harm.
- Device and location information may be inaccurate or incomplete.

## Response Recommendations

- Escalate corroborated suspicious account use to the responsible identity team, especially for high-impact identities.
- With approval, evaluate session revocation, credential recovery, secure MFA re-enrollment and privilege review.
- Ask the owner to review risky access and enforce appropriate authentication protections. [MITRE-T1078; OWASP-MFA; NIST-63B4]

## References

- [MITRE-T1078] references/mitre/Valid Accounts, Technique T1078 - Enterprise _ MITRE ATT&CK®.html — Description; Mitigations; Detection Strategy DET0560. Canonical source: https://attack.mitre.org/techniques/T1078/
- [OWASP-AUTH] references/owasp/Authentication - OWASP Cheat Sheet Series.html — Implement Proper Password Strength Controls; Protect Against Automated Attacks; Logging and Monitoring; Adaptive or Risk Based Authentication. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- [OWASP-MFA] references/owasp/Multifactor Authentication - OWASP Cheat Sheet Series.html — Quick Recommendations; Failed Login Attempts; Resetting MFA; Changing MFA Factors; MFA Attack Patterns and Mitigations. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
- [OWASP-LOG] references/owasp/Logging - OWASP Cheat Sheet Series.html — Which events to log; Event attributes; Data to exclude; Protection; Log Injection. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- [NIST-63B4] references/nist/NIST.SP.800-63B-4.pdf — Sections 2, 3.1.1 (Passwords), 3.2.2 (Rate Limiting), 3.2.5 (Phishing Resistance), 4.2 (Account Recovery), 5 (Session Management). Canonical source: https://doi.org/10.6028/NIST.SP.800-63B-4

Source paths are relative to app/rag/documents. References identify background knowledge; they are not incident evidence.
