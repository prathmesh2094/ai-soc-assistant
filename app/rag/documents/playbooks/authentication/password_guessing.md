---
document_id: auth_password_guessing
title: Password Guessing Investigation
document_type: playbook
category: authentication
version: "1.0"
mitre_techniques: ["T1110.001"]
---
# Password Guessing Investigation

## Description

Password guessing is an online credential-guessing hypothesis. Authentication logs can show repeated rejected attempts targeting an identity, but generally cannot establish which passwords were entered. [MITRE-T1110.001]

## Detection Signals

- Repeated credential-related authentication failures concentrated on the same account or small set of accounts.
- A subsequent successful login associated with the affected account and suspicious context.
- Failure patterns outside an account's normal usage; corroboration from identity-provider or host telemetry. [MITRE-T1110.001]

## Required Evidence

- Timestamped authentication outcomes, stable account IDs, source identifiers and target service.
- Failure reason and authentication method; baseline for the identity and service.
- Scope of available success logs and any reliable related post-login evidence. [OWASP-LOG]

## Investigation Steps

1. Confirm the logged outcome and distinguish invalid credentials from policy, connectivity or MFA errors.
2. Group rejected events by account and review timestamps against the normal account baseline.
3. Inspect associated successful authentications and their device or session context when available.
4. Check legitimate explanations such as recent password changes or malfunctioning clients.
5. Cite event IDs and label guessing as an inference. If account IDs or failure reasons are missing, leave the subtype inconclusive. [MITRE-T1110.001; OWASP-LOG]

## False Positive Scenarios

- Users retrying forgotten passwords; saved credentials after a password change.
- Automated services with expired credentials; repeated errors caused by an authentication outage.
- Approved security validation activities.

## Evidence Limitations

- Password contents are not required and must not be collected.
- Failure counts cannot distinguish guessed passwords from invalid cached credentials.
- A success after failures does not by itself demonstrate unauthorized access.

## Response Recommendations

- Review account-specific throttling and authentication policy with the service owner.
- Recommend independent-factor MFA and a password blocklist for weak or known compromised choices.
- Where independent evidence indicates compromise, escalate through the incident response process for approved credential recovery and session invalidation. [MITRE-T1110.001; OWASP-AUTH; NIST-63B4]

## References

- [MITRE-T1110.001] references/mitre/Brute Force_ Password Guessing, Sub-technique T1110.001 - Enterprise _ MITRE ATT&CK®.html — Description; Mitigations; Detection Strategy DET0551. Canonical source: https://attack.mitre.org/techniques/T1110/001/
- [OWASP-AUTH] references/owasp/Authentication - OWASP Cheat Sheet Series.html — Implement Proper Password Strength Controls; Protect Against Automated Attacks; Logging and Monitoring; Adaptive or Risk Based Authentication. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- [OWASP-LOG] references/owasp/Logging - OWASP Cheat Sheet Series.html — Which events to log; Event attributes; Data to exclude; Protection; Log Injection. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- [NIST-63B4] references/nist/NIST.SP.800-63B-4.pdf — Sections 2, 3.1.1 (Passwords), 3.2.2 (Rate Limiting), 3.2.5 (Phishing Resistance), 4.2 (Account Recovery), 5 (Session Management). Canonical source: https://doi.org/10.6028/NIST.SP.800-63B-4

Source paths are relative to app/rag/documents. References identify background knowledge; they are not incident evidence.
