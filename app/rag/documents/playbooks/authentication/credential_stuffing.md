---
document_id: auth_credential_stuffing
title: Credential Stuffing Investigation
document_type: playbook
category: authentication
version: "1.0"
mitre_techniques: ["T1110.004"]
---
# Credential Stuffing Investigation

## Description

Credential stuffing is suspected misuse of previously exposed username/password combinations against another service. A typical failure pattern overlaps with other credential attacks; breach-related context is important to distinguish the hypothesis. [MITRE-T1110.004]

## Detection Signals

- Unusual authentication failures affecting multiple identities or clients.
- Trusted credential-exposure or account takeover alerts associated with affected identities.
- Unexpected successful authentication or unusual session behavior following related rejected attempts. [MITRE-T1110.004; OWASP-STUFF]

## Required Evidence

- Timestamped outcomes, target application, account identifiers, source and available device context.
- Account baseline and privacy-preserving results from an approved credential-exposure detection service, when available.
- Related sign-in and session events, source record IDs and coverage. Never import leaked passwords or breach dumps. [OWASP-LOG; OWASP-STUFF]

## Investigation Steps

1. Verify which account and service outcomes were observed; group related events in the known time window.
2. Review authorized exposure alerts and check their relevance, age and reliability.
3. Investigate suspicious successful authentications, device changes and subsequent account activity.
4. Consider password guessing, spraying, legitimate user retries and integration failures.
5. Treat breached-credential reuse as unverified unless corroborated; cite independent incident evidence for any supported finding. [MITRE-T1110.004; OWASP-STUFF]

## False Positive Scenarios

- Legitimate customers retrying saved or forgotten credentials.
- Client migrations, identity-provider failures or authorized testing.
- Shared proxy traffic producing unusual volume from a common source.

## Evidence Limitations

- Failure volume does not show whether credentials came from a breach.
- A breach alert does not prove the same credentials were used for this incident.
- Reputation, IP address and geographic anomalies are contextual indicators, not proof.

## Response Recommendations

- Recommend reviewing MFA and breached-password screening through approved identity controls.
- If credible account exposure is identified, ask the identity owner to evaluate credential reset, session review and user notification.
- Evaluate layered abuse controls and monitor their impact on legitimate users. [OWASP-STUFF; NIST-63B4; MITRE-T1110.004]

## References

- [MITRE-T1110.004] references/mitre/Brute Force_ Credential Stuffing, Sub-technique T1110.004 - Enterprise _ MITRE ATT&CK®.html — Description; Mitigations; Detection Strategy DET0460. Canonical source: https://attack.mitre.org/techniques/T1110/004/
- [OWASP-STUFF] references/owasp/Credential Stuffing Prevention - OWASP Cheat Sheet Series.html — Introduction; Multi-Factor Authentication; Defense in Depth & Metrics; IP Mitigation and Intelligence; Identifying Leaked Passwords. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
- [OWASP-LOG] references/owasp/Logging - OWASP Cheat Sheet Series.html — Which events to log; Event attributes; Data to exclude; Protection; Log Injection. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- [NIST-63B4] references/nist/NIST.SP.800-63B-4.pdf — Sections 2, 3.1.1 (Passwords), 3.2.2 (Rate Limiting), 3.2.5 (Phishing Resistance), 4.2 (Account Recovery), 5 (Session Management). Canonical source: https://doi.org/10.6028/NIST.SP.800-63B-4

Source paths are relative to app/rag/documents. References identify background knowledge; they are not incident evidence.
