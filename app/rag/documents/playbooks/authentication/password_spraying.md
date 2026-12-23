---
document_id: auth_password_spraying
title: Password Spraying Investigation
document_type: playbook
category: authentication
version: "1.0"
mitre_techniques: ["T1110.003"]
---
# Password Spraying Investigation

## Description

Password spraying is a credential-guessing technique involving multiple accounts and a shared or limited set of candidate passwords. In a SOC report, account distribution may support a spraying hypothesis, but it does not reveal password choices. [MITRE-T1110.003]

## Detection Signals

- Related authentication failures affecting an unusually broad set of accounts.
- Account-level patterns across a shared service or correlated identity sources that differ from the organizational baseline.
- Corroborating risky sign-in alerts or unexpected successful authentications among affected identities. [MITRE-T1110.003; OWASP-STUFF]

## Required Evidence

- Stable pseudonymous account IDs, timestamps, source IP/device identifiers, target service, authentication outcome and failure reason.
- Historical baseline and account population for the monitored service.
- Identity-provider alerts and related successful sign-ins when available. Never acquire attempted passwords. [OWASP-LOG]

## Investigation Steps

1. Establish the observation window and count distinct affected identities using actual records.
2. Check whether a common incident context spans those identities; account for shared gateways or proxies.
3. Compare against approved bulk activity and normal service behavior.
4. Investigate any suspicious success, relevant MFA outcome or account security alert.
5. Distinguish observed multi-account failures from the unproven shared-password hypothesis. Consider credential stuffing and service misconfiguration. [MITRE-T1110.003; OWASP-STUFF]

## False Positive Scenarios

- Authentication disruption affecting many employees.
- Organizational password changes, client misconfiguration or approved testing.
- Shared infrastructure aggregating otherwise unrelated login failures.

## Evidence Limitations

- An aggregate count without account identifiers cannot establish multi-account targeting.
- Ordinary authentication logs do not prove the same password was used across accounts.
- Source IP overlap may be coincidental, and missing source information limits correlation.

## Response Recommendations

- Request identity-level evidence and scope the investigation across affected accounts.
- Review layered authentication protections, including phishing-resistant MFA where feasible, and monitor related success events.
- Have the identity team evaluate narrowly scoped restrictions and recovery actions rather than imposing automatic widespread lockouts. [MITRE-T1110.003; OWASP-STUFF; CISA-PRMFA]

## References

- [MITRE-T1110.003] references/mitre/Brute Force_ Password Spraying, Sub-technique T1110.003 - Enterprise _ MITRE ATT&CK®.html — Description; Mitigations; Detection Strategy DET0487. Canonical source: https://attack.mitre.org/techniques/T1110/003/
- [OWASP-STUFF] references/owasp/Credential Stuffing Prevention - OWASP Cheat Sheet Series.html — Introduction; Multi-Factor Authentication; Defense in Depth & Metrics; IP Mitigation and Intelligence; Identifying Leaked Passwords. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
- [OWASP-LOG] references/owasp/Logging - OWASP Cheat Sheet Series.html — Which events to log; Event attributes; Data to exclude; Protection; Log Injection. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- [CISA-PRMFA] references/cisa/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf — October 2022, Overview; guidance on phishing-resistant MFA.

Source paths are relative to app/rag/documents. References identify background knowledge; they are not incident evidence.
