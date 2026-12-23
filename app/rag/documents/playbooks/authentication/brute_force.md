---
document_id: auth_brute_force
title: Brute Force Investigation
document_type: playbook
category: authentication
version: "1.0"
mitre_techniques: ["T1110"]
---
# Brute Force Investigation

## Description

Brute force is a suspected attempt to obtain account access by systematic credential guessing. This playbook covers online authentication events, not offline password cracking. Repeated failures are a reason to investigate, not proof of malicious intent or successful compromise. [MITRE-T1110]

## Detection Signals

- Authentication failures exceeding the established baseline for an account, source or service.
- Repeated failures correlated with a later successful authentication, especially with unusual account or device context.
- Similar suspicious authentication activity across related events or services.
- A high ML risk score can prioritize review; it does not establish the technique. [MITRE-T1110; OWASP-AUTH]

## Required Evidence

- Incident context, event count and failed-login count; identity of source and destination when available.
- Authentication event time, observation window, outcome, account identifier, protocol and service; account/service baseline.
- Historical events and related successful authentications, if available. Preserve source record IDs and coverage. [OWASP-LOG]

## Investigation Steps

1. Verify event counts, duplicate handling and the actual observation window. Record the count as an observation.
2. Compare against normal activity for the affected account and service; inspect failure reasons.
3. Group available records by account and source, and check for related successful authentications and subsequent activity.
4. Consider password guessing, spraying and credential stuffing as alternative explanations; use a broad T1110 hypothesis if subtype evidence is insufficient.
5. Record each conclusion with incident evidence IDs. Mark untested hypotheses and missing coverage. [MITRE-T1110; OWASP-LOG]

## False Positive Scenarios

- A legitimate user mistyping a password or reconnecting repeatedly.
- A service with stale credentials, an authentication outage, duplicate log ingestion or authorized testing.
- Shared egress IPs can make independent users appear to have one source.

## Evidence Limitations

- A count of failed logins alone cannot establish rate, target account, sequence, subtype or successful access.
- A single aggregated database event with identical first/last timestamps does not establish the duration of its underlying attempts.
- Missing success records are not evidence that no successful login occurred; state the searched scope.
- Unavailable or inapplicable IP reputation does not establish a benign or malicious source.

## Response Recommendations

- Request account-level authentication records and a baseline before issuing a definitive assessment.
- With analyst approval, consider appropriately scoped throttling or conditional access if the activity is ongoing and corroborated; assess the risk of locking out legitimate users.
- Review MFA coverage and notify the responsible team if evidence supports risk. If unauthorized access is suspected, use the authentication incident response playbook. [MITRE-T1110; OWASP-AUTH; NIST-63B4]

## References

- [MITRE-T1110] references/mitre/Brute Force, Technique T1110 - Enterprise _ MITRE ATT&CK®.html — Description; Mitigations; Detection Strategy DET0463. Canonical source: https://attack.mitre.org/techniques/T1110/
- [OWASP-AUTH] references/owasp/Authentication - OWASP Cheat Sheet Series.html — Implement Proper Password Strength Controls; Protect Against Automated Attacks; Logging and Monitoring; Adaptive or Risk Based Authentication. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- [OWASP-LOG] references/owasp/Logging - OWASP Cheat Sheet Series.html — Which events to log; Event attributes; Data to exclude; Protection; Log Injection. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- [NIST-63B4] references/nist/NIST.SP.800-63B-4.pdf — Sections 2, 3.1.1 (Passwords), 3.2.2 (Rate Limiting), 3.2.5 (Phishing Resistance), 4.2 (Account Recovery), 5 (Session Management). Canonical source: https://doi.org/10.6028/NIST.SP.800-63B-4

Source paths are relative to app/rag/documents. References identify background knowledge; they are not incident evidence.
