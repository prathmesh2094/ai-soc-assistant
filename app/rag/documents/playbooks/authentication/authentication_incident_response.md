---
document_id: auth_authentication_incident_response
title: Authentication Incident Response
document_type: playbook
category: authentication
version: "1.0"
mitre_techniques: []
---
# Authentication Incident Response

## Description

A project-level workflow for investigating and responding to suspected authentication incidents. It adapts the NIST CSF incident analysis, management, mitigation and recovery outcomes. The SOC assistant provides analyst-reviewed recommendations; it does not execute response actions. [NIST-61R3]

## Detection Signals

- Corroborated abnormal authentication activity or evidence of suspected unauthorized account access.
- Privileged or critical identities potentially affected, ongoing suspicious activity, or credible impact.
- Significant uncertainty or incomplete evidence may itself require escalation, especially for high-impact assets. [NIST-61R3; MITRE-T1078]

## Required Evidence

- Incident and event IDs, timestamps, affected accounts/services, evidence coverage and known impact.
- Evidence registry references for findings, source reliability, related logs and prior investigation actions.
- Organizational incident criteria, authorized decision maker and asset importance when available. [NIST-61R3; OWASP-LOG]

## Investigation Steps

1. Triage the event against organizational criteria, documenting the initial priority and uncertainties.
2. Preserve relevant records and build a timeline from observed events. Correlate evidence and assess scope, affected accounts and potential impact.
3. Separate confirmed observations, supported hypotheses and unknowns. Validate conclusions against the evidence registry; playbooks provide guidance, not proof.
4. Escalate according to impact and policy. For proposed containment, state rationale, affected scope and possible operational disruption.
5. If authorized teams confirm compromise, recommend appropriate containment and mitigation; review recovery, monitor recurrence and document lessons.
6. Record approvals, decisions and actions actually performed. [NIST-61R3]

## False Positive Scenarios

- Legitimate but unusual access, maintenance, user error and authorization changes.
- A noisy detector or incomplete data may inflate initial priority; reassess rather than dismiss.

## Evidence Limitations

- Failed evidence retrieval is not an indication of safety.
- The assistant cannot infer organizational policy, ownership or business impact when missing.
- Report validation does not guarantee factual correctness; unresolved material uncertainty requires human review.

## Response Recommendations

- Collect missing evidence and route uncertain or high-impact cases to an analyst.
- When evidence and approval support intervention, recommend narrowly scoped containment, credential recovery or session invalidation; preserve evidence and consider business impact.
- Confirm restoration and monitor affected services before recommending closure. Record what was completed versus proposed. [NIST-61R3; NIST-63B4; MITRE-T1078]

## References

- [NIST-61R3] references/nist/NIST.SP.800-61r3.pdf — CSF outcomes DE.AE-02/03/04/07/08; RS.MA-02/03/04; RS.AN-03/06/07/08; RS.MI-01/02; RC.RP. Canonical source: https://doi.org/10.6028/NIST.SP.800-61r3
- [NIST-63B4] references/nist/NIST.SP.800-63B-4.pdf — Sections 2, 3.1.1 (Passwords), 3.2.2 (Rate Limiting), 3.2.5 (Phishing Resistance), 4.2 (Account Recovery), 5 (Session Management). Canonical source: https://doi.org/10.6028/NIST.SP.800-63B-4
- [MITRE-T1078] references/mitre/Valid Accounts, Technique T1078 - Enterprise _ MITRE ATT&CK®.html — Description; Mitigations; Detection Strategy DET0560. Canonical source: https://attack.mitre.org/techniques/T1078/
- [OWASP-LOG] references/owasp/Logging - OWASP Cheat Sheet Series.html — Which events to log; Event attributes; Data to exclude; Protection; Log Injection. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

Source paths are relative to app/rag/documents. References identify background knowledge; they are not incident evidence.
