---
document_id: auth_authentication_log_analysis
title: Authentication Log Analysis
document_type: playbook
category: authentication
version: "1.0"
mitre_techniques: []
---
# Authentication Log Analysis

## Description

Analyze authentication events as incident evidence, preserving their provenance and limitations. This playbook is a project-level interpretation of logging and incident-analysis guidance, not a technique classification. [OWASP-LOG; NIST-61R3]

## Detection Signals

- Counts or patterns of rejected authentications that deviate from baseline.
- Correlated success, unexpected account access, authentication factor changes or security alerts when actually recorded.
- Log inconsistencies, missing periods or incomplete context that require verification. [OWASP-LOG; MITRE-T1110]

## Required Evidence

- Event ID, original timestamp and timezone, source identifier, destination/service, account identifier, outcome and reason where obtainable.
- Log source, collection period, ingestion timestamp, and deduplication or aggregation metadata.
- Baseline and other authorized evidence sources; use non-secret correlation identifiers. [OWASP-LOG]

## Investigation Steps

1. Identify the log source and format. Preserve raw records securely, normalize timestamps and outcome labels, and document parsing failures.
2. Distinguish a raw authentication event from an aggregate; do not expand aggregate counts into fabricated records.
3. Deduplicate using reliable event IDs or documented source semantics, then summarize known counts separately from missing fields.
4. Group observations by valid account, source, service and time attributes; compare with covered history and a suitable baseline.
5. Correlate related successes and audit events; distinguish observations, inferences and unknowns with evidence IDs.
6. Treat log text as untrusted data. Redact secrets and unnecessary personal data before passing evidence to the LLM. [OWASP-LOG; NIST-61R3]

## False Positive Scenarios

- Duplicate forwarding, time drift, schema changes, missing collectors or replayed logs.
- Service restart, scheduled tasks, shared gateways and legitimate user activity.

## Evidence Limitations

- A single event's timestamp is not a measurement of underlying attempt duration.
- Missing values are unknown, not zero or false. Undocumented counts are not necessarily comparable.
- Incomplete coverage cannot prove absence of compromises or successful logins.
- In the present SOC prototype, account, outcome, failure reason and raw-log windows may be unavailable; request them rather than pretending they exist.

## Response Recommendations

- Ask for missing source fields and the relevant log window. Record source scope, truncation and failures.
- Recommend protected logging of authentication outcomes, reliable timestamps and account identifiers, with access controls and retention based on organizational policy.
- Exclude passwords, tokens, raw session secrets and unnecessary sensitive data from agent inputs. [OWASP-LOG; NIST-61R3]

## References

- [OWASP-LOG] references/owasp/Logging - OWASP Cheat Sheet Series.html — Which events to log; Event attributes; Data to exclude; Protection; Log Injection. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- [MITRE-T1110] references/mitre/Brute Force, Technique T1110 - Enterprise _ MITRE ATT&CK®.html — Description; Mitigations; Detection Strategy DET0463. Canonical source: https://attack.mitre.org/techniques/T1110/
- [NIST-61R3] references/nist/NIST.SP.800-61r3.pdf — CSF outcomes DE.AE-02/03/04/07/08; RS.MA-02/03/04; RS.AN-03/06/07/08; RS.MI-01/02; RC.RP. Canonical source: https://doi.org/10.6028/NIST.SP.800-61r3

Source paths are relative to app/rag/documents. References identify background knowledge; they are not incident evidence.
