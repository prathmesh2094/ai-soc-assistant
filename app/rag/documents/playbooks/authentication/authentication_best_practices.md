---
document_id: auth_authentication_best_practices
title: Authentication Security Best Practices
document_type: playbook
category: authentication
version: "1.0"
mitre_techniques: []
---
# Authentication Security Best Practices

## Description

Preventive authentication guidance for analyst recommendations, informed by NIST, OWASP and CISA references. These controls are not evidence that an incident occurred. Select controls for the service, risk, users and organizational policy. [NIST-63B4; CISA-MFA; CISA-PRMFA]

## Detection Signals

- Repeated authentication abuse and unusually frequent account recovery or factor changes warrant review of the relevant controls.
- Evidence of weak or missing protection should come from approved configuration review or monitoring, not an assumption based on ML output.
- Review confirmed gaps in authentication monitoring, throttling and MFA coverage. [OWASP-AUTH; OWASP-MFA]

## Required Evidence

- Verified configuration or policy records for authentication methods, throttling, password handling, recovery and logging.
- Account/service context, privileges and organizational requirements.
- Relevant incident observations, impact and operational constraints. [NIST-63B4; OWASP-LOG]

## Investigation Steps

1. Identify which identity service and account types are affected and what protections are actually deployed.
2. Evaluate current MFA coverage, including privileged identities, recovery controls and suitability of phishing-resistant authenticators.
3. Review password practices using NIST SP 800-63B-4: password length appropriate to authentication context, blocklisting compromised choices, no arbitrary routine rotation, and changes when compromise is indicated.
4. Review adaptive controls and account-based throttling with attention to availability and legitimate users.
5. Review monitoring of authentication outcomes, recovery and factor changes, while avoiding secrets in logs.
6. Rank proposals by verified gap, impact, feasibility and expected user disruption. [NIST-63B4; OWASP-AUTH; OWASP-MFA; OWASP-LOG; CISA-PRMFA]

## False Positive Scenarios

- A policy may be enforced by an upstream identity provider rather than the inspected application.
- Some systems use passwordless methods or service identities with different controls.
- Absence from incident logs does not prove a control is disabled.

## Evidence Limitations

- Recommendations require context; do not claim a configuration is insecure without configuration evidence.
- MFA is risk-reducing, not a guarantee against misuse. Two knowledge secrets do not constitute independent factors.
- CISA's older healthcare-oriented MFA overview is background; prefer newer NIST and CISA guidance for phishing resistance.

## Response Recommendations

- Recommend phishing-resistant MFA where feasible, with secure recovery and appropriate protection for privileged users.
- Recommend risk-appropriate throttling, password blocklisting and secure password storage where passwords are used; assess denial-of-service risks.
- Recommend protected authentication logging, layered detection and periodic control reviews. Leave deployment decisions to authorized owners. [NIST-63B4; OWASP-AUTH; OWASP-STUFF; OWASP-MFA; OWASP-LOG; CISA-MFA; CISA-PRMFA]

## References

- [NIST-63B4] references/nist/NIST.SP.800-63B-4.pdf — Sections 2, 3.1.1 (Passwords), 3.2.2 (Rate Limiting), 3.2.5 (Phishing Resistance), 4.2 (Account Recovery), 5 (Session Management). Canonical source: https://doi.org/10.6028/NIST.SP.800-63B-4
- [OWASP-AUTH] references/owasp/Authentication - OWASP Cheat Sheet Series.html — Implement Proper Password Strength Controls; Protect Against Automated Attacks; Logging and Monitoring; Adaptive or Risk Based Authentication. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- [OWASP-MFA] references/owasp/Multifactor Authentication - OWASP Cheat Sheet Series.html — Quick Recommendations; Failed Login Attempts; Resetting MFA; Changing MFA Factors; MFA Attack Patterns and Mitigations. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
- [OWASP-STUFF] references/owasp/Credential Stuffing Prevention - OWASP Cheat Sheet Series.html — Introduction; Multi-Factor Authentication; Defense in Depth & Metrics; IP Mitigation and Intelligence; Identifying Leaked Passwords. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
- [OWASP-LOG] references/owasp/Logging - OWASP Cheat Sheet Series.html — Which events to log; Event attributes; Data to exclude; Protection; Log Injection. Canonical source: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- [CISA-MFA] references/cisa/CISA MultiFactor Auth HDO_040721_508.pdf — April 2021, introductory paragraphs; HOW DOES MFA WORK? (introductory guidance, healthcare context).
- [CISA-PRMFA] references/cisa/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf — October 2022, Overview; guidance on phishing-resistant MFA.

Source paths are relative to app/rag/documents. References identify background knowledge; they are not incident evidence.
