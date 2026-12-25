from types import SimpleNamespace

from app.schemas.evidence import EvidenceRecord

from app.agent.nodes.deterministic_validator import (
    validate_report_findings,
)


# Simulated incident evidence
incident = EvidenceRecord(
    evidence_type="statistical",
    source="get_incident_statistics",
    collected_by="evidence_loader",
    status="success",
    data={
        "failed_logins": 48,
    },
)


# Simulated retrieved knowledge
knowledge = EvidenceRecord(
    evidence_type="retrieved_knowledge",
    source="search_soc_playbooks",
    collected_by="threat_intelligence_agent",
    status="success",
    data={
        "chunk_id": "mitre_t1110_c0001",
        "document_id": "mitre_t1110",
        "content": (
            "Repeated authentication failures "
            "may indicate brute-force activity."
        ),
    },
)


# Simulated unavailable evidence
unavailable = EvidenceRecord(
    evidence_type="historical",
    source="search_ip_history",
    collected_by="investigation_agent",
    status="unavailable",
    data=None,
    limitations=[
        "Historical activity unavailable."
    ],
)


# Create a shared evidence registry
registry = {
    record.evidence_id: record.model_dump(mode="json")
    for record in [incident, knowledge, unavailable]
}


def build_report(finding_type, evidence_ids):
    """
    Create a minimal report object for testing
    deterministic evidence validation.
    """

    finding = SimpleNamespace(
        finding_type=finding_type,
        evidence_ids=evidence_ids,
    )

    return SimpleNamespace(findings=[finding])


def test_valid_incident_evidence():

    report = build_report(
        "observation",
        [incident.evidence_id],
    )

    issues = validate_report_findings(
        report, registry
    )

    assert issues == []


def test_rag_only_observation_rejected():

    report = build_report(
        "observation",
        [knowledge.evidence_id],
    )

    issues = validate_report_findings(
        report, registry
    )

    assert any(
        issue.issue_type == "unsupported_claim"
        for issue in issues
    )


def test_rag_only_inference_rejected():

    report = build_report(
        "inference",
        [knowledge.evidence_id],
    )

    issues = validate_report_findings(
        report, registry
    )

    assert any(
        issue.issue_type == "unsupported_claim"
        for issue in issues
    )


def test_combined_evidence_accepted():

    report = build_report(
        "inference",
        [
            incident.evidence_id,
            knowledge.evidence_id,
        ],
    )

    issues = validate_report_findings(
        report, registry
    )

    assert issues == []


def test_unavailable_observation_rejected():

    report = build_report(
        "observation",
        [unavailable.evidence_id],
    )

    issues = validate_report_findings(
        report, registry
    )

    assert any(
        issue.issue_type == "unsupported_claim"
        for issue in issues
    )