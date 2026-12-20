from langgraph.graph import StateGraph, START, END

from app.agent.state import SOCState

from app.schemas.evidence import EvidenceRecord

from app.schemas.findings import (
    EvidenceBackedFinding,
    EvidenceBackedRecommendation,
    InvestigationFindings,
    ThreatIntelligenceFindings
)

from app.schemas.report import MultiAgentReportSchema

from app.schemas.validation import (
    ValidationIssue,
    ValidationResult
)


def load_evidence(state: SOCState):

    evidence = EvidenceRecord(
        evidence_type="statistical",
        source="get_incident_statistics",
        collected_by="evidence_loader",
        status="success",
        data={
            "failed_logins": 48
        }
    )

    return {
        "evidence_registry": {
            evidence.evidence_id: evidence.model_dump(
                mode="json"
            )
        },
        "limitations": [
            "Authentication time window unknown"
        ]
    }

def mock_investigator(state: SOCState):

    evidence_id = next(
        iter(state["evidence_registry"])
    )

    evidence = state["evidence_registry"][evidence_id]

    failed_logins = evidence["data"]["failed_logins"]

    finding = EvidenceBackedFinding(
        claim=(
            f"{failed_logins} failed login attempts "
            "were recorded"
        ),
        finding_type="observation",
        evidence_ids=[evidence_id],
        confidence="high"
    )

    investigation = InvestigationFindings(
        summary="Authentication failures were observed.",
        findings=[finding],
        verdict="inconclusive",
        suspected_threat="brute_force",
        limitations=[
            "Authentication time window unknown",
            "Normal authentication baseline unavailable"
        ],
        requires_threat_intelligence=True,
        intelligence_reason=(
            "Retrieve relevant mitigation guidance"
        )
    )

    return {
        "investigation_findings": investigation.model_dump(
            mode="json"
        ),
        "investigation_rounds": 1,
        "limitations": investigation.limitations
    }

def mock_intelligence(state: SOCState):

    investigation = InvestigationFindings.model_validate(
        state["investigation_findings"]
    )

    assert investigation.requires_threat_intelligence

    statistical_id = (
        investigation.findings[0].evidence_ids[0]
    )

    knowledge = EvidenceRecord(
        evidence_type="retrieved_knowledge",
        source="search_soc_playbooks",
        collected_by="threat_intelligence_agent",
        status="success",
        data={
            "document": "brute_force.md",
            "recommendation": "Consider enabling MFA"
        }
    )

    recommendation = EvidenceBackedRecommendation(
        action="Consider enabling MFA",
        rationale=(
            "Retrieved guidance recommends MFA "
            "to reduce unauthorized access risks."
        ),
        evidence_ids=[
            statistical_id,
            knowledge.evidence_id
        ]
    )

    intelligence = ThreatIntelligenceFindings(
        summary="Relevant mitigation guidance retrieved.",
        findings=[],
        intelligence_status="complete",
        recommended_actions=[recommendation],
        limitations=[]
    )

    return {
        "threat_intelligence_findings":
            intelligence.model_dump(mode="json"),

        "evidence_registry": {
            knowledge.evidence_id: knowledge.model_dump(
                mode="json"
            )
        },

        "intelligence_rounds": 1
    }

def mock_report_generator(state: SOCState):

    investigation = InvestigationFindings.model_validate(
        state["investigation_findings"]
    )

    intelligence = ThreatIntelligenceFindings.model_validate(
        state["threat_intelligence_findings"]
    )

    findings = (
        investigation.findings +
        intelligence.findings
    )

    recommendations = intelligence.recommended_actions

    evidence_sources = list(dict.fromkeys(
        evidence_id
        for item in findings + recommendations
        for evidence_id in item.evidence_ids
    ))

    report = MultiAgentReportSchema(
        incident_id=state["incident_id"],
        summary=investigation.summary,
        suspected_threat=investigation.suspected_threat,
        verdict=investigation.verdict,
        findings=findings,
        threat_assessment=(
            "Authentication failures were observed, "
            "but available evidence is insufficient "
            "to confirm brute-force activity."
        ),
        recommended_actions=recommendations,
        evidence_sources=evidence_sources,
        limitations=state.get("limitations", [])
    )

    return {
        "investigation_report": report.model_dump(
            mode="json"
        )
    }
def check_references(state: SOCState):

    report = MultiAgentReportSchema.model_validate(
        state["investigation_report"]
    )

    registry = state["evidence_registry"]

    assert report.incident_id == state["incident_id"]

    referenced_ids = set()

    for item in report.findings + report.recommended_actions:

        for evidence_id in item.evidence_ids:

            assert evidence_id in registry

            referenced_ids.add(evidence_id)

    assert referenced_ids == set(report.evidence_sources)

    for finding in report.findings:

        if finding.finding_type in (
            "observation",
            "inference"
        ):

            for evidence_id in finding.evidence_ids:

                evidence = registry[evidence_id]

                assert evidence["status"] == "success"

                assert evidence["evidence_type"] != (
                    "retrieved_knowledge"
                )

    print("PASS: Deterministic reference checks")

    return {}


def mock_validator(state: SOCState):

    result = ValidationResult(
        status="passed",
        summary=(
            "Simulated validation completed successfully."
        ),
        issues=[]
    )

    return {
        "validation_result": result.model_dump(
            mode="json"
        ),
        "validation_errors": []
    }
workflow = StateGraph(SOCState)

workflow.add_node(
    "evidence_loader",
    load_evidence
)

workflow.add_node(
    "investigator",
    mock_investigator
)

workflow.add_node(
    "intelligence",
    mock_intelligence
)

workflow.add_node(
    "report_generator",
    mock_report_generator
)

workflow.add_node(
    "reference_check",
    check_references
)

workflow.add_node(
    "validator",
    mock_validator
)


workflow.add_edge(START, "evidence_loader")

workflow.add_edge(
    "evidence_loader",
    "investigator"
)

workflow.add_edge(
    "investigator",
    "intelligence"
)

workflow.add_edge(
    "intelligence",
    "report_generator"
)

workflow.add_edge(
    "report_generator",
    "reference_check"
)

workflow.add_edge(
    "reference_check",
    "validator"
)

workflow.add_edge("validator", END)


graph = workflow.compile()

print("PASS: Integration graph compiled")


final_state = graph.invoke(
    {
        "incident_id": "incident_001",
        "evidence_registry": {},
        "limitations": [],
        "investigation_rounds": 0,
        "intelligence_rounds": 0,
        "report_retry_count": 0
    }
)

# Test 1: Evidence preservation

assert len(final_state["evidence_registry"]) == 2

print("PASS: All evidence records preserved")


# Test 2: Investigation contract

investigation = InvestigationFindings.model_validate(
    final_state["investigation_findings"]
)

assert investigation.verdict == "inconclusive"

print("PASS: Investigation contract preserved")


# Test 3: Intelligence contract

intelligence = ThreatIntelligenceFindings.model_validate(
    final_state["threat_intelligence_findings"]
)

assert intelligence.intelligence_status == "complete"

print("PASS: Intelligence contract preserved")


# Test 4: Report contract

report = MultiAgentReportSchema.model_validate(
    final_state["investigation_report"]
)

assert report.incident_id == "incident_001"
assert len(report.findings) == 1
assert len(report.recommended_actions) == 1

print("PASS: Report contract preserved")


# Test 5: Validation contract

validation = ValidationResult.model_validate(
    final_state["validation_result"]
)

assert validation.status == "passed"

print("PASS: Validation contract preserved")


# Test 6: Limitations preserved and deduplicated

assert final_state["limitations"].count(
    "Authentication time window unknown"
) == 1

assert "Normal authentication baseline unavailable" in (
    report.limitations
)

print("PASS: Limitations preserved and deduplicated")


# Test 7: Execution counters

assert final_state["investigation_rounds"] == 1
assert final_state["intelligence_rounds"] == 1
assert final_state["report_retry_count"] == 0

print("PASS: Execution counters preserved")


# Display final report

print("\nFinal Investigation Report:\n")

print(report.model_dump_json(indent=4))


print("\nAll contract integration tests passed!")

