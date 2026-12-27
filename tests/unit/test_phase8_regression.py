"""Offline checks using synthetic evidence and mocked completions."""
import json
from unittest.mock import patch
import pytest
from langchain_core.messages import AIMessage, ToolMessage
from app.agent.agents import validator
from app.agent.context import completed_batch
from app.agent.nodes.deterministic_validator import (
    validate_evidence_references, validate_report_deterministically,
)
from app.agent.routing import route_after_semantic_validation
from app.schemas.evidence import EvidenceRecord


def record(kind, source):
    return EvidenceRecord(evidence_type=kind, source=source, status="success",
        collected_by="threat_intelligence_agent" if kind == "retrieved_knowledge" else "investigation_agent",
        data={"sample": True}).model_dump(mode="json")


@pytest.mark.parametrize("tool", ["search_ip_history", "search_soc_playbooks"])
def test_verified_batch(tool):
    rag = tool == "search_soc_playbooks"
    evidence = record("retrieved_knowledge" if rag else "historical", tool)
    registry = {evidence["evidence_id"]: evidence}
    msg = AIMessage(content="", tool_calls=[dict(id="t", name=tool, args={})])
    payload = dict(status="success", evidence_records=[evidence]) if rag else evidence
    reply = ToolMessage(content=json.dumps(payload), tool_call_id="t", name=tool)
    assert completed_batch([msg, reply], registry, tool)
    assert not completed_batch([msg, reply], {}, tool)
    assert not completed_batch([msg], registry, tool)
    assert not completed_batch([msg, reply.model_copy(update={"tool_call_id":"wrong"})], registry, tool)
    assert not completed_batch([msg, reply.model_copy(update={"content":'{"status":"error"}'})], registry, tool)


def test_reference_order():
    records = [record("retrieved_knowledge","search_soc_playbooks"), record("historical","search_ip_history")]
    registry = {r["evidence_id"]:r for r in records}
    def check(ids):
        return validate_evidence_references(ids, registry, "findings[0].evidence_ids",
            require_successful_evidence=True, require_incident_support=True)
    assert check(list(registry)[:1])
    assert not check(list(registry))
    assert not check(list(reversed(registry)))


def state():
    r = record("historical","search_ip_history")
    return dict(incident_id="demo", report_status="report_generated",
        investigation_report=dict(incident_id="demo",summary="Login activity requires review.",
            suspected_threat=None, verdict="inconclusive", threat_assessment="Insufficient evidence.",
            limitations=["Missing account history."]),
        evidence_registry={r["evidence_id"]:r}, validation_status="deterministic_passed",
        validation_result=dict(status="passed",summary="References checked.",issues=[]))


from app.schemas.findings import InvestigationFindings, ThreatIntelligenceFindings
from app.schemas.report import MultiAgentReportSchema
from pydantic import ValidationError


@pytest.mark.parametrize("schema, fields", [
    (InvestigationFindings, dict(verdict="inconclusive", requires_threat_intelligence=False)),
    (ThreatIntelligenceFindings, dict(intelligence_status="partial")),
    (MultiAgentReportSchema, dict(incident_id="demo", verdict="inconclusive",
                                  threat_assessment="Insufficient evidence.")),
])
def test_missing_information(schema, fields):
    gap = ["Login outcomes unavailable."]
    finding = dict(claim="Failures recorded.", finding_type="observation",
                   evidence_ids=["ev_001"], confidence="low", limitations=gap)
    data = dict(**fields, summary="Login activity requires review.", limitations=gap,
                findings=[finding])
    assert schema.model_validate(data).limitations == gap
    for change in [dict(finding_type="unknown"), dict(evidence_ids=[])]:
        with pytest.raises(ValidationError):
            schema.model_validate(dict(data, findings=[dict(finding, **change)]))
    with pytest.raises(ValidationError):
        schema.model_validate(dict(data, limitations=[], findings=[dict(finding, limitations=[])]))


def test_rejected_claim_in_limitations():
    s = state()
    claim = "No successful login occurred."
    s["investigation_report"]["limitations"] = [claim]
    s.update(report_retry_count=1, validation_history=[dict(
        rejected_report=dict(findings=[dict(claim=claim)]),
        validation_result=dict(issues=[dict(issue_type="unsupported_claim",
            field_path="findings[0].evidence_ids")]))])
    result = validate_report_deterministically(s)
    assert any("Rejected assertion" in e for e in result["validation_errors"])


def test_schema_configuration():
    with patch.object(validator, "get_llm") as factory:
        validator.get_validation_llm()
        args = factory.return_value.with_structured_output.call_args
        assert args.kwargs == {"method":"json_schema","strict":True}
        assert set(args.args[0]["required"]) == {"review_complete","summary","issues"}


@pytest.mark.parametrize("response,expected", [
    (dict(review_complete=True,summary="Evidence supports this assessment.",issues=[]),"final_priority"),
    ([], "human_review"),
    (dict(review_complete=False,summary="Could not assess the report.",issues=[]),"human_review"),
])
def test_semantic_routing(response,expected):
    with patch.object(validator,"get_validation_llm") as factory:
        factory.return_value.invoke.return_value = response
        result = validator.validate_report_semantically(state())
    assert route_after_semantic_validation(result) == expected


@pytest.mark.parametrize("severity,complete,expected", [
    ("warning", True, "semantic_passed"),
    ("warning", False, "semantic_inconclusive"),
    ("error", True, "semantic_failed"),
    ("critical", False, "semantic_failed"),
])
def test_python_decision(severity, complete, expected):
    s = state()
    issue = dict(issue_type="unsupported_claim", severity=severity,
                 field_path="summary", description="Outcome data missing.",
                 evidence_ids=list(s["evidence_registry"]),
                 suggested_correction="Describe the uncertainty.")
    s["validation_result"]["issues"] = [dict(issue, severity="warning", field_path="findings")]
    with patch.object(validator, "get_validation_llm") as factory:
        factory.return_value.invoke.return_value = dict(
            review_complete=complete, summary="Review of the evidence.", issues=[issue])
        result = validator.validate_report_semantically(s)
    assert result["validation_status"] == expected
    assert len(result["validation_result"]["issues"]) == 2
    if expected == "semantic_failed":
        assert route_after_semantic_validation(result) == "correction"
        assert route_after_semantic_validation(dict(result, report_retry_count=1)) == "human_review"
