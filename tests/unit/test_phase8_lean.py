import json
from unittest.mock import patch

from app.agent.context import prompt_evidence
from app.agent.agents.validator import build_validation_context


def test_projection_preserves_citations_and_incident_records():
    records = {str(i): dict(evidence_type="retrieved_knowledge", status="success",
                            data=dict(query="a", content=f"Full passage {i}", chunk_id=i))
               for i in range(1, 6)}
    records["incident"] = dict(evidence_type="statistical", data={"failed": 48})
    records["error"] = dict(evidence_type="retrieved_knowledge", status="error")
    original = json.dumps(records)
    assert set(prompt_evidence(records)) == {"1", "2", "3", "incident", "error"}
    assert "5" in prompt_evidence(records, cited={"5"})
    report = dict(recommended_actions=[dict(evidence_ids=["5"])],
                  findings=[dict(evidence_ids=["incident"])])
    data = json.loads(build_validation_context(dict(
        evidence_registry=records, investigation_report=report)))
    view = data["evidence_registry"]
    assert set(view) == {"incident", "5", "error"}
    assert view["5"]["data"]["content"] == "Full passage 5"
    assert json.dumps(records) == original


def test_planning_shortcuts():
    from app.agent.agents import investigator as inv, threat_intelligence as ti
    state = dict(incident_context={"source_ip": "203.0.113.210"},
                 investigation_findings={"suspected_threat": "brute_force"})
    with patch.object(inv, "get_llm", side_effect=AssertionError), patch.object(
            ti, "get_llm", side_effect=AssertionError):
        first = inv.investigate_incident(state)
        second = ti.investigate_threat_intelligence(state)
    history = first["investigation_messages"][0].tool_calls[0]
    assert history["name"] == "search_ip_history"
    assert list(history["args"].values()) == ["203.0.113.210"]
    calls = second["intelligence_messages"][0].tool_calls
    assert len(calls) == 1 and calls[0]["name"] == "search_soc_playbooks"
    assert calls[0]["args"] == {"query": "brute force investigation"}
    assert second["limitations"]
    state["incident_context"]["source_ip"] = "8.8.8.8"
    with patch.object(ti, "build_intelligence_messages", side_effect=ValueError) as planner:
        ti.investigate_threat_intelligence(state)
        planner.assert_called_once()
