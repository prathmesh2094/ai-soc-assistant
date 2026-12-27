from unittest.mock import patch
from langchain_core.messages import AIMessage
import pytest

from app.agent.nodes import evidence_loader as loader
from app.agent.agents import investigator


@pytest.mark.parametrize("count", [None, 0, 2, True, "1"])
def test_no_assumed_single_event(count):
    r = loader.create_evidence_record(
        dict(status="success", total_events=count), "incident", "get_incident_context")
    assert not any("Only one incident" in item for item in r.limitations)


def test_single_event_limit_reaches_investigator():
    with patch.object(loader, "execute_evidence_tool", side_effect=[
        dict(status="success", total_events=1, failed_logins=48),
        dict(status="success", total_events=1, sum_failed_login_counts=48),
    ]):
        state = loader.load_incident_evidence({"incident_id": "demo"})
    assert len(state["limitations"]) == 1
    assert "Only one incident" in state["limitations"][0]
    state.update(incident_id="demo", investigation_status="analysis_complete",
                 investigation_messages=[AIMessage(content="Activity requires review.")])
    with patch.object(investigator, "get_investigation_structured_llm") as model:
        model.return_value.invoke.return_value = dict(
            summary="48 failed logins recorded.", verdict="inconclusive",
            requires_threat_intelligence=False, limitations=[],
            findings=[dict(claim="48 failed logins recorded.", confidence="high",
                           finding_type="observation", evidence_ids=["E1"], limitations=[])])
        result = investigator.generate_investigation_findings(state)
        model.return_value.invoke.assert_called_once()
    assert result["investigation_status"] == "investigation_complete"
    assert result["investigation_findings"]["limitations"] == state["limitations"]
    assert result["investigation_findings"]["findings"][0]["evidence_ids"] == [next(iter(state["evidence_registry"]))]
