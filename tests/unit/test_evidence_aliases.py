import json
from unittest.mock import patch

import pytest
from app.agent.references import PromptReferences, external_ip_action, external_lookup_allowed

ID = "ev_e5f9c514b7764795a9b62262240e2547"
ACTION = "Cross‑reference the source IP with external threat intelligence feeds to assess known malicious activity patterns."


def case(ip="203.0.113.210"):
    return dict(incident_id="demo", incident_context={"source_ip": ip},
                investigation_status="investigation_complete",
                investigation_findings={"summary": "Authentication activity."},
                evidence_registry={ID: {"evidence_id": ID, "status": "success"},
                                   "ev_other": {"status": "success"}})


def test_alias_round_trip():
    state = case()
    state["previous_report"] = dict(evidence_sources=[ID], findings=[dict(evidence_ids=[ID])])
    before = json.dumps(state)
    refs = PromptReferences(state, state)
    assert ID not in refs.content
    view = json.loads(refs.content)
    assert view["external_ip_lookup_applicable"] is False
    assert view["evidence_registry"]["E1"]["evidence_id"] == "E1"
    assert refs.restore(view["previous_report"]) == state["previous_report"]
    assert refs.restore({"issues":[{"evidence_ids":["E2"]}]})["issues"][0]["evidence_ids"] == ["ev_other"]
    assert json.dumps(state) == before


@pytest.mark.parametrize("bad", ["E3", "E0", "ev_e5f9c514b7764795a9b62240e2547"])
def test_invalid_reference(bad):
    with pytest.raises(ValueError):
        PromptReferences(case(), case()).restore(dict(evidence_ids=[bad]))


@pytest.mark.parametrize("ip", ["10.0.0.5", "203.0.113.210", "::1", "invalid", None])
def test_non_global(ip):
    state = case(ip)
    assert not external_lookup_allowed(state)
    assert external_ip_action(ACTION, state)
    assert not external_ip_action("Monitor the source IP in internal authentication logs.", state)
    assert not external_ip_action("Review internal IP reputation history.", state)


def test_global():
    assert external_lookup_allowed(case("8.8.8.8"))
    assert not external_ip_action(ACTION, case("8.8.8.8"))


def test_report_restores_only_retained_sources():
    from app.agent.nodes import report_generator as report
    answer = dict(incident_id="demo", summary="Failures observed.", verdict="inconclusive",
                  threat_assessment="Timing unavailable.", limitations=["Timing unavailable."],
                  findings=[dict(claim="Failed logins recorded.", finding_type="observation",
                                 evidence_ids=["E1"], confidence="high")],
                  recommended_actions=[dict(action=ACTION, rationale="Check reputation.", evidence_ids=["E2"]),
                                       dict(action="Review SSH logs.", rationale="Verify outcomes.", evidence_ids=["E1"])])
    with patch.object(report, "get_report_llm") as model:
        model.return_value.invoke.return_value = answer
        result = report.generate_multi_agent_report(case())["investigation_report"]
        assert ID not in model.return_value.invoke.call_args.args[0][1].content
    assert result["evidence_sources"] == [ID]
    assert result["findings"][0]["evidence_ids"] == [ID]
    assert [a["action"] for a in result["recommended_actions"]] == ["Review SSH logs."]
    assert "omitted" in result["limitations"][-1]
