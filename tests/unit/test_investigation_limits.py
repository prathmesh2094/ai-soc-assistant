from unittest.mock import patch
import pytest
from pydantic import ValidationError
from app.schemas.findings import InvestigationFindings


def sample():
    return dict(summary="Authentication activity under review.", verdict="inconclusive",
                requires_threat_intelligence=False, limitations=[],
                findings=[dict(claim="Failed logins recorded.", finding_type="observation",
                               confidence="high", evidence_ids=["ev_1"], limitations=[])])


def test_collect_gaps_without_mutating_inputs():
    data = sample()
    data["limitations"] = [" No timing. ", ""]
    data["findings"][0]["limitations"] = ["No timing.", "Outcomes missing."]
    result = InvestigationFindings.model_validate(
        data, context={"state_limitations": ["No baseline.", "No timing."]})
    assert result.limitations == ["No timing.", "No baseline.", "Outcomes missing."]
    assert data["limitations"] == [" No timing. ", ""]
    assert result.findings[0].limitations == ["No timing.", "Outcomes missing."]


def test_nested_only():
    data = sample()
    data["findings"][0]["limitations"] = ["IP reputation unavailable."]
    assert InvestigationFindings.model_validate(data).limitations == ["IP reputation unavailable."]


@pytest.mark.parametrize("inherited", [[], ["  "], "invalid", [None]])
def test_empty_or_invalid_gaps_rejected(inherited):
    with pytest.raises(ValidationError):
        InvestigationFindings.model_validate(sample(), context={"state_limitations": inherited})


def test_node_uses_state_before_validation():
    from app.agent.agents import investigator as agent
    from langchain_core.messages import AIMessage
    state = dict(investigation_status="analysis_complete", evidence_registry={"ev_1": {}},
                 investigation_messages=[AIMessage(content="Analysis complete.")],
                 limitations=["No baseline."])
    with patch.object(agent, "get_llm") as factory:
        structured = factory.return_value.with_structured_output
        structured.return_value.invoke.return_value = sample()
        result = agent.generate_investigation_findings(state)
        assert isinstance(structured.call_args.args[0], dict)
        assert result["investigation_status"] == "investigation_complete"
        assert result["investigation_findings"]["limitations"] == ["No baseline."]
        structured.return_value.invoke.assert_called_once()
