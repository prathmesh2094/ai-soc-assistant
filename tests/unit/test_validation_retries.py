from app.agent import llm
from unittest.mock import Mock, patch, call
import httpx
import pytest
from groq import RateLimitError
from app.agent.agents import validator
from app.agent.routing import route_after_semantic_validation


def limited(seconds):
    response = httpx.Response(429, headers={"Retry-After": str(seconds)},
                              request=httpx.Request("POST", "https://example.invalid/"))
    return RateLimitError("rate limited", response=response, body=None)


def state():
    return dict(incident_id="demo", validation_status="deterministic_passed",
                validation_result=dict(status="passed", summary="References checked.", issues=[]),
                evidence_registry={"ev_1": {"status": "success"}},
                investigation_report=dict(incident_id="demo", summary="Login activity observed.",
                    verdict="inconclusive", threat_assessment="Evidence incomplete.",
                    limitations=["Missing baseline."]))


def test_replay_rate_limit():
    with patch.object(llm.time, "sleep") as sleep, patch.object(validator, "get_llm") as factory:
        invoke = factory.return_value.with_structured_output.return_value.invoke
        invoke.side_effect = [limited(20), limited(2), limited(1),
            dict(review_complete=True, summary="Review completed.", issues=[])]
        result = validator.validate_report_semantically(state())
        assert factory.call_args.kwargs["max_retries"] == 0
        assert sleep.call_args_list == [call(21), call(3), call(2)]
        assert invoke.call_count == 4
        assert all(x == invoke.call_args_list[0] for x in invoke.call_args_list)
        assert result["validation_status"] == "semantic_passed"


@pytest.mark.parametrize("delays, attempts", [([20,2,1,1],4), ([60],1), ([40,20],2)])
def test_exhaustion(delays, attempts):
    with patch.object(llm.time, "sleep") as sleep, patch.object(validator, "get_validation_llm") as model:
        model.return_value.invoke.side_effect = [limited(x) for x in delays]
        result = validator.validate_report_semantically(state())
        assert model.return_value.invoke.call_count == attempts
        assert sleep.call_count == attempts - 1
        assert "rate limiting" in result["validation_errors"][0]
        assert route_after_semantic_validation(result) == "human_review"


def test_bad_output_is_not_retried():
    model = Mock()
    model.invoke.side_effect = ValueError("bad output")
    with pytest.raises(ValueError):
        llm.invoke_llm(model, [])
    model.invoke.assert_called_once()
